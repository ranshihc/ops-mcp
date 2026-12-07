// HTTP service (MCP Streamable HTTP, stateless) shared by every TypeScript server: token check, per-caller tool list,
// deadline, byte budget, audit, and the mapping from a ToolResult (or a ToolError) to the MCP response.
import { createServer, type IncomingMessage, type ServerResponse, type Server } from 'node:http';
import { randomUUID } from 'node:crypto';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import type { ZodRawShape } from 'zod';
import { authenticate, type Caller } from './authz.ts';
import { Audit } from './audit.ts';
import { CursorCodec } from './cursor.ts';
import { readSecretFile, type CommonConfig } from './config.ts';
import { ToolError } from './errors.ts';
import { errorResult, fitToBytes, settleStatus, type ToolResult } from './result.ts';

export interface ToolContext {
  requestId: string;
  caller: Caller;
  signal: AbortSignal;
  cursors: CursorCodec;
  /** milliseconds left before this call's deadline */
  remainingMs(): number;
  /** byte budget of one response (paged tools fit their page with fitPage) */
  maxResponseBytes: number;
}

export interface ToolDef {
  name: string;
  title: string;
  description: string;
  inputSchema: ZodRawShape;
  /** source system label for results and audit, e.g. "postgresql" */
  system: string;
  timeoutMs: number;
  handler(args: Record<string, unknown>, ctx: ToolContext): Promise<ToolResult>;
}

export interface ServerOptions {
  name: string;
  version: string;
  common: CommonConfig;
  tools: ToolDef[];
  /** extra fields for /healthz; must never include secrets or internal names */
  health?: () => Record<string, unknown>;
}

const MAX_BODY = 1_000_000;

export interface Runtime {
  cursors: CursorCodec;
  audit: Audit;
}

export function makeRuntime(common: CommonConfig): Runtime {
  return {
    cursors: new CursorCodec(readSecretFile(common.cursorKeyFile, 'cursor key'), common.cursorTtlSeconds),
    audit: new Audit(common.auditFile),
  };
}

/** Run one tool call end to end; exported so tests can drive tools without HTTP. */
export async function runTool(tool: ToolDef, args: Record<string, unknown>, caller: Caller, common: CommonConfig, rt: Runtime): Promise<ToolResult> {
  const requestId = randomUUID();
  const started = Date.now();
  const ac = new AbortController();
  const timer = setTimeout(() => ac.abort(), tool.timeoutMs);
  const init = { requestId, system: tool.system };
  let result: ToolResult;
  try {
    if (!caller.allowsTool(tool.name) || common.disabledTools.includes(tool.name)) {
      throw new ToolError('denied', 'tool_not_granted', 'this caller may not use this tool');
    }
    const ctx: ToolContext = {
      requestId, caller, signal: ac.signal, cursors: rt.cursors,
      remainingMs: () => Math.max(0, tool.timeoutMs - (Date.now() - started)),
      maxResponseBytes: common.maxResponseBytes,
    };
    result = await Promise.race([
      tool.handler(args, ctx),
      new Promise<never>((_, reject) => ac.signal.addEventListener('abort', () => reject(new ToolError('failed', 'timeout', `no answer within ${tool.timeoutMs} ms`)), { once: true })),
    ]);
    result.requestId = requestId;
  } catch (e) {
    if (e instanceof ToolError) result = errorResult(init, e.status, e.code, e.message);
    else {
      // unexpected errors are reported without details (they could carry source text); the audit line has the code
      result = errorResult(init, 'failed', 'internal_error', 'the tool failed unexpectedly');
      process.stderr.write(JSON.stringify({ time: new Date().toISOString(), level: 'error', requestId, tool: tool.name, msg: String((e as Error)?.message ?? e).slice(0, 300) }) + '\n');
    }
  } finally {
    clearTimeout(timer);
  }
  result = fitToBytes(settleStatus(result), common.maxResponseBytes);
  rt.audit.write({
    requestId, caller: caller.name, tool: tool.name, args, status: result.status,
    ...(result.reason ? { reasonCode: result.reason.code } : {}),
    count: result.count.value, durationMs: Date.now() - started, source: tool.system,
  });
  return result;
}

function buildMcp(opts: ServerOptions, caller: Caller, rt: Runtime): McpServer {
  const server = new McpServer({ name: opts.name, version: opts.version });
  for (const tool of opts.tools) {
    if (!caller.allowsTool(tool.name) || opts.common.disabledTools.includes(tool.name)) continue;
    server.registerTool(tool.name, {
      title: tool.title,
      description: tool.description,
      inputSchema: tool.inputSchema,
      annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
    }, async (args: Record<string, unknown>) => {
      const r = await runTool(tool, args ?? {}, caller, opts.common, rt);
      return {
        content: [{ type: 'text' as const, text: JSON.stringify(r) }],
        structuredContent: r as unknown as Record<string, unknown>,
        isError: r.status === 'failed',
      };
    });
  }
  return server;
}

function sendJson(res: ServerResponse, code: number, body: unknown, extra?: Record<string, string>): void {
  res.writeHead(code, { 'content-type': 'application/json', 'cache-control': 'no-store', ...(extra ?? {}) });
  res.end(JSON.stringify(body));
}

async function readBody(req: IncomingMessage): Promise<unknown> {
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const c of req) {
    size += (c as Buffer).length;
    if (size > MAX_BODY) throw new Error('body too large');
    chunks.push(c as Buffer);
  }
  return JSON.parse(Buffer.concat(chunks).toString('utf8'));
}

export function startServer(opts: ServerOptions, rt: Runtime = makeRuntime(opts.common)): Server {
  const http = createServer(async (req, res) => {
    const url = new URL(req.url ?? '/', 'http://localhost');
    if (url.pathname === '/healthz' && req.method === 'GET') {
      return sendJson(res, 200, { status: 'ok', server: opts.name, version: opts.version, ...(opts.health ? opts.health() : {}) });
    }
    if (url.pathname !== '/mcp') return sendJson(res, 404, { error: 'not found' });
    if (req.method !== 'POST') return sendJson(res, 405, { error: 'this server is stateless; use POST' }, { allow: 'POST' });
    const caller = authenticate(req.headers.authorization, opts.common.callers);
    if (!caller) return sendJson(res, 401, { error: 'missing or unknown bearer token' }, { 'www-authenticate': 'Bearer' });
    let body: unknown;
    try {
      body = await readBody(req);
    } catch {
      return sendJson(res, 400, { error: 'invalid or too large JSON body' });
    }
    const server = buildMcp(opts, caller, rt);
    const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined, enableJsonResponse: true });
    res.on('close', () => { void transport.close(); void server.close(); });
    try {
      await server.connect(transport);
      await transport.handleRequest(req, res, body);
    } catch {
      if (!res.headersSent) sendJson(res, 500, { error: 'internal error' });
    }
  });
  http.listen(opts.common.listen.port, opts.common.listen.host);
  return http;
}
