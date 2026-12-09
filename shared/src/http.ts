// JSON over HTTPS for REST sources (Prism, Redfish). The certificate is always checked (a private CA is given to Node
// with NODE_EXTRA_CA_CERTS); plain http is accepted only for a loopback host. Redirects are never followed, the response
// size is capped while it is read, and errors become result codes without echoing source text.
import { z } from 'zod';
import { isLoopbackHost, readSecretFile } from './config.ts';
import { ToolError } from './errors.ts';

export type Fetch = (url: string, init: RequestInit) => Promise<Response>;

/** A source base URL: https (or http for a loopback host), no user info, no query or fragment. */
export const sourceUrlSchema = z.string().url().max(300).refine((u) => {
  const p = new URL(u);
  if (p.username || p.password || p.search || p.hash) return false;
  return p.protocol === 'https:' || (p.protocol === 'http:' && isLoopbackHost(p.hostname));
}, 'use https without user info, query or fragment; plain http is accepted only for a loopback host');

/** The origin of a source URL, without a trailing slash. */
export function originOf(url: string): string {
  return new URL(url).origin;
}

/** An HTTP Basic header from two secret files; the values are read once and never appear in errors. */
export function basicAuthHeader(usernameFile: string, passwordFile: string, what: string): string {
  const user = readSecretFile(usernameFile, `${what} user name`);
  const pass = readSecretFile(passwordFile, `${what} password`);
  if (user.includes(':')) throw new Error(`the ${what} user name must not contain ":"`);
  return 'Basic ' + Buffer.from(`${user}:${pass}`, 'utf8').toString('base64');
}

export interface JsonRequest {
  /** DELETE is only for closing a server-side read view that this client opened itself (an Elasticsearch point in time) */
  method: 'GET' | 'POST' | 'DELETE';
  url: string;
  body?: unknown;
  headers?: Record<string, string>;
  /** per-request timeout; the caller's signal (tool deadline) also applies */
  timeoutMs: number;
  maxBytes: number;
  signal: AbortSignal;
  /** source name for messages, e.g. "Prism" */
  label: string;
}

export interface JsonResponse {
  status: number;
  /** the parsed body, or undefined when the body is empty or not JSON */
  body: unknown;
}

async function readCapped(res: Response, maxBytes: number, label: string): Promise<Buffer> {
  const len = Number(res.headers.get('content-length') ?? 0);
  if (len > maxBytes) throw new ToolError('failed', 'source_response_too_large', `the ${label} response is too large`);
  if (!res.body) return Buffer.alloc(0);
  const chunks: Buffer[] = [];
  let size = 0;
  const reader = res.body.getReader();
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.byteLength;
    if (size > maxBytes) {
      await reader.cancel().catch(() => {});
      throw new ToolError('failed', 'source_response_too_large', `the ${label} response is too large`);
    }
    chunks.push(Buffer.from(value));
  }
  return Buffer.concat(chunks);
}

/**
 * One request. Network failures, timeouts, redirects and oversize bodies throw a ToolError; any HTTP status is returned
 * to the caller, which decides what it means (a 401 on the first page is a failure, on a later page a partial result).
 */
export async function requestJson(fetchImpl: Fetch, req: JsonRequest): Promise<JsonResponse> {
  const timeout = AbortSignal.timeout(Math.max(1, req.timeoutMs));
  let res: Response;
  try {
    res = await fetchImpl(req.url, {
      method: req.method,
      redirect: 'manual',
      headers: {
        accept: 'application/json',
        ...(req.body !== undefined ? { 'content-type': 'application/json' } : {}),
        ...(req.headers ?? {}),
      },
      ...(req.body !== undefined ? { body: JSON.stringify(req.body) } : {}),
      signal: AbortSignal.any([req.signal, timeout]),
    });
  } catch (e) {
    if (timeout.aborted || (e as Error)?.name === 'TimeoutError') throw new ToolError('failed', 'timeout', `${req.label} did not answer in time`);
    if (req.signal.aborted) throw new ToolError('failed', 'timeout', 'the tool deadline passed');
    throw new ToolError('failed', 'source_unreachable', `${req.label} is not reachable`);
  }
  if (res.status >= 300 && res.status < 400) {
    await res.body?.cancel().catch(() => {});
    throw new ToolError('failed', 'source_redirect', `${req.label} answered with a redirect; redirects are not followed`);
  }
  let buf: Buffer;
  try {
    buf = await readCapped(res, req.maxBytes, req.label);
  } catch (e) {
    if (e instanceof ToolError) throw e;
    if (timeout.aborted) throw new ToolError('failed', 'timeout', `${req.label} did not answer in time`);
    if (req.signal.aborted) throw new ToolError('failed', 'timeout', 'the tool deadline passed');
    throw new ToolError('failed', 'source_unreachable', `the ${req.label} answer was cut off`);
  }
  let body: unknown;
  if (buf.length) {
    try {
      body = JSON.parse(buf.toString('utf8'));
    } catch {
      body = undefined;
    }
  }
  return { status: res.status, body };
}

/** The usual meaning of a non-success status, as a ToolError. */
export function httpStatusError(status: number, label: string): ToolError {
  if (status === 401 || status === 403) return new ToolError('failed', 'source_permission_denied', `${label} refused the credentials (HTTP ${status})`);
  return new ToolError('failed', 'source_error', `${label} answered HTTP ${status}`);
}
