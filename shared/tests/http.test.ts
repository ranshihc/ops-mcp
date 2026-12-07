import { test } from 'node:test';
import assert from 'node:assert/strict';
import type { AddressInfo } from 'node:net';
import { once } from 'node:events';
import { z } from 'zod';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import { baseResult, exactCount } from '../src/result.ts';
import { startServer, type ToolDef } from '../src/server.ts';
import { assertSchema, commonConfig, tempDir, TOKEN_ALL, TOKEN_LIMITED } from './helpers.ts';

const mk = (name: string): ToolDef => ({
  name, title: name, description: 'synthetic tool', system: 'test', timeoutMs: 1000,
  inputSchema: { value: z.string().max(10) },
  handler: async (args, ctx) => Object.assign(baseResult({ requestId: ctx.requestId, system: 'test' }), {
    facts: [{ echo: args.value }], count: exactCount(1),
  }),
});

async function client(base: string, token?: string): Promise<Client> {
  const c = new Client({ name: 'test-client', version: '0' });
  const t = new StreamableHTTPClientTransport(new URL(base + '/mcp'), token ? { requestInit: { headers: { authorization: 'Bearer ' + token } } } : {});
  await c.connect(t);
  return c;
}

test('HTTP: healthz, auth, per-caller tool list, tool call, stateless methods', async () => {
  const dir = tempDir();
  const cfg = commonConfig(dir);
  const http = startServer({ name: 'test-server', version: '0.0.0', common: cfg, tools: [mk('echo'), mk('other')] });
  await once(http, 'listening');
  const base = `http://127.0.0.1:${(http.address() as AddressInfo).port}`;
  try {
    const h = await fetch(base + '/healthz');
    assert.equal(h.status, 200);
    assert.equal((await h.json()).status, 'ok');

    const anon = await fetch(base + '/mcp', { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{}' });
    assert.equal(anon.status, 401);
    const bad = await fetch(base + '/mcp', { method: 'POST', headers: { authorization: 'Bearer not-a-known-token-123', 'content-type': 'application/json' }, body: '{}' });
    assert.equal(bad.status, 401);
    const get = await fetch(base + '/mcp', { headers: { authorization: 'Bearer ' + TOKEN_ALL } });
    assert.equal(get.status, 405);

    const all = await client(base, TOKEN_ALL);
    assert.deepEqual((await all.listTools()).tools.map((t) => t.name).sort(), ['echo', 'other']);
    const listed = (await all.listTools()).tools.find((t) => t.name === 'echo');
    assert.equal(listed?.annotations?.readOnlyHint, true);
    const r = await all.callTool({ name: 'echo', arguments: { value: 'hi' } });
    const sc = r.structuredContent as Record<string, unknown>;
    assertSchema(sc);
    assert.deepEqual(sc.facts, [{ echo: 'hi' }]);
    // invalid arguments never reach the handler
    const inv = await all.callTool({ name: 'echo', arguments: { value: 'way too long value' } });
    assert.equal(inv.isError, true);
    await all.close();

    const limited = await client(base, TOKEN_LIMITED);
    assert.deepEqual((await limited.listTools()).tools.map((t) => t.name), ['echo']);
    const hidden = await limited.callTool({ name: 'other', arguments: { value: 'x' } });
    assert.equal(hidden.isError, true);
    await limited.close();
  } finally {
    http.close();
  }
});
