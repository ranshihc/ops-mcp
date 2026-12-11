// rancher against a fake Rancher v3 API (synthetic clusters, projects and nodes): normal and failing answers, projection (no
// credential-bearing field leaves), scopes, paging, incomplete lists, and proof that only GET requests are ever sent.
import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { once } from 'node:events';
import type { AddressInfo } from 'node:net';
import { z } from 'zod';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import { sha256Hex, toCaller } from '../../../shared/src/authz.ts';
import type { CommonConfig } from '../../../shared/src/config.ts';
import type { ToolResult } from '../../../shared/src/result.ts';
import { makeRuntime, runTool, startServer, type ToolDef } from '../../../shared/src/server.ts';
import { assertSchema, commonConfig, tempDir } from '../../../shared/tests/helpers.ts';
import { rancherApi } from '../src/client.ts';
import { rancherConfigSchema, type RancherConfig } from '../src/config.ts';
import { rancherTools } from '../src/tools.ts';
import { cluster, defaultData, node, startFakeRancher, type FakeRancher } from './fake-rancher.ts';

const TOKEN_OPS = 'test-token-ops-0123456789abcdef';
const TOKEN_PROD = 'test-token-prod-0123456789abcdef';
const TOKEN_NONE = 'test-token-none-0123456789abcdef';
const SECRETS = ['rancher-spec-secret-value', 'hunter2secret', 'abc123secrettoken', 'descsecrettoken123', 'nodesecretkey123', 'internal secret text', 'proxy-setting-', 'customConfig', 'sshKey'];

const dir = tempDir();
const fakes: FakeRancher[] = [];
after(async () => { for (const f of fakes) await f.close(); });

interface Env { fake: FakeRancher; cfg: RancherConfig; tools: ToolDef[]; common: CommonConfig; rt: ReturnType<typeof makeRuntime>; tokenFile: string }

async function setup(o: { data?: ReturnType<typeof defaultData>; rancher?: Record<string, unknown>; cfg?: Record<string, unknown>; commonExtra?: Partial<CommonConfig> } = {}): Promise<Env> {
  const fake = await startFakeRancher(o.data ?? defaultData());
  fakes.push(fake);
  const tokenFile = join(dir, `rtoken-${fakes.length}`);
  writeFileSync(tokenFile, fake.token + '\n');
  const common = commonConfig(dir, {
    callers: [
      { name: 'ops', tokenSha256: sha256Hex(TOKEN_OPS), tools: ['*'], scopes: { clusters: ['*'] } },
      { name: 'prod', tokenSha256: sha256Hex(TOKEN_PROD), tools: ['clusters', 'nodes', 'cluster_health', 'projects'], scopes: { clusters: ['prod', 'loc*'] } },
      { name: 'none', tokenSha256: sha256Hex(TOKEN_NONE), tools: ['*'], scopes: {} },
    ],
    ...(o.commonExtra ?? {}),
  });
  const cfg = rancherConfigSchema.parse({ common, rancher: { url: fake.url, tokenFile, ...(o.rancher ?? {}) }, ...(o.cfg ?? {}) });
  return { fake, cfg, tools: rancherTools(cfg, rancherApi(cfg)), common: cfg.common, rt: makeRuntime(cfg.common), tokenFile };
}

const CALLERS = {
  ops: toCaller({ name: 'ops', tokenSha256: sha256Hex(TOKEN_OPS), tools: ['*'], scopes: { clusters: ['*'] } }),
  prod: toCaller({ name: 'prod', tokenSha256: sha256Hex(TOKEN_PROD), tools: ['clusters', 'nodes', 'cluster_health', 'projects'], scopes: { clusters: ['prod', 'loc*'] } }),
  none: toCaller({ name: 'none', tokenSha256: sha256Hex(TOKEN_NONE), tools: ['*'], scopes: {} }),
};

async function run(env: Env, tool: string, args: Record<string, unknown>, who: keyof typeof CALLERS = 'ops'): Promise<ToolResult> {
  const t = env.tools.find((x) => x.name === tool);
  assert.ok(t, `tool ${tool} exists`);
  const r = await runTool(t, args, CALLERS[who], env.common, env.rt);
  assertSchema(r);
  return r;
}
const names = (r: ToolResult) => r.facts.map((f) => f.name as string);
const noSecrets = (r: unknown) => { const s = JSON.stringify(r); for (const x of SECRETS) assert.ok(!s.includes(x), `result must not contain ${x}`); };

test('config: https (or loopback http), token file required', () => {
  const base = { common: commonConfig(dir), rancher: { url: 'https://rancher.example.test', tokenFile: '/t' } };
  assert.ok(rancherConfigSchema.safeParse(base).success);
  for (const url of ['http://rancher.example.test', 'https://' + 'u:p' + '@rancher.example.test', 'https://rancher.example.test/?x=1']) {
    assert.ok(!rancherConfigSchema.safeParse({ ...base, rancher: { ...base.rancher, url } }).success, url);
  }
  assert.ok(!rancherConfigSchema.safeParse({ ...base, rancher: { url: base.rancher.url } }).success);
  const example = JSON.parse(readFileSync(new URL('../config.example.json', import.meta.url), 'utf8'));
  assert.ok(rancherConfigSchema.safeParse(example).success, 'config.example.json is valid');
});

test('clusters: sorted, projected, nothing credential-bearing leaves', async () => {
  const env = await setup();
  const r = await run(env, 'clusters', {});
  assert.equal(r.status, 'ok');
  assert.deepEqual(names(r), ['dup', 'dup', 'local', 'prod', 'staging']);
  assert.equal(r.count.value, 5);
  assert.equal(r.count.precision, 'exact');
  const stg = r.facts.find((f) => f.name === 'staging') as Record<string, any>;
  assert.equal(stg.state, 'unavailable');
  assert.deepEqual(stg.conditionsNotHealthy, [{ type: 'Ready', status: 'False', reason: 'Disconnected' }]);
  const prod = r.facts.find((f) => f.name === 'prod') as Record<string, any>;
  assert.deepEqual(prod.capacity, { cpuCores: 12, memoryBytes: 51539607552, pods: 330 });
  assert.equal(prod.kubernetesVersion, 'v1.31.2+rke2r1');
  assert.ok(!('annotations' in prod) && !('appliedSpec' in prod) && !('agentEnvVars' in prod) && !('answers' in prod));
  noSecrets(r);
  assert.match(JSON.stringify(stg.sourceText), /REDACTED/);
});

test('clusters pages by an offset cursor over the sorted list', async () => {
  const env = await setup();
  const all: string[] = [];
  let cursor: string | null = null;
  let pages = 0;
  do {
    const r: ToolResult = await run(env, 'clusters', { limit: 2, ...(cursor ? { cursor } : {}) });
    all.push(...names(r));
    assert.equal(r.count.value, 5, 'the count covers every cluster read, not the page');
    cursor = r.nextCursor;
    pages++;
  } while (cursor && pages < 10);
  assert.equal(pages, 3);
  assert.deepEqual(all, ['dup', 'dup', 'local', 'prod', 'staging']);
  const first = await run(env, 'clusters', { limit: 2 });
  assert.equal((await run(env, 'clusters', { limit: 2, cursor: first.nextCursor }, 'prod')).reason?.code, 'cursor_mismatch');
});

test('a collection read in several Rancher pages is complete; the cursor of Rancher is never followed blindly', async () => {
  const env = await setup({ rancher: { pageSize: 10 } });
  const data = env.fake.data;
  for (let i = 0; i < 25; i++) data.clusters.push(cluster(`c-m-x${i}`, `bulk-${String(i).padStart(2, '0')}`));
  const r = await run(env, 'clusters', { limit: 100 });
  assert.equal(r.count.value, 30);
  assert.equal(r.count.precision, 'exact');
  assert.equal(r.coverage.source, 'full');
  assert.ok(env.fake.seen.length >= 3);
  for (const s of env.fake.seen) assert.equal(s.path, '/v3/clusters');
});

test('scopes: only clusters by name; no grant, no request', async () => {
  const env = await setup();
  const mine = await run(env, 'clusters', {}, 'prod');
  assert.deepEqual(names(mine), ['local', 'prod'], 'prod and the glob loc* only');
  assert.equal(mine.count.value, 2);
  const n = env.fake.seen.length;
  assert.equal((await run(env, 'clusters', {}, 'none')).reason?.code, 'scope_not_granted');
  assert.equal((await run(env, 'nodes', { cluster: 'staging' }, 'prod')).reason?.code, 'scope_not_granted');
  assert.equal((await run(env, 'cluster_health', { cluster: 'staging' }, 'none')).reason?.code, 'scope_not_granted');
  assert.equal(env.fake.seen.length, n, 'refused before any request');
  assert.equal((await run(env, 'nodes', { cluster: 'prod' }, 'prod')).status, 'ok');
});

test('projects and nodes of one cluster; another cluster is never mixed in', async () => {
  const env = await setup();
  const p = await run(env, 'projects', { cluster: 'prod' });
  assert.deepEqual(names(p), ['Default', 'System']);
  assert.equal(env.fake.seen.at(-1)!.query.clusterId, 'c-m-prod');
  assert.match(JSON.stringify(p.facts[0]), /REDACTED/);
  noSecrets(p);
  const n = await run(env, 'nodes', { cluster: 'prod' });
  assert.deepEqual(names(n), ['cp-1', 'wk-1', 'wk-2']);
  const cp = n.facts[0] as Record<string, any>;
  assert.deepEqual(cp.roles, ['controlplane', 'etcd']);
  assert.equal(cp.kubeletVersion, 'v1.31.2+rke2r1');
  assert.deepEqual(cp.allocatable, { cpuCores: 3.9, memoryBytes: 16106127360, pods: 110 });
  assert.deepEqual(cp.conditionsNotHealthy, []);
  noSecrets(n);
  const s = await run(env, 'nodes', { cluster: 'staging' });
  const sc = s.facts.find((f) => f.name === 'cp-1') as Record<string, any>;
  assert.deepEqual(sc.conditionsNotHealthy, [{ type: 'Ready', status: 'Unknown', reason: 'NodeStatusUnknown' }, { type: 'MemoryPressure', status: 'True', reason: 'KubeletHasInsufficientMemory' }]);
  noSecrets(s);
  // a server that returns rows of another cluster for the filter: they are dropped
  env.fake.data.nodes.push(node('c-m-other', 'stray-1'));
  const again = await run(env, 'nodes', { cluster: 'prod' });
  assert.ok(!names(again).includes('stray-1'));
});

test('cluster_health: attention lists what Rancher reports, and only that', async () => {
  const env = await setup();
  const ok = await run(env, 'cluster_health', { cluster: 'prod' });
  assert.equal(ok.status, 'ok');
  const f = ok.facts[0] as Record<string, any>;
  assert.deepEqual(f.attention, []);
  assert.deepEqual(f.nodes, { total: 3, byState: { active: 3 }, complete: true });
  assert.deepEqual(f.requestedShare, { cpuPercent: 50, memoryPercent: 48.9, podsPercent: 20 });
  assert.ok(ok.limitations.some((l) => /does not look inside the workloads/.test(l)));
  const bad = await run(env, 'cluster_health', { cluster: 'staging' });
  const b = bad.facts[0] as Record<string, any>;
  assert.deepEqual(b.attention, ['cluster_state:unavailable', 'condition:Ready=False', 'nodes_not_active:1', 'component:etcd-0', 'node_count_differs:3_vs_2']);
  assert.equal(b.nodesNotActive[0].name, 'cp-1');
  assert.deepEqual(b.componentsNotHealthy, [{ component: 'etcd-0', problems: [{ type: 'Healthy', status: 'False', reason: null }] }]);
  noSecrets(bad);
});

test('unknown and ambiguous cluster names are results, not guesses', async () => {
  const env = await setup();
  const miss = await run(env, 'nodes', { cluster: 'nope' });
  assert.equal(miss.status, 'not_found');
  assert.equal(miss.reason?.code, 'unknown_target');
  assert.equal(miss.count.precision, 'exact');
  const dup = await run(env, 'cluster_health', { cluster: 'dup' });
  assert.equal(dup.status, 'ambiguous');
  assert.equal(dup.reason?.code, 'multiple_targets');
  assert.deepEqual(dup.facts.map((f) => f.id), ['c-m-d1', 'c-m-d2']);
  for (const bad of ['', 'x'.repeat(254), 'a\nb']) assert.equal((await run(env, 'nodes', { cluster: bad })).status, 'invalid_param');
});

test('sourceText off: no text from Rancher at all', async () => {
  const env = await setup({ cfg: { sourceText: false } });
  const r = await run(env, 'cluster_health', { cluster: 'staging' });
  assert.ok(!JSON.stringify(r).includes('disconnected'));
  assert.ok(!('sourceText' in (r.facts[0] as object)));
  const p = await run(env, 'projects', { cluster: 'prod' });
  assert.ok(p.facts.every((x) => !('sourceText' in x)));
});

test('incomplete lists are marked: repeated page, missing marker, page limit, later page failing', async () => {
  const rep = await setup();
  rep.fake.mode = 'repeat';
  const r1 = await run(rep, 'clusters', {});
  assert.equal(r1.status, 'partial');
  assert.equal(r1.count.precision, 'lower_bound');
  assert.equal(r1.coverage.truncated.byPages, true);
  assert.ok(r1.limitations.some((l) => /repeated a page/.test(l)));
  const nm = await setup({ rancher: { pageSize: 10 } });
  for (let i = 0; i < 15; i++) nm.fake.data.clusters.push(cluster(`c-m-y${i}`, `more-${i}`));
  nm.fake.mode = 'nomarker';
  assert.equal((await run(nm, 'clusters', {})).reason?.code, 'source_shape', 'the first page failing fails the call');
  const lim = await setup({ rancher: { pageSize: 10, maxPages: 1 } });
  for (let i = 0; i < 15; i++) lim.fake.data.clusters.push(cluster(`c-m-z${i}`, `lim-${i}`));
  const r3 = await run(lim, 'clusters', { limit: 100 });
  assert.equal(r3.status, 'partial');
  assert.equal(r3.count.precision, 'lower_bound');
  assert.ok(r3.limitations.some((l) => /more than 1 pages/.test(l)));
  const late = await setup({ rancher: { pageSize: 10 } });
  for (let i = 0; i < 15; i++) late.fake.data.clusters.push(cluster(`c-m-w${i}`, `late-${i}`));
  late.fake.mode = 'late-fail';
  const r4 = await run(late, 'clusters', { limit: 100 });
  assert.equal(r4.status, 'partial');
  assert.equal(r4.facts.length, 10, 'what was read is kept');
  assert.ok(!JSON.stringify(r4).includes('internal secret text'));
  const hl = await run(late, 'cluster_health', { cluster: 'prod' });
  assert.equal(hl.status, 'ok', 'the cluster and its nodes fit one page here');
});

test('failures: not Rancher, rejected token, unreadable token file, timeout, unreachable', async () => {
  const env = await setup();
  env.fake.mode = 'shape';
  assert.equal((await run(env, 'clusters', {})).reason?.code, 'source_shape');
  env.fake.mode = 'ok';
  env.fake.token = 'rotated-token-not-real';
  assert.equal((await run(env, 'clusters', {})).reason?.code, 'source_permission_denied');
  writeFileSync(env.tokenFile, 'rotated-token-not-real\n');
  assert.equal((await run(env, 'clusters', {})).status, 'ok', 'a rotated token in the file is used without a restart');
  writeFileSync(env.tokenFile, '');
  assert.equal((await run(env, 'clusters', {})).reason?.code, 'source_permission_denied');
  const slow = await setup({ rancher: { requestTimeoutMs: 500 } });
  slow.fake.delayMs = 1500;
  assert.equal((await run(slow, 'clusters', {})).reason?.code, 'timeout');
  const dead = await setup();
  await dead.fake.close();
  assert.equal((await run(dead, 'clusters', {})).reason?.code, 'source_unreachable');
});

test('only GET requests to /v3/clusters, /v3/projects and /v3/nodes are ever sent, with the token', async () => {
  const env = await setup();
  for (const [t, a] of [['clusters', {}], ['projects', { cluster: 'prod' }], ['nodes', { cluster: 'staging' }], ['cluster_health', { cluster: 'prod' }], ['cluster_health', { cluster: 'dup' }]] as const) {
    assert.ok((await run(env, t, { ...a })).status !== 'failed', t);
  }
  for (const bad of ['prod/../../v3/tokens', 'prod?x=1', 'prod&clusterId=x']) { await run(env, 'nodes', { cluster: bad }); await run(env, 'projects', { cluster: bad }); }
  assert.ok(env.fake.seen.length > 6);
  for (const s of env.fake.seen) {
    assert.equal(s.method, 'GET');
    assert.match(s.path, /^\/v3\/(?:clusters|projects|nodes)$/);
    assert.equal(s.authorization, `Bearer ${env.fake.token}`);
    for (const k of Object.keys(s.query)) assert.ok(['name', 'clusterId', 'limit', 'marker'].includes(k), `query ${k}`);
  }
});

test('the client module sends GET only and has no path but the three collections', () => {
  const src = readFileSync(new URL('../src/client.ts', import.meta.url), 'utf8').replace(/\/\*[\s\S]*?\*\//g, '').replace(/\/\/.*$/gm, '');
  assert.deepEqual([...src.matchAll(/method: '(\w+)'/g)].map((m) => m[1]), ['GET']);
  assert.match(src, /path: 'clusters' \| 'projects' \| 'nodes'/);
  assert.ok(!/\b(?:POST|PUT|PATCH|DELETE)\b/.test(src));
});

test('over HTTP: token required, tool list follows the grant, results match the schema', async () => {
  const env = await setup();
  const server = startServer({ name: 'ops-mcp-rancher', version: 'test', common: { ...env.common, listen: { host: '127.0.0.1', port: 0 } }, tools: env.tools }, env.rt);
  await once(server, 'listening');
  const base = `http://127.0.0.1:${(server.address() as AddressInfo).port}/mcp`;
  try {
    assert.equal((await fetch(base, { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{}' })).status, 401);
    const c = new Client({ name: 't', version: '0' });
    await c.connect(new StreamableHTTPClientTransport(new URL(base), { requestInit: { headers: { authorization: `Bearer ${TOKEN_PROD}` } } }));
    assert.deepEqual((await c.listTools()).tools.map((t) => t.name).sort(), ['cluster_health', 'clusters', 'nodes', 'projects']);
    const res = await c.callTool({ name: 'cluster_health', arguments: { cluster: 'prod' } });
    const r = res.structuredContent as unknown as ToolResult;
    assertSchema(r);
    assert.equal(r.status, 'ok');
    await c.close();
  } finally {
    server.close();
  }
});

test('rows of another cluster are dropped even when the server ignores the filter', async () => {
  const env = await setup();
  env.fake.mode = 'ignorefilter';
  const nodes = await run(env, 'nodes', { cluster: 'prod' });
  assert.deepEqual(names(nodes), ['cp-1', 'wk-1', 'wk-2'], 'only the nodes of the asked cluster');
  const projects = await run(env, 'projects', { cluster: 'prod' });
  assert.deepEqual(names(projects), ['Default', 'System']);
  const health = await run(env, 'cluster_health', { cluster: 'prod' });
  assert.equal(health.facts.length >= 1, true);
  assert.ok(!JSON.stringify(health).includes('local-1'));
});

test('an object without a usable id is a failed source, and a 404 says this may not be Rancher', async () => {
  const data = defaultData();
  data.clusters.push(cluster('c-m/../x?y=1', 'odd'));
  const env = await setup({ data });
  assert.equal((await run(env, 'nodes', { cluster: 'odd' })).reason?.code, 'source_shape');
  const row = (await run(env, 'clusters', {})).facts.find((f) => f.name === 'odd');
  assert.ok(!row || row.id === null || row.id === undefined || !String(row.id).includes('/'), 'an id with path characters is never shown');
  env.fake.mode = 'notfound';
  const r = await run(env, 'clusters', {});
  assert.equal(r.reason?.code, 'source_error');
  assert.match(JSON.stringify(r), /is this a Rancher server/);
});

test('a cluster name is decided only when the list of clusters was read to the end (or two are certain)', async () => {
  const data = defaultData();
  for (let i = 0; i < 12; i++) data.clusters.push(cluster(`c-m-f${i}`, `fill-${i}`));
  data.clusters.push(cluster('c-m-late', 'late'));
  data.clusters.push(cluster('c-m-prod2', 'prod'));
  const env = await setup({ data, rancher: { pageSize: 10, maxPages: 1 } });
  env.fake.mode = 'ignorefilter';
  for (const tool of ['projects', 'nodes', 'cluster_health']) {
    const late = await run(env, tool, { cluster: 'late' });
    assert.equal(late.status, 'failed', `${tool}: a target only on the next page is not "not found"`);
    assert.equal(late.reason?.code, 'source_page_unreliable', tool);
    assert.match(late.reason!.message, /not certain/);
    const one = await run(env, tool, { cluster: 'prod' });
    assert.equal(one.reason?.code, 'source_page_unreliable', `${tool}: a first match is not "the only one" while a page is missing`);
    const two = await run(env, tool, { cluster: 'dup' });
    assert.equal(two.reason?.code, 'multiple_targets', `${tool}: two on the pages read are certain`);
  }
  // the same data read completely: one answer for each kind of name
  const full = await setup({ data, rancher: { pageSize: 10, maxPages: 5 } });
  assert.equal((await run(full, 'projects', { cluster: 'late' })).status, 'ok');
  assert.equal((await run(full, 'projects', { cluster: 'prod' })).reason?.code, 'multiple_targets');
  assert.equal((await run(full, 'projects', { cluster: 'nowhere' })).reason?.code, 'unknown_target');
});

test('a page Rancher sends twice is one cluster, not two; two different ids are certain even from a partial read', async () => {
  const data = defaultData();
  data.clusters.push(cluster('c-picked', 'picked'));
  const env = await setup({ data });
  env.fake.mode = 'repeat';
  for (const tool of ['projects', 'nodes', 'cluster_health']) {
    const before = env.fake.seen.length;
    const r = await run(env, tool, { cluster: 'picked' });
    assert.equal(r.reason?.code, 'source_page_unreliable', `${tool}: one id read twice is still one target, and the list is not complete`);
    const sent = env.fake.seen.slice(before).map((s) => s.path);
    assert.ok(sent.every((p) => p === '/v3/clusters'), `${tool}: no projects or nodes query is sent`);
    const two = await run(env, tool, { cluster: 'dup' });
    assert.equal(two.reason?.code, 'multiple_targets', `${tool}: two different ids`);
    assert.equal(new Set(two.facts.map((f) => f.id)).size, 2);
  }
});

test('a row without a usable id never makes an ambiguity; only two different usable ids do', async () => {
  const noId = (name: string) => { const c = cluster('x', name); delete (c as Record<string, unknown>).id; return c; };
  const data = defaultData();
  data.clusters.push(noId('lost'), cluster('c-m-mix', 'mixed'), noId('mixed'), cluster('c-m-t1', 'trio'), cluster('c-m-t2', 'trio'), noId('trio'));
  const env = await setup({ data });
  const queries = (before: number) => env.fake.seen.slice(before).map((s) => s.path);
  for (const tool of ['projects', 'nodes', 'cluster_health']) {
    // complete read
    let before = env.fake.seen.length;
    assert.equal((await run(env, tool, { cluster: 'lost' })).reason?.code, 'source_shape', `${tool}: the only row has no id`);
    assert.equal((await run(env, tool, { cluster: 'mixed' })).reason?.code, 'source_shape', `${tool}: one usable id and one without is not a certain single target`);
    const trio = await run(env, tool, { cluster: 'trio' });
    assert.equal(trio.reason?.code, 'multiple_targets', `${tool}: two different usable ids`);
    assert.deepEqual(trio.facts.map((f) => f.id).sort(), ['c-m-t1', 'c-m-t2']);
    assert.ok(queries(before).every((p) => p === '/v3/clusters'), `${tool}: only clusters are queried`);
    // a page sent twice
    env.fake.mode = 'repeat';
    before = env.fake.seen.length;
    assert.equal((await run(env, tool, { cluster: 'lost' })).reason?.code, 'source_page_unreliable', `${tool}: a repeated row without an id is not two clusters`);
    assert.equal((await run(env, tool, { cluster: 'mixed' })).reason?.code, 'source_page_unreliable');
    assert.ok(queries(before).every((p) => p === '/v3/clusters'), `${tool}: only clusters are queried`);
    env.fake.mode = 'ok';
  }
});

test('the example questions fit the tool schemas and cover every tool', async () => {
  const e = await setup();
  const defs = Object.fromEntries(e.tools.map((t) => [t.name, t]));
  const qs = (JSON.parse(readFileSync(new URL('../../../examples/prompts/stage3.json', import.meta.url), 'utf8')).questions as Array<Record<string, unknown>>).filter((q) => q.server === 'rancher');
  assert.deepEqual([...new Set(qs.map((q) => q.tool as string))].sort(), Object.keys(defs).sort());
  for (const q of qs) {
    const r = z.object(defs[q.tool as string]!.inputSchema).strict().safeParse(q.args);
    assert.ok(r.success, `${q.tool}: ${JSON.stringify(r.error?.issues)}`);
  }
});
