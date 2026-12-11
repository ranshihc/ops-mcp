// kubernetes against a fake Kubernetes API (synthetic objects; TLS with a certificate made per run): normal and failing
// answers, projection (no secrets leave), scopes, paging, and proof that only read calls are ever sent.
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
import { kubeApi, classify } from '../src/client.ts';
import { kubeConfigSchema, type KubeConfig } from '../src/config.ts';
import { quantity } from '../src/project.ts';
import { kubeTools } from '../src/tools.ts';
import { deployment, event, defaultData, pod, startFakeK8s, type FakeK8s, type FakeK8sData } from './fake-k8s.ts';

const TOKEN_OPS = 'test-token-ops-0123456789abcdef';
const TOKEN_WEB = 'test-token-web-0123456789abcdef';
const TOKEN_NONE = 'test-token-none-0123456789abcdef';
const SECRETS = ['env-secret-value', 'annotation-secret-value', 'app-secret', 'app-config', 'data-pvc', 'secret-taint-value', 'DB_PASSWORD', 'deploy-env-secret', 'hunter2secret', 'abc123secrettoken', 'eventsecretkey123', 'abcdefghijklmnop1234'];

const dir = tempDir();
const fakes: FakeK8s[] = [];
after(async () => { for (const f of fakes) await f.close(); });

interface Env { fake: FakeK8s; cfg: KubeConfig; api: ReturnType<typeof kubeApi>; tools: ToolDef[]; common: CommonConfig; rt: ReturnType<typeof makeRuntime>; tokenFile: string }

async function setup(o: { data?: FakeK8sData; cfg?: Record<string, unknown>; ca?: boolean; commonExtra?: Partial<CommonConfig> } = {}): Promise<Env> {
  const fake = await startFakeK8s(o.data ?? defaultData());
  fakes.push(fake);
  const caFile = join(dir, `ca-${fakes.length}.pem`);
  const tokenFile = join(dir, `token-${fakes.length}`);
  writeFileSync(caFile, fake.ca);
  writeFileSync(tokenFile, fake.token + '\n');
  const common = commonConfig(dir, {
    callers: [
      { name: 'ops', tokenSha256: sha256Hex(TOKEN_OPS), tools: ['*'], scopes: { clusters: ['*'], namespaces: ['*'] } },
      { name: 'web', tokenSha256: sha256Hex(TOKEN_WEB), tools: ['list_pods', 'pod_detail', 'pod_logs_tail', 'deployments', 'events'], scopes: { namespaces: ['lab/web'] } },
      { name: 'none', tokenSha256: sha256Hex(TOKEN_NONE), tools: ['*'], scopes: {} },
    ],
    ...(o.commonExtra ?? {}),
  });
  const cfg = kubeConfigSchema.parse({
    common,
    clusters: { lab: { description: 'test cluster', server: fake.url, ...(o.ca === false ? {} : { caFile }), tokenFile } },
    ...(o.cfg ?? {}),
  });
  const api = kubeApi(cfg);
  return { fake, cfg, api, tools: kubeTools(cfg, api), common: cfg.common, rt: makeRuntime(cfg.common), tokenFile };
}

const CALLERS = {
  ops: toCaller({ name: 'ops', tokenSha256: sha256Hex(TOKEN_OPS), tools: ['*'], scopes: { clusters: ['*'], namespaces: ['*'] } }),
  web: toCaller({ name: 'web', tokenSha256: sha256Hex(TOKEN_WEB), tools: ['list_pods', 'pod_detail', 'pod_logs_tail', 'deployments', 'events'], scopes: { namespaces: ['lab/web'] } }),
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

test('quantity parsing', () => {
  assert.equal(quantity('250m'), 0.25);
  assert.equal(quantity('120000000n'), 0.12);
  assert.equal(quantity('128Mi'), 128 * 1024 * 1024);
  assert.equal(quantity('2'), 2);
  assert.equal(quantity('1Gi'), 1024 ** 3);
  assert.equal(quantity('abc'), null);
  assert.equal(quantity(undefined), null);
});

test('config: https only, no user info or path, at least one cluster', () => {
  const base = { common: commonConfig(dir), clusters: { a: { description: 'x', server: 'https://k.example.test:6443', tokenFile: '/t' } } };
  assert.ok(kubeConfigSchema.safeParse(base).success);
  for (const server of ['http://127.0.0.1:6443', 'https://' + 'u:p' + '@k.example.test', 'https://k.example.test/proxy', 'https://k.example.test/?x=1']) {
    assert.ok(!kubeConfigSchema.safeParse({ ...base, clusters: { a: { ...base.clusters.a, server } } }).success, server);
  }
  assert.ok(!kubeConfigSchema.safeParse({ ...base, clusters: {} }).success);
  const example = JSON.parse(readFileSync(new URL('../config.example.json', import.meta.url), 'utf8'));
  assert.ok(kubeConfigSchema.safeParse(example).success, 'config.example.json is valid');
});

test('list_pods pages through a namespace without losing or repeating a pod', async () => {
  const env = await setup();
  const all: string[] = [];
  let cursor: string | null = null;
  let pages = 0;
  do {
    const r: ToolResult = await run(env, 'list_pods', { namespace: 'web', limit: 3, ...(cursor ? { cursor } : {}) });
    assert.equal(r.status, 'ok', 'a page with a cursor is a complete page of a longer list');
    all.push(...names(r));
    assert.equal(r.count.precision, r.nextCursor ? 'lower_bound' : 'exact');
    cursor = r.nextCursor;
    pages++;
  } while (cursor && pages < 10);
  assert.equal(pages, 3);
  assert.deepEqual(all.sort(), ['job-1', 'web-1', 'web-2', 'web-3', 'web-4', 'web-5', 'web-6', 'web-7']);
});

test('list_pods shows the state and nothing secret', async () => {
  const env = await setup();
  const r = await run(env, 'list_pods', { namespace: 'web' });
  assert.equal(r.status, 'ok');
  const bad = r.facts.find((f) => f.name === 'web-2')!;
  assert.equal(bad.ready, '0/1');
  assert.equal(bad.restarts, 5);
  assert.deepEqual(bad.reasons, ['CrashLoopBackOff']);
  assert.deepEqual(bad.owner, { kind: 'ReplicaSet', name: 'web-abc' });
  noSecrets(r);
});

test('list_pods filters by phase and by one label with selectors built by the program', async () => {
  const env = await setup();
  const done = await run(env, 'list_pods', { namespace: 'web', phase: 'Succeeded' });
  assert.deepEqual(names(done), ['job-1']);
  assert.equal(env.fake.seen.at(-1)!.query.fieldSelector, 'status.phase=Succeeded');
  const lab = await run(env, 'list_pods', { namespace: 'web', label: 'app=job' });
  assert.deepEqual(names(lab), ['job-1']);
  assert.equal(env.fake.seen.at(-1)!.query.labelSelector, 'app=job');
  const before = env.fake.seen.length;
  for (const bad of ['app', 'app=web,tier=x', 'a b=c', 'app!=web', '=x', 'app=we b']) {
    const r = await run(env, 'list_pods', { namespace: 'web', label: bad });
    assert.equal(r.status, 'invalid_param', bad);
  }
  assert.equal((await run(env, 'list_pods', { namespace: 'web', phase: 'Running,foo' })).status, 'invalid_param');
  assert.equal(env.fake.seen.length, before, 'invalid parameters never reach the cluster');
});

test('names are checked before anything is sent', async () => {
  const env = await setup();
  for (const ns of ['../kube-system', 'Web', 'web/pods', 'web?x=1', 'a'.repeat(64), '', 'web\n']) {
    const r = await run(env, 'list_pods', { namespace: ns });
    assert.equal(r.status, 'invalid_param', JSON.stringify(ns));
  }
  for (const p of ['web-1/log', 'WEB', 'web 1', '..', 'web-1?container=x']) {
    assert.equal((await run(env, 'pod_detail', { namespace: 'web', pod: p })).status, 'invalid_param', p);
  }
  assert.equal(env.fake.seen.length, 0);
});

test('pod_detail: containers, resources, volume kinds only, labels; messages masked', async () => {
  const env = await setup();
  const r = await run(env, 'pod_detail', { namespace: 'web', pod: 'web-2' });
  assert.equal(r.status, 'ok');
  const f = r.facts[0]!;
  const c = (f.containers as Array<Record<string, any>>)[0]!;
  assert.equal(c.name, 'main');
  assert.equal(c.restarts, 5);
  assert.equal(c.state.kind, 'waiting');
  assert.equal(c.state.reason, 'CrashLoopBackOff');
  assert.equal(c.lastState.reason, 'OOMKilled');
  assert.equal(c.lastState.exitCode, 137);
  assert.deepEqual(c.resources, { requests: { cpuCores: 0.25, memoryBytes: 134217728 }, limits: { cpuCores: 1, memoryBytes: 536870912 } });
  assert.deepEqual(f.volumes, [{ name: 'creds', kind: 'secret' }, { name: 'cfg', kind: 'configMap' }, { name: 'data', kind: 'persistentVolumeClaim' }]);
  assert.ok((f.labels as Array<{ key: string }>).some((l) => l.key === 'app'));
  assert.ok(!('annotations' in f) && !('env' in c));
  noSecrets(r);
  const msgs = JSON.stringify((f.sourceText as { messages: unknown }).messages);
  assert.match(msgs, /REDACTED/);
});

test('pod_detail without sourceText carries no cluster text at all', async () => {
  const env = await setup({ cfg: { sourceText: false } });
  const r = await run(env, 'pod_detail', { namespace: 'web', pod: 'web-2' });
  assert.ok(!('sourceText' in r.facts[0]!));
  assert.ok(!JSON.stringify(r).includes('back-off restarting'));
  assert.ok(!env.tools.some((t) => t.name === 'pod_logs_tail'), 'the log tool is not offered');
  const ev = await run(env, 'events', { namespace: 'web' });
  assert.ok(ev.facts.every((e) => !('sourceText' in e)));
});

test('pod_detail: not found is an exact zero; denied namespace never reaches the cluster', async () => {
  const env = await setup();
  const r = await run(env, 'pod_detail', { namespace: 'web', pod: 'nope-1' });
  assert.equal(r.status, 'not_found');
  assert.equal(r.reason?.code, 'unknown_target');
  assert.equal(r.count.precision, 'exact');
  const n = env.fake.seen.length;
  const d = await run(env, 'pod_detail', { namespace: 'db', pod: 'db-1' }, 'web');
  assert.equal(d.status, 'denied');
  assert.equal(d.reason?.code, 'scope_not_granted');
  assert.equal(env.fake.seen.length, n);
});

test('scopes: namespaces by "cluster/namespace"; "all namespaces" only for a caller who may read them all', async () => {
  const env = await setup();
  assert.equal((await run(env, 'list_pods', { namespace: 'db' }, 'web')).reason?.code, 'scope_not_granted');
  assert.equal((await run(env, 'list_pods', {}, 'web')).reason?.code, 'scope_not_granted', 'no namespace: web may not read all');
  assert.equal((await run(env, 'list_pods', { namespace: 'web' }, 'none')).reason?.code, 'scope_not_granted', 'no scope at all');
  assert.equal((await run(env, 'events', {}, 'web')).reason?.code, 'scope_not_granted');
  assert.equal((await run(env, 'node_status', {}, 'web')).reason?.code, 'tool_not_granted');
  assert.equal((await run(env, 'node_status', {}, 'none')).reason?.code, 'scope_not_granted', 'nodes need a cluster grant');
  assert.equal((await run(env, 'resource_usage', { kind: 'nodes' }, 'none')).reason?.code, 'scope_not_granted');
  const all = await run(env, 'list_pods', {});
  assert.equal(all.status, 'ok');
  assert.equal(all.count.value, 10);
  assert.equal(env.fake.seen.at(-1)!.path, '/api/v1/pods');
  const ok = await run(env, 'list_pods', { namespace: 'web' }, 'web');
  assert.equal(ok.status, 'ok');
});

test('a cursor belongs to one query: another filter or caller is refused', async () => {
  const env = await setup();
  const first = await run(env, 'list_pods', { namespace: 'web', limit: 2 });
  assert.ok(first.nextCursor);
  const other = await run(env, 'list_pods', { namespace: 'web', limit: 2, phase: 'Running', cursor: first.nextCursor });
  assert.equal(other.reason?.code, 'cursor_mismatch');
  const stolen = await run(env, 'list_pods', { namespace: 'web', limit: 2, cursor: first.nextCursor }, 'web');
  assert.equal(stolen.reason?.code, 'cursor_mismatch');
  assert.equal((await run(env, 'list_pods', { namespace: 'web', cursor: 'garbage' })).reason?.code, 'cursor_invalid');
});

test('an expired continue token is reported as an expired cursor', async () => {
  const env = await setup();
  const first = await run(env, 'list_pods', { namespace: 'web', limit: 2 });
  env.fake.expireContinue = true;
  const r = await run(env, 'list_pods', { namespace: 'web', limit: 2, cursor: first.nextCursor });
  assert.equal(r.status, 'invalid_param');
  assert.equal(r.reason?.code, 'cursor_expired');
});

test('a page cut by the byte limit resumes at the next pod, none skipped', async () => {
  const data = defaultData();
  for (let i = 0; i < 30; i++) data.pods.push(pod('bulk', `bulk-${String(i).padStart(2, '0')}`));
  const env = await setup({ data, commonExtra: { maxResponseBytes: 4096 } });
  const all: string[] = [];
  let cursor: string | null = null;
  let pages = 0;
  do {
    const r: ToolResult = await run(env, 'list_pods', { namespace: 'bulk', ...(cursor ? { cursor } : {}) });
    assert.ok(r.status === 'ok' || r.status === 'partial');
    if (r.nextCursor) assert.equal(r.coverage.truncated.byBytes, r.facts.length < 30 && r.status === 'partial');
    all.push(...names(r));
    cursor = r.nextCursor;
    pages++;
  } while (cursor && pages < 40);
  assert.ok(pages > 1, 'the small limit forced more than one page');
  assert.deepEqual(all, Array.from({ length: 30 }, (_, i) => `bulk-${String(i).padStart(2, '0')}`));
});

test('deployments: replicas, pending rollout; environment values never returned', async () => {
  const env = await setup();
  const r = await run(env, 'deployments', { namespace: 'web' });
  assert.equal(r.status, 'ok');
  const w = r.facts.find((f) => f.name === 'worker')!;
  assert.equal(w.desired, 3);
  assert.equal(w.ready, 1);
  assert.equal(w.unavailable, 2);
  assert.equal(w.rolloutPending, true, 'updated replicas that are not all available: the rollout is not complete');
  assert.equal(r.facts.find((f) => f.name === 'web')!.rolloutPending, false);
  noSecrets(r);
  const all = await run(env, 'deployments', {});
  assert.equal(all.facts.find((f) => f.name === 'db')!.rolloutPending, true);
  assert.equal(env.fake.seen.at(-1)!.path, '/apis/apps/v1/deployments');
});

test('node_status: readiness and pressure; taint values and node messages are not leaked', async () => {
  const env = await setup();
  const r = await run(env, 'node_status', {});
  assert.equal(r.facts.length, 3);
  const n3 = r.facts.find((f) => f.name === 'node-3')!;
  assert.equal(n3.ready, 'False');
  assert.deepEqual(n3.problems, [{ type: 'MemoryPressure', status: 'True', reason: 'KubeletHasSufficientMemory' }]);
  assert.deepEqual(n3.capacity, { cpuCores: 4, memoryBytes: 17179869184, pods: 110 });
  const n1 = r.facts.find((f) => f.name === 'node-1')!;
  assert.deepEqual(n1.taints, [{ key: 'node-role.kubernetes.io/control-plane', effect: 'NoSchedule' }]);
  assert.deepEqual(n1.roles, ['control-plane']);
  noSecrets(r);
  const one = await run(env, 'node_status', { node: 'node-2' });
  assert.deepEqual(names(one), ['node-2']);
  assert.equal(env.fake.seen.at(-1)!.query.fieldSelector, 'metadata.name=node-2');
  const miss = await run(env, 'node_status', { node: 'node-9' });
  assert.equal(miss.status, 'not_found');
});

test('events: window, newest first, filters, masked messages, cluster retention noted', async () => {
  const env = await setup();
  const r = await run(env, 'events', { namespace: 'web' });
  assert.equal(r.status, 'ok');
  assert.deepEqual(r.facts.map((f) => f.reason), ['BackOff', 'Pulled'], 'the 3-hour-old event is outside the default hour');
  assert.ok(r.limitations.some((l) => /short time/.test(l)));
  noSecrets(r);
  assert.match(JSON.stringify(r.facts[0]), /REDACTED/);
  assert.deepEqual((await run(env, 'events', { namespace: 'web', type: 'Warning' })).facts.map((f) => f.reason), ['BackOff']);
  assert.equal(env.fake.seen.at(-1)!.query.fieldSelector, 'type=Warning');
  assert.deepEqual((await run(env, 'events', { namespace: 'web', object: 'web-1' })).facts.map((f) => f.reason), ['Pulled']);
  const wide = await run(env, 'events', { namespace: 'web', window: { last: '6h' } });
  assert.deepEqual(wide.facts.map((f) => f.reason), ['BackOff', 'Pulled', 'FailedScheduling']);
  assert.equal((await run(env, 'events', { namespace: 'web', window: { last: '9d' } })).reason?.code, 'window_too_long');
  assert.equal((await run(env, 'events', { namespace: 'web', type: 'Error' })).status, 'invalid_param');
  const cut = await run(env, 'events', { namespace: 'web', window: { last: '6h' }, limit: 1 });
  assert.equal(cut.status, 'partial');
  assert.equal(cut.coverage.truncated.byRows, true);
  assert.equal(cut.count.value, 3);
});

test('events: more events than the scan limit give a lower bound, not a total', async () => {
  const data = defaultData();
  data.events = Array.from({ length: 250 }, (_, i) => event('web', `x${i}`, { last: new Date(Date.now() - (i + 1) * 1000).toISOString(), object: `web-${i}` }));
  const env = await setup({ data, cfg: { eventsMaxScan: 100 } });
  const r = await run(env, 'events', { namespace: 'web', limit: 5 });
  assert.equal(r.status, 'partial');
  assert.equal(r.count.precision, 'lower_bound');
  assert.equal(r.coverage.source, 'partial');
  assert.ok(r.limitations.some((l) => /lower bound/.test(l)));
});

test('pod_logs_tail: the newest lines, masked, with the cut stated', async () => {
  const env = await setup();
  const r = await run(env, 'pod_logs_tail', { namespace: 'web', pod: 'web-1', lines: 5 });
  assert.equal(r.status, 'ok');
  const f = r.facts[0]!;
  assert.equal(f.lines, 5);
  assert.equal((f.sourceText as { log: string }).log, 'line 46 ok\nline 47 ok\nline 48 ok\nline 49 ok\nline 50 ok');
  assert.ok(r.limitations.some((l) => /older lines/.test(l)));
  assert.equal(env.fake.seen.at(-1)!.query.tailLines, '5');
  const bad = await run(env, 'pod_logs_tail', { namespace: 'web', pod: 'web-2' });
  assert.equal(bad.facts[0]!.masked, true);
  noSecrets(bad);
  assert.match((bad.facts[0]!.sourceText as { log: string }).log, /connection refused/);
  const prev = await run(env, 'pod_logs_tail', { namespace: 'web', pod: 'web-2', previous: true });
  assert.equal(prev.facts[0]!.previous, true);
  assert.equal(env.fake.seen.at(-1)!.query.previous, 'true');
});

test('pod_logs_tail: byte cap keeps the newest lines and says so; container rules', async () => {
  const data = defaultData();
  data.logs['web/web-1/main'] = Array.from({ length: 300 }, (_, i) => `entry number ${i + 1} padding padding`).join('\n') + '\n';
  const two = pod('web', 'two-1');
  (two.spec.containers as unknown[]).push({ name: 'side', image: 'registry.example.test/side:1' });
  data.pods.push(two);
  data.logs['web/two-1/side'] = 'side log\n';
  const env = await setup({ data, cfg: { logMaxBytes: 1000 } });
  const r = await run(env, 'pod_logs_tail', { namespace: 'web', pod: 'web-1', lines: 300 });
  assert.equal(r.status, 'partial');
  assert.equal(r.coverage.truncated.byBytes, true);
  const log = (r.facts[0]!.sourceText as { log: string }).log;
  assert.ok(Buffer.byteLength(log) <= 1008);
  assert.ok(log.endsWith('entry number 300 padding padding'));
  assert.ok(r.limitations.some((l) => /fewer than 300 lines/.test(l)));
  const need = await run(env, 'pod_logs_tail', { namespace: 'web', pod: 'two-1' });
  assert.equal(need.reason?.code, 'container_required');
  const side = await run(env, 'pod_logs_tail', { namespace: 'web', pod: 'two-1', container: 'side' });
  assert.equal((side.facts[0]!.sourceText as { log: string }).log, 'side log');
  const unknown = await run(env, 'pod_logs_tail', { namespace: 'web', pod: 'two-1', container: 'nope' });
  assert.equal(unknown.status, 'not_found');
  assert.equal((await run(env, 'pod_logs_tail', { namespace: 'web', pod: 'web-1', lines: 0 })).status, 'invalid_param');
  assert.equal((await run(env, 'pod_logs_tail', { namespace: 'web', pod: 'web-1', lines: 501 })).status, 'invalid_param');
});

test('resource_usage: nodes with share of allocatable, pods by namespace, sort, limit', async () => {
  const env = await setup();
  const nodes = await run(env, 'resource_usage', { kind: 'nodes' });
  assert.equal(nodes.status, 'ok');
  assert.deepEqual(names(nodes), ['node-1', 'node-2']);
  assert.equal(nodes.facts[0]!.cpuPercentOfAllocatable, 50);
  assert.equal(nodes.facts[0]!.memoryPercentOfAllocatable, 50);
  assert.ok(nodes.limitations.some((l) => /short-window/.test(l)));
  const pods = await run(env, 'resource_usage', { kind: 'pods', namespace: 'web' });
  assert.deepEqual(names(pods), ['web-2', 'web-1']);
  assert.equal(pods.facts[0]!.cpuCores, 0.9);
  assert.equal(pods.facts[1]!.cpuCores, 0.12);
  const all = await run(env, 'resource_usage', { kind: 'pods', sort: 'memory', limit: 1 });
  assert.deepEqual(names(all), ['db-1']);
  assert.equal(all.status, 'partial');
  assert.equal(all.count.value, 3);
  assert.equal((await run(env, 'resource_usage', { kind: 'nodes', namespace: 'web' })).status, 'invalid_param');
  assert.equal((await run(env, 'resource_usage', { kind: 'services' })).status, 'invalid_param');
  assert.equal((await run(env, 'resource_usage', { kind: 'pods' }, 'web')).reason?.code, 'tool_not_granted');
  assert.equal((await run(env, 'resource_usage', { kind: 'pods' }, 'none')).reason?.code, 'scope_not_granted');
  env.fake.noMetrics = true;
  const none = await run(env, 'resource_usage', { kind: 'pods', namespace: 'web' });
  assert.equal(none.status, 'failed');
  assert.match(none.reason!.message, /metrics-server/);
});

test('failures: rejected token, forbidden namespace, unreadable token file, unreachable, untrusted certificate, timeout', async () => {
  const env = await setup();
  assert.equal((await run(env, 'list_pods', { namespace: 'web' })).status, 'ok');
  env.fake.forbidden.add('db');
  const f = await run(env, 'list_pods', { namespace: 'db' });
  assert.equal(f.status, 'failed');
  assert.equal(f.reason?.code, 'source_permission_denied');
  // token rotation: a new token in the file is used for the next call without a restart
  env.fake.token = 'rotated-sa-token-not-real';
  assert.equal((await run(env, 'list_pods', { namespace: 'web' })).reason?.code, 'source_permission_denied');
  writeFileSync(env.tokenFile, 'rotated-sa-token-not-real\n');
  assert.equal((await run(env, 'list_pods', { namespace: 'web' })).status, 'ok');
  writeFileSync(env.tokenFile, '');
  assert.equal((await run(env, 'list_pods', { namespace: 'web' })).reason?.code, 'source_permission_denied');
  const tls = await setup({ ca: false });
  const t = await run(tls, 'list_pods', { namespace: 'web' });
  assert.equal(t.reason?.code, 'source_tls_failed');
  const slow = await setup({ cfg: { timeoutMs: 500 } });
  slow.fake.delayMs = 1500;
  const s = await run(slow, 'list_pods', { namespace: 'web' });
  assert.equal(s.reason?.code, 'timeout');
  const dead = await setup();
  const url = dead.fake.url;
  await dead.fake.close();
  assert.ok(url);
  assert.equal((await run(dead, 'list_pods', { namespace: 'web' })).reason?.code, 'source_unreachable');
  noSecrets(f);
});

test('classify: statuses and error classes become codes without cluster text', () => {
  assert.equal(classify({ code: 401 }).code, 'source_permission_denied');
  assert.equal(classify({ code: 403 }).code, 'source_permission_denied');
  assert.equal(classify({ code: 404 }).status, 'not_found');
  assert.equal(classify({ code: 410 }).code, 'cursor_expired');
  assert.equal(classify({ code: 500, message: 'secret text from the cluster' }).code, 'source_error');
  assert.ok(!classify({ code: 500, message: 'secret text from the cluster' }).message.includes('secret'));
  assert.equal(classify({ name: 'TimeoutError' }).code, 'timeout');
  assert.equal(classify({ cause: { code: 'DEPTH_ZERO_SELF_SIGNED_CERT' } }).code, 'source_tls_failed');
  assert.equal(classify(new Error('boom')).code, 'source_unreachable');
});

test('an over-privileged account is never used: only the read calls below are ever sent', async () => {
  const env = await setup();
  const calls: Array<[string, Record<string, unknown>]> = [
    ['list_pods', { namespace: 'web' }], ['list_pods', {}], ['pod_detail', { namespace: 'web', pod: 'web-2' }],
    ['pod_logs_tail', { namespace: 'web', pod: 'web-1' }], ['deployments', { namespace: 'web' }], ['deployments', {}], ['events', { namespace: 'web' }],
    ['events', {}], ['node_status', {}], ['resource_usage', { kind: 'nodes' }], ['resource_usage', { kind: 'pods', namespace: 'web' }], ['resource_usage', { kind: 'pods' }],
  ];
  for (const [t, a] of calls) assert.ok((await run(env, t, a)).status !== 'failed', t);
  // hostile values change nothing about what is sent
  for (const bad of ['web/exec', '../secrets', 'web?watch=true', 'web;delete', '%2e%2e']) {
    await run(env, 'pod_detail', { namespace: 'web', pod: bad });
    await run(env, 'pod_logs_tail', { namespace: bad, pod: 'web-1' });
  }
  assert.ok(env.fake.seen.length > 10);
  const allowed = [
    /^\/api\/v1\/(?:namespaces\/[a-z0-9-]+\/)?pods$/, /^\/api\/v1\/namespaces\/[a-z0-9-]+\/pods\/[a-z0-9.-]+$/, /^\/api\/v1\/namespaces\/[a-z0-9-]+\/pods\/[a-z0-9.-]+\/log$/,
    /^\/apis\/apps\/v1\/(?:namespaces\/[a-z0-9-]+\/)?deployments$/, /^\/api\/v1\/(?:namespaces\/[a-z0-9-]+\/)?events$/, /^\/api\/v1\/nodes$/,
    /^\/apis\/metrics\.k8s\.io\/v1beta1\/(?:nodes|pods|namespaces\/[a-z0-9-]+\/pods)$/,
  ];
  for (const s of env.fake.seen) {
    assert.equal(s.method, 'GET', `${s.method} ${s.path}`);
    assert.ok(allowed.some((re) => re.test(s.path)), `unexpected path ${s.path}`);
    assert.ok(!/watch|exec|attach|portforward|proxy|secrets|configmaps/i.test(s.path + JSON.stringify(s.query)), s.path);
    assert.equal(s.authorization, `Bearer ${env.fake.token}`);
  }
});

test('the client module can only read: its source names no write, exec, attach, forward, proxy, secret or watch call', () => {
  const src = readFileSync(new URL('../src/client.ts', import.meta.url), 'utf8');
  const imports = [...src.matchAll(/import (?:type )?\{([^}]+)\} from '@kubernetes\/client-node'/g)].flatMap((m) => (m[1] as string).split(',').map((x) => x.trim()));
  assert.deepEqual(imports.sort(), ['AppsV1Api', 'CoreV1Api', 'CoreV1Event', 'KubeConfig as KubeClientConfig', 'Metrics', 'V1Deployment', 'V1Node', 'V1Pod']);
  const methods = [...src.matchAll(/\.(?:core|apps|metrics)\.(\w+)\(/g)].map((m) => m[1]).sort();
  assert.deepEqual([...new Set(methods)], ['getNodeMetrics', 'getPodMetrics', 'listDeploymentForAllNamespaces', 'listEventForAllNamespaces', 'listNamespacedDeployment', 'listNamespacedEvent', 'listNamespacedPod', 'listNode', 'listPodForAllNamespaces', 'readNamespacedPod', 'readNamespacedPodLog']);
  for (const file of ['client.ts', 'tools.ts', 'project.ts', 'main.ts', 'config.ts']) {
    const s = readFileSync(new URL(`../src/${file}`, import.meta.url), 'utf8').replace(/\/\*[\s\S]*?\*\//g, '').replace(/\/\/.*$/gm, '');
    assert.ok(!/\b(?:Exec|Attach|PortForward|Cp|Watch|ListWatch|Informer|KubernetesObjectApi)\b/.test(s), `${file}: no exec/attach/forward/watch classes`);
    assert.ok(!/(?:create|delete|patch|replace|connect|proxy|evict)\w*(?:Namespaced|Node|Pod)\w*\(|(?:Namespaced|Node|Pod)\w*(?:Exec|Attach|Portforward|Proxy)\w*\(/i.test(s), `${file}: no write call`);
    assert.ok(!/Secret|ConfigMap/i.test(s.replace(/secrets? file|Secret\(|readSecretFile|secret-/gi, '')), `${file}: no secret or configmap access`);
  }
});

test('over HTTP: token required, tool list follows the grant, results match the schema, audit has no cluster text', async () => {
  const env = await setup();
  const server = startServer({ name: 'ops-mcp-kubernetes', version: 'test', common: { ...env.common, listen: { host: '127.0.0.1', port: 0 } }, tools: env.tools }, env.rt);
  await once(server, 'listening');
  const base = `http://127.0.0.1:${(server.address() as AddressInfo).port}/mcp`;
  try {
    assert.equal((await fetch(base, { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{}' })).status, 401);
    const connect = async (token: string) => {
      const c = new Client({ name: 't', version: '0' });
      await c.connect(new StreamableHTTPClientTransport(new URL(base), { requestInit: { headers: { authorization: `Bearer ${token}` } } }));
      return c;
    };
    const web = await connect(TOKEN_WEB);
    const listed = (await web.listTools()).tools.map((t) => t.name).sort();
    assert.deepEqual(listed, ['deployments', 'events', 'list_pods', 'pod_detail', 'pod_logs_tail']);
    const res = await web.callTool({ name: 'pod_logs_tail', arguments: { namespace: 'web', pod: 'web-2' } });
    const r = res.structuredContent as unknown as ToolResult;
    assertSchema(r);
    assert.equal(r.status, 'ok');
    const out = await web.callTool({ name: 'list_pods', arguments: { namespace: 'db' } });
    assert.equal((out.structuredContent as unknown as ToolResult).reason?.code, 'scope_not_granted');
    await web.close();
    const audit = readFileSync(env.common.auditFile, 'utf8');
    assert.ok(audit.includes('"tool":"pod_logs_tail"'));
    assert.ok(!audit.includes('connection refused'), 'the audit line holds no response content');
  } finally {
    server.close();
  }
});

test('image references are masked in pods and deployments', async () => {
  const data = defaultData();
  const withCred = 'oci://' + 'svc:imagepwsecret' + '@registry.example.test/app:9';
  const p = pod('web', 'img-1');
  ((p.spec as Record<string, any>).containers as Array<Record<string, any>>)[0]!.image = withCred;
  const d = deployment('web', 'img');
  ((d.spec as Record<string, any>).template.spec.containers as Array<Record<string, any>>)[0]!.image = withCred;
  data.pods.push(p);
  data.deployments.push(d);
  const env = await setup({ data });
  const a = await run(env, 'pod_detail', { namespace: 'web', pod: 'img-1' });
  assert.ok(!JSON.stringify(a).includes('imagepwsecret'));
  const b = await run(env, 'deployments', { namespace: 'web' });
  assert.ok(!JSON.stringify(b).includes('imagepwsecret'));
});

test('the RBAC example grants get and list on the documented resources and nothing else', () => {
  const lines = readFileSync(new URL('../rbac/read-only.yaml', import.meta.url), 'utf8').split('\n').filter((l) => !/^\s*#/.test(l));
  const unq = (s: string) => s.split(',').map((x) => x.trim().replace(/"/g, ''));
  const rules = lines.flatMap((l) => {
    const m = /^\s*- \{ apiGroups: \[([^\]]*)\], resources: \[([^\]]*)\], verbs: \[([^\]]*)\] \}\s*$/.exec(l);
    return m ? [{ groups: unq(m[1] as string), resources: unq(m[2] as string), verbs: unq(m[3] as string) }] : [];
  });
  // every rule is on one line in the checked form: no rule can hide in another layout
  assert.equal(lines.filter((l) => /\bresources:/.test(l)).length, rules.length);
  assert.equal(lines.filter((l) => /\bverbs:/.test(l)).length, rules.length);
  assert.equal(lines.filter((l) => /\bapiGroups:/.test(l)).length, rules.length);
  for (const r of rules) assert.deepEqual(r.verbs, ['get', 'list']);
  const granted = rules.flatMap((r) => r.groups.flatMap((g) => r.resources.map((x) => `${g}/${x}`))).sort();
  assert.deepEqual(granted, ['/events', '/nodes', '/pods', '/pods/log', 'apps/deployments', 'metrics.k8s.io/nodes', 'metrics.k8s.io/pods']);
  assert.ok(!/\*|secrets|configmaps|exec|attach|portforward|proxy/.test(rules.map((r) => JSON.stringify(r)).join('\n')));
});

test('the kubelet version of a distribution (v1.31.2+rke2r1) is kept', async () => {
  const env = await setup();
  const n = (await run(env, 'node_status', { node: 'node-2' })).facts[0]!;
  assert.equal(n.kubeletVersion, 'v1.31.2+rke2r1');
});

test('a redirect to another address is refused on both transport paths and never followed', async () => {
  const env = await setup();
  const other = await startFakeK8s(defaultData());
  fakes.push(other);
  env.fake.redirectTo = other.url;
  const a = await run(env, 'list_pods', { namespace: 'web' });
  assert.equal(a.status, 'failed');
  assert.equal(a.reason?.code, 'source_redirect', 'the generated API client path');
  const b = await run(env, 'resource_usage', { kind: 'nodes' });
  assert.equal(b.reason?.code, 'source_redirect', 'the metrics client path');
  const c = await run(env, 'resource_usage', { kind: 'pods', namespace: 'web' });
  assert.equal(c.reason?.code, 'source_redirect');
  assert.equal(other.seen.length, 0, 'the other address was never contacted');
  env.fake.redirectTo = null;
  assert.equal((await run(env, 'list_pods', { namespace: 'web' })).status, 'ok', 'the same client works again once the cluster stops redirecting');
});

test('resource_usage: a pod is the sum of its containers (PodMetrics has no usage of its own); a missing value is null, not 0', async () => {
  const data = defaultData();
  data.podMetrics.push(
    { metadata: { name: 'two-a', namespace: 'web' }, timestamp: '2026-12-09T08:00:30Z', window: '15s', containers: [{ name: 'a', usage: { cpu: '600m', memory: '100Mi' } }, { name: 'b', usage: { cpu: '200m', memory: '20Mi' } }] },
    { metadata: { name: 'broken', namespace: 'web' }, timestamp: '2026-12-09T08:00:30Z', window: '15s', containers: [{ name: 'a', usage: { cpu: '100m', memory: '10Mi' } }, { name: 'b', usage: {} }] },
    { metadata: { name: 'empty', namespace: 'web' }, timestamp: '2026-12-09T08:00:30Z', window: '15s' },
  );
  const env = await setup({ data });
  const r = await run(env, 'resource_usage', { kind: 'pods', namespace: 'web', limit: 10 });
  const by = (n: string) => r.facts.find((f) => f.name === n)!;
  assert.equal(by('two-a').cpuCores, 0.8);
  assert.equal(by('two-a').memoryBytes, 120 * 1024 * 1024);
  assert.equal(by('web-1').cpuCores, 0.12);
  assert.equal(by('broken').cpuCores, null);
  assert.equal(by('broken').memoryBytes, null);
  assert.equal(by('empty').cpuCores, null);
  assert.deepEqual(names(r).slice(0, 3), ['web-2', 'two-a', 'web-1'], 'sorted by the summed CPU; unknown values last');
  assert.deepEqual(names(r).slice(-2).sort(), ['broken', 'empty']);
  assert.ok(r.limitations.some((l) => /2 of the 5 pods/.test(l)));
  assert.equal(r.count.value, 5);
  const n = await run(env, 'resource_usage', { kind: 'nodes' });
  assert.equal(n.facts[0]!.cpuCores, 1.95, 'a node still has one usage of its own');
});

test('events: a repeated (series) event counts by its last occurrence', async () => {
  const now = Date.now();
  const iso = (ago: number) => new Date(now - ago * 60_000).toISOString();
  const data = defaultData();
  data.events = [
    event('web', 's1', { last: '', series: { first: iso(120), last: iso(2), count: 40 }, object: 'web-2' }),
    event('web', 'old1', { last: iso(180), object: 'web-3' }),
    event('web', 's2', { last: '', series: { first: iso(300), last: iso(200), count: 5 }, object: 'web-4' }),
  ];
  const env = await setup({ data });
  const r = await run(env, 'events', { namespace: 'web', window: { last: '1h' } });
  assert.equal(r.count.value, 1);
  assert.equal(r.facts[0]!.object && (r.facts[0]!.object as { name: string }).name, 'web-2');
  assert.equal(r.facts[0]!.count, 40);
  assert.equal(r.facts[0]!.lastAt, iso(2));
  assert.equal(r.facts[0]!.firstAt, iso(120));
  const old = await run(env, 'events', { namespace: 'web', window: { last: '30m' }, object: 'web-4' });
  assert.equal(old.count.value, 0, 'a series that ended before the window is not in it');
  assert.equal(old.count.precision, 'exact');
});

test('events: the scan allowance is never exceeded, and reading exactly the allowance is still exact', async () => {
  const now = Date.now();
  const many = (n: number) => Array.from({ length: n }, (_, i) => event('web', `b${i}`, { last: new Date(now - 60_000 * ((i % 50) + 1)).toISOString(), object: `web-${i % 5}` }));
  const limits = (env: Env) => env.fake.seen.filter((s) => s.path === '/api/v1/namespaces/web/events').map((s) => s.query.limit);

  const d1 = defaultData();
  d1.events = many(750);
  const e1 = await setup({ data: d1, cfg: { eventsMaxScan: 550 } });
  const r1 = await run(e1, 'events', { namespace: 'web', limit: 5 });
  assert.deepEqual(limits(e1), ['500', '50'], 'the second page asks only for what is left');
  assert.equal(r1.status, 'partial');
  assert.equal(r1.count.precision, 'lower_bound');
  assert.equal(r1.count.value, 550);

  const d2 = defaultData();
  d2.events = many(550);
  const e2 = await setup({ data: d2, cfg: { eventsMaxScan: 550 } });
  const r2 = await run(e2, 'events', { namespace: 'web', limit: 5 });
  assert.deepEqual(limits(e2), ['500', '50']);
  assert.equal(r2.count.precision, 'exact', 'every event was read');
  assert.equal(r2.count.value, 550);

  const d3 = defaultData();
  d3.events = many(750);
  const e3 = await setup({ data: d3, cfg: { eventsMaxScan: 550 } });
  e3.fake.ignoreLimit = true;
  const r3 = await run(e3, 'events', { namespace: 'web', limit: 5 });
  assert.equal(r3.count.precision, 'lower_bound', 'a source that sends more than asked is cut at the allowance');
  assert.ok((r3.count.value ?? 0) <= 550);
});

test('pod_logs_tail: a source that stops at its byte limit drops the newest lines, so a shorter tail is read; a lost newest line is said', async () => {
  const data = defaultData();
  const nl = String.fromCharCode(10);
  data.logs['web/web-1/main'] = Array.from({ length: 100 }, (_, i) => `entry ${String(i + 1).padStart(3, '0')} ${'x'.repeat(10_000)}`).join(nl) + nl;
  data.logs['web/web-2/main'] = 'start' + nl + 'z'.repeat(600_000) + ' END' + nl;
  const env = await setup({ data, cfg: { logMaxBytes: 100_000 } });
  const tails = () => env.fake.seen.filter((s) => s.path.endsWith('/web-1/log')).map((s) => s.query.tailLines);

  const r = await run(env, 'pod_logs_tail', { namespace: 'web', pod: 'web-1', lines: 100 });
  assert.deepEqual(tails(), ['100', '50', '25'], 'asked again for fewer lines until the source sent the whole tail');
  const log = (r.facts[0]!.sourceText as { log: string }).log;
  assert.ok(log.split(nl).at(-1)!.startsWith('entry 100 '), 'the newest line is there');
  assert.ok(r.limitations.some((l) => /last 25 lines were read instead/.test(l)));
  assert.equal(r.coverage.source, 'partial', 'a tail shorter than asked is partial');

  const huge = await run(env, 'pod_logs_tail', { namespace: 'web', pod: 'web-2', lines: 100 });
  assert.equal(huge.status, 'partial');
  assert.equal(huge.coverage.source, 'partial');
  assert.ok(huge.limitations.some((l) => /newest line or lines of the log may be missing/.test(l)));
});

test('a cursor cannot be used with another limit', async () => {
  const env = await setup();
  const first = await run(env, 'list_pods', { namespace: 'web', limit: 3 });
  assert.ok(first.nextCursor);
  const other = await run(env, 'list_pods', { namespace: 'web', limit: 1, cursor: first.nextCursor });
  assert.equal(other.status, 'invalid_param');
  assert.equal(other.reason?.code, 'cursor_mismatch');
  const same = await run(env, 'list_pods', { namespace: 'web', limit: 3, cursor: first.nextCursor });
  assert.equal(same.status, 'ok');
  for (const [tool, args] of [['deployments', { limit: 1 }], ['node_status', { limit: 1 }]] as const) {
    const a = await run(env, tool, { ...args });
    assert.ok(a.nextCursor, tool);
    const b = await run(env, tool, { limit: 2, cursor: a.nextCursor });
    assert.equal(b.reason?.code, 'cursor_mismatch', tool);
  }
});

test('deployments: a generation the controller has seen is not a finished rollout; replicas decide', async () => {
  const data = defaultData();
  const add = (name: string, change: (d: any) => void) => { const d = deployment('web', name); change(d); data.deployments.push(d); };
  add('old-left', (d) => { d.spec.replicas = 3; Object.assign(d.status, { replicas: 4, updatedReplicas: 1, availableReplicas: 1, readyReplicas: 1 }); });
  add('not-available', (d) => { d.spec.replicas = 3; Object.assign(d.status, { replicas: 3, updatedReplicas: 3, availableReplicas: 1, readyReplicas: 1 }); });
  add('old-remain', (d) => { d.spec.replicas = 3; Object.assign(d.status, { replicas: 5, updatedReplicas: 3, availableReplicas: 3, readyReplicas: 3 }); });
  add('scaling-up', (d) => { d.spec.replicas = 3; Object.assign(d.status, { replicas: 2, updatedReplicas: 2, availableReplicas: 2, readyReplicas: 2 }); });
  add('paused', (d) => { d.spec.paused = true; d.spec.replicas = 3; Object.assign(d.status, { replicas: 3, updatedReplicas: 1, availableReplicas: 3 }); });
  add('scaled-down', (d) => { d.spec.replicas = 0; Object.assign(d.status, { replicas: 0, updatedReplicas: 0, availableReplicas: 0, readyReplicas: 0 }); });
  const env = await setup({ data });
  const r = await run(env, 'deployments', { namespace: 'web' });
  const by = (n: string) => r.facts.find((f) => f.name === n)!;
  for (const n of ['old-left', 'not-available', 'old-remain', 'scaling-up', 'paused']) {
    assert.equal(by(n).rolloutPending, true, n);
    assert.equal(by(n).rolloutState, 'in_progress', n);
  }
  assert.equal(by('paused').paused, true);
  for (const n of ['web', 'scaled-down']) {
    assert.equal(by(n).rolloutPending, false, n);
    assert.equal(by(n).rolloutState, 'complete', n);
  }
  const all = await run(env, 'deployments', { namespace: 'db' });
  assert.equal(all.facts[0]!.rolloutState, 'generation_not_observed');
});

test('pod_logs_tail: a shorter tail is partial; when every retry is cut the answer does not claim "the last N lines"; a normal tail is one request', async () => {
  const data = defaultData();
  const nl = String.fromCharCode(10);
  data.logs['web/web-1/main'] = Array.from({ length: 60 }, (_, i) => `entry ${String(i + 1).padStart(2, '0')} ${'x'.repeat(2000)}`).join(nl) + nl;
  data.logs['web/web-2/main'] = Array.from({ length: 500 }, (_, i) => `row ${i + 1} ${'y'.repeat(30_000)}`).join(nl) + nl;
  data.logs['web/job-1/main'] = `one${nl}two${nl}three${nl}`;
  const env = await setup({ data, cfg: { logMaxBytes: 1000 } });
  const tails = (pod: string) => env.fake.seen.filter((s) => s.path.endsWith(`/${pod}/log`)).map((s) => s.query.tailLines);

  // 30 lines of 2 KB reach the margin of the size limit; 15 lines are read whole: the answer says it is shorter than asked
  const a = await run(env, 'pod_logs_tail', { namespace: 'web', pod: 'web-1', lines: 30 });
  assert.deepEqual(tails('web-1'), ['30', '15']);
  assert.equal(a.coverage.source, 'partial', 'fewer lines than asked is not full coverage');
  assert.equal(a.status, 'partial');
  assert.equal(a.coverage.truncated.byBytes, true);
  assert.match(a.coverage.reason!, /last 15 lines.*fewer than the 30 asked/);
  assert.ok(a.limitations.some((l) => /last 15 lines were read instead/.test(l)));

  // every try is cut: eight requests at most, and no claim about "the last 3 lines"
  const b = await run(env, 'pod_logs_tail', { namespace: 'web', pod: 'web-2', lines: 500 });
  assert.deepEqual(tails('web-2'), ['500', '250', '125', '62', '31', '15', '7', '3']);
  assert.equal(b.status, 'partial');
  assert.match(b.coverage.reason!, /could not be read whole/);
  assert.ok(!/last 3 lines/.test(JSON.stringify([b.coverage, b.limitations])), 'no "last N lines" claim for a tail that was not read whole');
  assert.ok(b.limitations.some((l) => /newest line or lines of the log may be missing/.test(l)));

  // a normal tail: one request, full coverage
  const c = await run(env, 'pod_logs_tail', { namespace: 'web', pod: 'job-1', lines: 10 });
  assert.deepEqual(tails('job-1'), ['10']);
  assert.equal(c.coverage.source, 'full');
  assert.equal(c.status, 'ok');
});

test('pod_logs_tail: retries stop when most of the tool deadline is used; the answer then says the tail is not confirmed', async () => {
  const data = defaultData();
  const nl = String.fromCharCode(10);
  data.logs['web/web-2/main'] = Array.from({ length: 100 }, (_, i) => `row ${i + 1} ${'y'.repeat(30_000)}`).join(nl) + nl;
  const env = await setup({ data, cfg: { logMaxBytes: 1000, toolTimeoutMs: 1000, timeoutMs: 900 } });
  env.fake.delayMs = 150;
  const r = await run(env, 'pod_logs_tail', { namespace: 'web', pod: 'web-2', lines: 100 });
  const asked = env.fake.seen.filter((s) => s.path.endsWith('/web-2/log')).map((s) => s.query.tailLines);
  assert.ok(asked.length >= 2 && asked.length <= 4, `retries stop before the deadline is used up: ${asked.join(',')}`);
  assert.equal(r.status, 'partial', 'a result within the deadline, not a timeout');
  assert.ok(r.limitations.some((l) => /newest line or lines of the log may be missing/.test(l)));
});

test('pod_logs_tail: a shorter tail is marked as cut by the size limit of the cluster even when it fits the local cap', async () => {
  const data = defaultData();
  const nl = String.fromCharCode(10);
  data.logs['web/web-1/main'] = [...Array.from({ length: 3 }, (_, i) => `big ${i + 1} ${'x'.repeat(100_000)}`), ...Array.from({ length: 97 }, (_, i) => `small ${i + 4}`)].join(nl) + nl;
  const env = await setup({ data, cfg: { logMaxBytes: 50_000 } });
  const r = await run(env, 'pod_logs_tail', { namespace: 'web', pod: 'web-1', lines: 100 });
  assert.deepEqual(env.fake.seen.filter((s) => s.path.endsWith('/web-1/log')).map((s) => s.query.tailLines), ['100', '50']);
  const log = (r.facts[0]!.sourceText as { log: string }).log;
  assert.ok(Buffer.byteLength(log) < 50_000, 'the text itself fits the local cap');
  assert.equal(r.coverage.truncated.byBytes, true, 'the range was still cut down by the cluster size limit');
  assert.equal(r.status, 'partial');
});

test('pod_logs_tail: a slow pod read or a slow retry keeps the fragment already received and answers partial, never a timeout', async () => {
  const data = defaultData();
  const nl = String.fromCharCode(10);
  data.logs['web/web-2/main'] = Array.from({ length: 100 }, (_, i) => `row ${i + 1} ${'y'.repeat(30_000)}`).join(nl) + nl;
  const cfg = { logMaxBytes: 1000, toolTimeoutMs: 1000, timeoutMs: 900 };
  const reqs = (env: Env) => env.fake.seen.filter((s) => s.path.endsWith('/web-2/log')).length;

  // the pod read is slow and the first log read is cut: too little time is left for a retry, so none is made
  const slowPod = await setup({ data, cfg });
  slowPod.fake.delayFn = (path) => (path.endsWith('/pods/web-2') ? 470 : 190);
  const a = await run(slowPod, 'pod_logs_tail', { namespace: 'web', pod: 'web-2', lines: 100 });
  assert.equal(reqs(slowPod), 1);
  assert.equal(a.status, 'partial');
  assert.ok(a.limitations.some((l) => /only the last part of what it sent and the newest line or lines of the log may be missing/.test(l)));
  assert.ok(!a.limitations.some((l) => /only the newest lines are shown/.test(l)), 'no claim that the shown lines are the newest');
  assert.ok(!/last \d+ lines of the container log/.test(a.coverage.reason!));

  // the retry itself is slower than the time left for it: it is given up and the first fragment is kept
  const slowRetry = await setup({ data, cfg });
  slowRetry.fake.delayFn = (path, nth) => (path.endsWith('/web-2/log') && nth >= 2 ? 950 : 100);
  const t0 = Date.now();
  const b = await run(slowRetry, 'pod_logs_tail', { namespace: 'web', pod: 'web-2', lines: 100 });
  assert.ok(Date.now() - t0 < 1000, 'answered inside the tool deadline');
  assert.equal(reqs(slowRetry), 2);
  assert.equal(b.status, 'partial');
  assert.match(b.coverage.reason!, /could not be read whole/);
  assert.ok(!(b.facts[0]!.sourceText as { log: string }).log.includes(`row 100 `), 'the text is not presented as the end of the log');
});

// keep the unused imports honest: deployment is part of the fake's public helpers used by the data above
void deployment;

test('the example questions fit the tool schemas and cover every tool', async () => {
  const e = await setup();
  const defs = Object.fromEntries(e.tools.map((t) => [t.name, t]));
  const qs = (JSON.parse(readFileSync(new URL('../../../examples/prompts/stage3.json', import.meta.url), 'utf8')).questions as Array<Record<string, unknown>>).filter((q) => q.server === 'kubernetes');
  assert.deepEqual([...new Set(qs.map((q) => q.tool as string))].sort(), Object.keys(defs).sort());
  for (const q of qs) {
    const r = z.object(defs[q.tool as string]!.inputSchema).strict().safeParse(q.args);
    assert.ok(r.success, `${q.tool}: ${JSON.stringify(r.error?.issues)}`);
  }
});
