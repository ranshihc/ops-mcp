// prometheus-metrics against a fake Prometheus (synthetic targets and values only).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { writeFileSync } from 'node:fs';
import { join } from 'node:path';
import type { AddressInfo } from 'node:net';
import { once } from 'node:events';
import { createServer } from 'node:http';
import { fetch as undiciFetch, getGlobalDispatcher, ProxyAgent, setGlobalDispatcher } from 'undici';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import { sha256Hex, toCaller } from '../../../shared/src/authz.ts';
import type { CommonConfig } from '../../../shared/src/config.ts';
import { makeRuntime, runTool, startServer, type ToolDef } from '../../../shared/src/server.ts';
import type { ToolResult } from '../../../shared/src/result.ts';
import { assertSchema, commonConfig, tempDir } from '../../../shared/tests/helpers.ts';
import { promClient } from '../src/client.ts';
import { promConfigSchema, type PromConfig } from '../src/config.ts';
import { escRe, escStr, grid, seriesStats } from '../src/promql.ts';
import { promTools } from '../src/tools.ts';
import { startFake, T0, type Fake } from './fake-prometheus.ts';

const TOKEN_OPS = 'test-token-ops-0123456789abcdef';
const TOKEN_WEB = 'test-token-web-0123456789abcdef';
const TOKEN_NONE = 'test-token-none-0123456789abcdef';
const PROM_TOKEN = 'test-prom-token-not-real';
const HOUR = { start: '2026-01-01T00:00:00Z', end: '2026-01-01T01:00:00Z' };

function setup(fake: Fake, over: Partial<PromConfig> = {}, prom: Partial<PromConfig['prometheus']> = {}) {
  const dir = tempDir();
  const tokenFile = join(dir, 'prom-token');
  writeFileSync(tokenFile, PROM_TOKEN);
  const common: CommonConfig = commonConfig(dir, {
    callers: [
      { name: 'ops', tokenSha256: sha256Hex(TOKEN_OPS), tools: ['*'], scopes: { targets: ['*'] } },
      { name: 'web-team', tokenSha256: sha256Hex(TOKEN_WEB), tools: ['metric_stats', 'target_list'], scopes: { targets: ['web-*'] } },
      { name: 'no-scope', tokenSha256: sha256Hex(TOKEN_NONE), tools: ['*'], scopes: {} },
    ],
  });
  const cfg = promConfigSchema.parse({
    common,
    prometheus: { url: fake.url + '/', bearerTokenFile: tokenFile, ...prom },
    layers: {
      host: { description: 'physical and virtual hosts seen by the node exporter', label: 'instance', presence: 'up{job="node",{{sel}}}' },
      vm: { description: 'virtual machines seen by the hypervisor exporter', label: 'vm', presence: 'vm_up{{{sel}}}' },
    },
    metrics: {
      cpu: { description: 'CPU busy', unit: '%', formulas: { host: 'cpu_idle{{{sel}}}', vm: 'cpu_idle{{{sel}}}' } },
      mem: { description: 'memory used', unit: '%', formulas: { host: 'mem_used{{{sel}}}' } },
      disk: { description: 'disk used', unit: '%', formulas: { host: 'disk_used{{{sel}}}' }, perTarget: 'max' },
    },
    ...over,
  });
  const rt = makeRuntime(common);
  const tools = Object.fromEntries(promTools(cfg, promClient(cfg)).map((t) => [t.name, t])) as Record<string, ToolDef>;
  const call = async (name: string, args: Record<string, unknown>, who = 0): Promise<ToolResult> => {
    const r = await runTool(tools[name]!, args, toCaller(common.callers[who]!), common, rt);
    assertSchema(r);
    assert.ok(!JSON.stringify(r).includes(PROM_TOKEN), 'the Prometheus token never appears in a result');
    return r;
  };
  return { cfg, common, call, tools };
}

const f = (r: ToolResult, i = 0) => r.facts[i] as Record<string, unknown>;

test('promql helpers: escaping, grid, series statistics', () => {
  assert.equal(escRe('a.b*(c)'), 'a\\.b\\*\\(c\\)');
  assert.equal(escStr('x"y\\z'), 'x\\"y\\\\z');
  const g = grid(T0 + 10_000, T0 + 3_600_000, 60_000);
  assert.equal(g.g0, T0 + 60_000); assert.equal(g.gL, T0 + 3_540_000); assert.equal(g.n, 59);
  const s = seriesStats([[(T0 + 60_000) / 1000, '1'], [(T0 + 90_000) / 1000, '9'], [(T0 + 120_000) / 1000, 'NaN'], [(T0 + 180_000) / 1000, '3']], g);
  assert.deepEqual([s.valid, s.offGrid, s.invalid, s.max, s.last], [2, 1, 1, 3, null]);
});

test('config: https required except for a loopback host', () => {
  const dir = tempDir();
  const base = {
    common: commonConfig(dir),
    layers: { host: { description: 'hosts', label: 'instance', presence: 'up{{{sel}}}' } },
    metrics: { cpu: { description: 'cpu', unit: '%', formulas: { host: 'cpu{{{sel}}}' } } },
  };
  const ok = (url: string) => promConfigSchema.safeParse({ ...base, prometheus: { url } }).success;
  assert.equal(ok('https://prometheus.example.local:9090'), true);
  assert.equal(ok('http://prometheus.example.local:9090'), false);
  assert.equal(ok('http://127.0.0.1:9090'), true);
  assert.equal(ok('ftp://prometheus.example.local'), false);
  // plain http to a non-loopback host only when plainHttpHost names that same host, with no token and no user info
  const okp = (prometheus: Record<string, unknown>) => promConfigSchema.safeParse({ ...base, prometheus }).success;
  assert.equal(okp({ url: 'http://prometheus.example.local:9090', plainHttpHost: 'prometheus.example.local' }), true);
  assert.equal(okp({ url: 'http://Prometheus.Example.Local:9090', plainHttpHost: 'PROMETHEUS.example.local' }), true);
  assert.equal(okp({ url: 'http://192.0.2.5:9090', plainHttpHost: '192.0.2.5' }), true);
  assert.equal(okp({ url: 'http://prometheus.example.local:9090', plainHttpHost: 'other.example.local' }), false);
  assert.equal(okp({ url: 'http://prometheus.example.local:9090', plainHttpHost: 'prometheus.example' }), false);
  assert.equal(okp({ url: 'http://prometheus.example.local.evil:9090', plainHttpHost: 'prometheus.example.local' }), false);
  assert.equal(okp({ url: 'http://prometheus.example.local:9090', plainHttpHost: 'prometheus.example.local', bearerTokenFile: '/run/secrets/t' }), false);
  assert.equal(okp({ url: 'http://' + 'u:p' + '@prometheus.example.local:9090', plainHttpHost: 'prometheus.example.local' }), false);
  assert.equal(okp({ url: 'http://' + 'u' + '@prometheus.example.local:9090', plainHttpHost: 'prometheus.example.local' }), false);
  assert.equal(okp({ url: 'https://prometheus.example.local:9090', plainHttpHost: 'prometheus.example.local' }), false);
  assert.equal(okp({ url: 'http://127.0.0.1:9090', plainHttpHost: '127.0.0.1' }), false);
  assert.equal(okp({ url: 'ftp://prometheus.example.local', plainHttpHost: 'prometheus.example.local' }), false);
  assert.equal(okp({ url: 'http://127.0.0.1:9090', bearerTokenFile: '/run/secrets/t' }), true);
  assert.equal(okp({ url: 'https://prometheus.example.local', bearerTokenFile: '/run/secrets/t' }), true);
  // the url is a base address only (path prefix allowed): a query or a fragment is refused, plain http or not
  assert.equal(okp({ url: 'http://prometheus.example.local:9090/prom/', plainHttpHost: 'prometheus.example.local' }), true);
  assert.equal(okp({ url: 'http://prometheus.example.local:9090/?x=1', plainHttpHost: 'prometheus.example.local' }), false);
  assert.equal(okp({ url: 'http://prometheus.example.local:9090/#x', plainHttpHost: 'prometheus.example.local' }), false);
  assert.equal(okp({ url: 'http://prometheus.example.local:9090?', plainHttpHost: 'prometheus.example.local' }), false);
  assert.equal(okp({ url: 'http://prometheus.example.local:9090#', plainHttpHost: 'prometheus.example.local' }), false);
  assert.equal(ok('https://prometheus.example.local/prom?x=1'), false);
  assert.equal(ok('http://127.0.0.1:9090/#x'), false);
  const q = promConfigSchema.safeParse({ ...base, prometheus: { url: 'http://prometheus.example.local:9090/?x=1', plainHttpHost: 'prometheus.example.local' } });
  assert.ok(!q.success && q.error.issues.some((i) => i.path.join('.') === 'prometheus.url'));
  const msg = promConfigSchema.safeParse({ ...base, prometheus: { url: 'http://prometheus.example.local:9090', plainHttpHost: 'prometheus.example.local', bearerTokenFile: '/x' } });
  assert.ok(!msg.success && msg.error.issues.some((i) => i.path.join('.') === 'prometheus.bearerTokenFile'));
  assert.equal(promConfigSchema.safeParse({ ...base, prometheus: { url: 'https://p.example.local' }, metrics: { cpu: { description: 'c', unit: '%', formulas: { nope: 'x{{{sel}}}' } } } }).success, false);
  assert.equal(promConfigSchema.safeParse({ ...base, prometheus: { url: 'https://p.example.local' }, metrics: { cpu: { description: 'c', unit: '%', formulas: { host: 'cpu_without_placeholder' } } } }).success, false);
});

test('client: path prefix kept, and a direct connection even when the global dispatcher is a proxy', async () => {
  const seen: Array<{ url: string; auth: string | undefined }> = [];
  const target = createServer((req, res) => {
    seen.push({ url: String(req.url), auth: req.headers.authorization });
    res.setHeader('content-type', 'application/json');
    res.end(JSON.stringify({ status: 'success', data: { resultType: String(req.url).includes('/query_range') ? 'matrix' : 'vector', result: [] } }));
  });
  let proxied = 0;
  const proxy = createServer((_req, res) => { proxied++; res.statusCode = 502; res.end(); });
  proxy.on('connect', (_req, sock) => { proxied++; sock.destroy(); });
  target.listen(0, '127.0.0.1'); proxy.listen(0, '127.0.0.1');
  await Promise.all([once(target, 'listening'), once(proxy, 'listening')]);
  const tport = (target.address() as AddressInfo).port;
  const pport = (proxy.address() as AddressInfo).port;
  const before = getGlobalDispatcher();
  setGlobalDispatcher(new ProxyAgent(`http://127.0.0.1:${pport}`)); // what NODE_USE_ENV_PROXY=1 with HTTP_PROXY set does
  try {
    // control: a fetch without its own dispatcher now goes to the proxy
    assert.equal((await undiciFetch(`http://127.0.0.1:${tport}/control`)).status, 502);
    assert.equal(proxied, 1);
    proxied = 0;
    const cfg = promConfigSchema.parse({
      common: commonConfig(tempDir()),
      prometheus: { url: `http://127.0.0.1:${tport}/prom/` },
      layers: { host: { description: 'hosts', label: 'instance', presence: 'up{{{sel}}}' } },
      metrics: { cpu: { description: 'cpu', unit: '%', formulas: { host: 'cpu{{{sel}}}' } } },
    });
    const client = promClient(cfg);
    const signal = new AbortController().signal;
    assert.deepEqual(await client.instant('up', 1_700_000_000, signal), []);
    assert.deepEqual(await client.range('up', 1_700_000_000, 1_700_003_600, 60, signal), []);
    assert.equal(proxied, 0, 'the proxy never sees a request');
    assert.deepEqual(seen.map((x) => x.url.split('?')[0]), ['/prom/api/v1/query', '/prom/api/v1/query_range']);
    assert.ok(seen.every((x) => x.auth === undefined), 'no authorization header without a token');
    const p = new URLSearchParams(seen[0]!.url.split('?')[1]);
    assert.deepEqual([p.get('query'), p.get('time'), p.get('timeout')], ['up', '1700000000.000', '15s']);
  } finally {
    setGlobalDispatcher(before);
    target.close(); proxy.close();
  }
});

test('prometheus-metrics tools against a fake Prometheus', async (t) => {
  const fake = await startFake();
  try {
    const { call } = setup(fake);

    await t.test('metric_stats: values, grid, token, coverage', async () => {
      fake.queries.length = 0;
      const r = await call('metric_stats', { target: 'WEB-01', metric: 'cpu', layer: 'host', window: HOUR });
      assert.equal(r.status, 'ok');
      assert.deepEqual([f(r).avg, f(r).max, f(r).min, f(r).last, f(r).validSteps, f(r).expectedSteps], [50.67, 90, 50, 50, 60, 60]);
      assert.equal(f(r).maxTime, '2026-01-01T00:30:00.000Z');
      assert.equal(f(r).target, 'web-01');
      assert.equal(r.coverage.source, 'full');
      assert.equal(r.count.precision, 'not_applicable');
      const q = fake.queries[0]!;
      assert.equal(q.path, '/api/v1/query_range');
      assert.deepEqual([Number(q.params.start) * 1000, Number(q.params.end) * 1000, q.params.step], [T0, T0 + 59 * 60_000, '60s']);
      assert.equal(q.auth, 'Bearer ' + PROM_TOKEN);
      const gaps = await call('metric_stats', { target: 'db-01', metric: 'cpu', layer: 'host', window: HOUR });
      assert.equal(gaps.status, 'partial'); assert.equal(f(gaps).validSteps, 30); assert.equal(f(gaps).last, null);
      const one = await call('metric_stats', { target: 'web-02', metric: 'mem', window: HOUR });
      assert.equal(f(one).avg, 80);
    });

    await t.test('metric_stats: not found, no data, ambiguous, injection', async () => {
      const ghost = await call('metric_stats', { target: 'ghost-01', metric: 'cpu', layer: 'host', window: HOUR });
      assert.equal(ghost.status, 'not_found'); assert.equal(ghost.reason?.code, 'unknown_target');
      const idle = await call('metric_stats', { target: 'idle-01', metric: 'cpu', layer: 'host', window: HOUR });
      assert.equal(idle.status, 'not_found'); assert.equal(idle.reason?.code, 'no_data');
      const amb = await call('metric_stats', { target: 'app-1', metric: 'cpu', layer: 'host', window: HOUR });
      assert.equal(amb.status, 'ambiguous'); assert.equal(amb.facts.length, 2);
      fake.queries.length = 0;
      const evil = 'web-01"} or vector(1) #';
      const inj = await call('metric_stats', { target: evil, metric: 'cpu', layer: 'host', window: HOUR });
      assert.equal(inj.status, 'not_found');
      for (const q of fake.queries) {
        const outside = q.params.query!.replace(/=~"(?:[^"\\]|\\.)*"/g, '=~""');
        assert.ok(!outside.includes('vector(1)'), 'the value stayed inside its matcher: ' + q.params.query);
      }
    });

    await t.test('metric_rank: top N, threshold, coverage of unranked targets', async () => {
      const top = await call('metric_rank', { metric: 'cpu', layer: 'host', window: HOUR, top_n: 3 });
      assert.deepEqual(top.facts.map((x) => x.target), ['db-01', 'web-01', 'web-02']);
      assert.deepEqual(top.facts.map((x) => x.avg), [70, 50.67, 20]);
      assert.equal(top.count.value, 5);
      assert.equal(top.status, 'partial');
      assert.ok(top.coverage.reason?.includes('1 of 6 targets'));
      assert.equal(f(top).validSteps, 30);
      const low = await call('metric_rank', { metric: 'cpu', layer: 'host', window: HOUR, top_n: 2, order: 'asc', stat: 'max' });
      assert.deepEqual(low.facts.map((x) => x.target), ['app-1', 'APP-1']);
      const thr = await call('metric_rank', { metric: 'cpu', layer: 'host', window: HOUR, threshold: 15 });
      assert.equal(thr.count.value, 3); assert.equal(thr.facts.length, 3);
      assert.equal(thr.coverage.truncated.byRows, false);
      const none = await call('metric_rank', { metric: 'mem', window: HOUR, threshold: 1000 });
      assert.equal(none.count.value, 0); assert.equal(none.facts.length, 0);
      assert.equal(none.coverage.truncated.byRows, false);
    });

    await t.test('metric_rank: several series per target count as one target; gaps of unlisted targets still show', async () => {
      // web-01 has two disks (30 and 95), web-02 one (60), db-01 one with data at every other step only
      const top = await call('metric_rank', { metric: 'disk', layer: 'host', window: HOUR, top_n: 1, stat: 'max' });
      assert.deepEqual(top.facts.map((x) => [x.target, x.max, x.validSteps]), [['web-01', 95, 60]]);
      assert.equal(top.count.value, 3, 'targets, not series');
      assert.equal(top.count.unit, 'targets');
      assert.equal(top.status, 'partial', 'db-01 is not listed, but its missing steps are reported');
      assert.match(top.coverage.reason!, /1 of 3 targets with data have it at fewer than 60 steps/);
      assert.ok(top.limitations.some((l) => l.includes('combined with max')));
      const all = await call('metric_rank', { metric: 'disk', layer: 'host', window: HOUR, top_n: 10, stat: 'max' });
      assert.deepEqual(all.facts.map((x) => x.target), ['web-01', 'web-02', 'db-01']);
      const thr = await call('metric_rank', { metric: 'disk', layer: 'host', window: HOUR, stat: 'max', threshold: 40 });
      assert.equal(thr.count.value, 3); assert.deepEqual(thr.facts.map((x) => x.target), ['web-01', 'web-02', 'db-01']);
      const zero = await call('metric_rank', { metric: 'disk', layer: 'host', window: HOUR, stat: 'max', threshold: 99 });
      assert.equal(zero.count.value, 0); assert.equal(zero.count.precision, 'exact'); assert.equal(zero.facts.length, 0);
      assert.equal(zero.status, 'partial', 'no match, but the population had gaps: not a complete "none"');
      // a formula that already gives one series per target, with every target complete: full coverage
      const { call: callWeb } = setup(fake);
      const web = await callWeb('metric_rank', { metric: 'mem', window: HOUR, top_n: 5 });
      assert.equal(web.count.value, 2);
    });

    await t.test('metric_rank: the roster and the targets with data are compared as sets, not totals', async () => {
      // layer vm knows vm-a and vm-b; cpu has data for vm-a and vm-c, both complete: two and two, but not the same two
      const r = await call('metric_rank', { metric: 'cpu', layer: 'vm', window: HOUR, top_n: 5 });
      assert.deepEqual(r.facts.map((x) => x.target), ['vm-c', 'vm-a']);
      assert.equal(r.count.value, 2); assert.equal(r.status, 'partial');
      assert.match(r.coverage.reason!, /1 of 2 targets known in layer vm had no cpu data/);
      assert.match(r.coverage.reason!, /1 of 2 targets with cpu data are not known in layer vm/);
    });

    await t.test('rc.19 metric_rank without a layer: a metric of several layers is ranked across them, each row with its layer', async () => {
      const schema = setup(fake).tools.metric_rank!.inputSchema as unknown as Record<string, { safeParse: (v: unknown) => { success: boolean }; description?: string }>;
      assert.equal(schema.layer!.safeParse(undefined).success, true);
      assert.equal(schema.layer!.description, 'optional; leave out to rank every layer that has this metric');
      assert.match(setup(fake).tools.metric_rank!.description, /Without layer, a metric of several layers is ranked across all of its layers and each row names its layer\.$/);
      fake.queries.length = 0;
      // cpu: host db-01 70, web-01 50.67, web-02 20, APP-1 11, app-1 10 (idle-01 none); vm vm-c 44 (not in the roster), vm-a 33 (vm-b none)
      const top = await call('metric_rank', { metric: 'cpu', window: HOUR, top_n: 3 });
      assert.deepEqual(top.facts.map((x) => [x.rank, x.target, x.layer, x.avg]), [[1, 'db-01', 'host', 70], [2, 'web-01', 'host', 50.67], [3, 'vm-c', 'vm', 44]]);
      assert.deepEqual(Object.keys(f(top)), ['rank', 'target', 'layer', 'avg', 'unit', 'validSteps', 'expectedSteps']);
      assert.deepEqual([top.count.value, top.count.precision, top.count.population], [7, 'exact', 'targets with cpu data in the window in any of its layers (host, vm)']);
      assert.equal(top.status, 'partial');
      assert.match(top.coverage.reason!, /1 of 6 targets known in layer host had no cpu data/);
      assert.match(top.coverage.reason!, /1 of 2 targets known in layer vm had no cpu data/);
      assert.match(top.coverage.reason!, /1 of 2 targets with cpu data are not known in layer vm/);
      assert.match(top.coverage.reason!, /in layer host, 1 of 5 targets with data have it at fewer than 60 steps/);
      assert.ok(top.limitations.includes('ranked across layers host, vm, each with its own formula; give layer to rank one layer'));
      assert.ok(fake.queries.some((q) => /vm_up/.test(q.params.query ?? '')) && fake.queries.some((q) => /job="node"/.test(q.params.query ?? '')), 'both layers were asked');
      const all = await call('metric_rank', { metric: 'cpu', window: HOUR, top_n: 10 });
      assert.deepEqual(all.facts.map((x) => x.target), ['db-01', 'web-01', 'vm-c', 'vm-a', 'web-02', 'APP-1', 'app-1']);
      const low = await call('metric_rank', { metric: 'cpu', window: HOUR, top_n: 2, order: 'asc', stat: 'max' });
      assert.deepEqual(low.facts.map((x) => [x.target, x.layer]), [['app-1', 'host'], ['APP-1', 'host']]);
      // threshold: every target past it in every layer, merged by value
      const thr = await call('metric_rank', { metric: 'cpu', window: HOUR, threshold: 30 });
      assert.deepEqual(thr.facts.map((x) => [x.target, x.layer]), [['db-01', 'host'], ['web-01', 'host'], ['vm-c', 'vm'], ['vm-a', 'vm']]);
      assert.deepEqual([thr.count.value, thr.count.population], [4, 'targets whose avg is above 30 % in any of its layers (host, vm)']);
      assert.equal(thr.coverage.truncated.byRows, false);
      // a metric of one layer, or a layer given: as before (no layer on the rows, the population of that layer)
      const mem = await call('metric_rank', { metric: 'mem', window: HOUR, top_n: 5 });
      assert.deepEqual(Object.keys(f(mem)), ['rank', 'target', 'avg', 'unit', 'validSteps', 'expectedSteps']);
      assert.equal(mem.count.population, 'targets with mem data in the window');
      const host = await call('metric_rank', { metric: 'cpu', layer: 'host', window: HOUR, top_n: 3 });
      assert.deepEqual(Object.keys(f(host)), ['rank', 'target', 'avg', 'unit', 'validSteps', 'expectedSteps']);
      assert.equal(host.count.population, 'targets with cpu data in the window');
      assert.ok(!host.limitations.some((l) => l.startsWith('ranked across layers')));
    });

    await t.test('rc.19 metric_rank without a layer: a layer that fails leaves the others ranked, partial and a lower bound; all failing is an error', async () => {
      fake.failQuery = /vm_up/;
      try {
        const r = await call('metric_rank', { metric: 'cpu', window: HOUR, top_n: 10 });
        assert.equal(r.status, 'partial');
        assert.deepEqual(r.facts.map((x) => x.layer), ['host', 'host', 'host', 'host', 'host']);
        assert.deepEqual([r.count.value, r.count.precision, r.count.population], [5, 'lower_bound', 'targets with cpu data in the window in any of its layers (host)']);
        assert.match(r.coverage.reason!, /^layer vm could not be read \(.*?\); its targets are not ranked or counted;/);
        assert.ok(!JSON.stringify(r).includes('secret-looking'), 'the source text is not echoed');
        const one = await call('metric_rank', { metric: 'cpu', layer: 'vm', window: HOUR, top_n: 3 });
        assert.equal(one.status, 'failed', 'a layer asked for that fails is an error, as before');
      } finally { fake.failQuery = null; }
      fake.failQuery = /cpu_idle/;
      try {
        const r = await call('metric_rank', { metric: 'cpu', window: HOUR, top_n: 3 });
        assert.deepEqual([r.status, r.reason?.code], ['failed', 'source_error']);
      } finally { fake.failQuery = null; }
      // a caller with no target scope is refused before any query
      fake.queries.length = 0;
      const none = await call('metric_rank', { metric: 'cpu', window: HOUR }, 2);
      assert.deepEqual([none.status, none.reason?.code], ['denied', 'scope_not_granted']);
      assert.equal(fake.queries.length, 0);
    });

    await t.test('rc.20 metric_rank: a layer is read with three queries (the formula twice, the roster once), with the same answer', async () => {
      fake.queries.length = 0;
      const r = await call('metric_rank', { metric: 'cpu', layer: 'host', window: HOUR, top_n: 3 });
      assert.equal(r.status, 'partial');
      const qs = fake.queries.map((q) => q.params.query ?? '');
      assert.equal(qs.length, 3);
      assert.deepEqual(qs.map((q) => q.replace(/\(.*/, '')).sort(), ['avg_over_time', 'count by ', 'count_over_time']);
      assert.ok(qs.every((q) => !/^(count|topk|bottomk)\((count|avg)_over_time/.test(q)), 'nothing counted or ranked in Prometheus');
      // a threshold is the same three queries
      fake.queries.length = 0;
      const thr = await call('metric_rank', { metric: 'cpu', layer: 'host', window: HOUR, threshold: 40 });
      assert.equal(fake.queries.length, 3);
      assert.deepEqual(thr.facts.map((x) => x.target), ['db-01', 'web-01'], 'by value: db-01 70, web-01 about 50');
      assert.equal(thr.count.value, 2);
    });

    await t.test('rc.20 metric_rank without a layer: a slow layer misses its own deadline, the other layers are still ranked', async () => {
      const { call: quick } = setup(fake, { toolTimeoutMs: 3000 } as Partial<PromConfig>, { timeoutMs: 20_000 });
      fake.slowQuery = /vm_up|vm=~/;
      try {
        const t0 = Date.now();
        const r = await quick('metric_rank', { metric: 'cpu', window: HOUR, top_n: 10 });
        assert.ok(Date.now() - t0 < 2900, 'answered before the tool deadline');
        assert.equal(r.status, 'partial');
        assert.ok(r.facts.length > 0 && r.facts.every((x) => x.layer === 'host'));
        assert.equal(r.count.precision, 'lower_bound');
        assert.match(r.coverage.reason!, /^layer vm could not be read \(layer vm was not read before its deadline/);
      } finally { fake.slowQuery = null; }
    });

    await t.test('rc.20 metric_rank: a layer stalled after the headers, or cut off, fails alone; asked for, it is a source error', async () => {
      const { call: quick } = setup(fake, { toolTimeoutMs: 3000 } as Partial<PromConfig>, { timeoutMs: 20_000 });
      fake.stallQuery = /vm_up|vm=~/;
      try {
        const r = await quick('metric_rank', { metric: 'cpu', window: HOUR, top_n: 10 });
        assert.equal(r.status, 'partial');
        assert.ok(r.facts.length > 0 && r.facts.every((x) => x.layer === 'host'));
        assert.equal(r.count.precision, 'lower_bound');
        assert.match(r.coverage.reason!, /^layer vm could not be read \(layer vm was not read before its deadline/);
        const one = await quick('metric_rank', { metric: 'cpu', layer: 'vm', window: HOUR, top_n: 3 });
        assert.deepEqual([one.status, one.reason?.code], ['failed', 'timeout']);
      } finally { fake.stallQuery = null; }
      fake.cutQuery = /vm_up|vm=~/;
      try {
        const r = await quick('metric_rank', { metric: 'cpu', window: HOUR, top_n: 10 });
        assert.equal(r.status, 'partial');
        assert.ok(r.facts.length > 0 && r.facts.every((x) => x.layer === 'host'));
        assert.match(r.coverage.reason!, /^layer vm could not be read \(the Prometheus answer broke off before its end\)/);
        const one = await quick('metric_rank', { metric: 'cpu', layer: 'vm', window: HOUR, top_n: 3 });
        assert.deepEqual([one.status, one.reason?.code], ['failed', 'source_unreachable']);
      } finally { fake.cutQuery = null; }
      // the Prometheus deadline (not the layer's) passing while the body is read
      const { call: shortProm } = setup(fake, {}, { timeoutMs: 600 });
      fake.stallQuery = /vm_up|vm=~/;
      try {
        const one = await shortProm('metric_rank', { metric: 'cpu', layer: 'vm', window: HOUR, top_n: 3 });
        assert.deepEqual([one.status, one.reason?.code, one.reason?.message], ['failed', 'timeout', 'Prometheus did not answer in time']);
      } finally { fake.stallQuery = null; }
    });

    await t.test('rc.19 metric_rank without a layer: a name ranked in two layers is two rows and is said once', async () => {
      const { call: twin } = setup(fake, {
        layers: {
          host: { description: 'hosts', label: 'instance', presence: 'up{job="node",{{sel}}}' },
          host2: { description: 'hosts again', label: 'instance', presence: 'up{job="node",{{sel}}}' },
        },
        metrics: { cpu: { description: 'CPU busy', unit: '%', formulas: { host: 'cpu_idle{{{sel}}}', host2: 'cpu_idle{{{sel}}}' }, perTarget: 'avg' } },
      } as Partial<PromConfig>);
      const r = await twin('metric_rank', { metric: 'cpu', window: HOUR, top_n: 4 });
      assert.deepEqual(r.facts.map((x) => [x.target, x.layer]), [['db-01', 'host'], ['db-01', 'host2'], ['web-01', 'host'], ['web-01', 'host2']]);
      assert.ok(r.limitations.includes('2 of the names listed are ranked in more than one layer; each layer\'s value is its own row'));
    });

    await t.test('target_list', async () => {
      const all = await call('target_list', { layer: 'host' });
      assert.equal(all.count.value, 6); assert.equal(all.status, 'ok');
      const some = await call('target_list', { layer: 'host', contains: 'WEB' });
      assert.deepEqual(some.facts.map((x) => x.target), ['web-01', 'web-02']);
      const vm = await call('target_list', { layer: 'vm' });
      assert.deepEqual(vm.facts, [{ target: 'vm-a' }, { target: 'vm-b' }]);
    });

    await t.test('rc.17 target_list without a layer: every layer, one row per name and layer', async () => {
      fake.queries.length = 0;
      // the input schema itself lets layer out (an MCP client checks the arguments against it before the call reaches the tool)
      const schema = setup(fake).tools.target_list!.inputSchema as unknown as Record<string, { safeParse: (v: unknown) => { success: boolean } }>;
      assert.equal(schema.layer!.safeParse(undefined).success, true);
      const all = await call('target_list', {});
      assert.equal(all.status, 'ok');
      assert.deepEqual(all.facts.map((x) => [x.target, x.layer]), [
        ['APP-1', 'host'], ['app-1', 'host'], ['db-01', 'host'], ['idle-01', 'host'], ['vm-a', 'vm'], ['vm-b', 'vm'], ['web-01', 'host'], ['web-02', 'host'],
      ]);
      assert.deepEqual([all.count.value, all.count.precision, all.count.population], [8, 'exact', 'targets present in any layer']);
      assert.equal(all.coverage.source, 'full');
      assert.deepEqual(all.limitations, []);
      // one presence query per layer
      assert.equal(fake.queries.length, 2);
      assert.deepEqual(fake.queries.map((q) => /vm_up/.test(q.params.query ?? '')).sort(), [false, true]);
      // contains works across the layers
      const b = await call('target_list', { contains: 'B' });
      assert.deepEqual(b.facts, [{ target: 'db-01', layer: 'host' }, { target: 'vm-b', layer: 'vm' }, { target: 'web-01', layer: 'host' }, { target: 'web-02', layer: 'host' }]);
      assert.deepEqual([b.count.value, b.count.population], [4, 'targets present in any layer whose name contains "b"']);
      // with a layer the output is what it was: rows without a layer, the population of that layer
      const host = await call('target_list', { layer: 'host', contains: 'web' });
      assert.deepEqual(host.facts, [{ target: 'web-01' }, { target: 'web-02' }]);
      assert.deepEqual([host.count.value, host.count.population], [2, 'targets present in layer host whose name contains "web"']);
    });

    await t.test('rc.17 target_list without a layer: a name in two layers is listed once per layer', async () => {
      const { call: twin } = setup(fake, {
        layers: {
          host: { description: 'hosts', label: 'instance', presence: 'up{job="node",{{sel}}}' },
          host2: { description: 'hosts again', label: 'instance', presence: 'up{job="node",{{sel}}}' },
          vm: { description: 'vms', label: 'vm', presence: 'vm_up{{{sel}}}' },
        },
        metrics: { cpu: { description: 'CPU busy', unit: '%', formulas: { host: 'cpu_idle{{{sel}}}' }, perTarget: 'avg' } },
      } as Partial<PromConfig>);
      const r = await twin('target_list', { contains: 'web' });
      assert.deepEqual(r.facts, [
        { target: 'web-01', layer: 'host' }, { target: 'web-01', layer: 'host2' }, { target: 'web-02', layer: 'host' }, { target: 'web-02', layer: 'host2' },
      ]);
      assert.equal(r.count.value, 4);
      assert.ok(r.limitations.includes('2 names are present in more than one layer; each is listed and counted once per layer'), r.limitations.join(' | '));
      const one = await twin('target_list', { contains: 'web-02' });
      assert.ok(one.limitations.includes('1 name is present in more than one layer; each is listed and counted once per layer'));
      // with a layer there is no such note
      assert.deepEqual((await twin('target_list', { layer: 'host2', contains: 'web' })).limitations, []);
    });

    await t.test('rc.17 target_list without a layer: maxSeries applies to the combined list', async () => {
      const { call: callSmall } = setup(fake, { maxSeries: 3 });
      const r = await callSmall('target_list', {});
      assert.deepEqual(r.facts, [{ target: 'APP-1', layer: 'host' }, { target: 'app-1', layer: 'host' }, { target: 'db-01', layer: 'host' }]);
      assert.deepEqual([r.count.value, r.count.precision], [8, 'exact']);
      assert.equal(r.status, 'partial');
      assert.equal(r.coverage.truncated.byRows, true);
      assert.deepEqual(r.limitations, ['only the first 3 names are listed; narrow with contains']);
      // the cut is made after the layers are merged and sorted, not per layer
      const b = await callSmall('target_list', { contains: 'b' });
      assert.deepEqual(b.facts, [{ target: 'db-01', layer: 'host' }, { target: 'vm-b', layer: 'vm' }, { target: 'web-01', layer: 'host' }]);
      assert.equal(b.count.value, 4); assert.equal(b.coverage.truncated.byRows, true);
    });

    await t.test('rc.17 target_list without a layer: the caller scope applies in every layer', async () => {
      fake.queries.length = 0;
      const r = await call('target_list', {}, 1);
      assert.deepEqual(r.facts, [{ target: 'web-01', layer: 'host' }, { target: 'web-02', layer: 'host' }]);
      assert.equal(r.count.value, 2); assert.equal(r.status, 'ok');
      assert.equal(fake.queries.length, 2);
      assert.ok(fake.queries.every((q) => (q.params.query ?? '').includes('(?i)^(?:web') && !/=~"\.\+"/.test(q.params.query ?? '')), fake.queries.map((q) => q.params.query).join(' | '));
      // a caller with no scope is refused before any query
      fake.queries.length = 0;
      const none = await call('target_list', {}, 2);
      assert.deepEqual([none.status, none.reason?.code], ['denied', 'scope_not_granted']);
      assert.equal(fake.queries.length, 0);
    });

    await t.test('rc.17 target_list without a layer: a layer that fails makes the list partial; all failing is the old error', async () => {
      fake.failQuery = /vm_up/;
      try {
        const r = await call('target_list', {});
        assert.equal(r.status, 'partial');
        assert.deepEqual(r.facts.map((x) => x.layer), ['host', 'host', 'host', 'host', 'host', 'host']);
        assert.deepEqual([r.count.value, r.count.precision, r.count.population], [6, 'lower_bound', 'targets present in any layer']);
        assert.equal(r.coverage.source, 'partial');
        assert.match(r.coverage.reason!, /^layer vm could not be read \(Prometheus error \(bad_data\)\); its targets are not listed or counted\. Other layers: targets with a current sample/);
        assert.ok(!JSON.stringify(r).includes('secret-looking'));
        // the layer asked for failing is the old failed result
        const vm = await call('target_list', { layer: 'vm' });
        assert.deepEqual([vm.status, vm.reason?.code], ['failed', 'source_error']);
        // another layer asked for is not affected
        assert.equal((await call('target_list', { layer: 'host' })).status, 'ok');
      } finally {
        fake.failQuery = null;
      }
      fake.mode = 'bad_data';
      try {
        const r = await call('target_list', {});
        assert.deepEqual([r.status, r.reason?.code, r.facts.length], ['failed', 'source_error', 0]);
        assert.ok(!JSON.stringify(r).includes('secret-looking'));
      } finally {
        fake.mode = 'normal';
      }
    });

    await t.test('scope: out-of-scope target, scoped ranking and list, no scope at all', async () => {
      const denied = await call('metric_stats', { target: 'db-01', metric: 'cpu', layer: 'host', window: HOUR }, 1);
      assert.equal(denied.status, 'denied'); assert.equal(denied.reason?.code, 'scope_not_granted');
      const list = await call('target_list', { layer: 'host' }, 1);
      assert.deepEqual(list.facts.map((x) => x.target), ['web-01', 'web-02']);
      const tool = await call('metric_rank', { metric: 'cpu', layer: 'host', window: HOUR }, 1);
      assert.equal(tool.status, 'denied'); assert.equal(tool.reason?.code, 'tool_not_granted');
      const { call: callSmall } = setup(fake, { maxSeries: 1 });
      const capped = await callSmall('metric_rank', { metric: 'cpu', layer: 'host', window: HOUR, threshold: 15 });
      assert.equal(capped.count.value, 3); assert.equal(capped.facts.length, 1); assert.equal(capped.status, 'partial');
      const nothing = await call('target_list', { layer: 'host' }, 2);
      assert.equal(nothing.status, 'denied');
    });

    await t.test('rc.14: without a layer, metric_stats uses the only layer that knows the target; none: unknown_target; several: layer_required', async () => {
      const r = await call('metric_stats', { target: 'web-01', metric: 'cpu', window: HOUR });
      assert.equal(r.status, 'ok');
      assert.equal(f(r).layer, 'host');
      assert.ok(r.limitations.some((x) => /layer host was used because it is the only layer of metric cpu that knows target "web-01"/.test(x)));
      const v = await call('metric_stats', { target: 'VM-A', metric: 'cpu', window: HOUR });
      assert.deepEqual([v.status, f(v).layer, f(v).target], ['ok', 'vm', 'vm-a']);
      const none = await call('metric_stats', { target: 'nobody', metric: 'cpu', window: HOUR });
      assert.deepEqual([none.status, none.reason?.code], ['not_found', 'unknown_target']);
      assert.match(String(none.reason?.message), /no layer of metric cpu \(host, vm\)/);
      // an out-of-scope caller is refused before any layer is asked
      assert.equal((await call('metric_stats', { target: 'db-01', metric: 'cpu', window: HOUR }, 1)).reason?.code, 'scope_not_granted');
      // the presence checks keep the caller's scope
      const before = fake.queries.length;
      await call('metric_stats', { target: 'web-01', metric: 'cpu', window: HOUR }, 1);
      const presence = fake.queries.slice(before).map((q) => q.params.query ?? '').filter((q) => /^count\(max_over_time\(/.test(q));
      assert.equal(presence.length, 2);
      assert.ok(presence.every((q) => q.includes('(?i)^(?:web') && !/=~"\.\+"/.test(q)), presence.join(' | '));
      const { call: twin } = setup(fake, {
        layers: { host: { description: 'hosts', label: 'instance', presence: 'up{job="node",{{sel}}}' }, host2: { description: 'hosts again', label: 'instance', presence: 'up{job="node",{{sel}}}' } },
        metrics: { cpu: { description: 'CPU busy', unit: '%', formulas: { host: 'cpu_idle{{{sel}}}', host2: 'cpu_idle{{{sel}}}' }, perTarget: 'avg' } },
      } as Partial<PromConfig>);
      const both = await twin('metric_stats', { target: 'web-01', metric: 'cpu', window: HOUR });
      assert.deepEqual([both.status, both.reason?.code], ['invalid_param', 'layer_required']);
      assert.match(String(both.reason?.message), /give layer: host, host2/);
      const single = await call('metric_stats', { target: 'web-01', metric: 'mem', window: HOUR });
      assert.equal(single.status, 'ok', 'a metric of one layer needs no layer and no presence check');
    });

    await t.test('invalid parameters', async () => {
      const codes = async (args: Record<string, unknown>, name = 'metric_stats') => (await call(name, args)).reason?.code;
      assert.equal(await codes({ target: 'web-01', metric: 'nope', layer: 'host', window: HOUR }), 'invalid_enum');
      assert.equal(await codes({ target: 'web-01', metric: 'mem', layer: 'vm', window: HOUR }), 'metric_not_in_layer');
      assert.equal(await codes({ target: 'web-01', metric: 'cpu', layer: 'host', window: { last: '40d' } }), 'window_too_long');
      assert.equal(await codes({ target: 'web-01', metric: 'cpu', layer: 'host', window: { start: '2026-01-01T00:00:10Z', end: '2026-01-01T00:00:50Z' } }), 'window_too_short');
      assert.equal(await codes({ target: 'web-01\u0000', metric: 'cpu', layer: 'host', window: HOUR }), 'invalid_text');
      assert.equal(await codes({ metric: 'cpu', layer: 'host', window: HOUR, top_n: 51 }, 'metric_rank'), 'out_of_range');
    });

    await t.test('source failures become failed results without source text', async () => {
      const expect: Array<[Fake['mode'], string]> = [
        ['bad_data', 'source_error'], ['prom_timeout', 'timeout'], ['html', 'source_error'], ['redirect', 'source_unreachable'],
        ['big', 'source_response_too_large'], ['auth', 'source_permission_denied'], ['wrong_type', 'source_shape'],
      ];
      const { call: callSmall } = setup(fake, {}, { maxResponseBytes: 10_000 });
      for (const [mode, code] of expect) {
        fake.mode = mode;
        const r = await callSmall('target_list', { layer: 'host' });
        assert.equal(r.status, 'failed', mode); assert.equal(r.reason?.code, code, mode);
        assert.ok(!JSON.stringify(r).includes('secret-looking'), mode);
      }
      fake.mode = 'slow';
      const { call: callSlow } = setup(fake, {}, { timeoutMs: 500 });
      const slow = await callSlow('target_list', { layer: 'host' });
      assert.equal(slow.reason?.code, 'timeout');
      fake.mode = 'normal';
    });
  } finally {
    await fake.close();
  }
});

test('prometheus-metrics over HTTP: per-caller tool list and refusals', async () => {
  const fake = await startFake();
  const { cfg, common } = setup(fake);
  const http = startServer({ name: 'ops-mcp-prometheus-metrics', version: '0.0.0', common, tools: promTools(cfg, promClient(cfg)) });
  await once(http, 'listening');
  const base = `http://127.0.0.1:${(http.address() as AddressInfo).port}`;
  const connect = async (token: string) => {
    const c = new Client({ name: 'test', version: '0' });
    await c.connect(new StreamableHTTPClientTransport(new URL(base + '/mcp'), { requestInit: { headers: { authorization: 'Bearer ' + token } } }));
    return c;
  };
  try {
    assert.equal((await fetch(base + '/mcp', { method: 'POST', body: '{}' })).status, 401);
    const web = await connect(TOKEN_WEB);
    assert.deepEqual((await web.listTools()).tools.map((x) => x.name).sort(), ['metric_stats', 'target_list']);
    assert.equal((await web.callTool({ name: 'metric_rank', arguments: { metric: 'cpu', window: HOUR } })).isError, true);
    const out = await web.callTool({ name: 'metric_stats', arguments: { target: 'db-01', metric: 'cpu', layer: 'host', window: HOUR } });
    assert.equal((out.structuredContent as ToolResult).status, 'denied');
    const ok = await web.callTool({ name: 'metric_stats', arguments: { target: 'web-02', metric: 'cpu', layer: 'host', window: HOUR } });
    assertSchema(ok.structuredContent);
    assert.equal((ok.structuredContent as ToolResult).status, 'ok');
    await web.close();
  } finally {
    http.close();
    await fake.close();
  }
});

test('config.example.json is a valid configuration', async () => {
  const { readFileSync } = await import('node:fs');
  const r = promConfigSchema.safeParse(JSON.parse(readFileSync(new URL('../config.example.json', import.meta.url), 'utf8')));
  assert.equal(r.success, true, JSON.stringify(r.error?.issues));
});
