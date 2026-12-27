// The same questions as prom.test.ts, asked of a real Prometheus loaded with the same synthetic samples
// (make-openmetrics.ts). It checks what the fake cannot: real PromQL, the subquery grid, aggregation by target and
// counting. Runs only when PROMTEST_URL is set (loopback), e.g. in CI or the offline sandbox; see docs/en/testing.md.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { toCaller } from '../../../shared/src/authz.ts';
import { makeRuntime, runTool, type ToolDef } from '../../../shared/src/server.ts';
import type { ToolResult } from '../../../shared/src/result.ts';
import { assertSchema, commonConfig, tempDir } from '../../../shared/tests/helpers.ts';
import { promClient } from '../src/client.ts';
import { promConfigSchema } from '../src/config.ts';
import { promTools } from '../src/tools.ts';

const URL_ = process.env.PROMTEST_URL;
const skip = !URL_ ? 'PROMTEST_URL not set' : false;
const HOUR = { start: '2026-01-01T00:00:00Z', end: '2026-01-01T01:00:00Z' };

test('prometheus-metrics against a real Prometheus', { skip }, async (t) => {
  const common = commonConfig(tempDir(), { callers: [{ name: 'ops', tokenSha256: 'a'.repeat(64), tools: ['*'], scopes: { targets: ['*'] } }] });
  const cfg = promConfigSchema.parse({
    common,
    prometheus: { url: URL_ },
    layers: {
      host: { description: 'hosts', label: 'instance', presence: 'up{job="node",{{sel}}}' },
      vm: { description: 'virtual machines', label: 'vm', presence: 'vm_up{{{sel}}}' },
    },
    metrics: {
      cpu: { description: 'CPU busy', unit: '%', formulas: { host: 'cpu_idle{{{sel}}}', vm: 'cpu_idle{{{sel}}}' } },
      mem: { description: 'memory used', unit: '%', formulas: { host: 'mem_used{{{sel}}}' } },
      disk: { description: 'disk used', unit: '%', formulas: { host: 'disk_used{{{sel}}}' }, perTarget: 'max' },
    },
  });
  const rt = makeRuntime(common);
  const tools = Object.fromEntries(promTools(cfg, promClient(cfg)).map((x) => [x.name, x])) as Record<string, ToolDef>;
  const call = async (name: string, args: Record<string, unknown>): Promise<ToolResult> => {
    const r = await runTool(tools[name]!, args, toCaller(common.callers[0]!), common, rt);
    assertSchema(r);
    return r;
  };
  const f = (r: ToolResult, i = 0) => r.facts[i] as Record<string, unknown>;

  await t.test('metric_stats: values on the grid [start, end), gaps, not found, ambiguous', async () => {
    const r = await call('metric_stats', { target: 'WEB-01', metric: 'cpu', layer: 'host', window: HOUR });
    assert.equal(r.status, 'ok', JSON.stringify(r.reason ?? r.coverage));
    assert.deepEqual([f(r).avg, f(r).max, f(r).min, f(r).last, f(r).validSteps, f(r).expectedSteps], [50.67, 90, 50, 50, 60, 60]);
    assert.equal(f(r).maxTime, '2026-01-01T00:30:00.000Z');
    assert.deepEqual(r.time.dataRange, { first: '2026-01-01T00:00:00.000Z', last: '2026-01-01T00:59:00.000Z' });
    const gaps = await call('metric_stats', { target: 'db-01', metric: 'cpu', layer: 'host', window: HOUR });
    assert.equal(gaps.status, 'partial'); assert.equal(f(gaps).validSteps, 30); assert.equal(f(gaps).last, null);
    assert.equal((await call('metric_stats', { target: 'ghost-01', metric: 'cpu', layer: 'host', window: HOUR })).reason?.code, 'unknown_target');
    assert.equal((await call('metric_stats', { target: 'idle-01', metric: 'cpu', layer: 'host', window: HOUR })).reason?.code, 'no_data');
    const amb = await call('metric_stats', { target: 'app-1', metric: 'cpu', layer: 'host', window: HOUR });
    assert.equal(amb.status, 'ambiguous'); assert.equal(amb.facts.length, 2);
    const disks = await call('metric_stats', { target: 'web-01', metric: 'disk', layer: 'host', window: HOUR });
    assert.equal(disks.facts.length, 2, 'metric_stats lists each series of one target with its labels');
  });

  await t.test('rc.14 metric_stats without a layer: the one layer that knows the target, in real PromQL', async () => {
    const h = await call('metric_stats', { target: 'WEB-01', metric: 'cpu', window: HOUR });
    assert.deepEqual([h.status, f(h).layer, f(h).target], ['ok', 'host', 'web-01']);
    const v = await call('metric_stats', { target: 'vm-a', metric: 'cpu', window: HOUR });
    assert.deepEqual([v.status, f(v).layer, f(v).avg], ['ok', 'vm', 33]);
    const none = await call('metric_stats', { target: 'ghost-01', metric: 'cpu', window: HOUR });
    assert.deepEqual([none.status, none.reason?.code], ['not_found', 'unknown_target']);
  });

  await t.test('metric_rank: same ranks, counts and step counts as the fake', async () => {
    const top = await call('metric_rank', { metric: 'cpu', layer: 'host', window: HOUR, top_n: 3 });
    assert.deepEqual(top.facts.map((x) => [x.target, x.avg, x.validSteps]), [['db-01', 70, 30], ['web-01', 50.67, 60], ['web-02', 20, 60]]);
    assert.equal(top.count.value, 5); assert.equal(top.status, 'partial');
    assert.match(top.coverage.reason!, /1 of 6 targets/);
    assert.match(top.coverage.reason!, /1 of 5 targets with data have it at fewer than 60 steps/);
    const low = await call('metric_rank', { metric: 'cpu', layer: 'host', window: HOUR, top_n: 2, order: 'asc', stat: 'max' });
    assert.deepEqual(low.facts.map((x) => x.target), ['app-1', 'APP-1']);
    const thr = await call('metric_rank', { metric: 'cpu', layer: 'host', window: HOUR, threshold: 15 });
    assert.equal(thr.count.value, 3); assert.equal(thr.facts.length, 3);
  });

  await t.test('metric_rank: several series per target are one target; gaps of unlisted targets show', async () => {
    const top = await call('metric_rank', { metric: 'disk', layer: 'host', window: HOUR, top_n: 1, stat: 'max' });
    assert.deepEqual(top.facts.map((x) => [x.target, x.max, x.validSteps]), [['web-01', 95, 60]]);
    assert.equal(top.count.value, 3);
    assert.equal(top.status, 'partial');
    assert.match(top.coverage.reason!, /1 of 3 targets with data have it at fewer than 60 steps/);
    const all = await call('metric_rank', { metric: 'disk', layer: 'host', window: HOUR, top_n: 10, stat: 'max' });
    assert.deepEqual(all.facts.map((x) => x.target), ['web-01', 'web-02', 'db-01']);
    const zero = await call('metric_rank', { metric: 'disk', layer: 'host', window: HOUR, stat: 'max', threshold: 99 });
    assert.equal(zero.count.value, 0); assert.equal(zero.facts.length, 0); assert.equal(zero.status, 'partial');
    const mem = await call('metric_rank', { metric: 'mem', window: HOUR, top_n: 5 });
    assert.equal(mem.count.value, 2);
  });

  await t.test('metric_rank: the roster and the targets with data are compared as sets, not totals', async () => {
    const r = await call('metric_rank', { metric: 'cpu', layer: 'vm', window: HOUR, top_n: 5 });
    assert.deepEqual(r.facts.map((x) => x.target), ['vm-c', 'vm-a']);
    assert.equal(r.count.value, 2); assert.equal(r.status, 'partial');
    assert.match(r.coverage.reason!, /1 of 2 targets known in layer vm had no cpu data/);
    assert.match(r.coverage.reason!, /1 of 2 targets with cpu data are not known in layer vm/);
  });
});
