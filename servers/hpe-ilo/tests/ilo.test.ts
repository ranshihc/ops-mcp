// hpe-ilo against fake iLOs (synthetic servers and log entries only).
import { test } from 'node:test';
import { z } from 'zod';
import assert from 'node:assert/strict';
import { readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import type { AddressInfo } from 'node:net';
import { once } from 'node:events';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import { sha256Hex, toCaller } from '../../../shared/src/authz.ts';
import type { CommonConfig } from '../../../shared/src/config.ts';
import { ToolError } from '../../../shared/src/errors.ts';
import { makeRuntime, runTool, startServer, type ToolDef } from '../../../shared/src/server.ts';
import type { ToolResult } from '../../../shared/src/result.ts';
import { assertSchema, commonConfig, tempDir } from '../../../shared/tests/helpers.ts';
import { EMPTY_RUN, iloClient, nextPath, refPath, safePath, TargetLocks } from '../src/client.ts';
import { MAX_CURSOR } from '../../../shared/src/cursor.ts';
import { iloConfigSchema, type IloConfig } from '../src/config.ts';
import { iloTools, openLogsFor, validTime } from '../src/tools.ts';
import { entry, IML, standardLog, startFakeIlo, type FakeIlo, type Row } from './fake-ilo.ts';

const TOKEN_OPS = 'test-token-ops-0123456789abcdef';
const TOKEN_WEB = 'test-token-web-0123456789abcdef';
const TOKEN_NONE = 'test-token-none-0123456789abcdef';
const ILO_USER = 'reader-test';
const ILO_PASS = 'test-ilo-password-not-real';
const JAN = { start: '2026-01-01T00:00:00Z', end: '2026-01-04T00:00:00Z' };
const NAMES = ['ilo-web-01', 'ilo-web-02', 'ilo-db-01'] as const;

interface Env {
  fakes: Record<string, FakeIlo>;
  cfg: IloConfig;
  common: CommonConfig;
  call: (name: string, args: Record<string, unknown>, who?: number) => Promise<ToolResult>;
  close(): Promise<void>;
}

async function setup(over: { ilo?: Partial<IloConfig['ilo']>; cfg?: Partial<IloConfig>; many?: number; common?: Partial<CommonConfig>; longNames?: number } = {}, shape: FakeIlo['shape'] = 'members'): Promise<Env> {
  const fakes: Record<string, FakeIlo> = {};
  // `many` more iLOs (ilo-x-00, ...) join the group "all"
  // `longNames`: that many iLOs, each with a name of the longest length (63 characters)
  const names = over.longNames
    ? Array.from({ length: over.longNames }, (_, i) => `ilo-long-${String(i).padStart(2, '0')}-`.padEnd(63, 'x'))
    : [...NAMES, ...Array.from({ length: over.many ?? 0 }, (_, i) => `ilo-x-${String(i).padStart(2, '0')}`)];
  for (const n of names) fakes[n] = await startFakeIlo(standardLog(), shape);
  const dir = tempDir();
  writeFileSync(join(dir, 'user'), ILO_USER);
  writeFileSync(join(dir, 'pass'), ILO_PASS);
  const common: CommonConfig = commonConfig(dir, {
    callers: [
      { name: 'ops', tokenSha256: sha256Hex(TOKEN_OPS), tools: ['*'], scopes: { targets: ['*'] } },
      { name: 'web-team', tokenSha256: sha256Hex(TOKEN_WEB), tools: ['iml_events', 'roster_events', 'server_health'], scopes: { targets: ['ilo-web-*'] } },
      { name: 'no-scope', tokenSha256: sha256Hex(TOKEN_NONE), tools: ['*'], scopes: {} },
    ],
    ...(over.common ?? {}),
  });
  const cfg = iloConfigSchema.parse({
    common,
    ilo: { usernameFile: join(dir, 'user'), passwordFile: join(dir, 'pass'), requestTimeoutMs: 3000, ...(over.ilo ?? {}) },
    targets: Object.fromEntries(names.map((n) => [n, { url: fakes[n]!.url }])),
    groups: { all: names, web: over.longNames ? names.slice(0, 2) : ['ilo-web-01', 'ilo-web-02'] },
    ...(over.cfg ?? {}),
  });
  const rt = makeRuntime(common);
  const tools = Object.fromEntries(iloTools(cfg, iloClient(cfg)).map((t) => [t.name, t])) as Record<string, ToolDef>;
  const call = async (name: string, args: Record<string, unknown>, who = 0): Promise<ToolResult> => {
    const r = await runTool(tools[name]!, args, toCaller(common.callers[who]!), common, rt);
    assertSchema(r);
    const text = JSON.stringify(r);
    assert.ok(!text.includes(ILO_PASS) && !text.includes('hunter2') && !text.includes('c2VjcmV0'), 'credentials and source error text never appear');
    return r;
  };
  return { fakes, cfg, common, call, close: async () => { for (const f of Object.values(fakes)) await f.close(); } };
}

const f = (r: ToolResult, i = 0) => r.facts[i] as Record<string, unknown>;
const ids = (r: ToolResult) => r.facts.filter((x) => (x as Row).kind === 'event').map((x) => (x as Row).id);

test('validTime: a real instant with a zone, not before the minimum year', () => {
  assert.equal(validTime('2026-01-01T00:10:00Z', 2005), Date.parse('2026-01-01T00:10:00Z'));
  assert.equal(validTime('2026-01-01T08:10:00.123+08:00', 2005), Date.parse('2026-01-01T00:10:00.123Z'));
  for (const bad of ['0000-00-00T00:00:00Z', '2001-01-01T00:00:00Z', '2026-02-30T00:00:00Z', '2026-01-01T00:00:00', '2026-01-01T24:00:00Z',
    '2026-01-01T00:00:00+15:00', '2026-13-01T00:00:00Z', '', 'yesterday', 20260101]) {
    assert.equal(validTime(bad, 2005), null, String(bad));
  }
  assert.notEqual(validTime('2001-01-01T00:00:00Z', 2000), null);
});

test('safe paths and references: only /redfish/v1/ of the same iLO, only IML entries are followed', () => {
  assert.equal(safePath('/redfish/v1/Systems/1'), true);
  assert.equal(safePath('/redfish/v1/../v1/Systems/1'), false);
  assert.equal(safePath('/redfish//v1'), false);
  assert.equal(safePath('/other'), false);
  const o = 'https://ilo-a.example.local';
  assert.equal(refPath(`${IML}/7/`, o), `${IML}/7/`);
  assert.equal(refPath(`${o}${IML}/7/`, o), `${IML}/7/`);
  assert.equal(refPath(`https://ilo-b.example.local${IML}/7/`, o), null);
  assert.equal(refPath('/redfish/v1/Managers/1/', o), null);
  assert.equal(refPath(`${IML}/../../../Managers/1`, o), null);
  assert.equal(refPath(42, o), null);
});

test('config: registered targets only, groups name registered targets, https or loopback', () => {
  const dir = tempDir();
  const base = { common: commonConfig(dir), ilo: { usernameFile: 'u', passwordFile: 'p' } };
  const ok = (targets: Row, groups: Row = {}) => iloConfigSchema.safeParse({ ...base, targets, groups }).success;
  assert.equal(ok({ a: { url: 'https://ilo-a.example.local' } }), true);
  assert.equal(ok({ a: { url: 'http://ilo-a.example.local' } }), false);
  assert.equal(ok({ a: { url: 'http://127.0.0.1:8443' } }), true);
  assert.equal(ok({ a: { url: 'https://ilo-a.example.local' } }, { g: ['a', 'b'] }), false);
  assert.equal(ok({}), false);
  assert.equal(iloConfigSchema.safeParse({ ...base, ilo: { ...base.ilo, pageSize: 500 }, targets: { a: { url: 'https://x.example.local' } } }).success, false);
});

test('iml_events: window, severities, newest first, masking, exact when the log reaches back past the window start', async () => {
  const e = await setup();
  try {
    const r = await e.call('iml_events', { target: 'ILO-WEB-01', window: JAN });
    assert.equal(r.status, 'ok');
    assert.equal(r.count.value, 3);
    assert.equal(r.count.precision, 'exact');
    assert.equal(r.coverage.source, 'full');
    assert.deepEqual(f(r).bySeverity, { critical: 2, warning: 1 });
    assert.deepEqual(ids(r), ['6', '4', '2']);
    const crit = r.facts[3] as Row;
    assert.match(String((crit.sourceText as Row).message), /password=\[REDACTED\]/);
    assert.ok(r.limitations.some((l) => /sourceText fields hold text copied from the iLO/.test(l)));
    assert.equal((r.facts[1] as Row).class, 'Power');
    assert.equal((r.facts[1] as Row).repaired, true);
    assert.deepEqual([r.time.dataRange?.first, r.time.dataRange?.last], ['2026-01-01T00:10:00.000Z', '2026-01-03T00:00:00.000Z']);
    const ok = await e.call('iml_events', { target: 'ilo-web-01', window: JAN, severity: ['ok'] });
    assert.equal(ok.count.value, 1);
    const limited = await e.call('iml_events', { target: 'ilo-web-01', window: JAN, limit: 1 });
    assert.deepEqual(ids(limited), ['6']);
    assert.equal(limited.coverage.truncated.byRows, true);
    const want = 'Basic ' + Buffer.from(`${ILO_USER}:${ILO_PASS}`).toString('base64');
    assert.ok(e.fakes['ilo-web-01']!.requests.every((q) => q.auth === want));
    assert.equal(e.fakes['ilo-web-01']!.requests[0]!.query['$expand'], '.');
  } finally { await e.close(); }
});

test('iml_events: older iLOs (Items) and bare references give the same answer', async () => {
  for (const shape of ['items', 'refs'] as const) {
    const e = await setup({}, shape);
    try {
      const r = await e.call('iml_events', { target: 'ilo-web-01', window: JAN });
      assert.equal(r.count.value, 3, shape);
      assert.equal(r.count.precision, 'exact', shape);
      assert.deepEqual(ids(r), ['6', '4', '2'], shape);
      const refReads = e.fakes['ilo-web-01']!.requests.filter((q) => /\/Entries\/\d+$/.test(q.path)).length;
      assert.equal(refReads, shape === 'refs' ? 6 : 0, shape);
    } finally { await e.close(); }
  }
});

test('iml_events: a reference to another host or a failed reference makes the count a lower bound', async () => {
  const e = await setup({}, 'refs');
  try {
    const fk = e.fakes['ilo-web-01']!;
    fk.refOf = (i, self) => (i === 1 ? `https://203.0.113.9${IML}/2/` : self);
    const r = await e.call('iml_events', { target: 'ilo-web-01', window: JAN });
    assert.equal(r.count.value, 2);
    assert.equal(r.count.precision, 'lower_bound');
    assert.equal(r.status, 'partial');
    assert.ok(r.limitations.some((l) => /only references/.test(l)));
    assert.ok(!fk.requests.some((q) => q.path.endsWith('/2')), 'the foreign reference was not followed');
    fk.refOf = (_i, self) => self;
    fk.fail = (p) => (p.endsWith('/Entries/4') ? 500 : undefined);
    const failed = await e.call('iml_events', { target: 'ilo-web-01', window: JAN });
    assert.equal(failed.count.precision, 'lower_bound');
  } finally { await e.close(); }
});

test('iml_events: paging interrupted, page limit, deadline', async () => {
  const e = await setup({ ilo: { pageSize: 2, maxPages: 5 } });
  try {
    const fk = e.fakes['ilo-web-01']!;
    const full = await e.call('iml_events', { target: 'ilo-web-01', window: JAN });
    assert.equal(full.count.precision, 'exact');
    // the log size (6) is reached on the third page: no empty page is asked for
    assert.deepEqual(fk.requests.filter((q) => q.path === IML).map((q) => q.query['$skip']), ['0', '2', '4']);
    fk.fail = (p, q) => (p === IML && q['$skip'] === '2' ? 500 : undefined);
    const cut = await e.call('iml_events', { target: 'ilo-web-01', window: JAN });
    assert.equal(cut.status, 'partial');
    assert.equal(cut.count.value, 1);
    assert.equal(cut.count.precision, 'lower_bound');
    assert.ok(cut.limitations.some((l) => /a page failed/.test(l)));
    assert.ok(cut.nextCursor, 'a failed later page can be read again with the cursor');
    fk.fail = (p, q) => (p === IML && q['$skip'] === '0' ? 401 : undefined);
    const first = await e.call('iml_events', { target: 'ilo-web-01', window: JAN });
    assert.equal(first.status, 'failed');
    assert.equal(first.reason?.code, 'source_permission_denied');
  } finally { await e.close(); }
  const p = await setup({ ilo: { pageSize: 2, maxPages: 2 } });
  try {
    const r = await p.call('iml_events', { target: 'ilo-web-01', window: JAN });
    assert.equal(r.coverage.truncated.byPages, true);
    assert.equal(r.count.precision, 'lower_bound');
  } finally { await p.close(); }
  const t = await setup({ ilo: { pageSize: 1 }, cfg: { toolTimeoutMs: 1000 } });
  try {
    const r = await t.call('iml_events', { target: 'ilo-web-01', window: JAN });
    assert.equal(r.coverage.truncated.byTime, true);
    assert.equal(r.count.precision, 'lower_bound');
  } finally { await t.close(); }
});

test('iml_events: invalid times, unknown severities, repeated entries and a short log are never exact', async () => {
  const e = await setup();
  try {
    const fk = e.fakes['ilo-web-01']!;
    const base = standardLog();
    fk.entries = [...base, entry(7, '0000-00-00T00:00:00Z', 'Critical'), entry(8, '2001-01-01T00:00:00Z', 'Warning'), entry(9, '2026-02-30T00:00:00Z', 'OK')];
    const bad = await e.call('iml_events', { target: 'ilo-web-01', window: JAN });
    assert.equal(bad.count.value, 3);
    assert.equal(bad.count.precision, 'lower_bound');
    assert.equal(f(bad).invalidTime, 2);
    // an invalid time on a severity that was not asked does not matter
    fk.entries = [...base, entry(9, '2026-02-30T00:00:00Z', 'OK')];
    assert.equal((await e.call('iml_events', { target: 'ilo-web-01', window: JAN })).count.precision, 'exact');
    fk.entries = [...base, entry(10, '2026-01-02T00:00:00Z', undefined), entry(11, '2025-06-01T00:00:00Z', 'Informational')];
    const sev = await e.call('iml_events', { target: 'ilo-web-01', window: JAN });
    assert.equal(sev.count.precision, 'lower_bound');
    assert.equal(f(sev).unknownSeverity, 1);
    fk.entries = [...base, base[1]!];
    assert.equal((await e.call('iml_events', { target: 'ilo-web-01', window: JAN })).count.precision, 'lower_bound');
    // the log starts after the window start (cleared or overwritten)
    // (entry 3 is 2025-12-31T16:20Z, before the window, so it goes too)
    fk.entries = base.filter((x) => x.Id !== '1' && x.Id !== '3');
    const short = await e.call('iml_events', { target: 'ilo-web-01', window: JAN });
    assert.equal(short.count.value, 3);
    assert.equal(short.count.precision, 'lower_bound');
    assert.equal(short.coverage.source, 'partial');
    fk.entries = [];
    const empty = await e.call('iml_events', { target: 'ilo-web-01', window: JAN });
    assert.equal(empty.coverage.source, 'unknown');
    assert.equal(empty.count.precision, 'lower_bound');
    fk.entries = base;
    fk.countOverride = 50;
    assert.equal((await e.call('iml_events', { target: 'ilo-web-01', window: JAN })).count.precision, 'lower_bound');
  } finally { await e.close(); }
});

test('roster_events: some iLOs failing, names not registered, the per-call limit', async () => {
  const e = await setup({ cfg: { maxBatchTargets: 2 } });
  try {
    const ok = await e.call('roster_events', { group: 'web', window: JAN });
    assert.equal(ok.status, 'ok');
    assert.equal(ok.count.value, 6);
    assert.equal(ok.count.precision, 'exact');
    assert.deepEqual(ok.facts.map((x) => [(x as Row).target, (x as Row).critical, (x as Row).warning]), [['ilo-web-01', 2, 1], ['ilo-web-02', 2, 1]]);
    e.fakes['ilo-web-02']!.fail = () => 500;
    const part = await e.call('roster_events', { targets: ['ilo-web-01', 'ilo-web-02', 'ilo-nope'], window: JAN });
    assert.equal(part.status, 'partial');
    assert.equal(part.count.value, 3);
    assert.equal(part.count.precision, 'lower_bound');
    assert.deepEqual({ ...part.coverage.targets, items: undefined }, { asked: 3, queried: 1, failed: 2, notAttempted: 0, items: undefined });
    assert.deepEqual(part.coverage.targets?.items?.map((i) => [i.target, i.code]), [['ilo-web-02', 'source_error'], ['ilo-nope', 'unknown_target']]);
    e.fakes['ilo-web-02']!.fail = () => undefined;
    e.fakes['ilo-db-01']!.requests.length = 0;
    const capped = await e.call('roster_events', { group: 'all', window: JAN });
    assert.equal(capped.coverage.targets?.asked, 3);
    assert.equal(capped.coverage.targets?.notAttempted, 1);
    assert.equal(e.fakes['ilo-db-01']!.requests.length, 0, 'the iLO over the limit is not read');
    assert.equal(capped.coverage.truncated.byRows, true);
    assert.equal(capped.count.precision, 'lower_bound');
    assert.ok(capped.limitations.some((l) => /beyond the limit of 2 per call; nextCursor reads them/.test(l)));
    assert.ok(capped.nextCursor);
    assert.equal((await e.call('roster_events', { window: JAN })).status, 'invalid_param');
    assert.equal((await e.call('roster_events', { group: 'nope', window: JAN })).status, 'invalid_param');
  } finally { await e.close(); }
});

test('roster_events: iLOs that cannot start before the deadline are not attempted, never zero', async () => {
  const e = await setup({ ilo: { concurrency: 1 }, cfg: { toolTimeoutMs: 3000 } });
  try {
    for (const fk of Object.values(e.fakes)) fk.delayMs = 1200;
    const r = await e.call('roster_events', { group: 'all', window: JAN });
    assert.ok(r.coverage.targets!.queried >= 1);
    assert.ok(r.coverage.targets!.notAttempted >= 1);
    assert.equal(r.count.precision, 'lower_bound');
    assert.ok(r.facts.some((x) => (x as Row).status === 'not_attempted'));
  } finally { await e.close(); }
});

test('scope: a caller reads only its iLOs; groups shrink to them; other names are not confirmed', async () => {
  const e = await setup();
  try {
    assert.equal((await e.call('iml_events', { target: 'ilo-db-01', window: JAN }, 1)).status, 'not_found');
    const g = await e.call('roster_events', { group: 'all', window: JAN }, 1);
    assert.deepEqual(g.facts.map((x) => (x as Row).target), ['ilo-web-01', 'ilo-web-02']);
    const named = await e.call('roster_events', { targets: ['ilo-db-01'], window: JAN }, 1);
    assert.equal(named.coverage.targets?.failed, 1);
    assert.equal(named.coverage.targets?.items?.[0]?.code, 'unknown_target');
    assert.equal((await e.call('server_health', { target: 'ilo-web-01' }, 2)).reason?.code, 'scope_not_granted');
    assert.ok(!e.fakes['ilo-db-01']!.requests.length, 'an iLO outside the scope is never contacted');
  } finally { await e.close(); }
});

test('TargetLocks: one call per iLO at a time; a caller that cannot wait gets target_busy and gives up its place', async () => {
  const locks = new TargetLocks();
  const order: string[] = [];
  const slow = locks.run('a', 1000, async () => { await new Promise((r) => setTimeout(r, 200)); order.push('slow'); return 1; });
  await assert.rejects(locks.run('a', 20, async () => { order.push('impatient'); return 2; }), (e: unknown) => e instanceof ToolError && e.code === 'target_busy');
  const patient = locks.run('a', 1000, async () => { order.push('patient'); return 3; });
  const other = locks.run('b', 0, async () => { order.push('other'); return 4; });
  assert.deepEqual(await Promise.all([slow, patient, other]), [1, 3, 4]);
  assert.deepEqual(order, ['other', 'slow', 'patient']);
});

test('server_health: components, redundancy, iLO 4 OEM key, no summary', async () => {
  const e = await setup();
  try {
    const r = await e.call('server_health', { target: 'ilo-web-01' });
    assert.equal(r.status, 'ok');
    assert.deepEqual([f(r).health, f(r).powerState, f(r).fanRedundancy, f(r).powerSupplyRedundancy], ['Warning', 'On', 'Redundant', 'NonRedundant']);
    assert.deepEqual(f(r).notOk, ['PowerSupplies']);
    assert.equal((f(r).components as Row[]).length, 7);
    const fk = e.fakes['ilo-web-01']!;
    fk.system = { ...fk.system, Oem: { Hp: (fk.system.Oem as Row).Hpe } };
    assert.deepEqual(f(await e.call('server_health', { target: 'ilo-web-01' })).notOk, ['PowerSupplies']);
    fk.system = { ...fk.system, Oem: {} };
    const none = await e.call('server_health', { target: 'ilo-web-01' });
    assert.equal(none.status, 'partial');
    assert.deepEqual(f(none).components, []);
  } finally { await e.close(); }
});

test('server_health: a component the iLO lists but that cannot be read is named and makes the summary partial', async () => {
  const e = await setup();
  try {
    const fk = e.fakes['ilo-web-01']!;
    const base = ((fk.system.Oem as Row).Hpe as Row).AggregateHealthStatus as Row;
    const withAgg = (over: Row) => { fk.system = { ...fk.system, Status: { Health: 'Critical', HealthRollup: 'Critical', State: 'Enabled' }, Oem: { Hpe: { AggregateHealthStatus: { ...base, ...over } } } }; };
    // control: a complete summary is full, a failed fan is listed
    withAgg({ Fans: { Status: { Health: 'Critical' } } });
    const ok = await e.call('server_health', { target: 'ilo-web-01' });
    assert.equal(ok.coverage.source, 'full');
    assert.ok((f(ok).notOk as string[]).includes('Fans'));
    assert.equal(f(ok).unreadableComponents, undefined);
    // the fans entry is there but unreadable: the other components and the overall health stay, the fans are named as unknown
    // a Status that is there but gives no readable Health text is just as unknown (it is not listed as "not OK" with a null health)
    for (const bad of [null, 7, [], {}, { Status: null }, 'OK', { Status: {} }, { Status: { Health: null } }, { Status: { Health: 2 } }, { Status: { Health: { v: 'OK' } } }, { Status: { State: 'Enabled' } }]) {
      withAgg({ Fans: bad });
      const r = await e.call('server_health', { target: 'ilo-web-01' });
      const label = JSON.stringify(bad);
      assert.equal(r.status, 'partial', label);
      assert.equal(r.coverage.source, 'partial', label);
      assert.match(String(r.coverage.reason), /health of Fans is unknown/, label);
      assert.deepEqual(f(r).unreadableComponents, ['Fans'], label);
      assert.equal(f(r).health, 'Critical', label);
      assert.ok(!(f(r).components as Row[]).some((c) => c.component === 'Fans'), label);
      assert.ok((f(r).components as Row[]).some((c) => c.component === 'PowerSupplies'), label);
      assert.equal(f(r).fanRedundancy, 'Redundant', label);
      assert.ok(!(f(r).notOk as string[]).includes('Fans'), label);
    }
    // controls: a healthy fan is clean, a known Critical one is in notOk, and a component the iLO says is Absent has no health to give
    withAgg({ Fans: { Status: { Health: 'OK' } } });
    const fine = await e.call('server_health', { target: 'ilo-web-01' });
    assert.deepEqual([fine.coverage.source, (f(fine).notOk as string[]).includes('Fans'), f(fine).unreadableComponents], ['full', false, undefined]);
    withAgg({ Fans: { Status: { Health: null, State: 'Absent' } } });
    const absent = await e.call('server_health', { target: 'ilo-web-01' });
    assert.equal(absent.coverage.source, 'full');
    assert.equal(f(absent).unreadableComponents, undefined);
    assert.ok(!(f(absent).notOk as string[]).includes('Fans'));
    assert.deepEqual((f(absent).components as Row[]).find((c) => c.component === 'Fans'), { component: 'Fans', health: null, state: 'Absent' });
    // a Health null without Absent stays unknown even when the State is readable
    withAgg({ Fans: { Status: { Health: null, State: 'Enabled' } } });
    assert.equal((await e.call('server_health', { target: 'ilo-web-01' })).coverage.source, 'partial');
  } finally { await e.close(); }
});

test('power_state and hardware_inventory', async () => {
  const e = await setup();
  try {
    e.fakes['ilo-db-01']!.system = { ...e.fakes['ilo-db-01']!.system, PowerState: 'Off' };
    e.fakes['ilo-web-02']!.fail = () => 401;
    const p = await e.call('power_state', { group: 'all' });
    assert.equal(p.status, 'partial');
    assert.deepEqual(p.facts.map((x) => [(x as Row).target, (x as Row).status, (x as Row).powerState ?? null]),
      [['ilo-web-01', 'ok', 'On'], ['ilo-web-02', 'failed', null], ['ilo-db-01', 'ok', 'Off']]);
    const h = await e.call('hardware_inventory', { target: 'ilo-web-01' });
    assert.equal(h.status, 'ok');
    assert.deepEqual([f(h).model, f(h).serialNumber, (f(h).processors as Row).count, f(h).memoryGiB, (f(h).chassis as Row).chassisType],
      ['ProLiant DL380 Gen10', 'SN-TEST-0001', 2, 256, 'RackMount']);
    e.fakes['ilo-web-01']!.chassis = null;
    const noChassis = await e.call('hardware_inventory', { target: 'ilo-web-01' });
    assert.equal(noChassis.status, 'partial');
    assert.equal(f(noChassis).chassis, null);
  } finally { await e.close(); }
});

test('failures: redirect and timeout', async () => {
  const e = await setup({ ilo: { requestTimeoutMs: 500 } });
  try {
    const fk = e.fakes['ilo-web-01']!;
    fk.fail = () => 'redirect';
    assert.equal((await e.call('server_health', { target: 'ilo-web-01' })).reason?.code, 'source_redirect');
    fk.fail = () => 'hang';
    assert.equal((await e.call('server_health', { target: 'ilo-web-01' })).reason?.code, 'timeout');
  } finally { await e.close(); }
});

test('only GET requests on the three allowed Redfish paths reach an iLO, whatever the tool', async () => {
  const e = await setup({}, 'refs');
  try {
    await e.call('iml_events', { target: 'ilo-web-01', window: JAN });
    await e.call('roster_events', { group: 'all', window: JAN });
    await e.call('server_health', { target: 'ilo-web-01' });
    await e.call('power_state', { group: 'all' });
    await e.call('hardware_inventory', { target: 'ilo-web-01' });
    const all = Object.values(e.fakes).flatMap((x) => x.requests);
    assert.ok(all.every((q) => q.method === 'GET'));
    assert.ok(all.every((q) => q.path === '/redfish/v1/Systems/1' || q.path === '/redfish/v1/Chassis/1' || q.path === IML || q.path.startsWith(IML + '/')),
      [...new Set(all.map((q) => q.path))].join(' '));
  } finally { await e.close(); }
});

test('HTTP: a caller lists only its tools', async () => {
  const e = await setup();
  const http = startServer({ name: 'ops-mcp-hpe-ilo', version: '0.0.0', common: e.common, tools: iloTools(e.cfg, iloClient(e.cfg)) });
  await once(http, 'listening');
  const base = `http://127.0.0.1:${(http.address() as AddressInfo).port}`;
  try {
    const c = new Client({ name: 'test', version: '0' });
    await c.connect(new StreamableHTTPClientTransport(new URL(base + '/mcp'), { requestInit: { headers: { authorization: 'Bearer ' + TOKEN_WEB } } }));
    assert.deepEqual((await c.listTools()).tools.map((x) => x.name).sort(), ['iml_events', 'roster_events', 'server_health']);
    const out = await c.callTool({ name: 'iml_events', arguments: { target: 'ilo-web-02', window: JAN } });
    assertSchema(out.structuredContent);
    assert.equal((out.structuredContent as ToolResult).count.value, 3);
    assert.equal((await c.callTool({ name: 'power_state', arguments: { group: 'all' } })).isError, true);
    await c.close();
  } finally {
    http.closeAllConnections();
    http.close();
    await e.close();
  }
});

test('config.example.json is a valid configuration', () => {
  const r = iloConfigSchema.safeParse(JSON.parse(readFileSync(new URL('../config.example.json', import.meta.url), 'utf8')));
  assert.ok(r.success, JSON.stringify(r.error?.issues));
});

test('the example questions fit the tool schemas and cover every tool', () => {
  const cfg = iloConfigSchema.parse(JSON.parse(readFileSync(new URL('../config.example.json', import.meta.url), 'utf8')));
  const defs = Object.fromEntries(iloTools(cfg, { get: async () => { throw new Error('offline'); }, lastSuccessAt: () => null }).map((t) => [t.name, t]));
  const qs = (JSON.parse(readFileSync(new URL('../../../examples/prompts/stage2.json', import.meta.url), 'utf8')).questions as Row[]).filter((q) => q.server === 'hpe-ilo');
  assert.deepEqual([...new Set(qs.map((q) => q.tool as string))].sort(), Object.keys(defs).sort());
  for (const q of qs) {
    const r = z.object(defs[q.tool as string]!.inputSchema).strict().safeParse(q.args);
    assert.ok(r.success, `${q.tool}: ${JSON.stringify(r.error?.issues)}`);
  }
});

/** Call a tool again and again with its nextCursor until the read ends; returns every part. */
async function allParts(e: Env, tool: string, args: Record<string, unknown>, who = 0, max = 40): Promise<ToolResult[]> {
  const parts: ToolResult[] = [];
  let cursor: string | null = null;
  do {
    const r = await e.call(tool, cursor ? { ...args, cursor } : args, who);
    parts.push(r);
    cursor = r.nextCursor;
  } while (cursor && parts.length < max);
  assert.equal(cursor, null, 'the read ends');
  return parts;
}

test('iml_events: the iLO next-page link is followed; a short page with more to come keeps reading; no size is never complete', async () => {
  const e = await setup({ ilo: { pageSize: 4 } });
  try {
    const fk = e.fakes['ilo-web-01']!;
    fk.pageCap = 2;
    fk.nextLinks = true;
    const linked = await e.call('iml_events', { target: 'ilo-web-01', window: JAN });
    assert.deepEqual([linked.count.value, linked.count.precision, linked.coverage.source], [3, 'exact', 'full']);
    assert.deepEqual(fk.requests.filter((q) => q.path === IML).map((q) => q.query.page ?? 'first'), ['first', '2', '3']);
    // the same log without the count: the links still lead to the end, but its end cannot be confirmed
    fk.omitCount = true;
    const noCount = await e.call('iml_events', { target: 'ilo-web-01', window: JAN });
    assert.equal(noCount.count.value, 3);
    assert.equal(noCount.count.precision, 'lower_bound');
    assert.ok(noCount.limitations.some((l) => /Members@odata.count/.test(l)));
    // no link: a short page while the count says more is followed by $skip of the entries received
    fk.omitCount = false;
    fk.nextLinks = false;
    fk.requests.length = 0;
    const skipped = await e.call('iml_events', { target: 'ilo-web-01', window: JAN });
    assert.deepEqual([skipped.count.value, skipped.count.precision], [3, 'exact']);
    assert.deepEqual(fk.requests.filter((q) => q.path === IML).map((q) => q.query['$skip']), ['0', '2', '4']);
    // no link and no count: a short page is not taken as the end of the log
    fk.omitCount = true;
    const blind = await e.call('iml_events', { target: 'ilo-web-01', window: JAN });
    assert.equal(blind.count.precision, 'lower_bound');
    assert.notEqual(blind.coverage.source, 'full');
    // a next link that leaves the IML (or the iLO) is not followed
    fk.omitCount = false;
    fk.nextLinks = true;
    for (const bad of ['https://203.0.113.9' + IML + '/?page=2', '/redfish/v1/Systems/1/?page=2', IML + '/?page=2&$filter=x']) {
      fk.linkOf = () => bad;
      fk.requests.length = 0;
      const r = await e.call('iml_events', { target: 'ilo-web-01', window: JAN });
      assert.equal(r.count.precision, 'lower_bound', bad);
      assert.ok(r.limitations.some((l) => /next-page link outside its IML/.test(l)), bad);
      assert.equal(fk.requests.length, 1, bad);
    }
    // an empty log is not "no events"
    fk.linkOf = (n) => n;
    fk.entries = [];
    const empty = await e.call('iml_events', { target: 'ilo-web-01', window: JAN });
    assert.deepEqual([empty.status, empty.count.value, empty.count.precision, empty.coverage.source], ['partial', 0, 'lower_bound', 'unknown']);
    assert.match(String(empty.coverage.reason), /log is empty/);
  } finally { await e.close(); }
});

test('iml_events: a $skiptoken next link is followed with its token exactly as the iLO wrote it', async () => {
  const origin = 'https://ilo.example.test';
  // the token is passed back as written (a form encoder would turn %2B into + or ~ into %7E); only what URL parsing itself
  // normalizes (such as a quote) can differ
  assert.equal(nextPath(`${origin}${IML}/?$skiptoken=t~2%2B%2F%3D`, origin), `${IML}/?$skiptoken=t~2%2B%2F%3D`);
  assert.equal(nextPath(`${IML}?$skiptoken=AbC.-_~!$()*+,;:@/?x=1&$top=5`, origin), `${IML}?$skiptoken=AbC.-_~!$()*+,;:@/?x=1&$top=5`);
  for (const bad of [`${IML}/?$skiptoken=a b`, `${IML}/?$skiptoken=${'x'.repeat(401)}`, `${IML}/?$skiptoken=ok#frag`, `${IML}/?$filter=x&$skiptoken=ok`,
    Object.assign(new URL(`${origin}${IML}/?$skiptoken=ok`), { username: 'u', password: 'p' }).href, `https://other.example.test${IML}/?$skiptoken=ok`, `/redfish/v1/Systems/1/?$skiptoken=ok`, `${IML}/?$skiptoken`]) {
    assert.equal(nextPath(bad, origin), null, bad);
  }
  const e = await setup({ ilo: { pageSize: 4 } });
  try {
    const fk = e.fakes['ilo-web-01']!;
    fk.pageCap = 2;
    fk.nextLinks = true;
    fk.skipTokens = true;
    const r = await e.call('iml_events', { target: 'ilo-web-01', window: JAN });
    assert.deepEqual([r.count.value, r.count.precision, r.coverage.source], [3, 'exact', 'full']);
    assert.deepEqual(fk.requests.filter((q) => q.path === IML).map((q) => q.query['$skiptoken'] ?? 'first'), ['first', 't~2+/=', 't~4+/=']);
  } finally { await e.close(); }
});

test('iml_events: pages without entries are followed only while the read moves on; a link back to itself stops with a reason', async () => {
  const whole = await setup();
  const want = await whole.call('iml_events', { target: 'ilo-web-01', window: JAN });
  await whole.close();
  const e = await setup({ ilo: { pageSize: 4, maxPages: 1 } });
  try {
    const fk = e.fakes['ilo-web-01']!;
    // the first page is empty but links to a later page that holds the log
    fk.imlEdit = (q, b) => (q.page === undefined ? { ...b, Members: [], 'Members@odata.nextLink': `${IML}/?page=2` } : q.page === '2' ? { ...b, Members: fk.entries } : b);
    const jump = await allParts(e, 'iml_events', { target: 'ilo-web-01', window: JAN });
    assert.equal(jump.length, 2);
    assert.deepEqual([jump.at(-1)!.count.value, jump.at(-1)!.count.precision], [want.count.value, 'lower_bound']);
    assert.deepEqual(jump.flatMap((p) => ids(p)).sort(), ids(want).sort());
    // every page is empty, says the log holds 3 entries, and links to the same page=2
    fk.imlEdit = (_q, b) => ({ ...b, Members: [], 'Members@odata.count': 3, 'Members@odata.nextLink': `${IML}/?page=2` });
    fk.requests.length = 0;
    const loop = await allParts(e, 'iml_events', { target: 'ilo-web-01', window: JAN });
    assert.ok(loop.length <= 2);
    assert.equal(loop.at(-1)!.status, 'partial');
    assert.ok(loop.at(-1)!.limitations.some((l) => /leads back to a page already read/.test(l)));
    assert.ok(fk.requests.filter((q) => q.path === IML).length <= 2);
    // empty pages whose links go on to new pages for ever: stopped after EMPTY_RUN of them
    let n = 2;
    fk.imlEdit = (_q, b) => ({ ...b, Members: [], 'Members@odata.count': 3, 'Members@odata.nextLink': `${IML}/?page=${n++}` });
    const run = await allParts(e, 'iml_events', { target: 'ilo-web-01', window: JAN });
    assert.ok(run.length <= EMPTY_RUN);
    assert.ok(run.at(-1)!.limitations.some((l) => /pages in a row without entries/.test(l)));
    // an empty log answers partly: 0 is not shown as "no events"
    fk.imlEdit = (_q, b) => b;
    fk.entries = [];
    const empty = await e.call('iml_events', { target: 'ilo-web-01', window: JAN });
    assert.deepEqual([empty.status, empty.count.precision, empty.coverage.source], ['partial', 'lower_bound', 'unknown']);
  } finally { await e.close(); }
});

test('reading in parts: roster_events reads on each iLO log that needs more than one call, to the same per-iLO counts', async () => {
  const whole = await setup();
  const e = await setup({ ilo: { pageSize: 1, maxPages: 2 }, cfg: { maxBatchTargets: 3 } });
  try {
    const want = await whole.call('roster_events', { group: 'all', window: JAN });
    const perIlo = (rs: ToolResult[]) => {
      const m = new Map<string, Row>();
      for (const r of rs) for (const x of r.facts as Row[]) if (x.events !== undefined && !x.continues) m.set(String(x.target), x);
      return [...m.entries()].sort().map(([t, x]) => [t, x.events, x.critical, x.warning]);
    };
    const parts = await allParts(e, 'roster_events', { group: 'all', window: JAN });
    assert.ok(parts.length > 2);
    // every iLO gets its final line; a log read in parts proves the most events found in one part (each severity is its own observed minimum)
    const got = perIlo(parts), ref = perIlo([want]);
    assert.deepEqual(got.map((x) => x[0]), ref.map((x) => x[0]));
    got.forEach(([t, ev, cr, wa], i) => {
      assert.ok(Number(ev) >= Math.max(Number(cr), Number(wa)) && Number(ev) <= Number(cr) + Number(wa), String(t));
      assert.ok(Number(cr) <= Number(ref[i]![2]) && Number(wa) <= Number(ref[i]![3]) && Number(ev) > 0, String(t));
    });
    assert.ok(got.some(([, ev], i) => Number(ev) < Number(ref[i]![1])));
    assert.deepEqual([parts.at(-1)!.count.value, parts.at(-1)!.count.precision], [got.reduce((x, r) => x + Number(r[1]), 0), 'lower_bound']);
    assert.ok(parts.some((p) => (p.facts as Row[]).some((x) => x.continues === true)));
    // every entry of every log was asked for once
    // (the first two logs are read on across parts; the third waits for a free place and may be read again from the start)
    for (const t of ['ilo-web-01', 'ilo-web-02']) {
      const skips = e.fakes[t]!.requests.filter((q) => q.path === IML).map((q) => Number(q.query['$skip']));
      assert.deepEqual(skips, [...new Set(skips)].sort((a, b) => a - b), t);
    }
    for (const p of parts) if (p.nextCursor) assert.ok(p.nextCursor.length <= MAX_CURSOR);
  } finally { await whole.close(); await e.close(); }
});

test('reading in parts: an IML read stopped by the page or reference limit continues with nextCursor to the same answer', async () => {
  const whole = await setup();
  const want = await whole.call('iml_events', { target: 'ilo-web-01', window: JAN });
  await whole.close();
  for (const [shape, ilo] of [['members', { pageSize: 1, maxPages: 2 }], ['refs', { pageSize: 4, maxRefs: 2 }]] as const) {
    const e = await setup({ ilo }, shape);
    try {
      const parts = await allParts(e, 'iml_events', { target: 'ilo-web-01', window: JAN });
      assert.ok(parts.length > 1, shape);
      for (const p of parts.slice(0, -1)) assert.equal(p.count.precision, 'lower_bound', shape);
      const last = parts.at(-1)!;
      // read in more than one part: never "exact" (the iLO gives no snapshot of its log), and per severity only the most
      // events found in one part are proven distinct; the count adds these up
      const most: Record<string, number> = {};
      for (const p of parts) {
        const per: Record<string, number> = {};
        for (const x of p.facts as Row[]) if (x.kind === 'event') per[String(x.severity)] = (per[String(x.severity)] ?? 0) + 1;
        for (const [k, n] of Object.entries(per)) most[k] = Math.max(most[k] ?? 0, n);
      }
      // an entry can change severity between parts, so the total is the most distinct events one part gave
      const proven = Math.max(...parts.map((p) => ids(p).length));
      assert.ok(proven < Number(want.count.value), shape);
      assert.deepEqual([last.count.value, last.count.precision, last.coverage.source], [proven, 'lower_bound', 'partial'], shape);
      assert.match(String(last.coverage.reason), /read in \d+ parts/, shape);
      for (const [k, n] of Object.entries(f(last).bySeverity as Row)) assert.equal(n, most[k] ?? 0, `${shape} ${k}`);
      assert.ok(last.limitations.some((l) => /most events found in one part/.test(l)), shape);
      assert.deepEqual(parts.flatMap((p) => ids(p)).sort(), ids(want).sort(), shape);
      // every entry was asked for once
      const fk = e.fakes['ilo-web-01']!;
      if (shape === 'refs') assert.equal(fk.requests.filter((q) => /\/Entries\/\d+$/.test(q.path)).length, 6);
      else assert.deepEqual(fk.requests.filter((q) => q.path === IML).map((q) => q.query['$skip']), ['0', '1', '2', '3', '4', '5']);
      // a cursor belongs to its question and caller
      const first = await e.call('iml_events', { target: 'ilo-web-01', window: JAN });
      assert.equal((await e.call('iml_events', { target: 'ilo-web-02', window: JAN, cursor: first.nextCursor })).reason?.code, 'cursor_mismatch');
      assert.equal((await e.call('iml_events', { target: 'ilo-web-01', window: JAN, cursor: first.nextCursor }, 1)).reason?.code, 'cursor_mismatch');
      // the log growing between parts is caught by its size
      fk.entries = [...fk.entries, entry(20, '2026-01-02T12:00:00Z', 'Critical')];
      const rest = await allParts(e, 'iml_events', { target: 'ilo-web-01', window: JAN, cursor: first.nextCursor });
      assert.equal(rest.at(-1)!.count.precision, 'lower_bound', shape);
    } finally { await e.close(); }
  }
});

test('reading in parts: rosters longer than one call continue with nextCursor; every iLO is read once', async () => {
  const e = await setup({ cfg: { maxBatchTargets: 2 } });
  try {
    const parts = await allParts(e, 'roster_events', { group: 'all', window: JAN });
    assert.equal(parts.length, 2);
    assert.equal(parts[0]!.count.precision, 'lower_bound');
    const last = parts[1]!;
    assert.deepEqual([last.count.value, last.count.precision, last.coverage.source], [9, 'exact', 'full']);
    const read = parts.flatMap((p) => p.facts.filter((x) => (x as Row).events !== undefined).map((x) => (x as Row).target));
    assert.deepEqual(read, ['ilo-web-01', 'ilo-web-02', 'ilo-db-01']);
    assert.equal(e.fakes['ilo-db-01']!.requests.filter((q) => q.path === IML).length, 1);
    const power = await allParts(e, 'power_state', { group: 'all' });
    assert.deepEqual(power.flatMap((p) => p.facts.filter((x) => (x as Row).powerState !== undefined).map((x) => (x as Row).target)), ['ilo-web-01', 'ilo-web-02', 'ilo-db-01']);
    assert.equal(power.at(-1)!.coverage.source, 'full');
    // a failed iLO in a later part makes the whole count a lower bound
    e.fakes['ilo-db-01']!.fail = () => 500;
    const failed = await allParts(e, 'roster_events', { group: 'all', window: JAN });
    assert.deepEqual([failed.at(-1)!.count.value, failed.at(-1)!.count.precision], [6, 'lower_bound']);
    // the cursor is tied to the resolved list: another caller (another scope) cannot use it
    const p1 = await e.call('roster_events', { group: 'all', window: JAN });
    assert.equal((await e.call('roster_events', { group: 'all', window: JAN, cursor: p1.nextCursor }, 1)).reason?.code, 'cursor_mismatch');
  } finally { await e.close(); }
});

test('tool schemas are the same for every caller and name no group or iLO', async () => {
  const e = await setup({ cfg: { groups: { all: [...NAMES], web: ['ilo-web-01', 'ilo-web-02'], 'db-only-group': ['ilo-db-01'] } } });
  const http = startServer({ name: 'ops-mcp-hpe-ilo', version: '0.0.0', common: e.common, tools: iloTools(e.cfg, iloClient(e.cfg)) });
  await once(http, 'listening');
  const base = `http://127.0.0.1:${(http.address() as AddressInfo).port}`;
  try {
    const list = async (token: string) => {
      const c = new Client({ name: 'test', version: '0' });
      await c.connect(new StreamableHTTPClientTransport(new URL(base + '/mcp'), { requestInit: { headers: { authorization: 'Bearer ' + token } } }));
      const tools = (await c.listTools()).tools;
      await c.close();
      return Object.fromEntries(tools.map((t) => [t.name, t]));
    };
    const ops = await list(TOKEN_OPS), web = await list(TOKEN_WEB);
    for (const name of Object.keys(web)) assert.deepEqual(web[name], ops[name], name);
    const text = JSON.stringify(ops);
    for (const word of ['db-only-group', 'ilo-db-01', 'ilo-web-01']) assert.ok(!text.includes(word), word);
  } finally {
    http.closeAllConnections();
    http.close();
    await e.close();
  }
});

test('sourceText: IML messages are set apart, and can be turned off', async () => {
  const e = await setup({ cfg: { sourceText: false } });
  try {
    const r = await e.call('iml_events', { target: 'ilo-web-01', window: JAN });
    assert.ok(r.facts.every((x) => !('sourceText' in (x as Row))));
    assert.ok(!JSON.stringify(r).includes('Synthetic event'));
  } finally { await e.close(); }
});

test('iml_events: next links that go round across parts end the read as partial; no entry is counted twice', async () => {
  const e = await setup({ ilo: { pageSize: 4, maxPages: 1 } });
  try {
    const fk = e.fakes['ilo-web-01']!;
    const ev = [1, 2, 3, 4].map((i) => entry(900 + i, `2026-01-02T0${i}:00:00Z`, 'Critical'));
    // one event a page; the first page links to 2, 2 to 3, 3 back to 2; the log says it holds 4
    fk.imlEdit = (q, b) => {
      const pg = Number(q.page ?? 1);
      return { ...b, Members: [ev[pg - 1]!], 'Members@odata.count': 4, 'Members@odata.nextLink': `${IML}/?page=${pg === 3 ? 2 : pg + 1}` };
    };
    const loop = await allParts(e, 'iml_events', { target: 'ilo-web-01', window: JAN });
    assert.deepEqual(fk.requests.filter((q) => q.path === IML).map((q) => q.query.page ?? 'first'), ['first', '2', '3']);
    const last = loop.at(-1)!;
    assert.deepEqual([last.status, last.count.precision], ['partial', 'lower_bound']);
    assert.ok(last.limitations.some((l) => /leads back to a page already read/.test(l)));
    assert.ok(Number(last.count.value) <= new Set(loop.flatMap((p) => ids(p))).size);
    // a round of three pages across three parts (the log says it holds 10): caught by the pages the position remembers
    fk.requests.length = 0;
    fk.imlEdit = (q, b) => {
      const pg = Number(q.page ?? 1);
      return { ...b, Members: [ev[(pg - 1) % 4]!], 'Members@odata.count': 10, 'Members@odata.nextLink': `${IML}/?page=${pg === 4 ? 2 : pg + 1}` };
    };
    const three = await allParts(e, 'iml_events', { target: 'ilo-web-01', window: JAN });
    assert.deepEqual(fk.requests.filter((q) => q.path === IML).map((q) => q.query.page ?? 'first'), ['first', '2', '3', '4']);
    assert.ok(three.at(-1)!.limitations.some((l) => /leads back to a page already read/.test(l)));
    // a round longer than the pages a position remembers: the links give more entries than the log holds
    fk.requests.length = 0;
    fk.imlEdit = (q, b) => {
      const pg = Number(q.page ?? 1);
      return { ...b, Members: [ev[(pg - 1) % 4]!], 'Members@odata.count': 4, 'Members@odata.nextLink': `${IML}/?page=${pg + 1}` };
    };
    const long = await allParts(e, 'iml_events', { target: 'ilo-web-01', window: JAN });
    assert.ok(fk.requests.filter((q) => q.path === IML).length <= 5);
    assert.ok(long.at(-1)!.limitations.some((l) => /more than the 4 the log holds/.test(l)));
    assert.equal(long.at(-1)!.count.precision, 'lower_bound');
    assert.ok(Number(long.at(-1)!.count.value) <= 4);
  } finally { await e.close(); }
});

test('iml_events: an entry that moves between parts and is read again is not counted twice', async () => {
  const e = await setup({ ilo: { pageSize: 1, maxPages: 1 } });
  try {
    const fk = e.fakes['ilo-web-01']!;
    const [a, b, c] = [1, 2, 3].map((i) => entry(910 + i, `2026-01-02T0${i}:00:00Z`, 'Critical'));
    fk.entries = [a!, b!, c!];
    const p1 = await e.call('iml_events', { target: 'ilo-web-01', window: JAN });
    assert.deepEqual(ids(p1), ['911']);
    // the first entry moves back one place: the next $skip reads it again
    fk.entries = [b!, a!, c!];
    const rest = await allParts(e, 'iml_events', { target: 'ilo-web-01', window: JAN, cursor: p1.nextCursor });
    const all = [p1, ...rest].flatMap((p) => ids(p));
    assert.deepEqual(all, ['911', '911', '913']);
    const last = rest.at(-1)!;
    assert.equal(last.count.precision, 'lower_bound');
    assert.ok(Number(last.count.value) <= new Set(all).size, `count ${last.count.value}`);
  } finally { await e.close(); }
});

test('reading in parts: roster_events and power_state cut by the response limit read the iLOs not delivered again', async () => {
  const whole = await setup({ many: 23, cfg: { maxBatchTargets: 24 } });
  const e = await setup({ many: 23, cfg: { maxBatchTargets: 24 }, common: { maxResponseBytes: 4096 } });
  try {
    const names = Object.keys(e.cfg.targets).sort();
    assert.equal(names.length, 26);
    // the reference: the same roster with no response limit (also in two parts: 24 iLOs per call)
    const wantParts = await allParts(whole, 'roster_events', { group: 'all', window: JAN });
    const line = (rs: ToolResult[]) => rs.flatMap((r) => (r.facts as Row[]).filter((x) => x.events !== undefined && !x.continues));
    const parts = await allParts(e, 'roster_events', { group: 'all', window: JAN });
    // each iLO is delivered once, with the same count as one whole read
    const got = line(parts);
    assert.deepEqual(got.map((x) => String(x.target)).sort(), names);
    assert.deepEqual(got.map((x) => [x.target, x.events]).sort(), line(wantParts).map((x) => [x.target, x.events]).sort());
    assert.equal(parts.at(-1)!.count.value, wantParts.at(-1)!.count.value);
    assert.ok(parts.length > wantParts.length);
    const cut = parts.filter((p) => p.coverage.truncated.byBytes);
    assert.ok(cut.length > 0);
    for (const p of cut) {
      assert.ok(p.nextCursor);
      assert.ok(p.limitations.some((l) => /did not fit the 4096-byte response limit: ilo-/.test(l)));
      assert.ok(p.coverage.targets!.items!.some((i) => i.status === 'not_attempted' && /response limit/.test(String(i.message)) && Array.isArray(i.targets) && Number(i.count) > 0));
    }
    // power state: every iLO once (a long state text makes 24 lines overflow the limit)
    for (const fk of Object.values(e.fakes)) fk.system = { ...fk.system, PowerState: `On-${'x'.repeat(150)}` };
    const ps = await allParts(e, 'power_state', { group: 'all' });
    const seen = ps.flatMap((p) => (p.facts as Row[]).filter((x) => x.status === 'ok').map((x) => String(x.target)));
    assert.deepEqual(seen.sort(), names);
    assert.ok(ps.some((p) => p.coverage.truncated.byBytes));
  } finally { await whole.close(); await e.close(); }
});

test('iml_events: links that never end and give no log size stop at the limit of the whole question; a long legitimate log is read to its end', async () => {
  const e = await setup({ ilo: { pageSize: 4, maxPages: 1, maxQueryPages: 30 } });
  try {
    const fk = e.fakes['ilo-web-01']!;
    const ev = (i: number) => entry(1000 + i, '2026-01-02T01:00:00Z', 'Critical');
    // one event a page, no size given, 20 pages that link round for ever (more than the 16 pages a position remembers)
    fk.imlEdit = (q, b) => {
      const pg = Number(q.page ?? 1);
      const out: Record<string, unknown> = { ...b, Members: [ev(pg % 20)], 'Members@odata.nextLink': `${IML}/?page=${(pg % 20) + 1}` };
      delete out['Members@odata.count'];
      return out;
    };
    const loop = await allParts(e, 'iml_events', { target: 'ilo-web-01', window: JAN }, 0, 60);
    assert.ok(fk.requests.filter((q) => q.path === IML).length <= 30);
    const last = loop.at(-1)!;
    assert.deepEqual([last.status, last.count.precision, last.nextCursor], ['partial', 'lower_bound', null]);
    assert.ok(last.limitations.some((l) => /maxQueryPages/.test(l)));
    // what was read is kept: the count is what one part proved, never more than the distinct events seen
    assert.ok(Number(last.count.value) >= 1 && Number(last.count.value) <= new Set(loop.flatMap((p) => ids(p))).size);
    // a legitimate long log (25 entries, a page each, the size given) is read to its end within the same limit
    fk.requests.length = 0;
    fk.imlEdit = (q, b) => {
      const pg = Number(q.page ?? 1);
      const out: Record<string, unknown> = { ...b, Members: [ev(pg)], 'Members@odata.count': 25 };
      if (pg < 25) out['Members@odata.nextLink'] = `${IML}/?page=${pg + 1}`; else delete out['Members@odata.nextLink'];
      return out;
    };
    const long = await allParts(e, 'iml_events', { target: 'ilo-web-01', window: JAN }, 0, 60);
    assert.equal(long.length, 25);
    assert.equal(new Set(long.flatMap((p) => ids(p))).size, 25);
    assert.ok(!long.at(-1)!.limitations.some((l) => /maxQueryPages/.test(l)));
    assert.equal(f(long.at(-1)!).entriesConsumed, 25);
  } finally { await e.close(); }
});

test('iml_events: an event that changes severity between parts is not counted in two severities', async () => {
  const e = await setup({ ilo: { pageSize: 1, maxPages: 1 } });
  try {
    const fk = e.fakes['ilo-web-01']!;
    const a = entry(931, '2026-01-02T01:00:00Z', 'Warning');
    const b = entry(932, '2026-01-02T02:00:00Z', 'OK');
    fk.entries = [a, b];
    const p1 = await e.call('iml_events', { target: 'ilo-web-01', window: JAN });
    assert.deepEqual(ids(p1), ['931']);
    // the event moves back one place and is Critical now: the next $skip reads it again
    fk.entries = [b, entry(931, '2026-01-02T01:00:00Z', 'Critical')];
    const rest = await allParts(e, 'iml_events', { target: 'ilo-web-01', window: JAN, cursor: p1.nextCursor });
    const all = [p1, ...rest].flatMap((p) => ids(p));
    assert.deepEqual(all, ['931', '931']);
    const last = rest.at(-1)!;
    assert.equal(last.count.precision, 'lower_bound');
    assert.equal(last.count.value, 1);
    assert.deepEqual(f(last).bySeverity, { critical: 1, warning: 1 });
    assert.ok(last.limitations.some((l) => /can add up to more than the count/.test(l)));
    // the same through a roster: that iLO's line and the total count one event
    fk.entries = [a, b];
    const r1 = await e.call('roster_events', { targets: ['ilo-web-01'], window: JAN });
    assert.ok(r1.nextCursor);
    fk.entries = [b, entry(931, '2026-01-02T01:00:00Z', 'Critical')];
    const rr = await allParts(e, 'roster_events', { targets: ['ilo-web-01'], window: JAN, cursor: r1.nextCursor });
    const line = (rr.at(-1)!.facts as Row[]).find((x) => x.target === 'ilo-web-01' && !x.continues)!;
    assert.deepEqual([line.events, line.warning, line.critical], [1, 1, 1]);
    assert.equal(rr.at(-1)!.count.value, 1);
  } finally { await e.close(); }
});

test('reading in parts: a roster of long names and long links is read to the last page of every log at the smallest response limits', async () => {
  const token = (n: number) => `p${String(n).padStart(2, '0')}` + 'Ab3-._~'.repeat(60).slice(0, 397);
  // the usual number of logs kept open follows the limit: one at the smallest limits, two from about 5300 bytes up
  assert.deepEqual([4096, 5200, 6700, 12_000, 200_000].map(openLogsFor), [1, 1, 2, 2, 2]);
  // [response limit, iLOs, pages of each log]: names of 63 characters, a 400-character $skiptoken in every next link
  for (const [budget, count, pages] of [[4096, 2, 18], [5200, 2, 18], [4096, 20, 3], [5200, 20, 3], [6700, 20, 3], [12_000, 2, 18]] as const) {
    const e = await setup({ longNames: count, ilo: { pageSize: 1, maxPages: 1 }, cfg: { maxBatchTargets: 20 }, common: { maxResponseBytes: budget } });
    const label = `${budget} bytes, ${count} iLOs`;
    try {
      const names = Object.keys(e.cfg.targets);
      for (const n of names) {
        const fk = e.fakes[n]!;
        fk.freeTokens = true;
        fk.imlEdit = (q, b) => {
          const pg = q['$skiptoken'] === undefined ? 1 : Number(/^p(\d+)/.exec(q['$skiptoken'])![1]);
          const out: Record<string, unknown> = { ...b, Members: [entry(100 + pg, `2026-01-02T0${pg % 10}:00:00Z`, 'Critical')], 'Members@odata.count': pages };
          if (pg < pages) out['Members@odata.nextLink'] = `${IML}/?$skiptoken=${token(pg + 1)}`; else delete out['Members@odata.nextLink'];
          return out;
        };
      }
      const parts: ToolResult[] = [];
      let cursor: string | null = null;
      do {
        const r: ToolResult = await e.call('roster_events', cursor ? { targets: names, window: JAN, cursor } : { targets: names, window: JAN });
        const where = `${label}, part ${parts.length + 1}`;
        assert.notEqual(r.status, 'failed', `${where}: ${r.reason?.message}`);
        assert.ok(Buffer.byteLength(JSON.stringify(r)) <= budget, `${where}: ${Buffer.byteLength(JSON.stringify(r))} bytes`);
        if (r.nextCursor) assert.ok(r.nextCursor.length <= MAX_CURSOR, where);
        parts.push(r);
        cursor = r.nextCursor;
      } while (cursor && parts.length < 400);
      assert.equal(cursor, null, label);
      // every iLO delivers its line for the last page, once, and nothing was left unread
      const finals = parts.flatMap((p) => (p.facts as Row[]).filter((x) => x.events !== undefined && !x.continues));
      assert.deepEqual(finals.map((x) => String(x.target)).sort(), [...names].sort(), label);
      assert.ok(finals.every((x) => (x.parts ?? 1) === pages && x.events === 1), label);
      for (const n of names) assert.ok(e.fakes[n]!.requests.some((q) => q.query['$skiptoken']?.startsWith(`p${String(pages).padStart(2, "0")}`)), `${label} ${n}`);
      assert.equal(parts.at(-1)!.coverage.targets?.notAttempted ?? 0, 0, label);
    } finally { await e.close(); }
  }
});

test('reading in parts: a big roster with a small batch is read to the end at the smallest response limits, with failing iLOs mixed in', async () => {
  // [response limit, iLOs, pages of each log, iLOs per call, iLOs that fail]: names of 63 characters, a $skiptoken of the longest
  // accepted length (400 characters) in every next link
  for (const [budget, count, pages, batch, failing] of [
    [4096, 25, 2, 1, 0], [5200, 25, 2, 1, 0], [4096, 25, 2, 2, 0], [6304, 25, 2, 1, 0], [4096, 25, 2, 25, 0], [5200, 25, 2, 25, 0],
    [4096, 25, 2, 1, 6], [4096, 25, 2, 25, 8], [5200, 25, 18, 2, 3], [4096, 40, 1, 1, 0], [4096, 25, 3, 3, 5], [6304, 25, 2, 2, 4], [9000, 25, 2, 2, 4],
  ] as const) {
    const token = (n: number) => `p${String(n).padStart(2, '0')}` + 'Ab3-._~'.repeat(60).slice(0, 397);
    const e = await setup({ longNames: count, ilo: { pageSize: 1, maxPages: 1 }, cfg: { maxBatchTargets: batch }, common: { maxResponseBytes: budget } });
    const label = `${budget} bytes, ${count} iLOs, ${pages} pages, ${batch} per call, ${failing} failing`;
    try {
      const names = Object.keys(e.cfg.targets);
      const bad = new Set(names.filter((_, i) => i % 3 === 1).slice(0, failing));
      for (const n of names) {
        const fk = e.fakes[n]!;
        fk.freeTokens = true;
        if (bad.has(n)) fk.fail = () => 500;
        fk.imlEdit = (q, b) => {
          const pg = q['$skiptoken'] === undefined ? 1 : Number(/^p(\d+)/.exec(q['$skiptoken'])![1]);
          const out: Record<string, unknown> = { ...b, Members: [entry(100 + pg, `2026-01-02T0${pg % 10}:00:00Z`, 'Critical')], 'Members@odata.count': pages };
          if (pg < pages) out['Members@odata.nextLink'] = `${IML}/?$skiptoken=${token(pg + 1)}`; else delete out['Members@odata.nextLink'];
          return out;
        };
      }
      const parts: ToolResult[] = [];
      let cursor: string | null = null;
      do {
        const r: ToolResult = await e.call('roster_events', cursor ? { targets: names, window: JAN, cursor } : { targets: names, window: JAN });
        const where = `${label}, part ${parts.length + 1}`;
        assert.notEqual(r.status, 'failed', `${where}: ${r.reason?.message}`);
        assert.ok(Buffer.byteLength(JSON.stringify(r)) <= budget, `${where}: ${Buffer.byteLength(JSON.stringify(r))} bytes`);
        // no log is cut short because the answer had no room for its place: that is the last resort, not a normal way to answer
        assert.ok(!JSON.stringify(r).includes('is too small to carry the place'), `${where}: a log was ended for lack of room`);
        parts.push(r);
        cursor = r.nextCursor;
      } while (cursor && parts.length < 600);
      assert.equal(cursor, null, label);
      const rows = parts.flatMap((p) => p.facts as Row[]);
      // every iLO that works delivers its line for the last page once; every failing one is reported failed once
      const finals = rows.filter((x) => x.events !== undefined && !x.continues);
      assert.deepEqual(finals.map((x) => String(x.target)).sort(), names.filter((n) => !bad.has(n)).sort(), label);
      assert.ok(finals.every((x) => (x.parts ?? 1) === pages && x.events === 1), label);
      assert.deepEqual(rows.filter((x) => x.status === 'failed').map((x) => String(x.target)).sort(), [...bad].sort(), label);
      assert.equal(parts.at(-1)!.coverage.targets?.notAttempted ?? 0, 0, label);
    } finally { await e.close(); }
  }
});

test('iml_events and roster_events: a page element that is not an entry is counted, and the read is not complete, even when the size matches the valid ones', async () => {
  const e = await setup();
  try {
    const fk = e.fakes['ilo-web-01']!;
    // an old entry (the log reaches back past the window) and one in the window; the log size says 2
    fk.entries = [entry(1, '2025-12-01T00:00:00Z', 'Warning'), entry(2, '2026-01-02T01:00:00Z', 'Warning')];
    const asked = { target: 'ilo-web-01', window: JAN, severity: ['warning'] };
    const ask = async () => {
      const r = await e.call('iml_events', asked);
      const ro = await e.call('roster_events', { targets: ['ilo-web-01'], window: JAN, severity: ['warning'] });
      return [r, ro] as const;
    };
    // control: the clean log is exact
    const [clean, cleanRo] = await ask();
    assert.deepEqual([clean.status, clean.count.precision, clean.count.value], ['ok', 'exact', 1]);
    assert.equal(cleanRo.count.precision, 'exact');
    // in one page, null after, before, and in the middle; a number and a list too
    for (const bad of [[null], [7, []], ['x']]) {
      for (const where of ['after', 'before'] as const) {
        fk.imlEdit = (_q, b) => ({ ...b, Members: where === 'after' ? [...(b.Members as unknown[]), ...bad] : [...bad, ...(b.Members as unknown[])], 'Members@odata.count': 2 });
        const [r, ro] = await ask();
        const label = `${JSON.stringify(bad)} ${where}`;
        assert.deepEqual([r.status, r.coverage.source, r.count.precision, r.count.value, r.nextCursor], ['partial', 'partial', 'lower_bound', 1, null], label);
        assert.ok(r.limitations.some((l) => new RegExp(`${bad.length} elements of the log pages are not entries`).test(l)), label);
        assert.deepEqual([ro.status, ro.count.precision, ro.count.value], ['partial', 'lower_bound', 1], label);
        assert.match(String((ro.facts as Row[]).find((x) => x.target === 'ilo-web-01')?.reason), /not entries/, label);
      }
    }
    // two pages: the second holds only an element that is not an entry; the size is still 2
    fk.freeTokens = true;
    fk.imlEdit = (q, b) => (q['$skiptoken'] === undefined
      ? { ...b, Members: b.Members, 'Members@odata.count': 2, 'Members@odata.nextLink': `${IML}/?$skiptoken=pg2` }
      : { ...b, Members: [null], 'Members@odata.count': 2, 'Members@odata.nextLink': undefined });
    const [r2, ro2] = await ask();
    assert.deepEqual([r2.status, r2.coverage.source, r2.count.precision, r2.count.value], ['partial', 'partial', 'lower_bound', 1]);
    assert.ok(r2.limitations.some((l) => /1 elements of the log pages are not entries/.test(l)));
    assert.deepEqual([ro2.status, ro2.count.precision], ['partial', 'lower_bound']);
  } finally { await e.close(); }
});

test('iml_events and roster_events: a page with no usable list is a gap; a size that contradicts the elements does not stop a legitimate next page', async () => {
  const e = await setup();
  try {
    const fk = e.fakes['ilo-web-01']!;
    fk.freeTokens = true;
    const ask = async () => [
      await e.call('iml_events', { target: 'ilo-web-01', window: JAN, severity: ['warning'] }),
      await e.call('roster_events', { targets: ['ilo-web-01'], window: JAN, severity: ['warning'] }),
    ] as const;
    const pre = entry(1, '2025-12-01T00:00:00Z', 'Warning'), inn = entry(2, '2026-01-02T01:00:00Z', 'Warning'), more = entry(3, '2026-01-02T02:00:00Z', 'Warning');
    // 1. page two has no list of entries (an object where the list should be); the size says 2 and page one gave 2
    for (const broken of [{ value: [more] }, 'oops', null] as const) {
      fk.entries = [pre, inn];
      fk.imlEdit = (q, b) => (q['$skiptoken'] === undefined
        ? { ...b, Members: [pre, inn], 'Members@odata.count': 2, 'Members@odata.nextLink': `${IML}/?$skiptoken=pg2` }
        : { ...b, Members: broken, 'Members@odata.count': 2, 'Members@odata.nextLink': undefined });
      const [r, ro] = await ask();
      const label = JSON.stringify(broken);
      assert.deepEqual([r.status, r.coverage.source, r.count.precision, r.count.value], ['partial', 'partial', 'lower_bound', 1], label);
      assert.ok(r.limitations.some((l) => /1 log pages had no list of entries/.test(l)), label);
      assert.deepEqual([ro.status, ro.count.precision], ['partial', 'lower_bound'], label);
    }
    // a valid empty list on page two is an answer (the log is as the size says), not a gap
    fk.imlEdit = (q, b) => (q['$skiptoken'] === undefined
      ? { ...b, Members: [pre, inn], 'Members@odata.count': 3, 'Members@odata.nextLink': `${IML}/?$skiptoken=pg2` }
      : { ...b, Members: [], 'Members@odata.count': 3, 'Members@odata.nextLink': undefined });
    const [empty] = await ask();
    assert.ok(!empty.limitations.some((l) => /no list of entries/.test(l)));
    // 2. the first page holds an element that is not an entry, so the elements outnumber the size, and gives a legitimate next link: it is followed
    fk.imlEdit = (q, b) => (q['$skiptoken'] === undefined
      ? { ...b, Members: [pre, inn, null], 'Members@odata.count': 2, 'Members@odata.nextLink': `${IML}/?$skiptoken=pg2` }
      : { ...b, Members: [more], 'Members@odata.count': 2, 'Members@odata.nextLink': undefined });
    fk.requests.length = 0;
    const [c, cro] = await ask();
    assert.ok(fk.requests.some((q) => q.query['$skiptoken'] === 'pg2'), 'the second page was asked');
    assert.deepEqual([c.status, c.count.precision, c.count.value], ['partial', 'lower_bound', 2]);
    assert.deepEqual(ids(c).sort(), [String(inn.Id), String(more.Id)].sort());
    assert.deepEqual([cro.status, cro.count.precision, cro.count.value], ['partial', 'lower_bound', 2]);
  } finally { await e.close(); }
});

test('iml_events: a matching row without an id is listed but not counted, and the count is partial', async () => {
  const e = await setup();
  try {
    const fk = e.fakes['ilo-web-01']!;
    const bare = (created: string): Row => { const x = entry(0, created, 'Critical'); delete x.Id; delete x['@odata.id']; return x; };
    // an old entry (the log reaches back past the window) and two identical rows in the window with no id at all
    fk.entries = [entry(1, '2025-12-01T00:00:00Z', 'Critical'), bare('2026-01-02T01:00:00Z'), bare('2026-01-02T01:00:00Z')];
    const r = await e.call('iml_events', { target: 'ilo-web-01', window: JAN });
    assert.deepEqual([r.status, r.count.precision, r.coverage.source, r.count.value], ['partial', 'lower_bound', 'partial', 0]);
    assert.ok(r.limitations.some((l) => /2 matching entries have no id/.test(l)));
    const rows = r.facts.filter((x) => (x as Row).kind === 'event') as Row[];
    assert.equal(rows.length, 2);
    assert.ok(rows.every((x) => x.id === null && x.idUnconfirmed === true));
    // the time range follows the counted entries only: the unconfirmed rows (listed above) do not make the range later
    assert.deepEqual((r.time as Row & { dataRange: Row }).dataRange, { first: null, last: null });
    // the same through a roster
    const ro = await e.call('roster_events', { targets: ['ilo-web-01'], window: JAN });
    const line = (ro.facts as Row[]).find((x) => x.target === 'ilo-web-01')!;
    assert.deepEqual([line.events, line.precision, ro.count.precision], [0, 'lower_bound', 'lower_bound']);
    assert.match(String(line.reason), /have no id/);
    assert.equal(line.latest, null);
    assert.deepEqual((ro.time as Row & { dataRange: Row }).dataRange, { first: null, last: null });
  } finally { await e.close(); }
});
