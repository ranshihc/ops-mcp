// Unit tests without a database: SQL text never contains caller values; validation and result mapping.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { join } from 'node:path';
import { writeFileSync } from 'node:fs';
import { listSql, countSql, resolveSql, historySql } from '../src/sql.ts';
import { inventoryConfigSchema } from '../src/config.ts';
import { inventoryTools, syncCompleteness } from '../src/tools.ts';
import type { Db, Row } from '../src/db.ts';
import { mapDbError } from '../src/db.ts';
import { ToolError } from '../../../shared/src/errors.ts';
import { toCaller } from '../../../shared/src/authz.ts';
import { makeRuntime, runTool } from '../../../shared/src/server.ts';
import { assertSchema, commonConfig, tempDir } from '../../../shared/tests/helpers.ts';
import { fixtureConfig } from './fixture-config.ts';

const dir = tempDir();
const pw = join(dir, 'pw'); writeFileSync(pw, 'x');
const cfg = fixtureConfig(commonConfig(dir), pw);
const vms = cfg.views.vms!;
const EVIL = "x'); DELETE FROM inv.vm; --";

test('caller values never appear in SQL text', () => {
  const st = listSql({ schema: 'inv', viewId: 'vms', view: vms, filters: [{ field: 'vm_name', op: 'contains', value: EVIL }, { field: 'cluster', op: 'in', value: [EVIL, 'b'] }], select: [], limit: 5, offset: 0, maxIn: 20 });
  assert.ok(!st.text.includes('DELETE'));
  assert.ok(st.values.some((v) => String(v).includes('DELETE')));
  const r = resolveSql({ schema: 'inv', views: [['vms', vms]], value: EVIL, kind: 'name', limit: 5 });
  assert.ok(r && !r.text.includes('DELETE'));
  const h = historySql({ schema: 'inv', h: cfg.history!, by: 'guest', value: EVIL, kind: 'name', key: EVIL, startIso: '2026-01-01T00:00:00Z', endIso: '2026-01-02T00:00:00Z', limit: 5 });
  assert.ok(h && !h.text.includes('DELETE'));
  assert.ok(!/\b(INSERT|UPDATE|DELETE|DROP|ALTER|CREATE|GRANT|TRUNCATE|COPY)\b/i.test(st.text + r!.text + h!.text));
});

test('filters: unknown field, wrong type, bad operator, too many values', () => {
  const run = (filters: unknown[]) => () => listSql({ schema: 'inv', viewId: 'vms', view: vms, filters: filters as never, select: [], limit: 5, offset: 0, maxIn: 3 });
  const code = (fn: () => unknown) => { try { fn(); return 'none'; } catch (e) { return (e as ToolError).code; } };
  assert.equal(code(run([{ field: 'nope', op: 'eq', value: 'x' }])), 'unknown_field');
  assert.equal(code(run([{ field: 'cpu', op: 'eq', value: 'four' }])), 'invalid_filter');
  assert.equal(code(run([{ field: 'vm_name', op: 'gt', value: 'a' }])), 'invalid_filter');
  assert.equal(code(run([{ field: 'ip', op: 'contains', value: '192.0.2.1' }])), 'invalid_filter');
  assert.equal(code(run([{ field: 'cluster', op: 'in', value: ['a', 'b', 'c', 'd'] }])), 'invalid_filter');
  assert.equal(code(run([{ field: 'last_seen', op: 'gt', value: '2026-01-01' }])), 'invalid_filter');
  // hidden fields may filter but never be returned
  assert.equal(code(() => listSql({ schema: 'inv', viewId: 'vms', view: vms, filters: [], select: ['secret_note'], limit: 5, offset: 0, maxIn: 3 })), 'unknown_field');
  assert.equal(code(() => countSql({ schema: 'inv', view: vms, filters: [], groupBy: ['secret_note'], maxGroups: 5, maxIn: 3 })), 'unknown_field');
  const def = listSql({ schema: 'inv', viewId: 'vms', view: vms, filters: [], select: [], limit: 5, offset: 0, maxIn: 3 });
  assert.ok(!def.text.includes("'secret_note'"));
});

test('config: identifiers must be plain SQL identifiers; view ids must be distinct from relations', () => {
  const base = { common: cfg.common, database: cfg.database, views: { v: { object: 'v', label: 'v', key: 'id', fields: { id: 'string' } } } };
  assert.equal(inventoryConfigSchema.safeParse(base).success, true);
  assert.equal(inventoryConfigSchema.safeParse({ ...base, schema: 'inv; drop' }).success, false);
  assert.equal(inventoryConfigSchema.safeParse({ ...base, views: { v: { object: 'v"x', label: 'v', key: 'id', fields: { id: 'string' } } } }).success, false);
  assert.equal(inventoryConfigSchema.safeParse({ ...base, views: { v: { object: 'v', label: 'v', key: 'missing', fields: { id: 'string' } } } }).success, false);
  // TLS: certificate checks cannot be switched off; no TLS only for a loopback host
  const db = (host: string, mode?: string) => ({ ...base, database: { ...cfg.database, host, ssl: mode ? { mode } : {} } });
  assert.equal(inventoryConfigSchema.safeParse(db('db.example.local', 'disable')).success, false);
  assert.equal(inventoryConfigSchema.safeParse(db('db.example.local', 'require')).success, false);
  assert.equal(inventoryConfigSchema.safeParse(db('db.example.local')).data?.database.ssl.mode, 'verify-full');
  assert.equal(inventoryConfigSchema.safeParse(db('127.0.0.1', 'disable')).success, true);
});

test('config: a view guide is checked and shown in the list and count descriptions only', () => {
  const base = { common: cfg.common, database: cfg.database };
  const view = (guide?: unknown) => ({ object: 'v', label: 'v', key: 'id', fields: { id: 'string' }, ...(guide === undefined ? {} : { guide }) });
  assert.equal(inventoryConfigSchema.safeParse({ ...base, views: { v: view('g'.repeat(600)) } }).success, true);
  assert.equal(inventoryConfigSchema.safeParse({ ...base, views: { v: view('g'.repeat(601)) } }).success, false);
  assert.equal(inventoryConfigSchema.safeParse({ ...base, views: { v: view('   ') } }).success, false);
  assert.equal(inventoryConfigSchema.safeParse({ ...base, views: { v: view(3) } }).success, false);
  const GUIDE = 'state is "up" or "down"; for current rows filter {"field":"kept","op":"eq","value":"yes"}.';
  const parsed = inventoryConfigSchema.parse({ ...base, views: { a: view(` ${GUIDE} `), b: view(), c: view('second guide.') } });
  const byName = Object.fromEntries(inventoryTools(parsed, fakeDb(() => [])).map((t) => [t.name, t.description]));
  for (const n of ['list_assets', 'count_assets']) {
    assert.ok(byName[n]!.includes(` About a: ${GUIDE}`), n);   // trimmed, prefixed with the view id
    assert.ok(byName[n]!.endsWith(' About c: second guide.'), n);
    assert.ok(!byName[n]!.includes('About b:'), n);
  }
  const others = Object.keys(byName).filter((n) => n !== 'list_assets' && n !== 'count_assets');
  assert.ok(others.includes('resolve_asset'));
  for (const n of others) assert.ok(!byName[n]!.includes('About a:'), n);
  // without any guide the descriptions are as before
  const plain = Object.fromEntries(inventoryTools(inventoryConfigSchema.parse({ ...base, views: { b: view() } }), fakeDb(() => [])).map((t) => [t.name, t.description]));
  assert.ok(plain.count_assets!.endsWith('Views: b (v: id).'));
  assert.ok(plain.list_assets!.endsWith('use next_cursor (nextCursor) to page.'));
});

test('sync completeness: full, partial, unknown', () => {
  const now = Date.parse('2026-01-10T00:00:00Z');
  const ok = { scope: 'a', state: 'success', completed_at: '2026-01-09T00:00:00Z', active: true };
  assert.equal(syncCompleteness(vms, [ok], now).source, 'full');
  assert.equal(syncCompleteness(vms, [ok, { ...ok, scope: 'b', state: 'failed' }], now).source, 'partial');
  assert.equal(syncCompleteness(vms, [{ ...ok, completed_at: '2026-01-01T00:00:00Z' }], now).source, 'partial');
  assert.equal(syncCompleteness(vms, [{ ...ok, active: false }], now).source, 'unknown');
  assert.equal(syncCompleteness(vms, [{ scope: 'c', state: null }], now).source, 'unknown');
  assert.equal(syncCompleteness(vms, [], now).source, 'unknown');
  assert.equal(syncCompleteness(cfg.views.hosts!, [], now).source, 'full');
});

test('database errors are mapped without source text', () => {
  assert.equal(mapDbError({ code: '57014', message: 'canceling statement due to statement timeout' }).code, 'timeout');
  assert.equal(mapDbError({ code: '42501', message: 'permission denied for view secret_x' }).code, 'source_permission_denied');
  assert.equal(mapDbError({ code: '25006', message: 'x' }).code, 'write_refused');
  assert.equal(mapDbError(new Error('connect ECONNREFUSED 192.0.2.10:5432')).code, 'source_unreachable');
  assert.equal(mapDbError(Object.assign(new Error('getaddrinfo EAI_AGAIN db.example.local'), { code: 'EAI_AGAIN' })).code, 'source_unreachable');
  assert.equal(mapDbError(new Error('Connection terminated due to connection timeout')).code, 'source_unreachable');
  assert.equal(mapDbError({ code: '28P01', message: 'password authentication failed' }).code, 'source_permission_denied');
  assert.ok(!mapDbError({ code: '42501', message: 'permission denied for view secret_x' }).message.includes('secret_x'));
});

// fake database answering with canned rows
function fakeDb(answer: (text: string, values: unknown[]) => Row[]): Db {
  return { lastSuccessAt: () => null, readOnly: async (_t, fn) => fn(async (s) => answer(s.text, s.values)) };
}

test('tools over a fake database: not_found, ambiguous, scope denial, cursor paging', async () => {
  const rt = makeRuntime(cfg.common);
  const all = toCaller(cfg.common.callers[0]!);
  const limited = toCaller({ ...cfg.common.callers[1]!, tools: ['*'] });
  const snapshot = '2026-01-10T00:00:00Z';
  const tools = (db: Db) => Object.fromEntries(inventoryTools(cfg, db).map((t) => [t.name, t]));

  const none = tools(fakeDb(() => [{ snapshot, total: 0, assets: 0, rows: [] }]));
  const nf = await runTool(none.resolve_asset!, { name_or_ip: 'ghost' }, all, cfg.common, rt);
  assert.equal(nf.status, 'not_found'); assertSchema(nf);

  const dup = tools(fakeDb(() => [{ snapshot, total: 2, assets: 2, rows: [{ view: 'vms', key: 'vm-004', asset: 'k:vms:vm-004', values: {}, stale: false }, { view: 'vms', key: 'vm-005', asset: 'k:vms:vm-005', values: {}, stale: false }] }]));
  const amb = await runTool(dup.resolve_asset!, { name_or_ip: 'dup' }, all, cfg.common, rt);
  assert.equal(amb.status, 'ambiguous'); assertSchema(amb);
  assert.deepEqual(amb.facts.map((x) => x.asset), [1, 2]);
  // the decision uses every matching record, not only the listed ones: one listed record, two assets behind the name
  const cut = tools(fakeDb(() => [{ snapshot, total: 2, assets: 2, rows: [{ view: 'vms', key: 'vm-004', asset: 'i:secret-identity', values: {}, stale: false }] }]));
  const ambCut = await runTool(cut.resolve_asset!, { name_or_ip: 'dup' }, all, cfg.common, rt);
  assert.equal(ambCut.status, 'ambiguous'); assert.equal(ambCut.facts.length, 1);
  assert.ok(!JSON.stringify(ambCut).includes('secret-identity'), 'the identity value is never returned');

  const den = await runTool(none.list_assets!, { view: 'hosts' }, limited, cfg.common, rt);
  assert.equal(den.status, 'denied'); assert.equal(den.reason?.code, 'scope_not_granted');
  const denHist = await runTool(none.location_history!, { vm: 'web-01', window: { last: '1d' } }, limited, cfg.common, rt);
  assert.equal(denHist.status, 'denied');

  const page = (offset: number) => Array.from({ length: 5 }, (_, i) => ({ vm_id: 'vm-' + (offset + i) }));
  const paged = tools(fakeDb((text, values) => text.includes('sync_status')
    ? [{ scope: 'site-a', state: 'success', completed_at: snapshot, active: true }]
    : [{ snapshot, total: 12, stale: 0, scopes: ['site-a'], rows: page(Number(values[values.length - 1])) }]));
  const p1 = await runTool(paged.list_assets!, { view: 'vms' }, all, cfg.common, rt);
  assert.equal(p1.status, 'ok'); assertSchema(p1);
  assert.equal(p1.count.value, 12);
  assert.equal(p1.coverage.source, 'full');
  assert.ok(p1.nextCursor);
  const p2 = await runTool(paged.list_assets!, { view: 'vms', cursor: p1.nextCursor }, all, cfg.common, rt);
  assert.deepEqual(p2.facts[0], { vm_id: 'vm-5' });
  const stolen = await runTool(paged.list_assets!, { view: 'vms', cursor: p1.nextCursor }, limited, cfg.common, rt);
  assert.equal(stolen.reason?.code, 'cursor_mismatch');
  const other = await runTool(paged.list_assets!, { view: 'vms', cursor: p1.nextCursor, filters: [{ field: 'cluster', op: 'eq', value: 'cl-a' }] }, all, cfg.common, rt);
  assert.equal(other.reason?.code, 'cursor_mismatch');

  const capped = await runTool(paged.list_assets!, { view: 'vms', limit: 500 }, all, cfg.common, rt);
  assert.equal(capped.status, 'partial');
  assert.equal(capped.coverage.truncated.byRows, true);

  const tooLong = await runTool(none.location_history!, { vm: 'web-01', window: { last: '900d' } }, all, cfg.common, rt);
  assert.equal(tooLong.status, 'invalid_param'); assert.equal(tooLong.reason?.code, 'window_too_long');
});

test('paging under the byte budget: every row is delivered once, in order', async () => {
  const small = { ...cfg.common, maxResponseBytes: 4096 };
  const rt = makeRuntime(small);
  const all = toCaller(small.callers[0]!);
  const TOTAL = 23;
  const rowAt = (i: number) => ({ vm_id: 'vm-' + String(i).padStart(3, '0'), note: 'n'.repeat(i === 7 ? 900 : 300) });
  const db = fakeDb((text, values) => text.includes('sync_status')
    ? [{ scope: 'site-a', state: 'success', completed_at: '2026-01-10T00:00:00Z', active: true }]
    : (() => {
      const limit = Number(values[values.length - 2]), offset = Number(values[values.length - 1]);
      const rows = Array.from({ length: Math.max(0, Math.min(limit, TOTAL - offset)) }, (_, i) => rowAt(offset + i));
      return [{ snapshot: '2026-01-10T00:00:00Z', total: TOTAL, stale: 0, scopes: ['site-a'], rows }];
    })());
  const list = Object.fromEntries(inventoryTools({ ...cfg, common: small }, db).map((t) => [t.name, t])).list_assets!;
  const seen: string[] = [];
  let cursor: string | null = null, pages = 0, shortened = 0;
  do {
    const r = await runTool(list, { view: 'vms', limit: 10, ...(cursor ? { cursor } : {}) }, all, small, rt);
    assertSchema(r);
    assert.ok(Buffer.byteLength(JSON.stringify(r)) <= 4096);
    if (r.coverage.truncated.byBytes) { shortened++; assert.equal(r.status, 'partial'); }
    seen.push(...r.facts.map((x) => String(x.vm_id)));
    cursor = r.nextCursor;
    pages++;
  } while (cursor && pages < 50);
  assert.ok(shortened > 0, 'the budget did shorten pages');
  assert.deepEqual(seen, Array.from({ length: TOTAL }, (_, i) => rowAt(i).vm_id));

  // one row larger than the whole budget: a failed result, not an endless empty page
  const huge = fakeDb((text) => text.includes('sync_status') ? [] : [{ snapshot: '2026-01-10T00:00:00Z', total: 1, stale: 0, scopes: [], rows: [{ vm_id: 'vm-x', note: 'n'.repeat(9000) }] }]);
  const hugeList = Object.fromEntries(inventoryTools({ ...cfg, common: small }, huge).map((t) => [t.name, t])).list_assets!;
  const r = await runTool(hugeList, { view: 'vms' }, all, small, rt);
  assert.equal(r.status, 'failed'); assert.equal(r.reason?.code, 'row_too_large'); assert.equal(r.nextCursor, null);
});

test('history: candidates, no record, empty history, coverage of the asked VM only', async () => {
  const rt = makeRuntime(cfg.common);
  const all = toCaller(cfg.common.callers[0]!);
  const W = { start: '2026-01-02T00:00:00Z', end: '2026-01-19T00:00:00Z' };
  // matchFirst/matchLast: when the key carried the asked name; by default the same as its records
  const subject = (key: string, first: string, last: string, inWindow = true, carried: [string, string, boolean] = [first, last, inWindow]) =>
    ({ key, name: 'web-01', first, last, inWindow, matchFirst: carried[0], matchLast: carried[1], matchInWindow: carried[2], matchPeriods: [{ from: carried[0], to: carried[1] }], matchRows: 1 });
  const tools = (over: Record<string, unknown>) => Object.fromEntries(inventoryTools(cfg, fakeDb(() => [{
    snapshot: '2026-03-01T00:00:00Z', total: 0, rows: [], earliest: '2026-01-01T00:00:00Z', latest: '2026-02-28T00:00:00Z',
    keys_chosen: 0, keys_overall: 0, subjects: [], ...over,
  }])).map((t) => [t.name, t]));
  const run = async (over: Record<string, unknown>, args: Record<string, unknown> = {}, tool = 'location_history') => {
    const r = await runTool(tools(over)[tool]!, { [tool === 'location_history' ? 'vm' : 'host']: 'web-01', window: W, ...args }, all, cfg.common, rt);
    assertSchema(r);
    return r;
  };
  const seg = (from: string, to: string) => ({ vm_id: 'vm-001', from, to });

  const empty = await run({ earliest: null, latest: null });
  assert.equal(empty.status, 'not_found'); assert.equal(empty.reason?.code, 'not_in_history');
  assert.match(empty.reason!.message, /holds no data at all/);
  assert.notEqual(empty.coverage.source, 'full');

  const never = await run({});
  assert.equal(never.status, 'not_found'); assert.match(never.reason!.message, /no record of VM/);

  const two = await run({ keys_chosen: 2, keys_overall: 2, subjects: [subject('vm-001', '2026-01-01T00:00:00Z', '2026-01-20T00:00:00Z'), subject('vm-777', '2026-01-03T00:00:00Z', '2026-01-04T00:00:00Z')] });
  assert.equal(two.status, 'ambiguous'); assert.equal(two.facts.length, 2); assert.equal(two.count.value, null);

  const covered = await run({ total: 2, keys_chosen: 1, keys_overall: 1, subjects: [subject('vm-001', '2026-01-01T00:00:00Z', '2026-01-20T00:00:00Z')], rows: [seg('2026-01-01T00:00:00Z', '2026-01-10T00:00:00Z'), seg('2026-01-10T00:00:00Z', '2026-01-20T00:00:00Z')] });
  assert.equal(covered.status, 'ok'); assert.equal(covered.coverage.source, 'full');
  assert.deepEqual(covered.time.dataRange, { first: '2026-01-01T00:00:00.000Z', last: '2026-01-20T00:00:00.000Z' });

  // only an older record of the asked VM, while the history itself goes on: no claim that the window is covered
  const leftOnly = await run({ total: 1, keys_chosen: 1, keys_overall: 1, subjects: [subject('vm-001', '2026-01-01T00:00:00Z', '2026-01-05T00:00:00Z')], rows: [seg('2026-01-01T00:00:00Z', '2026-01-05T00:00:00Z')] });
  assert.equal(leftOnly.status, 'partial'); assert.match(leftOnly.coverage.reason!, /last recorded at 2026-01-05/);
  const rightOnly = await run({ total: 1, keys_chosen: 1, keys_overall: 1, subjects: [subject('vm-001', '2026-01-12T00:00:00Z', '2026-02-20T00:00:00Z')], rows: [seg('2026-01-12T00:00:00Z', '2026-02-20T00:00:00Z')] });
  assert.equal(rightOnly.status, 'partial'); assert.match(rightOnly.coverage.reason!, /only from 2026-01-12/);
  const gap = await run({ total: 2, keys_chosen: 1, keys_overall: 1, subjects: [subject('vm-001', '2026-01-01T00:00:00Z', '2026-01-20T00:00:00Z')], rows: [seg('2026-01-01T00:00:00Z', '2026-01-06T00:00:00Z'), seg('2026-01-09T00:00:00Z', '2026-01-20T00:00:00Z')] });
  assert.equal(gap.status, 'partial'); assert.match(gap.coverage.reason!, /from 2026-01-06T00:00:00.000Z to 2026-01-09/);
  // the name was carried only after the window: not assumed, the user is asked
  const outside = await run({ keys_chosen: 0, keys_overall: 1, subjects: [subject('vm-001', '2026-02-01T00:00:00Z', '2026-02-20T00:00:00Z', false)] });
  assert.equal(outside.status, 'ambiguous'); assert.equal(outside.reason?.code, 'matched_outside_window');
  assert.match(outside.reason!.message, /carried "web-01" from 2026-02-01/); assert.equal(outside.facts.length, 1);
  // ... records of the key in the window, but under another name: still asked
  const otherName = await run({ total: 1, keys_chosen: 0, keys_overall: 1, subjects: [subject('vm-001', '2026-01-01T00:00:00Z', '2026-02-20T00:00:00Z', true, ['2026-02-01T00:00:00Z', '2026-02-20T00:00:00Z', false])], rows: [seg('2026-01-01T00:00:00Z', '2026-01-20T00:00:00Z')] });
  assert.equal(otherName.status, 'ambiguous'); assert.equal(otherName.reason?.code, 'matched_outside_window');
  // ... and once the user chose the key: its records, with a note that the name was not carried in the window
  const chosenOut = await run({ total: 1, keys_chosen: 1, keys_overall: 1, subjects: [subject('vm-001', '2026-01-01T00:00:00Z', '2026-02-20T00:00:00Z', true, ['2026-02-01T00:00:00Z', '2026-02-20T00:00:00Z', false])], rows: [seg('2026-01-01T00:00:00Z', '2026-01-20T00:00:00Z')] }, { vm_key: 'vm-001' });
  assert.equal(chosenOut.status, 'ok'); assert.ok(chosenOut.limitations.some((l) => /carried "web-01" from 2026-02-01.*not in the window/.test(l)));
  // a chosen key without any record in the window
  const keyOutside = await run({ keys_chosen: 1, keys_overall: 1, subjects: [subject('vm-001', '2026-02-01T00:00:00Z', '2026-02-20T00:00:00Z', false)] }, { vm_key: 'vm-001' });
  assert.equal(keyOutside.status, 'partial'); assert.equal(keyOutside.count.value, 0); assert.match(keyOutside.coverage.reason!, /no record of VM "web-01" \(key vm-001\) in the window/);
  // a host without any VM record for a long stretch inside the window is not called complete
  const hostGap = await run({ total: 2, keys_chosen: 1, keys_overall: 1, subjects: [subject('h-1', '2026-01-01T00:00:00Z', '2026-01-20T00:00:00Z')], rows: [seg('2026-01-01T00:00:00Z', '2026-01-03T00:00:00Z'), seg('2026-01-17T00:00:00Z', '2026-01-20T00:00:00Z')] }, {}, 'host_vm_history');
  // more than five periods: the nearest five are shown, and the message says it is a selection
  const many = Array.from({ length: 7 }, (_, i) => ({ from: `2026-02-${String(1 + 3 * i).padStart(2, '0')}T00:00:00Z`, to: `2026-02-${String(2 + 3 * i).padStart(2, '0')}T00:00:00Z` }));
  const manyOut = await run({ keys_chosen: 0, keys_overall: 1, subjects: [{ ...subject('vm-001', '2026-02-01T00:00:00Z', '2026-02-20T00:00:00Z', false), matchPeriods: many, matchRows: 7 }] });
  assert.equal((manyOut.facts[0] as { carriedPeriods: unknown[] }).carriedPeriods.length, 5);
  assert.equal((manyOut.facts[0] as { carriedPeriodsComplete: boolean }).carriedPeriodsComplete, false);
  assert.match(manyOut.reason!.message, /from 2026-02-01.*with breaks.*only the periods nearest the window are listed/);
  // a host whose VM records cover the window: still not a complete list
  const hostFull = await run({ total: 1, keys_chosen: 1, keys_overall: 1, subjects: [subject('h-1', '2026-01-01T00:00:00Z', '2026-01-20T00:00:00Z')], rows: [seg('2026-01-01T00:00:00Z', '2026-01-20T00:00:00Z')] }, {}, 'host_vm_history');
  assert.equal(hostFull.status, 'partial'); assert.match(hostFull.coverage.reason!, /^VM records of this host cover the whole window; .*not known/);
  assert.equal(hostGap.status, 'partial'); assert.match(hostGap.coverage.reason!, /no VM recorded on this host from 2026-01-03T00:00:00.000Z to 2026-01-17.*cannot tell/);
  // gaps at the edges of the window, while the VM's first and last records lie outside it
  const startEdge = await run({ total: 1, keys_chosen: 1, keys_overall: 1, subjects: [subject('vm-001', '2025-12-01T00:00:00Z', '2026-01-20T00:00:00Z')], rows: [seg('2026-01-10T00:00:00Z', '2026-01-20T00:00:00Z')] }, { window: { start: '2026-01-04T00:00:00Z', end: '2026-01-12T00:00:00Z' } });
  assert.equal(startEdge.status, 'partial'); assert.match(startEdge.coverage.reason!, /from 2026-01-04T00:00:00.000Z to 2026-01-10T00:00:00.000Z/);
  const endEdge = await run({ total: 1, keys_chosen: 1, keys_overall: 1, subjects: [subject('vm-001', '2026-01-01T00:00:00Z', '2026-01-20T00:00:00Z')], rows: [seg('2026-01-01T00:00:00Z', '2026-01-05T00:00:00Z')] }, { window: { start: '2026-01-03T00:00:00Z', end: '2026-01-12T00:00:00Z' } });
  assert.equal(endEdge.status, 'partial'); assert.match(endEdge.coverage.reason!, /from 2026-01-05T00:00:00.000Z to 2026-01-12T00:00:00.000Z/);
  const stale = await run({ latest: '2026-01-10T00:00:00Z', total: 1, keys_chosen: 1, keys_overall: 1, subjects: [subject('vm-001', '2026-01-01T00:00:00Z', '2026-01-10T00:00:00Z')], rows: [seg('2026-01-01T00:00:00Z', '2026-01-10T00:00:00Z')] });
  assert.equal(stale.status, 'partial'); assert.match(stale.coverage.reason!, /last updated at 2026-01-10/);
});

test('config.example.json is a valid configuration', async () => {
  const { readFileSync } = await import('node:fs');
  const r = inventoryConfigSchema.safeParse(JSON.parse(readFileSync(new URL('../config.example.json', import.meta.url), 'utf8')));
  assert.equal(r.success, true, JSON.stringify(r.error?.issues));
});
