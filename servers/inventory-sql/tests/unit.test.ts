// Unit tests without a database: SQL text never contains caller values; validation and result mapping.
import { test } from 'node:test';
import { z } from 'zod';
import assert from 'node:assert/strict';
import { join } from 'node:path';
import { writeFileSync } from 'node:fs';
import { listSql, countSql, resolveSql, historySql, similarSql, syncSql } from '../src/sql.ts';
import { inventoryConfigSchema } from '../src/config.ts';
import { inventoryTools, sourceNote, syncCompleteness, valueNotesFor } from '../src/tools.ts';
import type { Db, Row } from '../src/db.ts';
import { mapDbError } from '../src/db.ts';
import { ToolError } from '../../../shared/src/errors.ts';
import { CURSOR_HELP } from '../../../shared/src/cursor.ts';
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
  // rc.14: a key that is not unique still gives a stable order: the visible fields break ties, hidden fields never order
  const over = /ORDER BY ([^)]*)\) AS n/.exec(def.text)?.[1] ?? '';
  assert.ok(over.startsWith(`v.${vms.key}, `), over);
  assert.ok(!over.includes('secret_note'), over);
  for (const f of Object.keys(vms.fields).filter((x) => !vms.hiddenFields.includes(x) && x !== vms.key)) assert.ok(over.includes(`v.${f} NULLS LAST`), f);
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
  // every caller that sees count_assets also sees list_assets: count names the views and points to list for the fields
  assert.ok(plain.count_assets!.endsWith('Views: b (fields as listed in list_assets).'));
  // count returns group keys (which may be names or IPs) with counts, not only numbers; for the records it points to list
  assert.ok(plain.count_assets!.includes("It returns counts: the total, or the count of each group with the group's values; only the 50 largest groups are listed."));
  assert.ok(plain.count_assets!.includes('To list records (names, IPs, a table), use list_assets.'));
  assert.ok(!plain.count_assets!.includes('never names'));
  assert.ok(plain.list_assets!.includes('Views: b (v: id).'));
  assert.ok(plain.list_assets!.endsWith('use next_cursor (nextCursor) to page.'));
});

test('count_assets keeps the full view list when a caller sees count_assets but not list_assets', () => {
  const view = { object: 'v', label: 'v', key: 'id', fields: { id: 'string', name: 'string' } };
  const desc = (common: typeof cfg.common) => inventoryTools(inventoryConfigSchema.parse({ common, database: cfg.database, views: { b: view } }), fakeDb(() => []))
    .find((t) => t.name === 'count_assets')!.description;
  const full = 'Views: b (v: id, name).';
  assert.ok(desc({ ...cfg.common, disabledTools: ['list_assets'] }).endsWith(full));
  // a caller that cannot use list_assets is not pointed to it
  assert.ok(!desc({ ...cfg.common, disabledTools: ['list_assets'] }).includes('list_assets'));
  assert.ok(desc({ ...cfg.common, callers: [...cfg.common.callers, { ...cfg.common.callers[0]!, name: 'c', tools: ['count_assets'] }] }).endsWith(full));
  // a caller that sees neither does not matter; one that sees both by name gets the short form
  assert.ok(desc({ ...cfg.common, callers: [cfg.common.callers[0]!, { ...cfg.common.callers[0]!, name: 'c', tools: ['count_assets', 'list_assets'] }] }).endsWith('(fields as listed in list_assets).'));
  assert.ok(desc({ ...cfg.common, callers: [cfg.common.callers[0]!, { ...cfg.common.callers[0]!, name: 'c', tools: ['resolve_asset'] }] }).endsWith('(fields as listed in list_assets).'));
});

test('config: defaultFields and valueNotes must name visible fields; rowNote and note lengths are checked', () => {
  const base = { common: cfg.common, database: cfg.database };
  const view = (extra: object) => ({ views: { v: { object: 'v', label: 'v', key: 'id', fields: { id: 'string', s: 'string', h: 'string' }, hiddenFields: ['h'], ...extra } } });
  const ok = (extra: object) => inventoryConfigSchema.safeParse({ ...base, ...view(extra) }).success;
  assert.equal(ok({ defaultFields: ['id', 's'] }), true);
  assert.equal(ok({ defaultFields: ['h'] }), false);        // hidden
  assert.equal(ok({ defaultFields: ['nope'] }), false);     // undeclared
  assert.equal(ok({ defaultFields: [] }), false);
  assert.equal(ok({ valueNotes: { s: { gone: 'a record marked gone' } } }), true);
  assert.equal(ok({ valueNotes: { h: { x: 'y' } } }), false);
  assert.equal(ok({ valueNotes: { nope: { x: 'y' } } }), false);
  assert.equal(ok({ valueNotes: { s: { x: 'y'.repeat(301) } } }), false);
  assert.equal(ok({ valueNotes: { s: { x: '  ' } } }), false);
  assert.equal(ok({ valueNotes: { s: {} } }), false);      // a field with no value would print "s="
  assert.equal(ok({ rowNote: 'one row per host and source' }), true);
  assert.equal(ok({ rowNote: 'r'.repeat(201) }), false);
});

test('valueNotes: each noted value once, from rows, group keys and eq/in filters; filter values first, each part in configuration order', () => {
  const view = inventoryConfigSchema.parse({ common: cfg.common, database: cfg.database, views: { v: {
    object: 'v', label: 'v', key: 'id', fields: { id: 'string', st: 'string', why: 'string' },
    valueNotes: { st: { missing_last_scan: 'not seen by the last scan', active: 'seen' }, why: { template: 'a template' } },
    rowNote: 'one row per host and source',
  } } }).views.v!;
  const rows = [{ id: 1, st: 'active' }, { id: 2, st: 'missing_last_scan' }, { id: 3, st: 'missing_last_scan', why: null }, { id: 4, st: 'other' }];
  assert.deepEqual(valueNotesFor(view, rows, [], true), ['st "missing_last_scan": not seen by the last scan', 'st "active": seen', 'one row per host and source']);
  assert.deepEqual(valueNotesFor(view, [], [], false), []);
  assert.deepEqual(valueNotesFor(view, [], [], true), ['one row per host and source']);
  // a filter on the value says what was asked for even when no row came back; contains/gt are not values
  assert.deepEqual(valueNotesFor(view, [], [{ field: 'why', op: 'in', value: ['template', 'x'] }, { field: 'st', op: 'contains', value: 'active' }], false), ['why "template": a template']);
  assert.deepEqual(valueNotesFor(view, [{ st: 'active' }], [{ field: 'st', op: 'eq', value: 'active' }], false), ['st "active": seen']);
  // group keys of count are objects of the grouped fields; a field not in the key adds nothing
  assert.deepEqual(valueNotesFor(view, [{ why: 'template' }, { why: null }], [], false), ['why "template": a template']);
  // the values asked for come first (they stay when notes must be left out), then the other values held
  assert.deepEqual(valueNotesFor(view, rows, [{ field: 'st', op: 'eq', value: 'Active' }], true), ['st "active": seen', 'st "missing_last_scan": not seen by the last scan', 'one row per host and source']);
  // a view without notes adds nothing
  assert.deepEqual(valueNotesFor(cfg.views.hosts!, rows, [], true), []);
});

test('list, count and resolve with defaultFields and valueNotes over a fake database', async () => {
  const rt = makeRuntime(cfg.common);
  const all = toCaller(cfg.common.callers[0]!);
  const snapshot = '2026-01-10T00:00:00Z';
  const nc = inventoryConfigSchema.parse({ ...cfg, views: { ...cfg.views, vms: { ...cfg.views.vms!, sync: undefined,
    defaultFields: ['vm_name', 'ip'], valueNotes: { power_state: { off: 'last synced as off' } }, rowNote: 'one row per VM record' } } });
  const sqls: string[] = [];
  const db = fakeDb((text, values) => {
    sqls.push(text);
    if (text.includes('group_total')) return [{ snapshot, total: 3, stale: 0, scopes: [], groups: [{ key: { power_state: 'off' }, count: 2 }, { key: { power_state: 'on' }, count: 1 }], group_total: 2 }];
    if (text.includes('AS assets')) return [{ snapshot, total: 1, assets: 1, rows: [{ view: 'vms', key: 'vm-1', asset: 'k:vms:vm-1', values: { vm_name: 'a', power_state: 'off' }, stale: false }] }];
    const off = Number(values[values.length - 1]);
    return [{ snapshot, total: 3, stale: 0, scopes: [], rows: [{ vm_name: 'v' + off, ip: null }].concat(off ? [] : [{ vm_name: 'v1', ip: null }]) }];
  });
  const tools = Object.fromEntries(inventoryTools(nc, db).map((t) => [t.name, t]));
  assert.ok(String((tools.list_assets!.inputSchema.fields as { description?: string }).description).includes('when omitted: vms: vm_name, ip; other views: all visible fields'));
  // the noted values are named (not explained) where a filter value is written, in list and count alike
  const valueHelp = (t: string) => JSON.stringify(z.toJSONSchema(tools[t]!.inputSchema.filters as z.ZodType));
  for (const t of ['list_assets', 'count_assets']) {
    assert.ok(valueHelp(t).includes('a single value, or a list for \\"in\\". Special values (the result explains them): vms power_state=off'), t);
    assert.ok(!valueHelp(t).includes('last synced as off') && !tools[t]!.description.includes('power_state=off'), t);
  }
  // without notes the value help is as before
  const plainFilter = JSON.stringify(z.toJSONSchema(inventoryTools(cfg, db).find((t) => t.name === 'list_assets')!.inputSchema.filters as z.ZodType));
  assert.ok(plainFilter.includes('a single value, or a list for \\"in\\"') && !plainFilter.includes('Special values'));

  const l1 = await runTool(tools.list_assets!, { view: 'vms', limit: 2 }, all, nc.common, rt);
  assertSchema(l1);
  const sel = sqls.at(-1)!;
  assert.ok(sel.includes("'vm_name'") && sel.includes("'ip'") && !sel.includes("'power_state'") && !sel.includes("'cluster'"), 'only the default fields are selected');
  assert.deepEqual(l1.limitations.filter((x) => x.includes('one row per')), ['one row per VM record']);
  assert.ok(l1.nextCursor);
  // the cursor of a defaulted request continues it with the same fields
  const l2 = await runTool(tools.list_assets!, { view: 'vms', limit: 2, cursor: l1.nextCursor }, all, nc.common, rt);
  assert.equal(l2.status, 'ok'); assert.deepEqual(l2.facts, [{ vm_name: 'v2', ip: null }]);
  assert.ok(sqls.at(-1)!.includes("'vm_name'") && !sqls.at(-1)!.includes("'power_state'"));
  // named fields win over the defaults
  await runTool(tools.list_assets!, { view: 'vms', fields: ['power_state'] }, all, nc.common, rt);
  assert.ok(sqls.at(-1)!.includes("'power_state'") && !sqls.at(-1)!.includes("'vm_name'"));
  // a view without defaultFields still returns every visible field
  await runTool(tools.list_assets!, { view: 'hosts' }, all, nc.common, rt);
  for (const f of ['host_id', 'hostname', 'mgmt_ip', 'platform', 'last_seen']) assert.ok(sqls.at(-1)!.includes(`'${f}'`), f);
  // a filter on a noted value carries its note
  const lf = await runTool(tools.list_assets!, { view: 'vms', filters: [{ field: 'power_state', op: 'eq', value: 'off' }] }, all, nc.common, rt);
  assert.ok(lf.limitations.includes('power_state "off": last synced as off'));

  const c = await runTool(tools.count_assets!, { view: 'vms', group_by: ['power_state'] }, all, nc.common, rt);
  assertSchema(c);
  // the row note is kept whole, before the value notes (which may be left out when the budget is short)
  assert.deepEqual(c.limitations.filter((x) => x.startsWith('power_state') || x.startsWith('one row')), ['one row per VM record', 'power_state "off": last synced as off']);

  const rz = await runTool(tools.resolve_asset!, { name_or_ip: 'a' }, all, nc.common, rt);
  assertSchema(rz);
  assert.ok(rz.limitations.includes('power_state "off": last synced as off'));
  assert.ok(!rz.limitations.includes('one row per VM record'));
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

test('the cursor is described as the previous nextCursor only, and an invented one is refused saying so (rc.15)', async () => {
  const t = inventoryTools(cfg, fakeDb(() => [])).find((x) => x.name === 'list_assets')!;
  assert.equal((t.inputSchema as Record<string, z.ZodType>).cursor!.description, CURSOR_HELP);
  // a missing nextCursor says only that there is no next page, never that everything was read (Codex P1-02)
  assert.match(CURSOR_HELP, /only the exact nextCursor returned for the same query/);
  assert.match(CURSOR_HELP, /do not invent one, and check status, coverage, truncation and limitations before saying the result is complete/);
  assert.doesNotMatch(CURSOR_HELP, /already read|everything/);
  const r = await runTool(t, { view: 'vms', cursor: '10' }, toCaller(cfg.common.callers[0]!), cfg.common, makeRuntime(cfg.common));
  assert.deepEqual([r.status, r.reason?.code], ['invalid_param', 'cursor_invalid']);
  assert.match(String(r.reason?.message), /pass exactly the nextCursor of the previous answer, or leave cursor out/);
});

test('sync completeness says when each scope last completed (rc.15)', () => {
  const now = Date.parse('2026-01-10T00:00:00Z');
  const row = (scope: string, at: string | null, state = 'success') => ({ scope, state, completed_at: at, active: true });
  // oldest first, so the answer can say how old its oldest part is
  assert.equal(syncCompleteness(vms, [row('b', '2026-01-09T23:10:00Z'), row('a', '2026-01-09T23:00:00.000Z')], now).reason,
    'every involved sync scope completed within 3 days; last complete sync: a at 2026-01-09T23:00:00.000Z, b at 2026-01-09T23:10:00.000Z; values are as of the last sync, not live');
  assert.match(syncCompleteness({ ...vms, sync: { ...vms.sync!, withinDays: 1 } }, [row('a', '2026-01-09T23:00:00Z')], now).reason, /completed within 1 day; last/);
  const many = Array.from({ length: 7 }, (_, i) => row(`s${i}`, `2026-01-09T0${i}:00:00Z`)).reverse();
  assert.match(syncCompleteness(vms, many, now).reason, /last complete sync: s0 at 2026-01-09T00:00:00\.000Z, s1 at .*, s4 at 2026-01-09T04:00:00\.000Z and 2 more scopes, all later;/);
  // a failed or out-of-date scope keeps its last complete time; one that never completed has none
  assert.equal(syncCompleteness(vms, [row('a', '2026-01-08T00:00:00Z', 'failed')], now).reason, 'scope a: last sync ended as "failed" (last complete sync 2026-01-08T00:00:00.000Z)');
  assert.equal(syncCompleteness(vms, [row('a', null, 'failed')], now).reason, 'scope a: last sync ended as "failed"');
  assert.equal(syncCompleteness(vms, [row('a', '2026-01-01T00:00:00Z')], now).reason, 'scope a: no complete sync for more than 3 days (last complete sync 2026-01-01T00:00:00.000Z)');
  assert.equal(syncCompleteness(vms, [row('a', null)], now).source, 'unknown');
});

test('sync scopes keyed by kind and name; a named scope the status does not know; sources with no rows are involved (rc.15)', () => {
  const now = Date.parse('2026-01-10T00:00:00Z');
  const ok = { scope: 'a', state: 'success', completed_at: '2026-01-09T00:00:00Z', active: true };
  // rows name scope b, the status knows only a: b is not confirmed
  assert.deepEqual([syncCompleteness(vms, [ok], now, ['a', 'b']).source, syncCompleteness(vms, [ok], now, ['a', 'b']).reason], ['unknown', 'scope b has no sync record']);
  // kind + name: the label carries the kind, and the same name under another kind is another scope
  const kv = inventoryConfigSchema.parse({ ...cfg, views: { ...cfg.views, vms: { ...cfg.views.vms!, sync: { ...cfg.views.vms!.sync!, rowKindField: 'cluster', kindField: 'kind' } } } }).views.vms!;
  assert.equal(syncCompleteness(kv, [{ ...ok, kind: 'esxi' }], now, [['esxi', 'a']]).source, 'full');
  assert.match(syncCompleteness(kv, [{ ...ok, kind: 'esxi' }], now, [['esxi', 'a']]).reason, /last complete sync: esxi a at /);
  assert.equal(syncCompleteness(kv, [{ ...ok, kind: 'esxi' }], now, [['nutanix', 'a']]).reason, 'scope nutanix a has no sync record');
  // rows that name no scope cannot be confirmed
  assert.equal(syncCompleteness(kv, [{ ...ok, kind: 'esxi' }], now, [['esxi', 'a'], ['nutanix', '']]).reason, 'some nutanix rows name no sync scope');
  assert.equal(syncCompleteness(vms, [ok], now, ['a', '']).reason, 'some rows name no sync scope');
  const st = syncSql('inv', kv, [['esxi', "a'; --"]]);
  assert.match(st.text, /^SELECT v\.kind::text AS kind, v\.scope::text AS scope/);
  assert.match(st.text, /\(v\.kind::text, v\.scope::text\) IN \(SELECT e->>0, e->>1 FROM jsonb_array_elements\(\$1::jsonb\) e\)/);
  assert.match(st.text, /OR \(v\.active AND NOT EXISTS \(SELECT 1 FROM inv\.v_vms r WHERE r\.scope::text = v\.scope::text AND r\.cluster::text = v\.kind::text\)\)/);
  assert.ok(!st.text.includes("a'; --")); assert.deepEqual(st.values, [JSON.stringify([['esxi', "a'; --"]])]);
  // without kinds the names are a text array, and a source with no rows is still involved
  const plain = syncSql('inv', vms, ['a']);
  assert.match(plain.text, /v\.scope::text = ANY\(\$1::text\[\]\) OR \(v\.active AND NOT EXISTS \(SELECT 1 FROM inv\.v_vms r WHERE r\.scope::text = v\.scope::text\)\)/);
  // with no matched row the active scopes decide, as before
  assert.match(syncSql('inv', vms, []).text, /WHERE v\.active$/);
  // the row's kind needs the status's kind; the status's kind alone only names the scopes
  assert.throws(() => inventoryConfigSchema.parse({ ...cfg, views: { ...cfg.views, vms: { ...cfg.views.vms!, sync: { ...cfg.views.vms!.sync!, rowKindField: 'cluster' } } } }));
  const ko = inventoryConfigSchema.parse({ ...cfg, views: { ...cfg.views, vms: { ...cfg.views.vms!, sync: { ...cfg.views.vms!.sync!, kindField: 'kind' } } } }).views.vms!;
  assert.match(syncSql('inv', ko, ['a']).text, /v\.kind::text AS kind, .*v\.scope::text = ANY\(\$1::text\[\]\)/s);
  assert.match(syncCompleteness(ko, [{ ...ok, kind: 'esxi' }], now, ['a']).reason, /^every involved .*last complete sync: esxi a at /);
  assert.equal(syncCompleteness(ko, [{ ...ok, kind: 'esxi' }], now, ['b']).reason, 'scope b has no sync record');
});

test('sync without a scope column: the scope filter picks the scopes of one kind of source (rc.15)', async () => {
  const hc = inventoryConfigSchema.parse({ ...cfg, views: { ...cfg.views, hosts: { ...cfg.views.hosts!, declaredCompleteness: 'unknown',
    sync: { object: 'sync_status', scopeField: 'scope', stateField: 'last_state', completedAtField: 'last_complete_at', activeField: 'active', withinDays: 1, scopeFilter: { field: 'kind', value: "esxi'; --" } } } } });
  const seen: { text: string; values: unknown[] }[] = [];
  const snapshot = '2026-01-10T00:00:00.000Z';
  const db = fakeDb((text, values) => {
    seen.push({ text, values });
    if (text.includes('sync_status')) return [{ scope: 'vc-1', state: 'success', completed_at: '2026-01-09T23:30:00Z', active: true }];
    return [{ total: 1, stale: 0, scopes: [], snapshot, rows: [{ host_id: 'h1', hostname: 'esx1', mgmt_ip: '192.0.2.1', platform: 'esxi', last_seen: snapshot }] }];
  });
  const tools = Object.fromEntries(inventoryTools(hc, db).map((t) => [t.name, t]));
  const r = await runTool(tools.list_assets!, { view: 'hosts' }, toCaller(hc.common.callers[0]!), hc.common, makeRuntime(hc.common));
  const sync = seen.find((x) => x.text.includes('sync_status'))!;
  assert.ok(sync, 'the sync status was read');
  assert.ok(!sync.text.includes('esxi') && sync.text.includes('WHERE v.active AND v.kind::text = $1'), sync.text);
  assert.deepEqual(sync.values, ["esxi'; --"]);
  assert.ok(seen.some((x) => x.text.includes("'[]'::jsonb AS scopes")), 'no scope column is read');
  assert.equal(r.status, 'ok'); assertSchema(r);
  assert.equal(r.coverage.source, 'full');
  assert.match(r.coverage.reason!, /last complete sync: vc-1 at 2026-01-09T23:30:00\.000Z/);
  // the same view with a scope that failed is partial and keeps its last complete time
  const bad = fakeDb((text) => text.includes('sync_status') ? [{ scope: 'vc-1', state: 'failed', completed_at: '2026-01-09T20:00:00Z', active: true }]
    : [{ total: 1, stale: 0, scopes: [], snapshot, groups: [], group_total: 0 }]);
  const rb = await runTool(Object.fromEntries(inventoryTools(hc, bad).map((t) => [t.name, t])).count_assets!, { view: 'hosts' }, toCaller(hc.common.callers[0]!), hc.common, makeRuntime(hc.common));
  assert.equal(rb.coverage.source, 'partial', JSON.stringify(rb));
  assert.match(rb.coverage.reason!, /vc-1: last sync ended as "failed" \(last complete sync 2026-01-09T20:00:00\.000Z\)/);
});

test('sync scopes are compared by their full values: long names, surrounding spaces, missing kinds, same name on another kind (rc.15, Codex P1-01)', async () => {
  const snapshot = '2026-01-10T00:00:00.000Z';
  const done = (scope: string, kind?: string) => ({ ...(kind === undefined ? {} : { kind }), scope, state: 'success', completed_at: '2026-01-09T20:00:00Z', active: true });
  const kv = inventoryConfigSchema.parse({ ...cfg, views: { ...cfg.views, vms: { ...cfg.views.vms!, sync: { ...cfg.views.vms!.sync!, rowKindField: 'cluster', kindField: 'kind' } } } });
  // list and count over the same matched scopes and sync status rows
  const both = async (c: typeof cfg, scopes: unknown[], status: Row[]) => {
    const db = fakeDb((text) => text.includes('sync_status') ? status
      : text.includes('group_total') ? [{ snapshot, total: 2, stale: 0, scopes, groups: [{ key: { power_state: 'on' }, count: 2 }], group_total: 1 }]
        : [{ snapshot, total: 2, stale: 0, scopes, rows: [{ vm_id: 'v1' }, { vm_id: 'v2' }] }]);
    const t = Object.fromEntries(inventoryTools(c, db).map((x) => [x.name, x]));
    const run = (n: string, a: Record<string, unknown>) => runTool(t[n]!, a, toCaller(c.common.callers[0]!), c.common, makeRuntime(c.common));
    return [await run('list_assets', { view: 'vms' }), await run('count_assets', { view: 'vms', groupBy: ['power_state'] })];
  };
  const long = 'vc-' + 'x'.repeat(61);
  const cases: [string, typeof cfg, unknown[], Row[], string, RegExp?][] = [
    ['names differing only at the 65th character', cfg, [long + 'A', long + 'B'], [done(long + 'B')], 'unknown', /scope vc-x+…#[0-9a-f]{8} has no sync record/],
    ['a trailing space', cfg, ['vc1 ', 'vc1'], [done('vc1')], 'unknown', /scope "vc1 " has no sync record/],
    ['two names, one known', cfg, ['vc1', 'vc2'], [done('vc2')], 'unknown', /scope vc1 has no sync record/],
    ['the one name, known', cfg, ['vc1'], [done('vc1')], 'full'],
    ['kind + name, long names differing at the 65th character', kv, [['esxi', long + 'A'], ['esxi', long + 'B']], [done(long + 'B', 'esxi')], 'unknown', /scope esxi vc-x+…#[0-9a-f]{8} has no sync record/],
    ['kind + name, the same name on another kind', kv, [['esxi', 'vc1']], [done('vc1', 'nutanix')], 'unknown', /scope esxi vc1 has no sync record/],
    ['kind + name, a row with no kind', kv, [[null, 'vc1'], ['esxi', 'vc1']], [done('vc1', 'esxi')], 'unknown', /some rows of scope vc1 name no kind of source/],
    ['kind + name, a row with no name', kv, [['esxi', null], ['esxi', 'vc1']], [done('vc1', 'esxi')], 'unknown', /some esxi rows name no sync scope/],
    ['kind + name, all known', kv, [['esxi', 'vc1'], ['nutanix', 'vc1']], [done('vc1', 'esxi'), done('vc1', 'nutanix')], 'full'],
    ['names only, a row with no name', cfg, [null, 'vc1'], [done('vc1')], 'unknown', /some rows name no sync scope/],
  ];
  for (const [what, c, scopes, status, want, why] of cases) {
    for (const r of await both(c, scopes, status)) {
      assertSchema(r);
      assert.equal(r.coverage.source, want, `${what}: ${JSON.stringify(r.coverage)}`);
      if (why) assert.match(r.coverage.reason!, why, what);
    }
  }
  // two long names that differ only after the cut read differently
  const two = syncCompleteness(cfg.views.vms!, [{ ...done(long + 'A'), state: 'failed' }, { ...done(long + 'B'), state: 'failed' }], Date.parse(snapshot));
  const [ra, rb] = two.reason.split('; ');
  assert.notEqual(ra!.split(':')[0], rb!.split(':')[0], two.reason);
  // the names-only SQL never passes a missing name as the text "null"
  assert.deepEqual(syncSql('inv', cfg.views.vms!, [null, 'vc1']).values, [['vc1']]);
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

test('notes follow the rows and groups actually delivered under the byte budget; filter values match regardless of case', async () => {
  const small = { ...cfg.common, maxResponseBytes: 4096 };
  const rt = makeRuntime(small);
  const all = toCaller(small.callers[0]!);
  const N = 20;
  const st = (i: number) => 's' + String(i).padStart(2, '0');
  const noteOf = (i: number) => `${st(i)} `.padEnd(300, 'x');
  const nc = inventoryConfigSchema.parse({ common: small, database: cfg.database, views: { vms: {
    object: 'v', label: 'v', key: 'vm_name', fields: { vm_name: 'string', host_status: 'string', other: 'string' },
    defaultFields: ['vm_name', 'host_status'], rowNote: 'one row per VM record',
    valueNotes: { host_status: Object.fromEntries(Array.from({ length: N }, (_, i) => [st(i), noteOf(i)])) },
  } } });
  const snapshot = '2026-01-10T00:00:00Z';
  let empty = false;
  const db = fakeDb((text, values) => {
    if (text.includes('sync_status')) return [];
    if (text.includes('group_total')) {
      return [{ snapshot, total: empty ? 1 : N, stale: 0, scopes: [], group_total: empty ? 0 : N,
        groups: empty ? [] : Array.from({ length: N }, (_, i) => ({ key: { host_status: st(i) }, count: 1 })) }];
    }
    const limit = Number(values[values.length - 2]), offset = Number(values[values.length - 1]);
    const rows = empty ? [] : Array.from({ length: Math.max(0, Math.min(limit, N - offset)) }, (_, i) => ({ vm_name: 'v' + (offset + i), host_status: st(offset + i) }));
    return [{ snapshot, total: empty ? 0 : N, stale: 0, scopes: [], rows }];
  });
  const tools = Object.fromEntries(inventoryTools(nc, db).map((t) => [t.name, t]));
  const notesIn = (r: { limitations: string[] }) => r.limitations.filter((x) => x.startsWith('host_status "')).map((x) => x.slice(13, 16));
  const size = (r: unknown) => Buffer.byteLength(JSON.stringify(r));

  // every page fits, every row comes once, and each page explains only the values of its own rows
  for (const limit of [undefined, 1, 20]) {
    const seen: string[] = [];
    let cursor: string | null = null, pages = 0;
    do {
      const r = await runTool(tools.list_assets!, { view: 'vms', ...(limit ? { limit } : {}), ...(cursor ? { cursor } : {}) }, all, small, rt);
      assertSchema(r);
      assert.notEqual(r.status, 'failed', `limit ${limit}`);
      assert.ok(size(r) <= 4096, `limit ${limit}: ${size(r)} bytes`);
      assert.deepEqual(notesIn(r), r.facts.map((x) => String(x.host_status)));
      assert.ok(r.limitations.includes('one row per VM record'));
      seen.push(...r.facts.map((x) => String(x.vm_name)));
      cursor = r.nextCursor;
      pages++;
    } while (cursor && pages < 50);
    assert.deepEqual(seen, Array.from({ length: N }, (_, i) => 'v' + i), `limit ${limit}`);
  }

  // groups that do not fit are left out; the total stays exact and the notes are those of the groups shown
  const c = await runTool(tools.count_assets!, { view: 'vms', group_by: ['host_status'] }, all, small, rt);
  assertSchema(c);
  assert.equal(c.status, 'partial'); assert.ok(c.coverage.truncated.byBytes);
  assert.ok(c.facts.length > 0 && c.facts.length < N); assert.equal(c.count.value, N);
  assert.ok(size(c) <= 4096, `${size(c)} bytes`);
  assert.deepEqual(notesIn(c), c.facts.map((x) => String((x.group as Record<string, unknown>).host_status)));

  // notes that come from the filters alone are too many for the budget: some are left out, the result says so and fits
  const allValues = Array.from({ length: N }, (_, i) => st(i));
  const fl = await runTool(tools.list_assets!, { view: 'vms', filters: [{ field: 'host_status', op: 'in', value: allValues }] }, all, small, rt);
  assertSchema(fl);
  assert.ok(fl.facts.length >= 1 && size(fl) <= 4096, `${size(fl)} bytes`);
  assert.ok(fl.limitations.some((x) => /^\d+ of the 20 value notes were left out by the 4096-byte response limit/.test(x)));
  empty = true;
  const fc = await runTool(tools.count_assets!, { view: 'vms', filters: [{ field: 'host_status', op: 'in', value: allValues }] }, all, small, rt);
  assertSchema(fc);
  assert.equal(fc.count.value, 1); assert.ok(size(fc) <= 4096);
  assert.ok(fc.limitations.some((x) => x.includes('value notes were left out')));

  // a string filter matches regardless of case, so its note does too: once, whether or not a row or group shows the value
  const q = [{ field: 'host_status', op: 'in', value: ['S03', 's03', 'S03'] }];
  for (const [tool, args] of [['list_assets', { view: 'vms', filters: q }], ['count_assets', { view: 'vms', filters: q }],
    ['list_assets', { view: 'vms', filters: [{ field: 'host_status', op: 'eq', value: 'S03' }] }],
    ['count_assets', { view: 'vms', filters: [{ field: 'host_status', op: 'eq', value: 'S03' }] }]] as const) {
    const r = await runTool(tools[tool]!, args, all, small, rt);
    assert.deepEqual(notesIn(r), ['s03'], tool);
  }
  // contains is not a value: it adds a note only for values the result shows
  const rc = await runTool(tools.count_assets!, { view: 'vms', filters: [{ field: 'host_status', op: 'contains', value: 's03' }] }, all, small, rt);
  assert.deepEqual(notesIn(rc), []);
});

test('byte budget edge cases: a whole result that fits is sent whole; many failed sync scopes are summarised', async () => {
  const small = { ...cfg.common, maxResponseBytes: 4096 };
  const rt = makeRuntime(small);
  const all = toCaller(small.callers[0]!);
  const snapshot = '2026-01-10T00:00:00Z';
  const size = (r: unknown) => Buffer.byteLength(JSON.stringify(r));
  // two rows whose whole page fits, while the first row with a cursor and a cut note would not
  const two = fakeDb((text) => text.includes('sync_status') ? [{ scope: 'site-a', state: 'success', completed_at: snapshot, active: true }]
    : [{ snapshot, total: 2, stale: 0, scopes: ['site-a'], rows: [{ vm_id: 'v01', vm_name: 'n'.repeat(3300) }, { vm_id: 'v02', vm_name: null }] }]);
  const list2 = Object.fromEntries(inventoryTools({ ...cfg, common: small }, two).map((t) => [t.name, t])).list_assets!;
  const w = await runTool(list2, { view: 'vms', fields: ['vm_id', 'vm_name'] }, all, small, rt);
  assertSchema(w);
  assert.equal(w.status, 'ok'); assert.equal(w.facts.length, 2); assert.equal(w.nextCursor, null); assert.ok(size(w) <= 4096, `${size(w)}`);

  // 240 VMs in 240 sources: 120 failed syncs, 120 sources with no sync record
  const N = 240;
  const syncRows = Array.from({ length: N }, (_, i) => i < 120
    ? { scope: `src${i + 1}`, state: 'failed', completed_at: null, active: true }
    : { scope: `src${i + 1}`, state: null, completed_at: null, active: null });
  const scopes = syncRows.map((x) => x.scope);
  const many = fakeDb((text, values) => {
    if (text.includes('sync_status')) return syncRows;
    if (text.includes('group_total')) return [{ snapshot, total: N, stale: 0, scopes, groups: [], group_total: 0 }];
    const limit = Number(values[values.length - 2]), offset = Number(values[values.length - 1]);
    const rows = Array.from({ length: Math.max(0, Math.min(limit, N - offset)) }, (_, i) => ({ vm_id: `vm${offset + i}` }));
    return [{ snapshot, total: N, stale: 0, scopes, rows }];
  });
  const tm = Object.fromEntries(inventoryTools({ ...cfg, common: small }, many).map((t) => [t.name, t]));
  const c = await runTool(tm.count_assets!, { view: 'vms' }, all, small, rt);
  assertSchema(c);
  assert.ok(size(c) <= 4096, `${size(c)} bytes`);
  assert.equal(c.count.value, N); assert.equal(c.coverage.source, 'unknown');   // unknown coverage, as before
  assert.match(c.coverage.reason!, /^240 sync scopes are not complete \(120 cannot be confirmed and 120 failed or are out of date\); for example: .*; 235 more not listed; this view is filled by automatic sync; the sync scopes in this reason are the ones that fill it$/);
  const seen = new Set<string>();
  let cursor: string | null = null, pages = 0;
  do {
    const r = await runTool(tm.list_assets!, { view: 'vms', fields: ['vm_id'], limit: 200, ...(cursor ? { cursor } : {}) }, all, small, rt);
    assertSchema(r);
    assert.notEqual(r.status, 'failed'); assert.ok(size(r) <= 4096, `${size(r)} bytes`);
    for (const f of r.facts) seen.add(String(f.vm_id));
    cursor = r.nextCursor; pages++;
  } while (cursor && pages < 100);
  assert.equal(seen.size, N);
  // a few reasons are still listed one by one
  assert.equal(syncCompleteness(vms, syncRows.slice(0, 2), Date.parse(snapshot)).reason, 'scope src1: last sync ended as "failed"; scope src2: last sync ended as "failed"');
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

test('empty / not_empty filters: SQL per field type, no bind value, list and count with group_by (rc.17)', () => {
  const list = (filters: unknown[]) => listSql({ schema: 'inv', viewId: 'vms', view: vms, filters: filters as never, select: [], limit: 5, offset: 0, maxIn: 3 });
  const where = (text: string) => /WHERE (.*)\)\nSELECT/.exec(text)?.[1] ?? '';
  assert.equal(where(list([{ field: 'vm_name', op: 'empty' }]).text), "(v.vm_name IS NULL OR v.vm_name::text = '')");
  assert.equal(where(list([{ field: 'vm_name', op: 'not_empty' }]).text), "NOT (v.vm_name IS NULL OR v.vm_name::text = '')");
  assert.equal(where(list([{ field: 'ip', op: 'empty' }]).text), 'v.ip IS NULL');
  assert.equal(where(list([{ field: 'ip', op: 'not_empty' }]).text), 'NOT v.ip IS NULL');
  assert.equal(where(list([{ field: 'cpu', op: 'empty' }]).text), 'v.cpu IS NULL');
  assert.equal(where(list([{ field: 'last_seen', op: 'not_empty' }]).text), 'NOT v.last_seen IS NULL');
  // a hidden field may filter, also by emptiness
  assert.equal(where(list([{ field: 'secret_note', op: 'empty' }]).text), "(v.secret_note IS NULL OR v.secret_note::text = '')");
  // no value is bound: only limit and offset
  assert.deepEqual(list([{ field: 'ip', op: 'empty' }, { field: 'vm_name', op: 'not_empty' }]).values, [5, 0]);
  // with another filter, and in count with group_by
  const mixed = list([{ field: 'cluster', op: 'eq', value: 'cl-a' }, { field: 'ip', op: 'empty' }]);
  assert.equal(where(mixed.text), 'pg_catalog.lower(v.cluster::text) = pg_catalog.lower($1) AND v.ip IS NULL');
  const c = countSql({ schema: 'inv', view: vms, filters: [{ field: 'ip', op: 'empty' }], groupBy: ['cluster'], maxGroups: 5, maxIn: 3 });
  assert.ok(c.text.includes('v WHERE v.ip IS NULL)'), c.text);
  assert.deepEqual(c.values, [5]);
});

test('filter refusals say how to fix the call: empty ops take no value, other ops need one, ip and empty-looking values (rc.17)', () => {
  const msg = (filters: unknown[]) => {
    try { listSql({ schema: 'inv', viewId: 'vms', view: vms, filters: filters as never, select: [], limit: 5, offset: 0, maxIn: 3 }); return 'none'; } catch (e) {
      assert.equal((e as ToolError).code, 'invalid_filter'); return (e as ToolError).message;
    }
  };
  const IP = 'ip: ip fields take eq or in with an IPv4 address; rows with no address are found with op "empty" (no value given)';
  assert.equal(msg([{ field: 'ip', op: 'empty', value: '' }]), 'empty and not_empty take no value; leave value out');
  assert.equal(msg([{ field: 'vm_name', op: 'not_empty', value: 'x' }]), 'empty and not_empty take no value; leave value out');
  assert.equal(msg([{ field: 'vm_name', op: 'eq' }]), 'value is required for op eq');
  assert.equal(msg([{ field: 'cpu', op: 'gt' }]), 'value is required for op gt');
  for (const v of ['', 'null', 'NULL', 'None', ' none ', 'abc', '192.0.2.300', 5]) {
    assert.equal(msg([{ field: 'ip', op: 'eq', value: v }]), IP, JSON.stringify(v));
    assert.equal(msg([{ field: 'ip', op: 'in', value: ['192.0.2.1', v] }]), IP, JSON.stringify(v));
  }
  for (const op of ['contains', 'gt', 'lte']) assert.equal(msg([{ field: 'ip', op, value: '192.0.2.1' }]), IP, op);
  assert.equal(msg([{ field: 'ip', op: 'eq', value: '192.0.2.1' }]), 'none');
  // a text field: "" is refused with the hint; "null" is a value like any other (it may be a real name)
  assert.equal(msg([{ field: 'vm_name', op: 'eq', value: '' }]), 'value of vm_name must not be empty; rows with no value are found with op "empty" (no value given)');
  assert.equal(msg([{ field: 'cluster', op: 'in', value: ['a', ''] }]), 'value of cluster must not be empty; rows with no value are found with op "empty" (no value given)');
  assert.equal(msg([{ field: 'vm_name', op: 'contains', value: '' }]), 'value of vm_name must not be empty; rows with no value are found with op "empty" (no value given)');
  assert.equal(msg([{ field: 'vm_name', op: 'eq', value: 'null' }]), 'none');
  // number / date: an empty-looking value gets the hint, another wrong value does not
  assert.equal(msg([{ field: 'cpu', op: 'eq', value: 'null' }]), 'value of cpu must be of type number; rows with no value are found with op "empty" (no value given)');
  assert.equal(msg([{ field: 'last_seen', op: 'lt', value: '' }]), 'value of last_seen must be of type date; rows with no value are found with op "empty" (no value given)');
  assert.equal(msg([{ field: 'cpu', op: 'eq', value: 'four' }]), 'value of cpu must be of type number');
  assert.equal(msg([{ field: 'vm_name', op: 'gt', value: 'a' }]), 'comparisons need a number or date field');
});

test('the filter schema takes empty / not_empty without a value; value notes ignore them (rc.17)', () => {
  const t = inventoryTools(cfg, fakeDb(() => [])).find((x) => x.name === 'count_assets')!;
  const filters = t.inputSchema.filters as z.ZodType;
  assert.equal(filters.safeParse([{ field: 'ip', op: 'empty' }]).success, true);
  assert.equal(filters.safeParse([{ field: 'ip', op: 'not_empty' }]).success, true);
  assert.equal(filters.safeParse([{ field: 'ip', op: 'eq', value: '192.0.2.1' }]).success, true);
  assert.equal(filters.safeParse([{ field: 'ip', op: 'is_null' }]).success, false);
  const schema = JSON.stringify(z.toJSONSchema(filters));
  assert.ok(schema.includes('empty / not_empty: the field has no value (null, or \\"\\" for text) / has one; give no value with them'), schema);
  const view = inventoryConfigSchema.parse({ common: cfg.common, database: cfg.database, views: { v: {
    object: 'v', label: 'v', key: 'id', fields: { id: 'string', st: 'string' }, valueNotes: { st: { gone: 'a record marked gone' } } } } }).views.v!;
  assert.deepEqual(valueNotesFor(view, [], [{ field: 'st', op: 'empty' }, { field: 'st', op: 'not_empty' }], false), []);
});

test('similar names: SQL keeps caller values bound, searches visible name fields only, prefix only for 4+ characters (rc.17)', () => {
  const st = similarSql({ schema: 'inv', views: [['vms', vms], ['hosts', cfg.views.hosts!]], value: "a_b%c'; --", limit: 5 })!;
  assert.ok(!st.text.includes("'; --") && !st.text.includes('a_b'), st.text);
  assert.deepEqual(st.values, ["a_b%c'; --", '%a\\_b\\%c\'; --%', "a\\_b\\%c'; -%", "a\\_b\\%c'; %", 5]);
  assert.ok(st.text.includes('FROM inv.v_vms v') && st.text.includes('FROM inv.v_hosts v'));
  assert.ok(st.text.includes('v.vm_name::text ILIKE $2') && st.text.includes('v.hostname::text ILIKE $4'), st.text);
  assert.ok(!/\b(INSERT|UPDATE|DELETE|DROP|ALTER|CREATE|GRANT|TRUNCATE|COPY)\b/i.test(st.text));
  assert.ok(!/similarity|levenshtein|pg_trgm|<->/.test(st.text), 'no extension functions');
  // three characters: contains and contained only, no shortened prefix
  const short = similarSql({ schema: 'inv', views: [['vms', vms]], value: 'web', limit: 5 })!;
  assert.deepEqual(short.values, ['web', '%web%', 'we%', 5]);
  assert.ok(!short.text.includes('$4 ESCAPE') && short.text.includes('LIMIT $4'), short.text);
  // a hidden name field is never used to suggest a name; no visible name field, no statement
  const hidden = { ...vms, nameFields: ['vm_name', 'secret_note'] };
  assert.ok(!similarSql({ schema: 'inv', views: [['vms', hidden]], value: 'web-01', limit: 5 })!.text.includes('secret_note'));
  assert.equal(similarSql({ schema: 'inv', views: [['vms', { ...vms, nameFields: ['secret_note'] }]], value: 'web-01', limit: 5 }), null);
});

test('resolve_asset not found: similar names or none, the kinds of records searched, IP lookups (rc.17)', async () => {
  const rt = makeRuntime(cfg.common);
  const all = toCaller(cfg.common.callers[0]!);
  const snapshot = '2026-01-10T00:00:00Z';
  const run = async (similar: unknown, nameOrIp: string, caller = all, args: Record<string, unknown> = {}) => {
    const sqls: string[] = [];
    const db = fakeDb((text) => { sqls.push(text); return text.includes('AS similar') ? [{ similar }] : [{ snapshot, total: 0, assets: 0, rows: [] }]; });
    const tool = inventoryTools(cfg, db).find((x) => x.name === 'resolve_asset')!;
    const r = await runTool(tool, { name_or_ip: nameOrIp, ...args }, caller, cfg.common, rt);
    assertSchema(r);
    return { r, sqls };
  };
  const found = await run([{ name: 'srv-ab-001', views: ['vms'] }, { name: 'srv-ab-002', views: ['hosts', 'vms'] }], 'srv-ab-00');
  assert.equal(found.r.status, 'not_found'); assert.equal(found.r.reason?.code, 'not_in_inventory');
  assert.equal(found.r.reason?.message, '"srv-ab-00" is not in the granted inventory views (searched: Virtual machines, Hosts); this says nothing about whether it exists. '
    + 'No exact match; similar names: srv-ab-001, srv-ab-002 (ask which one is meant)');
  assert.deepEqual(found.r.facts, [
    { similarName: 'srv-ab-001', views: ['vms'], labels: ['Virtual machines'] },
    { similarName: 'srv-ab-002', views: ['hosts', 'vms'], labels: ['Hosts', 'Virtual machines'] }]);
  assert.deepEqual([found.r.count.value, found.r.count.unit], [0, 'matching records']);
  assert.equal(found.sqls.length, 2); assert.ok(found.sqls[1]!.includes('AS similar'));
  const none = await run([], 'ghost-99');
  assert.equal(none.r.reason?.message, '"ghost-99" is not in the granted inventory views (searched: Virtual machines, Hosts); this says nothing about whether it exists. No similar name either');
  assert.deepEqual(none.r.facts, []);
  // an IP lookup reads no similar names
  const ip = await run([{ name: 'x', views: ['vms'] }], '192.0.2.250');
  assert.equal(ip.r.reason?.message, '"192.0.2.250" is not in the granted inventory views (searched: Virtual machines, Hosts); this says nothing about whether it exists');
  assert.equal(ip.sqls.length, 1); assert.deepEqual(ip.r.facts, []);
  // one view asked for, or a caller granted one view: only that view is searched and named
  const one = await run([], 'ghost-99', all, { view: 'hosts' });
  assert.match(one.r.reason!.message, /\(searched: Hosts\)/); assert.ok(!one.sqls[1]!.includes('v_vms'));
  const limited = toCaller({ ...cfg.common.callers[1]!, tools: ['*'] });
  const lim = await run([], 'ghost-99', limited);
  assert.match(lim.r.reason!.message, /\(searched: Virtual machines\)/); assert.ok(!lim.sqls[1]!.includes('v_hosts'));
  // a view without name fields is not named for a name lookup
  const noName = inventoryConfigSchema.parse({ ...cfg, views: { ...cfg.views, hosts: { ...cfg.views.hosts!, nameFields: [] } } });
  const dbn = fakeDb((text) => (text.includes('AS similar') ? [{ similar: [] }] : [{ snapshot, total: 0, assets: 0, rows: [] }]));
  const rn = await runTool(inventoryTools(noName, dbn).find((x) => x.name === 'resolve_asset')!, { name_or_ip: 'ghost' }, all, cfg.common, rt);
  assert.match(rn.reason!.message, /\(searched: Virtual machines\);/);
});

test('sync note: the scopes fill this view, views sharing the sync status, views without sync have no sync time (rc.17)', async () => {
  const rt = makeRuntime(cfg.common);
  const all = toCaller(cfg.common.callers[0]!);
  const limited = toCaller({ ...cfg.common.callers[1]!, tools: ['*'] });
  const snapshot = '2026-01-10T00:00:00Z';
  const db = fakeDb((text) => text.includes('sync_status') ? [{ scope: 'site-a', state: 'success', completed_at: '2026-01-09T20:00:00Z', active: true }]
    : text.includes('group_total') ? [{ snapshot, total: 1, stale: 0, scopes: ['site-a'], groups: [], group_total: 0 }]
      : [{ snapshot, total: 1, stale: 0, scopes: ['site-a'], rows: [{ vm_id: 'v1' }] }]);
  const call = async (c: typeof cfg, tool: string, view: string, caller = all) => {
    const r = await runTool(inventoryTools(c, db).find((x) => x.name === tool)!, { view }, caller, c.common, rt);
    assertSchema(r);
    return r.coverage.reason!;
  };
  const FILLED = 'this view is filled by automatic sync; the sync scopes in this reason are the ones that fill it';
  for (const tool of ['list_assets', 'count_assets']) {
    assert.equal(await call(cfg, tool, 'vms'), `every involved sync scope completed within 3 days; last complete sync: site-a at 2026-01-09T20:00:00.000Z; values are as of the last sync, not live; ${FILLED}`);
    assert.equal(await call(cfg, tool, 'hosts'), 'the deployer declares this inventory complete; values are as recorded, not live; no sync status is configured for this view, so this reason gives no sync time');
  }
  // a second view on the same sync status is named, to callers that may read it
  const two = inventoryConfigSchema.parse({ ...cfg, views: { ...cfg.views, hosts: { ...cfg.views.hosts!, declaredCompleteness: 'unknown',
    sync: { object: 'sync_status', scopeField: 'scope', stateField: 'last_state', completedAtField: 'last_complete_at', activeField: 'active', scopeFilter: { field: 'scope', value: 'site-a' } } } } });
  assert.ok((await call(two, 'list_assets', 'vms')).endsWith(`${FILLED}; views hosts are filled from the same sync status`));
  assert.ok((await call(two, 'count_assets', 'hosts')).endsWith(`${FILLED}; views vms are filled from the same sync status`));
  assert.ok((await call(two, 'list_assets', 'vms', limited)).endsWith(FILLED));
  // another sync status object is not "the same"
  const other = inventoryConfigSchema.parse({ ...two, views: { ...two.views, hosts: { ...two.views.hosts!, sync: { ...two.views.hosts!.sync!, object: 'other_status' } } } });
  assert.ok((await call(other, 'list_assets', 'vms')).endsWith(FILLED));
  assert.equal(sourceNote(two, 'vms', two.views.vms!, () => true), `${FILLED}; views hosts are filled from the same sync status`);
});

test('list and count descriptions say which views automatic sync fills, once, from the configuration (rc.17)', () => {
  const desc = (c: typeof cfg) => Object.fromEntries(inventoryTools(c, fakeDb(() => [])).map((t) => [t.name, t.description]));
  const SENT = ' Views filled by automatic sync: vms; no sync status configured: hosts; any result of a synced view gives the last complete sync time of each sync scope in coverage.reason.';
  const d = desc(cfg);
  assert.ok(d.list_assets!.endsWith(`use next_cursor (nextCursor) to page.${SENT}`), d.list_assets);
  assert.ok(d.count_assets!.endsWith(`(fields as listed in list_assets).${SENT}`), d.count_assets);
  for (const n of ['resolve_asset', 'asset_relations', 'location_history']) assert.ok(!d[n]!.includes('automatic sync'), n);
  const s = { object: 'sync_status', scopeField: 'scope', stateField: 'last_state', completedAtField: 'last_complete_at' };
  const both = desc(inventoryConfigSchema.parse({ ...cfg, views: { ...cfg.views, hosts: { ...cfg.views.hosts!, sync: s } } }));
  assert.ok(both.list_assets!.includes(' Views filled by automatic sync: vms, hosts (one shared sync status); any result of a synced view'), both.list_assets);
  const apart = desc(inventoryConfigSchema.parse({ ...cfg, views: { ...cfg.views, hosts: { ...cfg.views.hosts!, sync: { ...s, object: 'other' } } } }));
  assert.ok(apart.count_assets!.includes(' Views filled by automatic sync: vms, hosts; any result'), apart.count_assets);
  // no view with sync: nothing is added
  const plain = desc(inventoryConfigSchema.parse({ ...cfg, views: { ...cfg.views, vms: { ...cfg.views.vms!, sync: undefined } } }));
  assert.ok(!plain.list_assets!.includes('automatic sync') && !plain.count_assets!.includes('automatic sync'));
});

test('config.example.json is a valid configuration', async () => {
  const { readFileSync } = await import('node:fs');
  const r = inventoryConfigSchema.safeParse(JSON.parse(readFileSync(new URL('../config.example.json', import.meta.url), 'utf8')));
  assert.equal(r.success, true, JSON.stringify(r.error?.issues));
});
