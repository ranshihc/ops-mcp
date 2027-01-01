// Integration test against a real PostgreSQL (synthetic data from fixture.sql). Runs only when PGTEST_HOST is set,
// e.g. in the offline sandbox container: PGTEST_HOST=127.0.0.1 PGTEST_ADMIN_USER=postgres node --test ...
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import pg from 'pg';
import { pgDb, type Db } from '../src/db.ts';
import { inventoryTools } from '../src/tools.ts';
import { inventoryConfigSchema } from '../src/config.ts';
import { toCaller } from '../../../shared/src/authz.ts';
import { makeRuntime, runTool, type ToolDef } from '../../../shared/src/server.ts';
import type { ToolResult } from '../../../shared/src/result.ts';
import { assertSchema, commonConfig, tempDir } from '../../../shared/tests/helpers.ts';
import { fixtureConfig } from './fixture-config.ts';

const HOST = process.env.PGTEST_HOST;
const skip = !HOST ? 'PGTEST_HOST not set' : false;

async function admin(db: string): Promise<pg.Client> {
  const c = new pg.Client({ host: HOST, port: Number(process.env.PGTEST_PORT ?? 5432), user: process.env.PGTEST_ADMIN_USER ?? 'postgres', password: process.env.PGTEST_ADMIN_PASSWORD, database: db });
  await c.connect();
  return c;
}

async function checksum(c: pg.Client): Promise<string> {
  const r = await c.query(`SELECT string_agg(t || ':' || n, ',' ORDER BY t) AS s FROM (
    SELECT 'vm' t, md5(string_agg(v::text, '|' ORDER BY vm_id)) n FROM inv.vm v
    UNION ALL SELECT 'host', md5(string_agg(h::text, '|' ORDER BY host_id)) FROM inv.host h
    UNION ALL SELECT 'bmc', md5(string_agg(b::text, '|' ORDER BY host_id)) FROM inv.host_bmc b
    UNION ALL SELECT 'sync', md5(string_agg(s::text, '|' ORDER BY scope)) FROM inv.sync_status s
    UNION ALL SELECT 'hist', md5(string_agg(x::text, '|' ORDER BY vm_id, first_seen_at)) FROM inv.vm_host_history x) q`);
  return String(r.rows[0].s);
}

test('inventory-sql against PostgreSQL', { skip }, async (t) => {
  const root = await admin('postgres');
  await root.query('DROP DATABASE IF EXISTS inv');
  await root.query('DROP ROLE IF EXISTS ops_ro');
  await root.query('DROP ROLE IF EXISTS ops_over');
  await root.query('CREATE DATABASE inv');
  await root.end();
  const a = await admin('inv');
  await a.query(readFileSync(new URL('./fixture.sql', import.meta.url), 'utf8'));
  const before = await checksum(a);

  const dir = tempDir();
  const common = commonConfig(dir);
  const pwRo = join(dir, 'ro'); writeFileSync(pwRo, 'test-only-ro');
  const pwOver = join(dir, 'over'); writeFileSync(pwOver, 'test-only-over');
  const base = fixtureConfig(common, pwRo);
  const cfgRo = { ...base, database: { ...base.database, host: HOST!, port: Number(process.env.PGTEST_PORT ?? 5432) } };
  const cfgOver = { ...cfgRo, database: { ...cfgRo.database, user: 'ops_over', passwordFile: pwOver } };
  const rt = makeRuntime(common);
  const all = toCaller(common.callers[0]!);
  const statements: string[] = [];
  const spy = (db: Db): Db => ({ ...db, readOnly: (ms, fn) => db.readOnly(ms, (run) => fn((s) => { statements.push(s.text); return run(s); })) });
  const toolsOf = (db: Db): Record<string, ToolDef> => Object.fromEntries(inventoryTools(cfgRo, db).map((x) => [x.name, x]));
  const ro = toolsOf(spy(pgDb(cfgRo)));
  const call = async (tools: Record<string, ToolDef>, name: string, args: Record<string, unknown>): Promise<ToolResult> => {
    const r = await runTool(tools[name]!, args, all, common, rt);
    assertSchema(r);
    return r;
  };

  await t.test('resolve: by name, FQDN short label, IP, ambiguous, not found, multiple views', async () => {
    const byName = await call(ro, 'resolve_asset', { name_or_ip: 'WEB-02' });
    assert.equal(byName.status, 'ok'); assert.equal(byName.count.value, 1);
    const short = await call(ro, 'resolve_asset', { name_or_ip: 'app-01' });
    assert.equal(short.count.value, 1);
    const ip = await call(ro, 'resolve_asset', { name_or_ip: '198.51.100.2' });
    assert.equal((ip.facts[0] as Record<string, unknown>).view, 'hosts');
    assert.equal((await call(ro, 'resolve_asset', { name_or_ip: 'dup' })).status, 'ambiguous');
    assert.equal((await call(ro, 'resolve_asset', { name_or_ip: 'ghost-99' })).status, 'not_found');
    // a VM and a bare-metal host share the name web-01 but not the identity: two assets, so the user must choose
    const both = await call(ro, 'resolve_asset', { name_or_ip: 'web-01' });
    assert.equal(both.status, 'ambiguous'); assert.equal(both.count.value, 2);
    assert.deepEqual(both.facts.map((x) => x.asset), [1, 2]);
    assert.ok(!JSON.stringify(both).includes('do not return'));
    // db-01 is one machine recorded in two views (same identity, different case): one asset
    const linked = await call(ro, 'resolve_asset', { name_or_ip: 'db-01' });
    assert.equal(linked.status, 'ok'); assert.equal(linked.count.value, 2);
    assert.deepEqual(linked.facts.map((x) => x.asset), [1, 1]);
    assert.ok(linked.limitations.some((l) => l.includes('several views')));
    assert.ok(!JSON.stringify(linked).toLowerCase().includes('uuid-0003'), 'the hidden identity is not returned');
  });

  await t.test('list and count: filters, paging, hidden fields, sync completeness, stale records', async () => {
    const all1 = await call(ro, 'list_assets', { view: 'vms', limit: 5 });
    assert.equal(all1.count.value, 66);
    assert.equal(all1.facts.length, 5);
    assert.equal(all1.coverage.source, 'partial');
    assert.ok(all1.coverage.reason?.includes('site-b'));
    assert.ok(all1.limitations.some((l) => l.includes('not confirmed within 3 days')));
    let seen = all1.facts.length, cur = all1.nextCursor;
    while (cur) { const p = await call(ro, 'list_assets', { view: 'vms', limit: 5, cursor: cur }); seen += p.facts.length; cur = p.nextCursor; }
    assert.equal(seen, 66);
    const siteA = await call(ro, 'list_assets', { view: 'vms', filters: [{ field: 'cluster', op: 'in', value: ['CL-A'] }], fields: ['vm_name', 'ip'], order_by: { field: 'vm_name', direction: 'desc' } });
    assert.equal(siteA.count.value, 3);
    assert.equal(siteA.coverage.source, 'full');
    assert.deepEqual(Object.keys(siteA.facts[0]!).sort(), ['ip', 'vm_id', 'vm_name'].filter((k) => k !== 'vm_id').concat([]).sort());
    assert.equal((siteA.facts[0] as Record<string, unknown>).vm_name, 'web-02');
    const big = await call(ro, 'list_assets', { view: 'vms', filters: [{ field: 'cpu', op: 'gte', value: 4 }] });
    assert.equal(big.count.value, 3);
    const none = await call(ro, 'list_assets', { view: 'vms', filters: [{ field: 'vm_name', op: 'contains', value: "%'; DROP TABLE inv.vm; --" }] });
    assert.equal(none.count.value, 0); assert.equal(none.status, 'partial');
    const grouped = await call(ro, 'count_assets', { view: 'vms', group_by: ['cluster', 'power_state'] });
    assert.equal(grouped.count.value, 66);
    assert.deepEqual(grouped.facts[0], { group: { cluster: 'cl-c', power_state: 'on' }, count: 60 });
    // defaultFields: a request without fields returns only them, paging keeps them, named fields still win;
    // valueNotes and rowNote come once each (rc.13)
    const nc = { ...cfgRo, views: { ...cfgRo.views, vms: { ...cfgRo.views.vms!, defaultFields: ['vm_name', 'power_state'],
      valueNotes: { power_state: { on: 'last synced as on' } }, rowNote: 'one row per VM record' } } };
    const nt = Object.fromEntries(inventoryTools(nc, pgDb(nc)).map((x) => [x.name, x]));
    const d1 = await call(nt, 'list_assets', { view: 'vms', limit: 5 });
    assert.equal(d1.count.value, 66);
    for (const f of d1.facts) assert.deepEqual(Object.keys(f).sort(), ['power_state', 'vm_name']);
    assert.equal(d1.limitations.filter((l) => l === 'power_state "on": last synced as on').length, 1);
    assert.equal(d1.limitations.filter((l) => l === 'one row per VM record').length, 1);
    let dseen = d1.facts.length, dcur = d1.nextCursor;
    while (dcur) { const p = await call(nt, 'list_assets', { view: 'vms', limit: 5, cursor: dcur }); for (const f of p.facts) assert.deepEqual(Object.keys(f).sort(), ['power_state', 'vm_name']); dseen += p.facts.length; dcur = p.nextCursor; }
    assert.equal(dseen, 66);
    const named = await call(nt, 'list_assets', { view: 'vms', limit: 2, fields: ['ip', 'cluster'] });
    for (const f of named.facts) assert.deepEqual(Object.keys(f).sort(), ['cluster', 'ip']);
    const dg = await call(nt, 'count_assets', { view: 'vms', group_by: ['power_state'] });
    assert.equal(dg.count.value, 66);
    assert.ok(dg.limitations.includes('power_state "on": last synced as on') && dg.limitations.includes('one row per VM record'));
    const hosts = await call(ro, 'count_assets', { view: 'hosts' });
    assert.equal(hosts.count.value, 4); assert.equal(hosts.status, 'ok');
    // rc.15: a full answer says when each scope last completed; a view without a scope column uses the scope filter
    assert.match(siteA.coverage.reason!, /last complete sync: site-a at \d{4}-\d\d-\d\dT/);
    const hostSync = (value: string) => {
      const c = { ...cfgRo, views: { ...cfgRo.views, hosts: { ...cfgRo.views.hosts!, declaredCompleteness: 'unknown' as const,
        sync: { object: 'sync_status', scopeField: 'scope', stateField: 'last_state', successValue: 'success', completedAtField: 'last_complete_at', activeField: 'active', withinDays: 3, scopeFilter: { field: 'scope', value } } } } };
      return Object.fromEntries(inventoryTools(c, pgDb(c)).map((x) => [x.name, x]));
    };
    const ha = await call(hostSync('site-a'), 'count_assets', { view: 'hosts' });
    assert.equal(ha.count.value, 4); assert.equal(ha.coverage.source, 'full');
    assert.match(ha.coverage.reason!, /last complete sync: site-a at /); assert.ok(!ha.coverage.reason!.includes('site-b'));
    const hb = await call(hostSync('site-b'), 'list_assets', { view: 'hosts', limit: 2 });
    assert.equal(hb.coverage.source, 'partial');
    assert.match(hb.coverage.reason!, /site-b: last sync ended as "incomplete" \(last complete sync /);
    const hn = await call(hostSync("none'; --"), 'count_assets', { view: 'hosts' });
    assert.equal(hn.coverage.source, 'unknown'); assert.equal(hn.count.value, 4);
  });

  await t.test('relations and history', async () => {
    const rel = await call(ro, 'asset_relations', { relation: 'host_bmc', name_or_ip: 'esx-01' });
    assert.equal(rel.count.value, 1);
    const win = (start: string, end: string) => ({ start: start + 'T00:00:00Z', end: end + 'T00:00:00Z' });
    const loc = await call(ro, 'location_history', { vm: 'web-01', window: win('2026-01-05', '2026-01-15') });
    assert.equal(loc.count.value, 2); assert.equal(loc.status, 'ok'); assert.equal(loc.coverage.source, 'full');
    const early = await call(ro, 'location_history', { vm: 'web-01', window: win('2025-12-01', '2026-01-02') });
    assert.equal(early.coverage.source, 'partial'); assert.match(early.coverage.reason!, /history starts at/);
    // the history goes on to the end of February, web-01 was last recorded on Jan 20
    const after = await call(ro, 'location_history', { vm: 'web-01', window: win('2026-01-15', '2026-02-10') });
    assert.equal(after.status, 'partial'); assert.match(after.coverage.reason!, /last recorded at 2026-01-20/);
    const gap = await call(ro, 'location_history', { vm: 'web-02', window: win('2026-01-06', '2026-01-18') });
    assert.equal(gap.status, 'partial'); assert.match(gap.coverage.reason!, /from 2026-01-08T00:00:00.000Z to 2026-01-12/);
    // never in the history, although other VMs have older records
    const never = await call(ro, 'location_history', { vm: 'db-01', window: win('2026-01-05', '2026-01-15') });
    assert.equal(never.status, 'not_found'); assert.equal(never.reason?.code, 'not_in_history');
    // one name, two VMs at different times
    const reuse = await call(ro, 'location_history', { vm: 'reuse', window: win('2026-01-02', '2026-01-19') });
    assert.equal(reuse.status, 'ambiguous'); assert.deepEqual(reuse.facts.map((x) => x.key).sort(), ['vm-090', 'vm-091']);
    const chosen = await call(ro, 'location_history', { vm: 'reuse', vm_key: 'vm-091', window: win('2026-01-02', '2026-01-19') });
    assert.equal(chosen.count.value, 1);
    assert.ok(chosen.facts.every((x) => x.vm_id === 'vm-091'), 'only the chosen VM');
    const inside = await call(ro, 'location_history', { vm: 'reuse', window: win('2026-01-10', '2026-01-15') });
    assert.equal(inside.status, 'ok'); assert.ok(inside.limitations.some((l) => l.includes('1 other VM')));
    // a renamed VM: asked by its new name, its records under the old name are included; the other VM that took
    // the old name later is not
    const renamed = await call(ro, 'location_history', { vm: 'newname', window: win('2026-01-01', '2026-01-21') });
    assert.equal(renamed.count.value, 2); assert.equal(renamed.status, 'ok');
    assert.ok(renamed.facts.every((x) => x.vm_id === 'vm-093'));
    assert.ok(renamed.limitations.some((l) => l.includes('several names')));
    const byOld = await call(ro, 'location_history', { vm: 'oldname', window: win('2026-01-01', '2026-02-15') });
    assert.equal(byOld.status, 'ambiguous'); assert.deepEqual(byOld.facts.map((x) => x.key).sort(), ['vm-093', 'vm-094']);
    const chosenOld = await call(ro, 'location_history', { vm: 'oldname', vm_key: 'vm-093', window: win('2026-01-01', '2026-02-15') });
    assert.equal(chosenOld.count.value, 2);
    assert.ok(chosenOld.facts.every((x) => x.vm_id === 'vm-093'));
    const byOldIp = await call(ro, 'location_history', { vm: '192.0.2.93', window: win('2026-01-01', '2026-01-21') });
    assert.equal(byOldIp.count.value, 2, 'found by the old address, all records of the VM');
    const wrongKey = await call(ro, 'location_history', { vm: 'newname', vm_key: 'vm-094', window: win('2026-01-01', '2026-02-15') });
    assert.equal(wrongKey.status, 'not_found', 'a key that never carried the name is not used');
    // a gap at the start of the window, while the VM's first record lies before the window
    const edge = await call(ro, 'location_history', { vm: 'web-02', window: win('2026-01-09', '2026-01-18') });
    assert.equal(edge.status, 'partial'); assert.match(edge.coverage.reason!, /from 2026-01-09T00:00:00.000Z to 2026-01-12/);
    const hostVms = await call(ro, 'host_vm_history', { host: 'esx-02.example.local', window: win('2026-01-12', '2026-01-13') });
    // VM records cover the window, but the history cannot show that every VM on the host was recorded
    assert.equal(hostVms.count.value, 4); assert.equal(hostVms.status, 'partial');
    assert.match(hostVms.coverage.reason!, /^VM records of this host cover the whole window; the list holds the VMs recorded on this host; whether every VM it carried was recorded is not known/);
    // one VM recorded throughout, another with a break: the covered time is said, the list is not called complete
    const mixed = await call(ro, 'host_vm_history', { host: 'esx-02.example.local', window: win('2026-01-05', '2026-01-20') });
    assert.equal(mixed.status, 'partial'); assert.match(mixed.coverage.reason!, /cover the whole window.*is not known/);
    // an address used twice with another one in between: the candidate shows two periods, not one from Jan 1 to 20
    const twice = await call(ro, 'location_history', { vm: '192.0.2.85', window: win('2026-01-08', '2026-01-10') });
    assert.equal(twice.status, 'ambiguous'); assert.equal(twice.reason?.code, 'matched_outside_window');
    assert.deepEqual(twice.facts[0]!.carriedPeriods, [
      { from: '2026-01-01T00:00:00.000Z', to: '2026-01-02T00:00:00.000Z' }, { from: '2026-01-19T00:00:00.000Z', to: '2026-01-20T00:00:00.000Z' }]);
    assert.match(twice.reason!.message, /from 2026-01-01T00:00:00.000Z to 2026-01-02T00:00:00.000Z, from 2026-01-19T00:00:00.000Z to 2026-01-20T00:00:00.000Z \(with breaks/);
    // a break of one day (shorter than maxGapHours) with another address: still two periods, not Jan 1 to Jan 4
    const shortWin = { start: '2026-01-02T06:00:00Z', end: '2026-01-02T18:00:00Z' };
    const short = await call(ro, 'location_history', { vm: '192.0.2.83', window: shortWin });
    assert.equal(short.status, 'ambiguous'); assert.equal(short.reason?.code, 'matched_outside_window');
    assert.deepEqual(short.facts[0]!.carriedPeriods, [
      { from: '2026-01-01T00:00:00.000Z', to: '2026-01-02T00:00:00.000Z' }, { from: '2026-01-03T00:00:00.000Z', to: '2026-01-04T00:00:00.000Z' }]);
    const shortChosen = await call(ro, 'location_history', { vm: '192.0.2.83', vm_key: 'vm-100', window: shortWin });
    assert.equal(shortChosen.count.value, 1); assert.equal(Date.parse(String(shortChosen.facts[0]!.from)), Date.parse('2026-01-02T00:00:00Z'), 'the record of the other address, Jan 2');
    assert.ok(shortChosen.limitations.some((l) => l.includes('from 2026-01-01T00:00:00.000Z to 2026-01-02T00:00:00.000Z, from 2026-01-03') && l.includes('not in the window')));
    // 210 matching records: the ones nearest the window are read, even when they are not among the first 200 by time
    const far = await call(ro, 'location_history', { vm: '192.0.2.89', window: { start: '2026-02-20T03:00:00Z', end: '2026-02-20T05:00:00Z' } });
    assert.equal(far.status, 'ambiguous'); assert.equal(far.reason?.code, 'matched_outside_window');
    const farPeriods = far.facts[0]!.carriedPeriods as Array<{ from: string; to: string }>;
    assert.equal(farPeriods.length, 5); assert.equal(far.facts[0]!.carriedPeriodsComplete, false);
    assert.ok(farPeriods.some((p) => p.from === '2026-02-20T00:00:00.000Z') && farPeriods.some((p) => p.from === '2026-02-20T06:00:00.000Z'), JSON.stringify(farPeriods));
    assert.match(far.reason!.message, /from the 200 matching records nearest it/);
    const twiceChosen = await call(ro, 'location_history', { vm: '192.0.2.85', vm_key: 'vm-099', window: win('2026-01-08', '2026-01-10') });
    assert.equal(twiceChosen.status, 'ok'); assert.equal(twiceChosen.count.value, 1);
    assert.ok(twiceChosen.limitations.some((l) => l.includes('to 2026-01-02T00:00:00.000Z, from 2026-01-19') && l.includes('not in the window')));
    // an address is taken by when it was carried: in January 192.0.2.81 belonged to no VM
    const jan81 = await call(ro, 'location_history', { vm: '192.0.2.81', window: win('2026-01-01', '2026-01-31') });
    assert.equal(jan81.status, 'ambiguous'); assert.equal(jan81.reason?.code, 'matched_outside_window');
    assert.deepEqual(jan81.facts.map((x) => x.key).sort(), ['vm-096', 'vm-097']);
    const feb81 = await call(ro, 'location_history', { vm: '192.0.2.81', window: win('2026-02-01', '2026-02-10') });
    assert.equal(feb81.status, 'ok'); assert.ok(feb81.facts.every((x) => x.vm_id === 'vm-096'));
    // the user confirms vm-096 and asks about January on purpose: its January records, with the confirmation said
    const janChosen = await call(ro, 'location_history', { vm: '192.0.2.81', vm_key: 'vm-096', window: win('2026-01-01', '2026-01-31') });
    assert.equal(janChosen.count.value, 1); assert.ok(janChosen.facts.every((x) => x.vm_id === 'vm-096'));
    assert.ok(janChosen.limitations.some((l) => l.includes('not in the window')));
    // one VM only, but it had the new address only after the window: still asked, not assumed
    const before = await call(ro, 'location_history', { vm: '192.0.2.95', window: win('2026-01-01', '2026-01-09') });
    assert.equal(before.status, 'ambiguous'); assert.equal(before.reason?.code, 'matched_outside_window');
    assert.deepEqual(before.facts.map((x) => x.key), ['vm-093']);
    // a host with no VM record for 17 days: the VMs listed are not claimed to be the whole period
    const hostGap = await call(ro, 'host_vm_history', { host: 'esx-03.example.local', window: win('2026-01-01', '2026-01-20') });
    assert.equal(hostGap.status, 'partial'); assert.equal(hostGap.count.value, 2);
    assert.match(hostGap.coverage.reason!, /no VM recorded on this host from 2026-01-02T00:00:00.000Z to 2026-01-19/);
  });

  await t.test('rc.17: empty / not_empty filters, similar names when resolve finds nothing, where a view is filled from', async () => {
    // a third view (inv.box) with empty values of every type and close names; note is a hidden name field
    const bc = inventoryConfigSchema.parse({ ...cfgRo, views: { ...cfgRo.views, boxes: {
      object: 'v_boxes', label: 'Storage boxes', key: 'box_id',
      fields: { box_id: 'string', box_name: 'string', addr: 'ip', serial: 'string', slots: 'number', seen_at: 'date', note: 'string' },
      hiddenFields: ['note'], nameFields: ['box_name', 'note'], ipFields: ['addr'],
    } } });
    const bx = Object.fromEntries(inventoryTools(bc, spy(pgDb(bc))).map((x) => [x.name, x]));
    const count = async (view: string, filters: unknown[], group_by?: string[]) => call(bx, 'count_assets', { view, filters, ...(group_by ? { group_by } : {}) });
    // each type: NULL is empty; for text '' is empty too
    for (const [field, empty] of [['serial', 2], ['addr', 2], ['slots', 2], ['seen_at', 2], ['box_name', 0]] as const) {
      const e = await count('boxes', [{ field, op: 'empty' }]);
      const n = await count('boxes', [{ field, op: 'not_empty' }]);
      assert.deepEqual([e.status, n.status], ['ok', 'ok'], field);
      assert.deepEqual([e.count.value, n.count.value], [empty, 4 - empty], field);
    }
    // a hidden field filters by emptiness too: note is NULL for b-2 and '' for b-3
    assert.equal((await count('boxes', [{ field: 'note', op: 'empty' }])).count.value, 2);
    // with group_by: the rows without an address, by serial ('' and NULL are two groups)
    const g = await count('boxes', [{ field: 'addr', op: 'empty' }], ['serial']);
    assert.equal(g.count.value, 2);
    assert.deepEqual(g.facts.map((x) => JSON.stringify(x)).sort(), [{ group: { serial: '' }, count: 1 }, { group: { serial: null }, count: 1 }].map((x) => JSON.stringify(x)).sort());
    // combined with another filter, and in list
    assert.equal((await count('boxes', [{ field: 'addr', op: 'empty' }, { field: 'slots', op: 'not_empty' }])).count.value, 1);
    const l = await call(bx, 'list_assets', { view: 'boxes', filters: [{ field: 'serial', op: 'empty' }], fields: ['box_id'], order_by: { field: 'box_id', direction: 'asc' } });
    assert.deepEqual(l.facts, [{ box_id: 'b-2' }, { box_id: 'b-3' }]);
    // the VMs without an IP (60 bulk VMs), with group_by, through the synced view
    const noIp = await count('vms', [{ field: 'ip', op: 'empty' }], ['cluster']);
    assert.equal(noIp.count.value, 60); assert.deepEqual(noIp.facts, [{ group: { cluster: 'cl-c' }, count: 60 }]);
    assert.equal((await count('vms', [{ field: 'ip', op: 'not_empty' }])).count.value, 6);
    // a refused empty-looking value says how to ask for rows without an address
    const bad = await count('vms', [{ field: 'ip', op: 'eq', value: 'null' }]);
    assert.deepEqual([bad.status, bad.reason?.code], ['invalid_param', 'invalid_filter']);
    assert.match(bad.reason!.message, /ip fields take eq or in with an IPv4 address; rows with no address are found with op "empty"/);
    // where a view is filled from
    assert.match(noIp.coverage.reason!, /; this view is filled by automatic sync; the sync scopes in this reason are the ones that fill it$/);
    assert.match(g.coverage.reason!, /; no sync status is configured for this view, so this reason gives no sync time$/);

    const resolve = (name_or_ip: string) => call(bx, 'resolve_asset', { name_or_ip });
    const SEARCHED = '(searched: Virtual machines, Hosts, Storage boxes); this says nothing about whether it exists';
    // one character short of a name: the close names, closest first
    const typo = await resolve('SRV-AB-00');
    assert.deepEqual([typo.status, typo.reason?.code], ['not_found', 'not_in_inventory']);
    assert.deepEqual(typo.facts.map((x) => x.similarName), ['srv-ab-001', 'srv-ab-002', 'srv-ab-1']);
    assert.deepEqual(typo.facts[0], { similarName: 'srv-ab-001', views: ['boxes'], labels: ['Storage boxes'] });
    assert.equal(typo.reason!.message, `"SRV-AB-00" is not in the granted inventory views ${SEARCHED}. No exact match; similar names: srv-ab-001, srv-ab-002, srv-ab-1 (ask which one is meant)`);
    // one character wrong
    assert.deepEqual((await resolve('srv-ab-0o1')).facts.map((x) => x.similarName), ['srv-ab-001', 'srv-ab-002']);
    // a name with something added: the name inside it
    assert.deepEqual((await resolve('storage-01-old')).facts.map((x) => x.similarName), ['storage-01']);
    // a shortened name
    assert.deepEqual((await resolve('storag')).facts.map((x) => x.similarName), ['storage-01']);
    // "dup" and "DUP" are one entry
    const dup = await resolve('dupx');
    assert.equal(dup.facts.length, 1); assert.equal(String(dup.facts[0]!.similarName).toLowerCase(), 'dup'); assert.deepEqual(dup.facts[0]!.views, ['vms']);
    // nothing close
    const none = await resolve('zzz-nothing-9');
    assert.deepEqual(none.facts, []);
    assert.equal(none.reason!.message, `"zzz-nothing-9" is not in the granted inventory views ${SEARCHED}. No similar name either`);
    // a hidden name field is never suggested (its exact value still resolves)
    assert.equal((await resolve('secret-box-nam')).reason!.message, `"secret-box-nam" is not in the granted inventory views ${SEARCHED}. No similar name either`);
    assert.equal((await resolve('secret-box-name')).status, 'ok');
    // an IP that is not there: no similar-name statement
    const before = statements.length;
    const ip = await resolve('192.0.2.250');
    assert.equal(ip.status, 'not_found'); assert.deepEqual(ip.facts, []);
    assert.equal(ip.reason!.message, `"192.0.2.250" is not in the granted inventory views ${SEARCHED}`);
    assert.equal(statements.length - before, 1);
    assert.ok(statements.every((s) => /^\s*(WITH|SELECT)\b/i.test(s)));
  });

  await t.test('every statement ran read only; an over-privileged account still writes nothing', async () => {
    const over = toolsOf(pgDb(cfgOver));
    for (const [name, args] of [
      ['resolve_asset', { name_or_ip: "web-01'); DELETE FROM inv.vm; --" }],
      ['list_assets', { view: 'vms', filters: [{ field: 'vm_name', op: 'eq', value: "x'; UPDATE inv.vm SET cpu = 0; --" }] }],
      ['count_assets', { view: 'vms', filters: [{ field: 'cluster', op: 'in', value: ['a); TRUNCATE inv.vm; --'] }] }],
      ['asset_relations', { relation: 'host_bmc', name_or_ip: 'esx-01' }],
      ['location_history', { vm: 'web-01', window: { last: '30d' } }],
    ] as const) {
      const r = await call(over, name, args as Record<string, unknown>);
      // web-01 carried its name only in January: the last 30 days give the candidates to confirm (ambiguous)
      assert.ok(['ok', 'partial', 'not_found', 'invalid_param', 'ambiguous'].includes(r.status), name + ' ' + r.status);
    }
    assert.ok(statements.length > 0);
    assert.ok(statements.every((s) => /^\s*(WITH|SELECT)\b/i.test(s)), 'only SELECT statements');
    // prove the transaction mode: a write inside readOnly() is refused by the database itself
    await assert.rejects(pgDb(cfgOver).readOnly(2000, (run) => run({ text: 'DELETE FROM inv.vm', values: [] })), (e: Error & { code?: string }) => e.code === 'write_refused');
    assert.equal(await checksum(a), before);
  });

  await t.test('permission and timeout failures become failed results', async () => {
    await a.query('REVOKE SELECT ON inv.v_hosts FROM ops_ro');
    const r = await call(ro, 'count_assets', { view: 'hosts' });
    assert.equal(r.status, 'failed'); assert.equal(r.reason?.code, 'source_permission_denied');
    const slowCfg = { ...cfgRo, limits: { ...cfgRo.limits, statementTimeoutMs: 100 } };
    const slow = await pgDb(slowCfg).readOnly(100, (run) => run({ text: 'SELECT pg_sleep(2)', values: [] })).then(() => 'none', (e) => e.code);
    assert.equal(slow, 'timeout');
  });

  await a.end();
});
