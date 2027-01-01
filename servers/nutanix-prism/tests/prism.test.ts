// nutanix-prism against fake Prism Element clusters (synthetic data only).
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
import { makeRuntime, runTool, startServer, type ToolDef } from '../../../shared/src/server.ts';
import type { ToolResult } from '../../../shared/src/result.ts';
import { assertSchema, commonConfig, tempDir } from '../../../shared/tests/helpers.ts';
import { prismClient } from '../src/client.ts';
import { prismConfigSchema, type PrismConfig } from '../src/config.ts';
import { fillMessage, packState, PART_CLUSTERS, prismTools } from '../src/tools.ts';
import { CursorCodec, MAX_CURSOR } from '../../../shared/src/cursor.ts';
import { startFakePrism, syntheticCluster, T0, US, uuid, type FakePrism, type Row } from './fake-prism.ts';
import { makeCert } from '../../../shared/tests/cert.ts';
import { sourceFetch } from '../src/client.ts';

const TOKEN_OPS = 'test-token-ops-0123456789abcdef';
const TOKEN_A = 'test-token-team-a-0123456789abcdef';
const TOKEN_NONE = 'test-token-none-0123456789abcdef';
const PRISM_USER = 'viewer-test';
const PRISM_PASS = 'test-prism-password-not-real';
const HOUR = { start: '2026-01-01T00:00:00Z', end: '2026-01-01T01:00:00Z' };

interface Env { a: FakePrism; b: FakePrism; cfg: PrismConfig; common: CommonConfig; call: (name: string, args: Record<string, unknown>, who?: number) => Promise<ToolResult>; close(): Promise<void> }

async function setup(over: { prism?: Partial<PrismConfig['prism']>; cfg?: Partial<PrismConfig>; common?: Partial<CommonConfig>; many?: number; now?: () => number } = {}): Promise<Env> {
  const a = await startFakePrism(syntheticCluster(1, 'prod-a'));
  const b = await startFakePrism(syntheticCluster(2, 'prod-b'));
  const dir = tempDir();
  writeFileSync(join(dir, 'user'), PRISM_USER);
  writeFileSync(join(dir, 'pass'), PRISM_PASS);
  const common: CommonConfig = commonConfig(dir, {
    callers: [
      { name: 'ops', tokenSha256: sha256Hex(TOKEN_OPS), tools: ['*'], scopes: { clusters: ['*'] } },
      { name: 'team-a', tokenSha256: sha256Hex(TOKEN_A), tools: ['host_state', 'vm_state', 'alerts'], scopes: { clusters: ['prod-a'] } },
      { name: 'no-scope', tokenSha256: sha256Hex(TOKEN_NONE), tools: ['*'], scopes: {} },
    ],
    ...(over.common ?? {}),
  });
  // more clusters with the longest names, all answered by the first fake (same identity)
  const many = Object.fromEntries(Array.from({ length: over.many ?? 0 }, (_, i) => [`m${String(i).padStart(2, '0')}-${'x'.repeat(59)}`, { url: a.url, clusterUuid: a.cluster.uuid }]));
  const cfg = prismConfigSchema.parse({
    common,
    prism: { usernameFile: join(dir, 'user'), passwordFile: join(dir, 'pass'), requestTimeoutMs: 3000, ...(over.prism ?? {}) },
    clusters: {
      'prod-a': { url: a.url, clusterUuid: a.cluster.uuid, description: 'first synthetic cluster' },
      'prod-b': { url: b.url + '/', clusterUuid: b.cluster.uuid },
      ...many,
    },
    ...(over.cfg ?? {}),
  });
  const rt = makeRuntime(common);
  const tools = Object.fromEntries(prismTools(cfg, prismClient(cfg), over.now ? { now: over.now } : {}).map((t) => [t.name, t])) as Record<string, ToolDef>;
  const call = async (name: string, args: Record<string, unknown>, who = 0): Promise<ToolResult> => {
    const r = await runTool(tools[name]!, args, toCaller(common.callers[who]!), common, rt);
    assertSchema(r);
    const text = JSON.stringify(r);
    assert.ok(!text.includes(PRISM_PASS) && !text.includes('hunter2'), 'credentials and source error text never appear in a result');
    return r;
  };
  return { a, b, cfg, common, call, close: async () => { await a.close(); await b.close(); } };
}

const f = (r: ToolResult, i = 0) => r.facts[i] as Record<string, unknown>;

test('config: https or loopback http only, no user info, a cluster UUID', () => {
  const dir = tempDir();
  const base = { common: commonConfig(dir), prism: { usernameFile: 'u', passwordFile: 'p' } };
  const ok = (url: string, clusterUuid = uuid(1, 'c')) => prismConfigSchema.safeParse({ ...base, clusters: { x: { url, clusterUuid } } }).success;
  assert.equal(ok('https://prism.example.local:9440'), true);
  assert.equal(ok('http://127.0.0.1:9440'), true);
  assert.equal(ok('http://prism.example.local:9440'), false);
  assert.equal(ok('https://user:pw' + '@prism.example.local:9440'), false);
  assert.equal(ok('https://prism.example.local:9440/?x=1'), false);
  assert.equal(ok('https://prism.example.local:9440', 'not-a-uuid'), false);
  assert.equal(prismConfigSchema.safeParse({ ...base, clusters: {} }).success, false);
  assert.equal(prismConfigSchema.safeParse({ ...base, prism: { ...base.prism, pageSize: 500 } , clusters: { x: { url: 'https://p.example.local', clusterUuid: uuid(1, 'c') } } }).success, false);
});

test('cluster_summary: both clusters, hosts by state, VMs by power, Basic auth on every request', async () => {
  const e = await setup();
  try {
    const r = await e.call('cluster_summary', {});
    assert.equal(r.status, 'ok');
    assert.equal(r.facts.length, 2);
    const a = f(r);
    assert.equal(a.cluster, 'prod-a');
    assert.equal(a.version, '6.10.1');
    assert.deepEqual(a.hosts, { total: 3, complete: true, byState: { NORMAL: 2, kDegraded: 1 }, inMaintenance: 1, degraded: 1 });
    assert.deepEqual(a.vms, { total: 4, complete: true, byPowerState: { on: 3, off: 1 } });
    assert.equal(r.coverage.source, 'full');
    assert.deepEqual(r.coverage.targets, { asked: 2, queried: 2, failed: 0, notAttempted: 0 });
    const want = 'Basic ' + Buffer.from(`${PRISM_USER}:${PRISM_PASS}`).toString('base64');
    assert.ok(e.a.requests.length > 0 && e.a.requests.every((q) => q.auth === want));
  } finally { await e.close(); }
});

test('cluster_summary: a host whose maintenance state is not known, or whose degraded flag is not true or false, makes those counts lower bounds', async () => {
  const e = await setup();
  try {
    const row = e.a.hosts[0]!;
    const keep = { ...row };
    // a flag that is not true/false/null; or null with a hypervisor state that does not tell (not the AHV normal one)
    for (const [bad, hv] of [['true', 'kAcropolisNormal'], [{ v: true }, 'kAcropolisNormal'], [1, 'kAcropolisNormal'], [null, null], [null, 'kSomethingElse'], [undefined, undefined]] as const) {
      row.host_in_maintenance_mode = bad as unknown;
      row.hypervisor_state = hv as unknown;
      const r = await e.call('cluster_summary', { cluster: 'prod-a' });
      const label = JSON.stringify(bad);
      assert.equal((f(r).hosts as Row).complete, false, label);
      assert.equal(r.status, 'partial', label);
      assert.ok(r.limitations.some((l) => /maintenance or degraded state Prism does not give/.test(l)), label);
      Object.assign(row, keep);
    }
    row.is_degraded = 'yes';
    assert.equal((f(await e.call('cluster_summary', { cluster: 'prod-a' })).hosts as Row).complete, false);
    Object.assign(row, keep);
    assert.equal((f(await e.call('cluster_summary', { cluster: 'prod-a' })).hosts as Row).complete, true);
  } finally { await e.close(); }
});

// one rule for maintenance in every tool (O-3, from AOS 6.5: 21 of 26 hosts with a null flag, all kAcropolisNormal)
test('maintenance: a null flag with the AHV hypervisor normal is "not in maintenance" in both tools; a hypervisor in maintenance is "in maintenance" whatever the flag', async () => {
  const e = await setup();
  try {
    const [h0, h1] = [e.a.hosts[0]!, e.a.hosts[1]!];
    const keep = [{ ...h0 }, { ...h1 }];
    h0.host_in_maintenance_mode = null; h0.hypervisor_state = 'kAcropolisNormal';
    delete h1.host_in_maintenance_mode; h1.hypervisor_state = 'kAcropolisNormal';
    let s = await e.call('cluster_summary', { cluster: 'prod-a' });
    assert.equal(s.status, 'ok');
    assert.equal((f(s).hosts as Row).complete, true);
    assert.equal((f(s).hosts as Row).inMaintenance, 0);
    let h = await e.call('host_state', { cluster: 'prod-a' });
    assert.equal(h.status, 'ok');
    assert.equal(h.coverage.source, 'full');
    assert.deepEqual(h.facts.slice(0, 2).map((x) => x.maintenanceMode), [false, false]);
    for (const hv of ['kEnteredMaintenanceMode', 'kEnteringMaintenanceMode']) {
      h0.host_in_maintenance_mode = false; h0.hypervisor_state = hv;
      s = await e.call('cluster_summary', { cluster: 'prod-a' });
      assert.equal((f(s).hosts as Row).inMaintenance, 1, hv);
      assert.equal((f(s).hosts as Row).complete, true, hv);
      h = await e.call('host_state', { host: String(h0.name) });
      assert.equal(h.facts[0]!.maintenanceMode, true, hv);
    }
    // not known: null with no hypervisor state; host_state says so, as cluster_summary does
    h0.host_in_maintenance_mode = null; h0.hypervisor_state = null;
    h = await e.call('host_state', { cluster: 'prod-a' });
    assert.equal(h.status, 'partial');
    assert.equal(h.coverage.source, 'partial');
    assert.equal(h.facts[0]!.maintenanceMode, null);
    assert.ok(h.limitations.some((l) => /1 host\(s\) listed have a maintenance or degraded state that Prism does not give/.test(l)));
    h = await e.call('host_state', { host: String(h0.name) });
    assert.equal(h.status, 'partial');
    h0.is_degraded = null; h0.host_in_maintenance_mode = false;
    assert.equal((await e.call('host_state', { cluster: 'prod-a' })).status, 'partial', 'a null degraded flag');
    Object.assign(h0, keep[0]); Object.assign(h1, keep[1]);
    assert.equal((await e.call('host_state', { cluster: 'prod-a' })).status, 'ok');
  } finally { await e.close(); }
});

test('Element and Central are kept apart: a wrong cluster UUID fails that cluster; rows of another cluster are not counted', async () => {
  const e = await setup();
  try {
    e.b.cluster = { ...e.b.cluster, uuid: uuid(99, 'c') };
    const r = await e.call('cluster_summary', {});
    assert.equal(r.status, 'partial');
    assert.equal(r.facts.length, 1);
    assert.equal(r.coverage.targets?.failed, 1);
    assert.equal((r.coverage.targets?.items?.[0] as Row).code, 'source_identity');
    const one = await e.call('cluster_summary', { cluster: 'prod-b' });
    assert.equal(one.status, 'failed');
    assert.equal(one.reason?.code, 'source_identity');
    // an endpoint that answers with rows of two clusters (as a Prism Central would)
    const other = syntheticCluster(3, 'prod-c');
    e.a.hosts = [...e.a.hosts, ...other.hosts];
    e.a.alerts = [...e.a.alerts, ...other.alerts];
    e.a.tasks = [...e.a.tasks, ...other.tasks];
    const h = await e.call('host_state', { cluster: 'prod-a' });
    assert.equal(h.status, 'partial');
    assert.equal(h.count.value, 3);
    assert.equal(h.count.precision, 'lower_bound');
    assert.ok(h.limitations.some((l) => /another cluster/.test(l)));
    const al = await e.call('alerts', { cluster: 'prod-a', window: HOUR });
    assert.equal(al.count.precision, 'lower_bound');
    assert.equal(al.status, 'partial');
    const t = await e.call('recent_tasks', { cluster: 'prod-a', window: HOUR });
    assert.equal(t.count.value, 2);
    assert.equal(t.count.precision, 'lower_bound');
  } finally { await e.close(); }
});

test('host_state: by name, address or UUID; list; not found; same name in two clusters', async () => {
  const e = await setup();
  try {
    for (const q of ['NODE-12', '192.0.2.12', '198.51.100.12', '203.0.113.12', e.a.hosts[1]!.uuid as string]) {
      const r = await e.call('host_state', { host: q });
      assert.equal(r.status, 'ok', q);
      assert.equal(f(r).name, 'node-12');
      assert.equal(f(r).maintenanceMode, true);
      assert.equal(f(r).cvmAddress, '198.51.100.12');
    }
    const all = await e.call('host_state', {});
    assert.equal(all.count.value, 6);
    assert.equal(all.count.precision, 'exact');
    const none = await e.call('host_state', { host: 'node-99' });
    assert.equal(none.status, 'not_found');
    e.b.hosts[0]!.name = 'node-11';
    const amb = await e.call('host_state', { host: 'node-11' });
    assert.equal(amb.status, 'ambiguous');
    assert.deepEqual(amb.facts.map((x) => (x as Row).cluster).sort(), ['prod-a', 'prod-b']);
  } finally { await e.close(); }
});

test('scope: a caller sees only its clusters; another cluster is not even named', async () => {
  const e = await setup();
  try {
    const r = await e.call('host_state', {}, 1);
    assert.equal(r.count.value, 3);
    assert.ok(r.facts.every((x) => (x as Row).cluster === 'prod-a'));
    const out = await e.call('host_state', { cluster: 'prod-b' }, 1);
    assert.equal(out.status, 'invalid_param');
    assert.ok(!out.reason!.message.includes('prod-b'));
    assert.equal((await e.call('host_state', { host: 'node-21' }, 1)).status, 'not_found');
    assert.equal((await e.call('cluster_summary', {}, 1)).status, 'denied');
    assert.equal((await e.call('host_state', {}, 2)).reason?.code, 'scope_not_granted');
  } finally { await e.close(); }
});

test('lists: several pages; a total that changes, a failed later page, a repeated page and the page limit are all reported', async () => {
  const e = await setup({ prism: { pageSize: 2, maxPages: 5 } });
  try {
    const ok = await e.call('host_state', { cluster: 'prod-a' });
    assert.equal(ok.count.precision, 'exact');
    assert.equal(e.a.requests.filter((q) => q.path === '/hosts').length, 2);

    e.a.edit = (p, q, b) => (p === '/hosts' && q.page === '2' ? { ...b, metadata: { ...b.metadata, grand_total_entities: 4 } } : b);
    const changed = await e.call('host_state', { cluster: 'prod-a' });
    assert.equal(changed.count.precision, 'lower_bound');
    assert.ok(changed.limitations.some((l) => /total changed/.test(l)));

    e.a.edit = (_p, _q, b) => b;
    e.a.fail = (p, q) => (p === '/hosts' && q.page === '2' ? 500 : undefined);
    const later = await e.call('host_state', { cluster: 'prod-a' });
    assert.equal(later.status, 'partial');
    assert.equal(later.count.value, 2);
    assert.equal(later.count.precision, 'lower_bound');
    assert.ok(later.limitations.some((l) => /page 2 failed/.test(l)));
    e.a.fail = (p, q) => (p === '/hosts' && q.page === '1' ? 500 : undefined);
    const first = await e.call('host_state', { cluster: 'prod-a' });
    assert.equal(first.status, 'failed');
    assert.equal(first.reason?.code, 'source_error');
    assert.ok(!first.reason!.message.includes('hunter2'));

    e.a.fail = () => undefined;
    e.a.edit = (p, q, b) => (p === '/hosts' && q.page === '2' ? { ...b, entities: e.a.hosts.slice(0, 2) } : b);
    const repeated = await e.call('host_state', { cluster: 'prod-a' });
    assert.equal(repeated.count.precision, 'lower_bound');
    assert.ok(repeated.limitations.some((l) => /repeated a page/.test(l)));

    e.a.edit = (_p, _q, b) => b;
    e.a.hosts = Array.from({ length: 12 }, (_, i) => ({ ...e.a.hosts[0]!, uuid: uuid(500 + i, 'b'), name: `node-x${i}` }));
    const capped = await e.call('host_state', { cluster: 'prod-a' });
    assert.equal(capped.count.value, 10);
    assert.equal(capped.coverage.truncated.byPages, true);
  } finally { await e.close(); }
});

test('lists: the VM list pages by offset with the number of rows actually received', async () => {
  const e = await setup({ prism: { pageSize: 3 } });
  try {
    e.a.vms = Array.from({ length: 7 }, (_, i) => ({ uuid: uuid(700 + i, 'd'), name: `vm-p${i}`, power_state: 'on', host_uuid: e.a.hosts[0]!.uuid }));
    const r = await e.call('vm_state', { host: 'node-11', cluster: 'prod-a' });
    assert.equal(r.count.value, 7);
    assert.equal(r.count.precision, 'exact');
    assert.deepEqual(e.a.requests.filter((q) => q.path === '/vms').map((q) => q.query.offset), ['0', '3', '6']);
    assert.ok(e.a.requests.filter((q) => q.path === '/vms').every((q) => q.query.include_vm_disk_config === 'false' && q.query.include_vm_nic_config === 'false'));
  } finally { await e.close(); }
});

test('vm_state: by name with its host; same name in two clusters; VMs on a host; not found', async () => {
  const e = await setup();
  try {
    const r = await e.call('vm_state', { vm: 'VM-PROD-A-2' });
    assert.equal(r.status, 'ok');
    assert.deepEqual([f(r).cluster, f(r).host, f(r).powerState, f(r).vcpus, f(r).memoryMb], ['prod-a', 'node-12', 'on', 2, 4096]);
    const amb = await e.call('vm_state', { vm: 'shared-name' });
    assert.equal(amb.status, 'ambiguous');
    const narrowed = await e.call('vm_state', { vm: 'shared-name', cluster: 'prod-b' });
    assert.equal(narrowed.status, 'ok');
    const onHost = await e.call('vm_state', { host: '192.0.2.11' });
    assert.deepEqual(onHost.facts.map((x) => (x as Row).name).sort(), ['shared-name', 'vm-prod-a-1']);
    assert.ok(onHost.limitations.some((l) => /powered off/.test(l)));
    assert.equal((await e.call('vm_state', { vm: 'nope' })).status, 'not_found');
    assert.equal((await e.call('vm_state', {})).status, 'invalid_param');
  } finally { await e.close(); }
});

test('alerts: half-open window, severities, per-host counts, filled and masked messages', async () => {
  const e = await setup();
  try {
    // one alert exactly at the window end: Prism returns it (inclusive end), the tool must not count it
    e.a.alerts.push({ ...e.a.alerts[0]!, id: 'alert-end', created_time_stamp_in_usecs: US(T0 + 3_600_000) });
    e.a.alerts[0]!.message = 'Disk {disk_id} failed; password=hunter2 was in the log';
    const r = await e.call('alerts', { cluster: 'prod-a', window: HOUR });
    assert.equal(r.status, 'ok');
    assert.equal(r.count.value, 3);
    assert.equal(r.count.precision, 'exact');
    assert.equal(r.coverage.source, 'unknown');
    const s = f(r);
    assert.deepEqual(s.bySeverity, { critical: 1, warning: 2 });
    assert.equal(s.clusterLevel, 1);
    assert.deepEqual((s.byHost as Row[]).map((h) => [h.host, h.alerts]), [['node-11', 1], ['node-12', 1]]);
    assert.deepEqual(r.facts.slice(1).map((x) => (x as Row).id), ['alert-1-4', 'alert-1-2', 'alert-1-1']);
    const crit = r.facts[3] as Row;
    assert.equal((crit.sourceText as Row).title, 'Disk 1 on node-11 is slow');
    assert.match(String((crit.sourceText as Row).message), /password=\[REDACTED\]/);
    assert.ok(r.limitations.some((l) => /sourceText fields hold text copied from Prism/.test(l)));
    assert.deepEqual([r.time.dataRange?.first, r.time.dataRange?.last], ['2026-01-01T00:10:00.000Z', '2026-01-01T00:40:00.000Z']);
    const info = await e.call('alerts', { cluster: 'prod-a', window: HOUR, severity: ['info'] });
    assert.equal(info.count.value, 1);
    const unresolved = await e.call('alerts', { cluster: 'prod-a', window: HOUR, resolved: false });
    assert.equal(unresolved.count.value, 2);
    const byHost = await e.call('alerts', { cluster: 'prod-a', window: HOUR, host: 'NODE-12' });
    assert.equal(byHost.count.value, 1);
    const limited = await e.call('alerts', { window: HOUR, limit: 2 });
    assert.equal(limited.count.value, 6);
    assert.equal(limited.facts.length, 3);
    assert.equal(limited.coverage.truncated.byRows, true);
    assert.equal(limited.status, 'partial');
  } finally { await e.close(); }
});

test('alerts: rows without a time or with an unknown severity, and repeated rows, make the count a lower bound', async () => {
  const e = await setup({ prism: { pageSize: 2 } });
  try {
    e.a.alerts.push({ ...e.a.alerts[0]!, id: 'alert-x', severity: 'kSomethingNew' });
    const unknown = await e.call('alerts', { cluster: 'prod-a', window: HOUR });
    assert.equal(unknown.count.precision, 'lower_bound');
    assert.ok(unknown.limitations.some((l) => /severity/.test(l)));
    e.a.alerts.pop();
    e.a.alerts.push({ ...e.a.alerts[0]!, id: 'alert-y', created_time_stamp_in_usecs: 'soon' });
    const noTime = await e.call('alerts', { cluster: 'prod-a', window: HOUR });
    assert.equal(noTime.count.precision, 'lower_bound');
    e.a.alerts.pop();
    e.a.edit = (p, q, b) => (p === '/alerts' && q.page === '2' ? { ...b, entities: [e.a.alerts[0]!, e.a.alerts[2]!] } : b);
    const dup = await e.call('alerts', { cluster: 'prod-a', window: HOUR });
    assert.equal(dup.count.precision, 'lower_bound');
    assert.ok(dup.limitations.some((l) => /came twice/.test(l)));
  } finally { await e.close(); }
});

test('recent_tasks: window, filters, masked messages, and a cut task list', async () => {
  const e = await setup();
  try {
    const r = await e.call('recent_tasks', { cluster: 'prod-a', window: HOUR });
    assert.equal(r.count.value, 2);
    assert.equal(r.count.precision, 'exact');
    assert.equal(r.coverage.source, 'full');
    assert.deepEqual(r.facts.map((x) => (x as Row).operation), ['VmMigrate', 'VmPowerOn']);
    const failed = r.facts[1] as Row;
    assert.equal(failed.status, 'failed');
    assert.match(String((failed.sourceText as Row).message), /token=\[REDACTED\]/);
    assert.equal((await e.call('recent_tasks', { cluster: 'prod-a', window: HOUR, status: 'succeeded' })).count.value, 1);
    assert.equal((await e.call('recent_tasks', { cluster: 'prod-a', window: HOUR, operation: 'vmmigrate' })).count.value, 1);
    // O-1: Prism writes the same operation with and without a leading k (AOS 6.5: VmMigrate and kVmMigrate in one cluster)
    e.a.tasks = [...e.a.tasks, { uuid: uuid(91, 'f'), cluster_uuid: e.a.cluster.uuid, operation_type: 'kVmMigrate', progress_status: 'kSucceeded', percentage_complete: 100, create_time_usecs: US(T0 + 50 * 60_000), entity_list: [] }];
    // every case of either form finds both (Codex P1-01: kvmmigrate, KVMMIGRATE and KVmMigrate found kVmMigrate in rc.11)
    for (const asked of ['VmMigrate', 'kVmMigrate', 'vmmigrate', 'VMMIGRATE', 'kvmmigrate', 'KVMMIGRATE', 'KVmMigrate', 'kVMMIGRATE']) {
      const m = await e.call('recent_tasks', { cluster: 'prod-a', window: HOUR, operation: asked });
      assert.equal(m.count.value, 2, asked);
      assert.equal(m.count.precision, 'exact', asked);
      assert.deepEqual(m.facts.map((x) => (x as Row).operation).sort(), ['VmMigrate', 'kVmMigrate'], asked);
    }
    assert.equal((await e.call('recent_tasks', { cluster: 'prod-a', window: HOUR, operation: 'kVmPowerOn' })).count.value, 1);
    assert.equal((await e.call('recent_tasks', { cluster: 'prod-a', window: HOUR, operation: 'Migrate' })).count.value, 0);
    assert.equal((await e.call('recent_tasks', { cluster: 'prod-a', window: HOUR, operation: 'mMigrate' })).count.value, 0);
    // a lower-case name of Prism's is never cut or extended: kitchen and itchen stay apart
    e.a.tasks = [...e.a.tasks, ...['kitchen', 'itchen'].map((op, i) => ({ uuid: uuid(92 + i, 'f'), cluster_uuid: e.a.cluster.uuid, operation_type: op, progress_status: 'Succeeded', create_time_usecs: US(T0 + (51 + i) * 60_000), entity_list: [] }))];
    for (const asked of ['kitchen', 'itchen', 'KITCHEN']) {
      const m = await e.call('recent_tasks', { cluster: 'prod-a', window: HOUR, operation: asked });
      assert.deepEqual(m.facts.map((x) => (x as Row).operation), [asked.toLowerCase()], asked);
    }
    const byName = await e.call('recent_tasks', { cluster: 'prod-a', window: HOUR, vm: 'vm-prod-a-2' });
    assert.equal(byName.count.value, 1);
    assert.equal((await e.call('recent_tasks', { cluster: 'prod-a', window: HOUR, vm: e.a.vms[0]!.uuid as string })).count.value, 1);
    const body = e.a.requests.find((q) => q.path === '/tasks/list')!.body as Row;
    assert.deepEqual(body, { include_completed: true, include_subtasks_info: true, count: 5000 });
    e.a.edit = (p, _q, b) => (p === '/tasks/list' ? { ...b, metadata: {} } : b);
    const noTotal = await e.call('recent_tasks', { cluster: 'prod-a', window: HOUR });
    assert.equal(noTotal.count.precision, 'lower_bound');
    assert.ok(noTotal.limitations.some((l) => /did not give the task total/.test(l)));
    e.a.edit = (_p, _q, b) => b;
    // Prism holds more tasks than the list limit
    const e2 = await setup({ prism: { maxTasks: 2 } });
    try {
      const cut = await e2.call('recent_tasks', { cluster: 'prod-a', window: HOUR });
      assert.equal(cut.count.precision, 'lower_bound');
      assert.equal(cut.coverage.source, 'partial');
      assert.ok(cut.limitations.some((l) => /lists 2 tasks, as many as the list limit \(2\)/.test(l)));
    } finally { await e2.close(); }
  } finally { await e.close(); }
});

test('recent_tasks: a list as long as the limit is possibly cut even though the totals Prism gives equal what it returned', async () => {
  // a real cluster, asked for 5 of its 1782 tasks, gave the newest 5 oldest first and both totals were 5: no total shows the cut
  const e = await setup({ prism: { maxTasks: 2 } });
  try {
    const r = await e.call('recent_tasks', { cluster: 'prod-a', window: HOUR });
    assert.equal(r.count.precision, 'lower_bound');
    assert.equal(r.coverage.source, 'partial');
    // the fake keeps the newest 2 of the 3 tasks (minutes 50 and 15); the range read is named, no end is claimed to be the missing one
    const note = r.limitations.find((l) => /as many as the list limit \(2\)/.test(l)) ?? '';
    assert.match(note, /more may exist and were not read/);
    assert.match(note, /2026-01-01T00:15:00\.000Z to 2026-01-01T00:50:00\.000Z/);
    assert.match(note, /raise prism\.maxTasks/);
    assert.ok(!/NEWEST|oldest tasks are the ones/.test(note));
    // the same cluster with room for all of it: exact
    const roomy = await setup();
    try { assert.equal((await roomy.call('recent_tasks', { cluster: 'prod-a', window: HOUR })).count.precision, 'exact'); } finally { await roomy.close(); }
  } finally { await e.close(); }
  // a list exactly as long as the limit is cut there as far as anyone can tell, even when Prism gives no total
  const e2 = await setup({ prism: { maxTasks: 3 } });
  try {
    e2.a.edit = (p, _q, b) => (p === '/tasks/list' ? { ...b, metadata: {} } : b);
    const r = await e2.call('recent_tasks', { cluster: 'prod-a', window: HOUR });
    assert.equal(r.count.precision, 'lower_bound');
    assert.ok(r.limitations.some((l) => /lists 3 tasks, as many as the list limit \(3\)/.test(l)));
  } finally { await e2.close(); }
  // the total may be in grand_total_entities while total_entities is the count of the page
  const e3 = await setup();
  try {
    e3.a.edit = (p, _q, b) => (p === '/tasks/list' ? { ...b, metadata: { total_entities: 3, grand_total_entities: 9 } } : b);
    const r = await e3.call('recent_tasks', { cluster: 'prod-a', window: HOUR });
    assert.equal(r.count.precision, 'lower_bound');
    assert.ok(r.limitations.some((l) => /lists 3 of the 9 tasks it says it holds/.test(l)));
    // a list that is complete and shorter than the limit stays exact
    e3.a.edit = (_p, _q, b) => b;
    assert.equal((await e3.call('recent_tasks', { cluster: 'prod-a', window: HOUR })).count.precision, 'exact');
  } finally { await e3.close(); }
});

test('recent_tasks: the subtasks of listed ADS tasks are read, within a cap, and checked against their parent', async () => {
  const e = await setup({ prism: { maxSubtaskReads: 3 } });
  try {
    const cu = e.a.cluster.uuid as string;
    const vm = e.a.vms[0]!.uuid as string;
    const [n1, n2] = [e.a.hosts[0]!.uuid as string, e.a.hosts[1]!.uuid as string];
    const parent = uuid(77, 'f');
    const sid = (i: number) => uuid(780 + i, 'f');
    const sub = (i: number, extra: Row = {}): Row => ({
      uuid: sid(i), cluster_uuid: cu, operation_type: 'kVmMigrate', progress_status: 'Succeeded', percentage_complete: 100, parent_task_uuid: parent,
      create_time_usecs: US(T0 + 30 * 60_000), complete_time_usecs: US(T0 + 31 * 60_000),
      entity_list: [{ entity_type: 'VM', entity_id: vm }, { entity_type: 'Node', entity_id: n1 }, { entity_type: 'Node', entity_id: n2 }], ...extra,
    });
    // five named subtasks: one for another parent, one id that is not a UUID, the rest good; the cap is 3 reads
    e.a.subtasks = [sub(1), sub(2, { parent_task_uuid: uuid(1, 'f') }), sub(3), sub(4), sub(5)];
    e.a.tasks = [...e.a.tasks, {
      uuid: parent, cluster_uuid: cu, operation_type: 'kLazanLBStart', progress_status: 'Succeeded', percentage_complete: 100,
      create_time_usecs: US(T0 + 40 * 60_000), complete_time_usecs: US(T0 + 41 * 60_000), entity_list: [{ entity_type: 'VM', entity_id: vm }],
      subtask_uuid_list: [sid(1), '../cluster', sid(2), sid(3), sid(4), sid(5)],
    }];
    const r = await e.call('recent_tasks', { cluster: 'prod-a', window: HOUR, operation: 'kLazanLBStart' });
    assert.equal(r.count.value, 1);
    const ads = f(r);
    assert.equal(ads.subtasks, 6);
    const rows = ads.subtaskRows as Row[];
    // reads in order: sid1 ok, '../cluster' refused without a request, sid2 not this parent's, sid3 ok; the cap of 3 requests (the refused id made none) is then reached: sid4 and sid5 are left
    assert.deepEqual(rows.map((x) => x.uuid), [sid(1), sid(3)]);
    assert.equal(rows[0]!.operation, 'kVmMigrate');
    assert.deepEqual(rows[0]!.vmUuids, [vm]);
    assert.deepEqual(rows[0]!.hostUuids, [n1, n2]);
    const gets = e.a.requests.filter((q) => q.method === 'GET' && q.path.startsWith('/tasks/')).map((q) => q.path);
    assert.deepEqual(gets, [`/tasks/${sid(1)}`, `/tasks/${sid(2)}`, `/tasks/${sid(3)}`]);
    assert.ok(r.limitations.some((l) => /2 subtasks of listed tasks were not read/.test(l)));
    assert.ok(r.limitations.some((l) => /2 subtask reads failed or did not match/.test(l)));
    assert.ok(r.limitations.some((l) => /without saying which is the source/.test(l)));
    assert.match(r.source.api ?? '', /GET \/tasks\/\{uuid\}/);
    // a task that is not an ADS task is not expanded
    const other = await e.call('recent_tasks', { cluster: 'prod-a', window: HOUR, operation: 'VmMigrate' });
    assert.equal((f(other) as Row).subtaskRows, undefined);
  } finally { await e.close(); }
  // 0 reads none and says how many were left
  const z = await setup({ prism: { maxSubtaskReads: 0 } });
  try {
    z.a.tasks = [...z.a.tasks, { uuid: uuid(88, 'f'), cluster_uuid: z.a.cluster.uuid, operation_type: 'kLazanLBStart', progress_status: 'Succeeded', create_time_usecs: US(T0 + 40 * 60_000), subtask_uuid_list: [uuid(881, 'f')] }];
    const r = await z.call('recent_tasks', { cluster: 'prod-a', window: HOUR, operation: 'kLazanLBStart' });
    assert.equal(z.a.requests.filter((q) => q.path.startsWith('/tasks/') && q.method === 'GET').length, 0);
    assert.ok(r.limitations.some((l) => /1 subtasks of listed tasks were not read/.test(l)));
  } finally { await z.close(); }
});

test('recent_tasks: a list whose own numbers disagree, or whose tasks have no UUID, is not taken as complete', async () => {
  const e = await setup();
  try {
    // an old task (so the list reaches back past the window start) and the three tasks of the fixture: Prism says it holds only 2
    e.a.edit = (p, _q, b) => (p === '/tasks/list' ? { ...b, metadata: { total_entities: 2, grand_total_entities: 2 } } : b);
    const r = await e.call('recent_tasks', { cluster: 'prod-a', window: HOUR });
    assert.equal(r.count.precision, 'lower_bound');
    assert.equal(r.coverage.source, 'partial');
    assert.equal(r.status, 'partial');
    assert.ok(r.limitations.some((l) => /lists 3 tasks but gives a total of 2/.test(l)));
    e.a.edit = (_p, _q, b) => b;
    // an element of the list that is not a task (null, a number, a list) is left out and named: the list is not complete, even when an
    // older valid task already reaches the window start and the totals match the length of the array
    e.a.edit = (p, _q, b) => (p === '/tasks/list' ? { entities: [...b.entities, null, 7, []], metadata: { total_entities: 6, grand_total_entities: 6 } } : b);
    const u = await e.call('recent_tasks', { cluster: 'prod-a', window: HOUR });
    assert.equal(u.count.value, 2);
    assert.equal(u.count.precision, 'lower_bound');
    assert.equal(u.coverage.source, 'partial');
    assert.equal(u.status, 'partial');
    assert.ok(u.limitations.some((l) => /3 entries of the task list are not readable tasks/.test(l)));
    e.a.edit = (_p, _q, b) => b;
    // two identical tasks in the window with no UUID at all are not two tasks: left out, and the count is a lower bound
    const bare = (): Row => ({ cluster_uuid: e.a.cluster.uuid, operation_type: 'VmPowerOn', progress_status: 'Succeeded', create_time_usecs: US(T0 + 20 * 60_000), entity_list: [] });
    e.a.tasks = [...e.a.tasks, bare(), bare()];
    const n = await e.call('recent_tasks', { cluster: 'prod-a', window: HOUR });
    assert.equal(n.count.value, 2);
    assert.equal(n.count.precision, 'lower_bound');
    assert.equal(n.status, 'partial');
    assert.ok(n.limitations.some((l) => /2 tasks have no UUID/.test(l)));
    assert.ok(n.facts.every((x) => typeof (x as Row).uuid === 'string'));
  } finally { await e.close(); }
});

test('alerts: an alert whose affected entities cannot be read is not called cluster-level, and a host filter does not take it as not naming the host', async () => {
  const e = await setup();
  try {
    const first = e.a.alerts[0]!;
    const keep = first.affected_entities;
    const host0 = e.a.hosts[0]!.name as string;
    const ask = (extra: Row = {}) => e.call('alerts', { cluster: 'prod-a', window: HOUR, ...extra });
    const control = await ask();
    const levelOf = (r: ToolResult) => ((r.facts as Row[]).find((x) => x.kind === 'summary') as Row).clusterLevel;
    assert.deepEqual([control.count.precision, control.count.value, levelOf(control)], ['exact', 3, 1]);
    const forHost = await ask({ host: host0 });
    assert.deepEqual([forHost.count.precision, forHost.count.value], ['exact', 1]);
    for (const bad of ['oops', { entity_type: 'node', uuid: e.a.hosts[0]!.uuid }, [null], [{ uuid: e.a.hosts[0]!.uuid }], [{ entity_type: 'node' }]]) {
      first.affected_entities = bad;
      const label = JSON.stringify(bad);
      // no host filter: counted, but not as an alert of the whole cluster, and the count is a lower bound
      const r = await ask();
      assert.deepEqual([r.count.precision, r.count.value, levelOf(r)], ['lower_bound', 3, 1], label);
      assert.ok(r.limitations.some((l) => /1 alerts have a list of affected entities that cannot be read/.test(l)), label);
      // a host filter: it may name the host, so it is not counted and the count is a lower bound
      const h = await ask({ host: host0 });
      assert.deepEqual([h.count.precision, h.count.value], ['lower_bound', 0], label);
    }
    first.affected_entities = keep;
  } finally { await e.close(); }
});

test('host_state: a host whose name cannot be read is a gap, not "no such host"; an unreadable state is named, not shown as absent', async () => {
  const e = await setup();
  try {
    const row = e.a.hosts[0]!;
    const keep = { ...row };
    const ask = (host: string) => e.call('host_state', { cluster: 'prod-a', host });
    // controls: a confirmed match, and a clean "no such host"
    const hit = await ask('node-11');
    assert.deepEqual([hit.status, hit.coverage.source, f(hit).name], ['ok', 'full', 'node-11']);
    assert.equal((await ask('node-99')).status, 'not_found');
    // the name of one host is an object: a lookup that finds nothing else is not "not found"
    row.name = { value: 'node-11' };
    const gap = await ask('node-99');
    assert.equal(gap.status, 'partial');
    assert.equal(gap.coverage.source, 'partial');
    assert.deepEqual([gap.count.precision, gap.count.value, gap.facts.length], ['lower_bound', 0, 0]);
    assert.ok(gap.limitations.some((l) => /cannot be read, so it is not known whether host "node-99" is among them/.test(l)));
    // ...even when the other readable rows are matched by another field of the unreadable one (the UUID still reads)
    const byUuid = await ask(String(keep.uuid));
    assert.deepEqual([byUuid.status, f(byUuid).uuid, (f(byUuid).unreadableFields as string[])[0]], ['partial', keep.uuid, 'name']);
    // a match elsewhere stays a match, and the unreadable row is named as a possible second match
    const other = await ask('node-12');
    assert.equal(f(other).name, 'node-12');
    assert.equal(other.coverage.source, 'partial');
    assert.ok(other.limitations.some((l) => /another host also matches/.test(l)));
    Object.assign(row, keep);
    // a state that is an object: the host is delivered with its other fields, the state is named unknown
    row.state = { value: 'NORMAL' };
    const s = await ask('node-11');
    assert.equal(s.status, 'partial');
    assert.deepEqual([f(s).name, f(s).state, f(s).unreadableFields, f(s).maintenanceMode], ['node-11', null, ['state'], false]);
    assert.ok(s.limitations.some((l) => /unreadableFields/.test(l)));
    const all = await e.call('host_state', { cluster: 'prod-a' });
    assert.equal(all.status, 'partial');
    assert.equal((all.facts as Row[]).filter((x) => x.unreadableFields).length, 1);
    Object.assign(row, keep);
    assert.equal((await ask('node-11')).status, 'ok');
  } finally { await e.close(); }
});

test('vm_state: a VM whose name or host cannot be read is a gap; a powered-off VM with no host is a clean no', async () => {
  const e = await setup();
  try {
    const vms = e.a.vms;
    const keep = vms.map((v) => ({ ...v }));
    const restore = () => vms.forEach((v, i) => { for (const k of Object.keys(v)) delete v[k]; Object.assign(v, keep[i]); });
    const hostName = e.a.hosts[0]!.name as string;
    const ask = (args: Row) => e.call('vm_state', { cluster: 'prod-a', ...args });
    // controls: match, clean no match, and the host list (vm 3 is off with no host: a known "not on the host")
    assert.deepEqual([(await ask({ vm: 'vm-prod-a-1' })).status, (await ask({ vm: 'vm-prod-a-1' })).coverage.source], ['ok', 'full']);
    assert.equal((await ask({ vm: 'nope' })).status, 'not_found');
    const clean = await ask({ host: hostName });
    assert.deepEqual([clean.status, clean.count.precision, clean.count.value], ['ok', 'exact', 2]);
    // (a) a VM whose name is an object: a name lookup that finds nothing is not "not found"
    vms[0]!.name = { value: 'vm-prod-a-1' };
    const noName = await ask({ vm: 'nope' });
    assert.equal(noName.status, 'partial');
    assert.deepEqual([noName.count.precision, noName.count.value, noName.facts.length], ['lower_bound', 0, 0]);
    assert.ok(noName.limitations.some((l) => /name or UUID that cannot be read/.test(l)));
    // the same VM found by its UUID is delivered, with the name named as unreadable
    const byUuid = await ask({ vm: String(keep[0]!.uuid) });
    assert.deepEqual([byUuid.status, f(byUuid).uuid, f(byUuid).unreadableFields], ['partial', keep[0]!.uuid, ['name']]);
    // another VM is still a clean match among them (the answer stays partial: the unreadable row might share the name)
    assert.equal(f(await ask({ vm: 'vm-prod-a-2' })).name, 'vm-prod-a-2');
    restore();
    // (b) a powered-on VM whose host is an object or null: the host's VM list is a lower bound, with a note
    for (const bad of [{ value: 'x' }, null]) {
      vms[1]!.host_uuid = bad;
      const r = await ask({ host: hostName });
      assert.deepEqual([r.status, r.count.precision, r.count.value], ['partial', 'lower_bound', 2], JSON.stringify(bad));
      assert.ok(r.limitations.some((l) => /1 VM\(s\) in this part have a host that cannot be read/.test(l)), JSON.stringify(bad));
      // asking for vm 1 on host 1: vm 2's name is known not to match, so its unreadable host does not matter (no gap)
      const one = await ask({ vm: 'vm-prod-a-1', host: hostName });
      assert.equal(f(one).name, 'vm-prod-a-1');
      assert.equal(one.coverage.source, 'full');
      // asking for vm 2 on host 1: it is the VM asked for and cannot be placed, so it is a gap, not "not on that host"
      const two = await ask({ vm: 'vm-prod-a-2', host: hostName });
      assert.equal(two.status, 'partial');
      assert.equal(two.facts.length, 0);
      assert.ok(two.limitations.some((l) => /is VM "vm-prod-a-2" on that host/.test(l)));
      restore();
    }
    // a VM that is off with no host stays a clean "not on the host": exact (the fixture's vm 3)
    assert.equal((await ask({ host: hostName })).count.precision, 'exact');
    // (c) a power state that is an object: delivered with its other fields, the state named unknown
    vms[0]!.power_state = { value: 'on' };
    const ps = await ask({ vm: 'vm-prod-a-1' });
    assert.deepEqual([ps.status, f(ps).powerState, f(ps).unreadableFields, f(ps).vcpus], ['partial', null, ['powerState'], 2]);
    // a VM that names its host but whose power state is unreadable is still listed under the host (the host is known)
    const onHost = await ask({ host: hostName });
    assert.equal(onHost.status, 'partial');
    assert.deepEqual((onHost.facts as Row[]).map((x) => x.name).sort(), ['shared-name', 'vm-prod-a-1']);
    // without a readable host or a known-off state: unknown, even when the state is an object
    vms[0]!.host_uuid = undefined;
    const lost = await ask({ host: hostName });
    assert.deepEqual([lost.count.precision, lost.count.value], ['lower_bound', 1]);
    restore();
  } finally { await e.close(); }
});

test('alerts: a resolved flag that is not true or false is unknown, not "unresolved"', async () => {
  const e = await setup();
  try {
    const al = e.a.alerts;
    const keep = al.map((a) => ({ ...a }));
    const restore = () => al.forEach((a, i) => { for (const k of Object.keys(a)) delete a[k]; Object.assign(a, keep[i]); });
    const ask = (extra: Row = {}) => e.call('alerts', { cluster: 'prod-a', window: HOUR, ...extra });
    // controls: real booleans (alert 2 resolved, alert 1 and 4 not; alert 3 is info)
    const un = await ask({ resolved: false });
    assert.deepEqual([un.count.precision, un.count.value], ['exact', 2]);
    assert.equal(un.coverage.source, 'unknown');
    const re = await ask({ resolved: true });
    assert.deepEqual([re.count.precision, re.count.value], ['exact', 1]);
    for (const bad of ['true', 'false', 1, null, { v: true }]) {
      al[0]!.resolved = bad;
      const label = JSON.stringify(bad);
      const u = await ask({ resolved: false });
      assert.deepEqual([u.count.precision, u.count.value, u.status], ['lower_bound', 1, 'partial'], label);
      assert.ok(u.limitations.some((l) => /1 alerts in this part have no resolved flag that can be read.*not counted as unresolved/.test(l)), label);
      const r2 = await ask({ resolved: true });
      assert.deepEqual([r2.count.precision, r2.count.value], ['lower_bound', 1], label);
      // no resolved filter: it is listed, with resolved shown as unknown, and the answer says so
      const all = await ask();
      const listed = (all.facts as Row[]).find((x) => x.id === al[0]!.id)!;
      assert.equal(listed.resolved, null, label);
      assert.equal(all.coverage.source, 'partial', label);
      assert.equal(all.count.value, 3, label);
      // with a host filter that names a different host, the alert is ruled out for sure: no gap
      const other = await ask({ resolved: false, host: e.a.hosts[1]!.name as string });
      assert.deepEqual([other.count.precision, other.count.value], ['exact', 1], label);
      // a host filter on the host it names: the unknown flag still makes a lower bound
      const same = await ask({ resolved: false, host: e.a.hosts[0]!.name as string });
      assert.deepEqual([same.count.precision, same.count.value], ['lower_bound', 0], label);
      restore();
    }
    // across parts: the unknown flag in part 1 keeps the later parts a lower bound
    const small = await setup({ prism: { pageSize: 2, maxPages: 1 } });
    try {
      small.a.alerts[0]!.resolved = 'true';
      let r = await small.call('alerts', { cluster: 'prod-a', window: HOUR, resolved: false });
      assert.equal(r.count.precision, 'lower_bound');
      const noted = (x: ToolResult) => x.limitations.some((l) => /no resolved flag that can be read/.test(l));
      let seen = noted(r), guard = 0;
      while (r.nextCursor && guard++ < 10) {
        r = await small.call('alerts', { cluster: 'prod-a', window: HOUR, resolved: false, cursor: r.nextCursor });
        assert.equal(r.count.precision, 'lower_bound');
        // once a part has met the unknown flag, every later part says so (the gap travels in the cursor)
        if (seen) assert.ok(noted(r));
        seen = seen || noted(r);
      }
      assert.ok(seen);
    } finally { await small.close(); }
  } finally { await e.close(); }
});

/** Eight more clusters (c1..c8, each its own fake with its own hosts and VMs): the first part reads c1..c8, the second prod-a and prod-b. */
async function ninePlusTwo(e: Env, names: string[] = Array.from({ length: 8 }, (_, i) => `c${i + 1}`)): Promise<{ extra: FakePrism[]; close: () => Promise<void> }> {
  const extra: FakePrism[] = [];
  for (const [k, name] of names.entries()) {
    const fk = await startFakePrism(syntheticCluster(3 + k, name));
    extra.push(fk);
    (e.cfg.clusters as Record<string, { url: string; clusterUuid: string }>)[name] = { url: fk.url, clusterUuid: String(fk.cluster.uuid) };
  }
  return { extra, close: async () => { for (const x of extra) await x.close(); } };
}
test('reading in parts: a gap in a part already delivered is still said in the last part (host, VM, summary, listings, alerts)', async () => {
  const e = await setup();
  const n = await ninePlusTwo(e);
  try {
    const c1 = n.extra[0]!;
    // controls first: clean data ends in a full answer, in every tool
    const cleanHost = await allParts(e, 'host_state', { host: 'node-31' });
    assert.equal(cleanHost.length, 2);
    assert.deepEqual([cleanHost[1]!.status, cleanHost[1]!.coverage.source], ['ok', 'full']);
    const cleanVm = await allParts(e, 'vm_state', { vm: 'vm-c1-1' });
    assert.deepEqual([cleanVm.at(-1)!.status, cleanVm.at(-1)!.coverage.source], ['ok', 'full']);
    const cleanSum = await allParts(e, 'cluster_summary', {});
    assert.deepEqual([cleanSum.length, cleanSum.at(-1)!.status, cleanSum.at(-1)!.coverage.source], [2, 'ok', 'full']);
    const cleanList = await allParts(e, 'host_state', {});
    assert.deepEqual([cleanList.at(-1)!.status, cleanList.at(-1)!.count.precision], ['ok', 'exact']);

    // a host state that is an object (host of c1, read in part 1): part 2 must not call the host's state fully listed
    const h0 = c1.hosts[0]!, keepH = { ...h0 };
    h0.state = { v: 'NORMAL' };
    const hp = await allParts(e, 'host_state', { host: 'node-31' });
    assert.equal(hp.length, 2);
    assert.equal(hp[0]!.status, 'partial');
    assert.equal(hp[1]!.status, 'partial');
    assert.ok(hp[1]!.limitations.some((l) => /state could not be read: that is unknown, not absent/.test(l)));
    assert.ok(!hp[1]!.limitations.some((l) => /listed in full/.test(l)));
    const lp = await allParts(e, 'host_state', {});
    assert.equal(lp.length, 2);
    assert.equal(lp[1]!.status, 'partial');
    assert.ok(lp[1]!.limitations.some((l) => /earlier parts listed 1 hosts with a field that cannot be read/.test(l)));
    Object.assign(h0, keepH);

    // a VM power state that is an object
    const v0 = c1.vms[0]!, keepV = { ...v0 };
    v0.power_state = { v: 'on' };
    const vp = await allParts(e, 'vm_state', { vm: 'vm-c1-1' });
    assert.deepEqual([vp[0]!.status, vp.at(-1)!.status], ['partial', 'partial']);
    assert.ok(vp.at(-1)!.limitations.some((l) => /powerState could not be read/.test(l)));
    Object.assign(v0, keepV);

    // a maintenance flag that is text, in the first cluster: part 2 of the summary is not "every list read completely"
    const keepM = h0.host_in_maintenance_mode;
    h0.host_in_maintenance_mode = 'true';
    const sp = await allParts(e, 'cluster_summary', {});
    assert.equal(sp.length, 2);
    assert.equal((sp[0]!.facts as Row[]).find((x) => x.cluster === 'c1')!.hosts && ((sp[0]!.facts as Row[]).find((x) => x.cluster === 'c1')!.hosts as Row).complete, false);
    assert.equal(sp[1]!.status, 'partial');
    assert.equal(sp[1]!.coverage.source, 'partial');
    assert.ok(sp[1]!.limitations.some((l) => /1 cluster\(s\) listed in this or an earlier part have hosts whose maintenance or degraded state Prism does not give.*: c1/.test(l)));
    h0.host_in_maintenance_mode = keepM;
    assert.equal((await allParts(e, 'cluster_summary', {})).at(-1)!.coverage.source, 'full');

    // a resolved flag that is text on an alert that is listed in part 1
    c1.alerts[0]!.resolved = 'true';
    const ap = await allParts(e, 'alerts', { window: HOUR, limit: 100 });
    assert.equal(ap.length, 2);
    assert.equal(ap[0]!.coverage.source, 'partial');
    assert.equal(ap[1]!.coverage.source, 'partial');
    assert.ok(ap[1]!.limitations.some((l) => /earlier parts read 1 alerts with a resolved or acknowledged flag that cannot be read/.test(l)));
    assert.equal(ap[1]!.count.precision, 'exact');
  } finally { await n.close(); await e.close(); }
});

test('cluster_summary: many flag gaps under the smallest response limit still deliver every summary, with one bounded note', async () => {
  const e = await setup({ common: { maxResponseBytes: 4096 } });
  const names = Array.from({ length: 9 }, (_, i) => `${String(i + 1).padStart(2, '0')}-${'x'.repeat(60)}`);
  assert.ok(names.every((x) => x.length === 63));
  const n = await ninePlusTwo(e, names);
  try {
    const run = async () => allParts(e, 'cluster_summary', {});
    const clean = await run();
    assert.equal(clean.flatMap((p) => p.facts).length, 11);
    assert.deepEqual([clean.at(-1)!.status, clean.at(-1)!.coverage.source], ['ok', 'full']);
    // one, four and nine gaps
    for (const gaps of [1, 4, 9]) {
      const keep = n.extra.slice(0, gaps).map((x) => x.hosts[0]!.host_in_maintenance_mode);
      n.extra.slice(0, gaps).forEach((x) => { x.hosts[0]!.host_in_maintenance_mode = 'true'; });
      const parts = await run();
      assert.ok(parts.every((p) => p.status !== 'failed' && JSON.stringify(p).length <= 4096), `gaps ${gaps}`);
      const facts = parts.flatMap((p) => p.facts) as Row[];
      assert.equal(facts.length, 11, `gaps ${gaps}`);
      assert.equal(facts.filter((x) => (x.hosts as Row).complete === false).length, gaps, `gaps ${gaps}`);
      const last = parts.at(-1)!;
      assert.deepEqual([last.status, last.coverage.source, last.nextCursor], ['partial', 'partial', null], `gaps ${gaps}`);
      assert.ok(last.limitations.some((l) => l.startsWith(`${gaps} cluster(s) listed in this or an earlier part`)), `gaps ${gaps}`);
      // the note names at most three clusters and counts the rest, so it stays short however many clusters have a gap
      assert.ok(last.limitations.find((l) => l.startsWith(`${gaps} cluster(s)`))!.length < 520, `gaps ${gaps}`);
      n.extra.slice(0, gaps).forEach((x, i) => { x.hosts[0]!.host_in_maintenance_mode = keep[i]; });
    }
  } finally { await n.close(); await e.close(); }
});

test('alerts: the count of rows with an unreadable flag does not depend on how much of the listing the response limit keeps', async () => {
  for (const bytes of [4096, 8192, 200000]) {
    const e = await setup({ common: { maxResponseBytes: bytes } });
    const n = await ninePlusTwo(e);
    try {
      n.extra[0]!.alerts[0]!.resolved = 'true';
      const parts = await allParts(e, 'alerts', { window: HOUR, limit: 100 });
      const label = `bytes ${bytes}`;
      assert.ok(parts.every((p) => JSON.stringify(p).length <= bytes), label);
      const last = parts.at(-1)!;
      assert.equal(last.coverage.source, 'partial', label);
      // the claim is about alerts read, not about rows the listing kept: it is true in every case, and the source total stays exact
      assert.equal(parts.filter((p) => p.limitations.some((l) => /1 alerts read in this part have a resolved or acknowledged flag/.test(l))).length, 1, label);
      if (parts.length > 1) assert.ok(last.limitations.some((l) => /earlier parts read 1 alerts with a resolved or acknowledged flag/.test(l)), label);
      assert.deepEqual([last.count.precision, last.count.value], ['exact', 30], label);
    } finally { await n.close(); await e.close(); }
  }
});

test('recent_tasks: a VM filter tells no match, a match and not known apart', async () => {
  const e = await setup();
  try {
    const vm0 = e.a.vms[0]!.uuid as string, vm1 = e.a.vms[1]!.uuid as string;
    const move = e.a.tasks.find((t) => t.operation_type === 'VmMigrate' && (t.create_time_usecs as number) >= US(T0))!;
    const keep = move.entity_list;
    const ask = (vm?: string) => e.call('recent_tasks', { cluster: 'prod-a', window: HOUR, ...(vm ? { vm } : {}) });
    // the tasks in the window: the move (on vm0) and a power-on (on vm1); one older task makes the list reach the window start
    assert.deepEqual([(await ask(vm0)).count.precision, (await ask(vm0)).count.value], ['exact', 1]);
    // the move's entity list cannot be read: a VM entity without an id, or one VM object where a list belongs
    for (const bad of [[{ entity_type: 'VM', entity_id: null }], { entity_type: 'VM', entity_id: vm0 }, [null, { entity_type: 'Node', entity_id: 'x' }], [{ entity_id: vm0 }]]) {
      move.entity_list = bad;
      const r = await ask(vm0);
      const label = JSON.stringify(bad);
      assert.deepEqual([r.status, r.coverage.source, r.count.precision, r.count.value], ['partial', 'partial', 'lower_bound', 0], label);
      assert.ok(r.limitations.some((l) => /1 tasks that pass the other filters have a list of entities that cannot be read/.test(l)), label);
      // a confirmed match elsewhere is still counted
      const other = await ask(vm1);
      assert.deepEqual([other.count.precision, other.count.value], ['lower_bound', 1], label);
      // without a VM filter the entity list is not used: the count of the tasks stays exact
      const all = await ask();
      assert.deepEqual([all.count.precision, all.count.value], ['exact', 2], label);
    }
    // a readable empty list, or a list without the VM, is a confirmed no match: exact zero
    for (const none of [[], [{ entity_type: 'node', entity_id: 'n1' }], undefined]) {
      move.entity_list = none as never;
      const r = await ask(vm0);
      assert.deepEqual([r.status, r.count.precision, r.count.value], ['ok', 'exact', 0], JSON.stringify(none));
    }
    move.entity_list = keep;
  } finally { await e.close(); }
});

test('recent_tasks: ADS subtasks that were not read make the answer partial, though the count of tasks stays exact', async () => {
  const parentOf = (e: Env): Row => ({
    uuid: uuid(66, 'f'), cluster_uuid: e.a.cluster.uuid, operation_type: 'kLazanLBStart', progress_status: 'Succeeded', percentage_complete: 100,
    create_time_usecs: US(T0 + 40 * 60_000), entity_list: [{ entity_type: 'VM', entity_id: e.a.vms[0]!.uuid }], subtask_uuid_list: [uuid(661, 'f'), uuid(662, 'f')],
  });
  const ads = { cluster: 'prod-a', window: HOUR, operation: 'kLazanLBStart' };
  const gets = (e: Env) => e.a.requests.filter((q) => q.method === 'GET' && q.path.startsWith('/tasks/')).length;
  // the first read times out: it is not retried, and the other subtask is not tried either
  const t = await setup({ prism: { requestTimeoutMs: 500, maxSubtaskReads: 2 } });
  try {
    t.a.tasks = [...t.a.tasks, parentOf(t)];
    t.a.fail = (path) => (path.startsWith('/tasks/') && path !== '/tasks/list' ? 'hang' : undefined);
    const r = await t.call('recent_tasks', ads);
    assert.equal(r.count.value, 1);
    assert.equal(r.count.precision, 'exact');
    assert.equal(r.coverage.source, 'partial');
    assert.equal(r.status, 'partial');
    assert.deepEqual((f(r) as Row).subtaskRows, []);
    assert.ok(r.limitations.some((l) => /1 subtask reads failed/.test(l)));
    assert.ok(r.limitations.some((l) => /1 subtasks of listed tasks were not read/.test(l)));
    assert.equal(gets(t), 1);
  } finally { await t.close(); }
  // not enough time left: no read is made (and none is counted as asked), the answer says so
  const q = await setup({ cfg: { toolTimeoutMs: 1000 } });
  try {
    q.a.tasks = [...q.a.tasks, parentOf(q)];
    const r = await q.call('recent_tasks', ads);
    assert.equal(r.count.precision, 'exact');
    assert.equal(r.status, 'partial');
    assert.equal(gets(q), 0);
    assert.ok(r.limitations.some((l) => /2 subtasks of listed tasks were not read/.test(l)));
    assert.ok(!r.source.api?.includes('GET /tasks/{uuid}'));
  } finally { await q.close(); }
});

test('failures: redirect, timeout, one cluster down', async () => {
  const e = await setup({ prism: { requestTimeoutMs: 500 } });
  try {
    e.a.fail = () => 'redirect';
    assert.equal((await e.call('host_state', { cluster: 'prod-a' })).reason?.code, 'source_redirect');
    e.a.fail = () => 'hang';
    assert.equal((await e.call('host_state', { cluster: 'prod-a' })).reason?.code, 'timeout');
    e.a.fail = () => 500;
    const one = await e.call('host_state', {});
    assert.equal(one.status, 'partial');
    assert.equal(one.count.value, 3);
    assert.deepEqual(one.coverage.targets, { asked: 2, queried: 1, failed: 1, notAttempted: 0, items: [{ cluster: 'prod-a', status: 'failed', code: 'source_error', message: 'Prism answered HTTP 500' }] });
    e.b.fail = () => 503;
    assert.equal((await e.call('host_state', {})).status, 'failed');
  } finally { await e.close(); }
});

test('lists: paging stops before the tool deadline and says so', async () => {
  const e = await setup({ prism: { pageSize: 1 }, cfg: { toolTimeoutMs: 1000 } });
  try {
    const r = await e.call('host_state', { cluster: 'prod-a' });
    assert.equal(r.status, 'partial');
    assert.equal(r.coverage.truncated.byTime, true);
    assert.equal(r.count.precision, 'lower_bound');
    assert.ok(r.count.value! < 3);
  } finally { await e.close(); }
});

test('only read requests reach Prism, whatever the tool', async () => {
  const e = await setup();
  try {
    await e.call('cluster_summary', {});
    await e.call('host_state', {});
    await e.call('vm_state', { vm: 'vm-prod-a-1' });
    await e.call('alerts', { window: HOUR });
    await e.call('recent_tasks', { window: HOUR, vm: 'vm-prod-a-1' });
    const seen = new Set([...e.a.requests, ...e.b.requests].map((q) => `${q.method} ${q.path}`));
    assert.deepEqual([...seen].sort(), ['GET /alerts', 'GET /cluster', 'GET /hosts', 'GET /vms', 'POST /tasks/list']);
  } finally { await e.close(); }
});

test('fillMessage leaves unknown placeholders and collapses spaces', () => {
  assert.equal(fillMessage('a {x}  {y}\n', { context_types: ['x'], context_values: ['1'] }), 'a 1 {y}');
  assert.equal(fillMessage(undefined, {}), '');
});

test('HTTP: a caller lists only its tools and clusters', async () => {
  const e = await setup();
  const http = startServer({ name: 'ops-mcp-nutanix-prism', version: '0.0.0', common: e.common, tools: prismTools(e.cfg, prismClient(e.cfg)) });
  await once(http, 'listening');
  const base = `http://127.0.0.1:${(http.address() as AddressInfo).port}`;
  try {
    const c = new Client({ name: 'test', version: '0' });
    await c.connect(new StreamableHTTPClientTransport(new URL(base + '/mcp'), { requestInit: { headers: { authorization: 'Bearer ' + TOKEN_A } } }));
    assert.deepEqual((await c.listTools()).tools.map((x) => x.name).sort(), ['alerts', 'host_state', 'vm_state']);
    const out = await c.callTool({ name: 'host_state', arguments: { host: 'node-11' } });
    assertSchema(out.structuredContent);
    assert.equal((out.structuredContent as ToolResult).status, 'ok');
    assert.equal((await c.callTool({ name: 'cluster_summary', arguments: {} })).isError, true);
    await c.close();
  } finally {
    http.closeAllConnections();
    http.close();
    await e.close();
  }
});

test('config.example.json is a valid configuration', () => {
  const r = prismConfigSchema.safeParse(JSON.parse(readFileSync(new URL('../config.example.json', import.meta.url), 'utf8')));
  assert.ok(r.success, JSON.stringify(r.error?.issues));
});

test('the example questions fit the tool schemas and cover every tool', () => {
  const cfg = prismConfigSchema.parse(JSON.parse(readFileSync(new URL('../config.example.json', import.meta.url), 'utf8')));
  const defs = Object.fromEntries(prismTools(cfg, { call: async () => { throw new Error('offline'); }, lastSuccessAt: () => null, refused: () => null }).map((t) => [t.name, t]));
  const qs = (JSON.parse(readFileSync(new URL('../../../examples/prompts/stage2.json', import.meta.url), 'utf8')).questions as Row[]).filter((q) => q.server === 'nutanix-prism');
  assert.deepEqual([...new Set(qs.map((q) => q.tool as string))].sort(), Object.keys(defs).sort());
  for (const q of qs) {
    const r = z.object(defs[q.tool as string]!.inputSchema).strict().safeParse(q.args);
    assert.ok(r.success, `${q.tool}: ${JSON.stringify(r.error?.issues)}`);
  }
});

/** Call a tool again and again with its nextCursor until the read ends; returns every part. */
/** per cluster the most rows one part delivered, summed: the count a read in parts can prove (rows within a part are distinct) */
function mostInOnePart(parts: ToolResult[], keep: (x: Row) => boolean = () => true): number {
  const most = new Map<string, number>();
  for (const p of parts) {
    const per = new Map<string, number>();
    for (const x of p.facts as Row[]) if (keep(x)) per.set(String(x.cluster), (per.get(String(x.cluster)) ?? 0) + 1);
    for (const [c, n] of per) most.set(c, Math.max(most.get(c) ?? 0, n));
  }
  return [...most.values()].reduce((a, n) => a + n, 0);
}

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

test('every tool checks the endpoint identity first; rows without a cluster UUID from a wrong endpoint are never used', async () => {
  const e = await setup();
  try {
    // prod-b's endpoint answers for another cluster; its rows carry no cluster_uuid at all
    e.b.cluster = { ...e.b.cluster, uuid: uuid(99, 'c') };
    for (const list of [e.b.hosts, e.b.vms, e.b.alerts, e.b.tasks]) for (const row of list) delete row.cluster_uuid;
    const calls: Array<[string, Record<string, unknown>]> = [
      ['host_state', { cluster: 'prod-b' }], ['vm_state', { vm: 'vm-prod-b-1', cluster: 'prod-b' }], ['vm_state', { host: 'node-21', cluster: 'prod-b' }],
      ['alerts', { cluster: 'prod-b', window: HOUR }], ['recent_tasks', { cluster: 'prod-b', window: HOUR }], ['cluster_summary', { cluster: 'prod-b' }],
    ];
    for (const [tool, args] of calls) {
      e.b.requests.length = 0;
      const r = await e.call(tool, args);
      assert.equal(r.status, 'failed', tool);
      assert.equal(r.reason?.code, 'source_identity', tool);
      assert.deepEqual(e.b.requests.map((q) => q.path), ['/cluster'], `${tool} reads nothing but the identity`);
    }
    // over both clusters: prod-b is a failed target and none of its rows are counted
    const all = await e.call('host_state', {});
    assert.equal(all.count.value, 3);
    assert.equal(all.coverage.targets?.items?.[0]?.code, 'source_identity');
    assert.ok(all.facts.every((x) => (x as Row).cluster === 'prod-a'));
  } finally { await e.close(); }
});

test('lists: an offset list keeps reading after a short page while its total says more; totals that disagree are never complete', async () => {
  const e = await setup({ prism: { pageSize: 3 } });
  try {
    e.a.vms = Array.from({ length: 7 }, (_, i) => ({ uuid: uuid(700 + i, 'd'), name: `vm-p${i}`, power_state: 'on', host_uuid: e.a.hosts[0]!.uuid }));
    e.a.pageCap = 1;
    const r = await e.call('vm_state', { host: 'node-11', cluster: 'prod-a' });
    assert.equal(r.count.value, 7);
    assert.equal(r.count.precision, 'exact');
    assert.deepEqual(e.a.requests.filter((q) => q.path === '/vms').map((q) => q.query.offset), ['0', '1', '2', '3', '4', '5', '6']);
    e.a.pageCap = null;
    // a total that goes missing on one page and comes back different
    e.a.edit = (p, q, b) => (p === '/vms' ? { ...b, metadata: q.offset === '3' ? {} : { ...b.metadata, grand_total_entities: q.offset === '0' ? 8 : 7 } } : b);
    const gap = await e.call('vm_state', { host: 'node-11', cluster: 'prod-a' });
    assert.equal(gap.count.precision, 'lower_bound');
    assert.ok(gap.limitations.some((l) => /total on every page/.test(l)));
    // more rows than the total
    e.a.edit = (p, _q, b) => (p === '/vms' ? { ...b, metadata: { ...b.metadata, grand_total_entities: 1 } } : b);
    e.a.vms = e.a.vms.slice(0, 2);
    const over = await e.call('vm_state', { host: 'node-11', cluster: 'prod-a' });
    assert.equal(over.count.precision, 'lower_bound');
    assert.ok(over.limitations.some((l) => /more than the 1 it reports/.test(l)));
  } finally { await e.close(); }
});

test('reading in parts: host, VM, alert and summary reads stopped by the page limit continue with nextCursor to the same answer', async () => {
  const base = await setup();
  const e = await setup({ prism: { pageSize: 1, maxPages: 2 } });
  try {
    for (const env of [base, e]) {
      env.a.vms = Array.from({ length: 5 }, (_, i) => ({ uuid: uuid(800 + i, 'd'), name: `vm-q${i}`, power_state: i ? 'on' : 'off', host_uuid: env.a.hosts[0]!.uuid }));
      env.a.alerts = Array.from({ length: 5 }, (_, i) => ({ ...env.a.alerts[0]!, id: `alert-p${i}`, created_time_stamp_in_usecs: US(T0 + (i + 1) * 60_000) }));
    }
    // hosts: every host is delivered once, and the last part's count covers them all
    const want = (await base.call('host_state', {})).facts.map((x) => (x as Row).uuid).sort();
    const parts = await allParts(e, 'host_state', {});
    assert.ok(parts.length > 1);
    assert.deepEqual(parts.flatMap((p) => p.facts.map((x) => (x as Row).uuid)).sort(), want);
    for (const p of parts.slice(0, -1)) assert.equal(p.count.precision, 'lower_bound');
    const last = parts[parts.length - 1]!;
    // read in more than one part: every host once, but never "complete" (Prism gives no snapshot), and only the most hosts
    // one part delivered per cluster are proven distinct
    assert.deepEqual([last.count.value, last.count.precision, last.coverage.source], [mostInOnePart(parts), 'lower_bound', 'partial']);
    assert.ok(Number(last.count.value) < 6);
    assert.ok(last.limitations.some((l) => /more than one part/.test(l)));
    // VMs on a host
    const vmWant = (await base.call('vm_state', { host: 'node-11' })).facts.map((x) => (x as Row).name).sort();
    const vmParts = await allParts(e, 'vm_state', { host: 'node-11' });
    assert.deepEqual(vmParts.flatMap((p) => p.facts.map((x) => (x as Row).name)).sort(), vmWant);
    assert.deepEqual([vmParts.at(-1)!.count.value, vmParts.at(-1)!.count.precision], [mostInOnePart(vmParts), 'lower_bound']);
    // one VM by name, found in a late part
    const one = await allParts(e, 'vm_state', { vm: 'vm-q4' });
    assert.equal(one.at(-1)!.status, 'partial');
    assert.equal(f(one.at(-1)!).name, 'vm-q4');
    // alerts: same count and severities as one whole read
    const alWant = await base.call('alerts', { window: HOUR });
    const alParts = await allParts(e, 'alerts', { window: HOUR });
    const alLast = alParts.at(-1)!;
    const alMost = mostInOnePart(alParts, (x) => x.kind === 'alert');
    assert.ok(alMost < Number(alWant.count.value));
    assert.deepEqual([alLast.count.value, alLast.count.precision], [alMost, 'lower_bound']);
    // an alert can change severity between parts: the count is the most distinct alerts one part delivered; each severity is its own observed minimum
    assert.ok(Object.values(f(alLast).bySeverity as Row).reduce((x: number, n) => x + Number(n), 0) >= alMost);
    assert.ok(Object.values(f(alLast).bySeverity as Row).every((n) => Number(n) <= alMost));
    assert.deepEqual(alParts.flatMap((p) => p.facts.filter((x) => (x as Row).kind === 'alert').map((x) => (x as Row).id)).sort(),
      alWant.facts.filter((x) => (x as Row).kind === 'alert').map((x) => (x as Row).id).sort());
    // cluster summary: the last part holds the whole totals
    const sumWant = await base.call('cluster_summary', {});
    // each part lists the clusters it read; a cluster's last listing holds its whole totals
    const sumParts = await allParts(e, 'cluster_summary', {});
    const lastOf = new Map(sumParts.flatMap((p) => p.facts.map((x) => [(x as Row).cluster, x as Row] as const)));
    // a list read in parts keeps per state the most rows found in one part; a row can change state between parts, so the total is the most distinct rows one part gave
    const sum = (m: unknown) => Object.values(m as Record<string, number>).reduce((x, n) => x + n, 0);
    const most = (m: unknown) => Math.max(0, ...Object.values(m as Record<string, number>));
    const got = [...lastOf.values()].sort((x, y) => String(x.cluster).localeCompare(String(y.cluster)));
    assert.deepEqual(got.map((x) => x.cluster), (sumWant.facts as Row[]).map((x) => x.cluster));
    got.forEach((x, i) => {
      const w = sumWant.facts[i] as Row;
      assert.ok(Number((x.hosts as Row).total) >= most((x.hosts as Row).byState) && Number((x.hosts as Row).total) <= sum((x.hosts as Row).byState));
      assert.ok(Number((x.vms as Row).total) >= most((x.vms as Row).byPowerState) && Number((x.vms as Row).total) <= sum((x.vms as Row).byPowerState));
      assert.ok(Number((x.hosts as Row).total) <= Number((w.hosts as Row).total) && Number((x.vms as Row).total) <= Number((w.vms as Row).total));
    });
    assert.ok(got.some((x, i) => Number((x.vms as Row).total) < Number(((sumWant.facts[i] as Row).vms as Row).total)));
    // prod-a: 5 VMs (1 off, 4 on) read 2 a part: at most 1 off and 2 on in one part, and 2 VMs in one part (the total)
    assert.deepEqual([((got[0]!.vms as Row).total), (got[0]!.vms as Row).byPowerState], [2, { off: 1, on: 2 }]);
    assert.equal(sumParts.at(-1)!.coverage.source, 'partial');
    assert.ok([...lastOf.values()].every((x) => (x.vms as Row).complete === false));
    // a cursor belongs to its caller and question
    const first = await e.call('host_state', {});
    assert.equal((await e.call('host_state', { cluster: 'prod-a', cursor: first.nextCursor })).reason?.code, 'cursor_mismatch');
    assert.equal((await e.call('vm_state', { host: 'node-11', cursor: first.nextCursor })).reason?.code, 'cursor_mismatch');
    assert.equal((await e.call('host_state', { cursor: first.nextCursor }, 1)).reason?.code, 'cursor_mismatch');
    // the list changing between parts is caught by its total
    const p1 = await e.call('host_state', { cluster: 'prod-a' });
    e.a.hosts.push({ ...e.a.hosts[0]!, uuid: uuid(990, 'b'), name: 'node-new' });
    const rest = await allParts(e, 'host_state', { cluster: 'prod-a', cursor: p1.nextCursor });
    assert.equal(rest.at(-1)!.count.precision, 'lower_bound');
    assert.ok(rest.some((p) => p.limitations.some((l) => /total changed/.test(l))));
  } finally { await base.close(); await e.close(); }
});

test('reading in parts: a list that changes between parts is never complete; the anchor keeps rows from being skipped or repeated', async () => {
  const e = await setup({ prism: { pageSize: 2, maxPages: 1 } });
  const hostsOf = (n: number[]) => n.map((i) => ({ ...e.a.hosts[0]!, uuid: uuid(500 + i, 'b'), name: `node-x${i}` }));
  const names = (rs: ToolResult[]) => rs.flatMap((r) => r.facts.map((x) => String((x as Row).name)));
  try {
    // the same total: host 1 goes, host 5 comes; host 3 must still be read, nothing twice, and the end is not "exact"
    e.a.hosts = hostsOf([1, 2, 3, 4]);
    const p1 = await e.call('host_state', { cluster: 'prod-a' });
    assert.deepEqual(names([p1]), ['node-x1', 'node-x2']);
    e.a.hosts = hostsOf([2, 3, 4, 5]);
    const rest = await allParts(e, 'host_state', { cluster: 'prod-a', cursor: p1.nextCursor });
    const seen = [...names([p1]), ...names(rest)];
    assert.deepEqual(seen, ['node-x1', 'node-x2', 'node-x3', 'node-x4', 'node-x5']);
    const last = rest.at(-1)!;
    assert.deepEqual([last.status, last.count.precision, last.coverage.source], ['partial', 'lower_bound', 'partial']);
    assert.ok(last.limitations.some((l) => /more than one part; Prism gives no snapshot/.test(l)));
    // a host added in front: the anchor has moved onto the next page and is found there; the new host is not part of the read
    e.a.hosts = hostsOf([1, 2, 3, 4]);
    const q1 = await e.call('host_state', { cluster: 'prod-a' });
    e.a.hosts = hostsOf([0, 1, 2, 3, 4]);
    const qRest = await allParts(e, 'host_state', { cluster: 'prod-a', cursor: q1.nextCursor });
    assert.deepEqual([...names([q1]), ...names(qRest)], ['node-x1', 'node-x2', 'node-x3', 'node-x4']);
    assert.equal(qRest.at(-1)!.count.precision, 'lower_bound');
    // the anchor itself is gone: the read stops and says why, with no cursor that would skip or repeat rows
    e.a.hosts = hostsOf([1, 2, 3, 4]);
    const g1 = await e.call('host_state', { cluster: 'prod-a' });
    e.a.hosts = hostsOf([1, 3, 4]);
    const gone = await e.call('host_state', { cluster: 'prod-a', cursor: g1.nextCursor });
    assert.equal(gone.nextCursor, null);
    assert.deepEqual([gone.status, gone.count.precision], ['partial', 'lower_bound']);
    assert.ok(gone.limitations.some((l) => /changed between the parts/.test(l)));
    // a VM list (offset paging) whose rows move up by one between parts: nothing skipped
    e.a.hosts = hostsOf([1]);
    e.a.vms = Array.from({ length: 6 }, (_, i) => ({ uuid: uuid(600 + i, 'd'), name: `vm-m${i}`, power_state: 'on', host_uuid: e.a.hosts[0]!.uuid }));
    const v1 = await e.call('vm_state', { host: 'node-x1', cluster: 'prod-a' });
    const first = names([v1]);
    e.a.vms = e.a.vms.slice(1);
    const vRest = await allParts(e, 'vm_state', { host: 'node-x1', cluster: 'prod-a', cursor: v1.nextCursor });
    assert.deepEqual([...first, ...names(vRest)].sort(), ['vm-m0', 'vm-m1', 'vm-m2', 'vm-m3', 'vm-m4', 'vm-m5']);
    assert.equal(vRest.at(-1)!.count.precision, 'lower_bound');
  } finally { await e.close(); }
});

test('reading in parts: every cursor the service gives fits its own limit and is accepted back, with 40 clusters of the longest names', async () => {
  const e = await setup({ prism: { pageSize: 1, maxPages: 1 }, many: 40 });
  try {
    const all = Object.keys(e.cfg.clusters).length;
    assert.equal(all, 42);
    const parts = await allParts(e, 'host_state', {}, 0, 200);
    for (const p of parts) if (p.nextCursor) assert.ok(p.nextCursor.length <= MAX_CURSOR, `cursor of ${p.nextCursor.length} characters`);
    const got = parts.flatMap((p) => p.facts.map((x) => `${(x as Row).cluster}/${(x as Row).uuid}`));
    assert.equal(got.length, all * 3);
    assert.equal(new Set(got).size, all * 3);
    assert.deepEqual([parts.at(-1)!.count.value, parts.at(-1)!.count.precision], [all, 'lower_bound']);
    // at most PART_CLUSTERS clusters are started per part; the rest wait as not attempted
    assert.ok(parts[0]!.coverage.targets!.notAttempted >= all - PART_CLUSTERS);
    // the largest state the tools can keep (200 clusters, PART_CLUSTERS of them going on with the largest positions, an alert read's
    // counters) still fits a cursor
    const clusters = Array.from({ length: 200 }, (_, i) => `c${String(i).padStart(3, '0')}${'x'.repeat(59)}`);
    const big = 2 ** 52;
    const st = {
      cl: 'h'.repeat(22), w: [big, big] as [number, number],
      c: Object.fromEntries(clusters.map((c, i) => [c, i < PART_CLUSTERS
        ? { j: 4, p: { r: big, h: big, t: big, m: 1 as const, f: 1, a: 'a'.repeat(12), ai: big }, d: 0 as const, x: 1 as const, s: 1 as const, e: 0 as const }
        : { j: 0, p: null, d: 1 as const, x: 1 as const, s: 1 as const, e: 1 as const }])),
      a: {
        k: big, n: big, bs: { critical: big, warning: big, info: big, audit: big }, cl: big, nt: big, us: big, clip: 1,
        // the open counts of an alert read: at most prism.maxPages × prism.pageSize rows in one part
        o: Object.fromEntries(Array.from({ length: PART_CLUSTERS }, (_, i) => [String(190 + i), { l: 50_000, c: 50_000, w: 50_000, i: 50_000, a: 50_000 }])),
        rq: { start: '2026-01-01T00:00:00.000Z', end: '2026-01-01T00:00:00.000Z' }, ef: { start: '2026-01-01T00:00:00.000Z', end: '2026-01-01T00:00:00.000Z' },
      },
    };
    const codec = new CursorCodec('k'.repeat(48), 600);
    const cur = codec.encode('c'.repeat(64), 'cluster_summary', { cluster: 'x'.repeat(63) }, 0, Date.now(), packState(st, clusters));
    assert.ok(cur.length <= MAX_CURSOR, `largest cursor: ${cur.length} characters`);
  } finally { await e.close(); }
});

test('reading in parts: vm_state finds a host that is on a later page before it reads the VMs', async () => {
  const base = await setup();
  const e = await setup({ prism: { pageSize: 1, maxPages: 1 } });
  try {
    const want = (await base.call('vm_state', { host: 'node-12', cluster: 'prod-a' })).facts.map((x) => (x as Row).name).sort();
    assert.ok(want.length > 0);
    const parts = await allParts(e, 'vm_state', { host: 'node-12', cluster: 'prod-a' });
    assert.ok(parts.length > 3);
    assert.equal(parts[0]!.facts.length, 0);
    assert.ok(parts[0]!.coverage.reason!.includes('to find host'));
    assert.deepEqual(parts.flatMap((p) => p.facts.map((x) => (x as Row).name)).sort(), want);
    assert.deepEqual([parts.at(-1)!.count.value, parts.at(-1)!.count.precision], [mostInOnePart(parts), 'lower_bound']);
    // a host that is on no page: not found only when the host lists were read in one part
    const none = await allParts(e, 'vm_state', { host: 'node-99', cluster: 'prod-a' });
    assert.equal(none.at(-1)!.status, 'partial');
    assert.equal((await base.call('vm_state', { host: 'node-99', cluster: 'prod-a' })).status, 'not_found');
  } finally { await base.close(); await e.close(); }
});

test('reading in parts: rows cut by the response limit are listed by the next part, never skipped', async () => {
  const base = await setup();
  const e = await setup({ common: { maxResponseBytes: 4096 } });
  try {
    for (const env of [base, e]) for (const h of [...env.a.hosts, ...env.b.hosts]) h.name = `${String(h.name)}-${'n'.repeat(300)}`;
    const want = (await base.call('host_state', {})).facts.map((x) => (x as Row).uuid).sort();
    assert.equal(want.length, 6);
    const parts = await allParts(e, 'host_state', {});
    assert.ok(parts.length > 1);
    for (const p of parts) assert.ok(JSON.stringify(p).length <= 4096);
    const got = parts.flatMap((p) => p.facts.map((x) => (x as Row).uuid));
    assert.deepEqual([...got].sort(), want);
    assert.equal(new Set(got).size, got.length);
    assert.ok(parts[0]!.limitations.some((l) => /goes on right after the last host listed/.test(l)));
    assert.equal(parts.at(-1)!.count.value, 6);
    // maxRows cuts the same way
    const r = await setup({ cfg: { maxRows: 2 } });
    try {
      const rp = await allParts(r, 'host_state', {});
      const ids = rp.flatMap((p) => p.facts.map((x) => (x as Row).uuid));
      assert.deepEqual([ids.length, new Set(ids).size], [6, 6]);
      assert.ok(rp.every((p) => p.facts.length <= 2));
    } finally { await r.close(); }
    // cluster summaries cut by the response limit are given again by the next part, with the same totals
    for (const env of [base, e]) {
      for (const [k, fk] of [['a', env.a], ['b', env.b]] as const) {
        fk.hosts = Array.from({ length: 45 }, (_, i) => ({ ...fk.hosts[0]!, uuid: uuid((k === 'a' ? 300 : 400) + i, 'b'), state: `state-${k}-${String(i).padStart(2, '0')}-${'s'.repeat(25)}` }));
      }
    }
    const sumWant = await base.call('cluster_summary', {});
    const sums = await allParts(e, 'cluster_summary', {});
    assert.ok(sums.length > 1);
    assert.ok(sums.some((p) => p.limitations.some((l) => /did not fit the response limit/.test(l))));
    const lastOf = new Map(sums.flatMap((p) => p.facts.map((x) => [(x as Row).cluster, x as Row] as const)));
    assert.deepEqual([...lastOf.keys()].sort(), ['prod-a', 'prod-b']);
    for (const w of sumWant.facts as Row[]) assert.deepEqual((lastOf.get(w.cluster)!.hosts as Row).byState, (w.hosts as Row).byState);
  } finally { await base.close(); await e.close(); }
});

test('recent_tasks: each cluster must reach back to the window start; one short cluster makes the whole count a lower bound', async () => {
  const e = await setup();
  try {
    // prod-b only holds tasks from inside the window
    e.b.tasks = e.b.tasks.filter((t) => (t.create_time_usecs as number) >= US(T0));
    const both = await e.call('recent_tasks', { window: HOUR });
    assert.equal(both.count.value, 4);
    assert.equal(both.count.precision, 'lower_bound');
    assert.equal(both.coverage.source, 'partial');
    assert.match(String(both.coverage.reason), /prod-b/);
    assert.ok(both.limitations.some((l) => /cluster prod-b tasks: the oldest task/.test(l)));
    const a = await e.call('recent_tasks', { window: HOUR, cluster: 'prod-a' });
    assert.deepEqual([a.count.precision, a.coverage.source], ['exact', 'full']);
    const b = await e.call('recent_tasks', { window: HOUR, cluster: 'prod-b' });
    assert.deepEqual([b.count.precision, b.coverage.source], ['lower_bound', 'partial']);
  } finally { await e.close(); }
});

test('tool schemas are the same for every caller and name no cluster', async () => {
  const e = await setup();
  const http = startServer({ name: 'ops-mcp-nutanix-prism', version: '0.0.0', common: e.common, tools: prismTools(e.cfg, prismClient(e.cfg)) });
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
    const ops = await list(TOKEN_OPS), team = await list(TOKEN_A);
    for (const name of Object.keys(team)) assert.deepEqual(team[name], ops[name], name);
    const text = JSON.stringify(ops);
    for (const word of ['prod-a', 'prod-b', 'first synthetic cluster']) assert.ok(!text.includes(word), word);
  } finally {
    http.closeAllConnections();
    http.close();
    await e.close();
  }
});

test('sourceText: free text is set apart, and can be turned off', async () => {
  const e = await setup({ cfg: { sourceText: false } });
  try {
    const al = await e.call('alerts', { cluster: 'prod-a', window: HOUR });
    assert.ok(al.facts.filter((x) => (x as Row).kind === 'alert').every((x) => !('sourceText' in (x as Row))));
    assert.ok(!JSON.stringify(al).includes('is slow'));
    const t = await e.call('recent_tasks', { cluster: 'prod-a', window: HOUR });
    assert.ok(t.facts.every((x) => !('sourceText' in (x as Row))));
  } finally { await e.close(); }
});

test('reading in parts: a fixed VM list whose pages hold one row each is read to the end', async () => {
  const e = await setup({ prism: { pageSize: 4, maxPages: 1 } });
  try {
    e.a.vms = Array.from({ length: 6 }, (_, i) => ({ uuid: uuid(620 + i, 'd'), name: `vm-s${i}`, power_state: 'on', host_uuid: e.a.hosts[0]!.uuid }));
    e.a.pageCap = 1;
    const parts = await allParts(e, 'vm_state', { host: 'node-11', cluster: 'prod-a' });
    assert.deepEqual(parts.flatMap((p) => p.facts.map((x) => String((x as Row).name))).sort(), e.a.vms.map((v) => String(v.name)));
    assert.ok(!parts.some((p) => p.limitations.some((l) => /changed between the parts/.test(l))));
    assert.deepEqual([parts.at(-1)!.count.value, parts.at(-1)!.count.precision], [mostInOnePart(parts), 'lower_bound']);
  } finally { await e.close(); }
});

test('reading in parts: rows reordered between parts and read again are not counted twice', async () => {
  const e = await setup({ prism: { pageSize: 2, maxPages: 1 } });
  const hostsOf = (n: number[]) => n.map((i) => ({ ...e.a.hosts[0]!, uuid: uuid(520 + i, 'b'), name: `node-r${i}` }));
  try {
    e.a.hosts = hostsOf([1, 2, 3, 4]);
    const p1 = await e.call('host_state', { cluster: 'prod-a' });
    // the same total, another order: after node-r2 come node-r1 (again) and node-r4; node-r3 is missed
    e.a.hosts = hostsOf([3, 2, 1, 4]);
    const rest = await allParts(e, 'host_state', { cluster: 'prod-a', cursor: p1.nextCursor });
    const seen = [p1, ...rest].flatMap((p) => p.facts.map((x) => String((x as Row).name)));
    assert.deepEqual(seen, ['node-r1', 'node-r2', 'node-r1', 'node-r4']);
    const last = rest.at(-1)!;
    assert.deepEqual([last.count.precision, last.coverage.source], ['lower_bound', 'partial']);
    assert.ok(Number(last.count.value) <= new Set(seen).size, `count ${last.count.value}`);
    assert.ok(last.limitations.some((l) => /most rows found in one part/.test(l)));
  } finally { await e.close(); }
});

test('reading in parts: a host that changes state between parts is not counted in two states', async () => {
  const e = await setup({ prism: { pageSize: 2, maxPages: 1 } });
  const host = (i: number, over: Record<string, unknown> = {}) => ({ ...e.a.hosts[0]!, uuid: uuid(540 + i, 'b'), name: `node-c${i}`, state: 'NORMAL', is_degraded: false, ...over });
  try {
    e.a.hosts = [host(1), host(2), host(3), host(4)];
    const p1 = await e.call('cluster_summary', { cluster: 'prod-a' });
    assert.deepEqual((f(p1).hosts as Row).byState, { NORMAL: 2 });
    // host 3 leaves and host 1 moves behind the anchor and is degraded now: 1 is read again (as a degraded one), then 4 (degraded too)
    e.a.hosts = [host(2), host(1, { state: 'kDegraded', is_degraded: true }), host(4, { state: 'kDegraded', is_degraded: true })];
    const rest = await allParts(e, 'cluster_summary', { cluster: 'prod-a', cursor: p1.nextCursor });
    const last = rest.at(-1)!;
    const hosts = f(last).hosts as Row;
    // the source holds 3 hosts and only 3 distinct ones were read in all; NORMAL 2 and kDegraded 2 are not added up
    assert.deepEqual(hosts.byState, { NORMAL: 2, kDegraded: 2 });
    assert.ok(Number(hosts.total) <= 3, `total ${hosts.total}`);
    assert.equal(hosts.complete, false);
    assert.ok(Object.values(hosts.byState as Row).every((n) => Number(n) <= Number(hosts.total)));
    assert.ok(last.limitations.some((l) => /can add up to more than the total/.test(l)));
    // alerts: the same alert moving from warning to critical between parts is one alert
    const al = (id: string, sev: string) => ({ ...e.a.alerts[0]!, id, severity: sev, created_time_stamp_in_usecs: US(T0 + 60_000) });
    e.a.alerts = [al('x1', 'kWarning'), al('x2', 'kWarning'), al('x3', 'kWarning')];
    const a1 = await e.call('alerts', { cluster: 'prod-a', window: HOUR, severity: ['critical', 'warning'] });
    assert.ok(a1.nextCursor);
    e.a.alerts = [al('x2', 'kWarning'), al('x1', 'kCritical'), al('x3', 'kCritical')];
    const aRest = await allParts(e, 'alerts', { cluster: 'prod-a', window: HOUR, severity: ['critical', 'warning'], cursor: a1.nextCursor });
    const seen = new Set([a1, ...aRest].flatMap((p) => p.facts.filter((x) => (x as Row).kind === 'alert').map((x) => (x as Row).id)));
    const aLast = aRest.at(-1)!;
    assert.equal(aLast.count.precision, 'lower_bound');
    assert.ok(Number(aLast.count.value) <= seen.size, `count ${aLast.count.value} of ${seen.size} distinct`);
  } finally { await e.close(); }
});

// ---- a refused account ---------------------------------------------------------------------------------------------

const EVERY_CALL: [string, Record<string, unknown>][] = [
  ['cluster_summary', {}], ['host_state', {}], ['vm_state', { vm: 'vm-prod-a-1' }], ['alerts', { window: HOUR }], ['recent_tasks', { window: HOUR }],
];
const sent = (e: Env) => e.a.requests.length + e.b.requests.length;

for (const status of [401, 403]) {
  test(`a refusal (HTTP ${status}) on a later page of one cluster fails the call and stops every request to every cluster until restart`, async () => {
    const e = await setup({ prism: { pageSize: 2 } });
    try {
      e.a.fail = (p, q) => (p === '/hosts' && q.page === '2' ? status : undefined);
      const r = await e.call('host_state', {});
      // not a partial answer from the other cluster and the first page: the call itself is refused
      assert.equal(r.status, 'failed');
      assert.equal(r.reason?.code, 'source_auth_rejected');
      assert.match(r.reason!.message, new RegExp(`HTTP ${status}.* at \\d{4}-.*restarted`));
      assert.equal(r.facts.length, 0);
      e.a.fail = () => undefined;
      const before = sent(e);
      for (const [name, args] of EVERY_CALL) {
        const x = await e.call(name, args);
        assert.equal(x.reason?.code, 'source_auth_rejected', name);
        assert.equal(x.facts.length, 0, name);
      }
      assert.equal(sent(e), before, 'no request after the refusal, to any cluster');
    } finally { await e.close(); }
  });
}

test('a refusal from one cluster cancels a request still waiting on another, and the call answers at once', async () => {
  const e = await setup({ prism: { requestTimeoutMs: 3000 } });
  try {
    e.a.fail = (p) => (p === '/hosts' ? 'hang' : undefined);
    e.b.fail = (p) => (p === '/hosts' ? 401 : undefined);
    const t0 = Date.now();
    const r = await e.call('host_state', {});
    assert.equal(r.reason?.code, 'source_auth_rejected');
    assert.ok(Date.now() - t0 < 2000, 'the waiting request was cancelled, not left to time out');
  } finally { await e.close(); }
});

for (const status of [401, 403] as const) {
  test(`a refusal is taken from the status line: HTTP ${status} whose body never ends still stops the client at once`, async () => {
    const e = await setup({ prism: { requestTimeoutMs: 3000 } });
    try {
      e.a.fail = (p) => (p === '/hosts' ? `refuse-hang-${status}` : undefined);
      const t0 = Date.now();
      const r = await e.call('host_state', { cluster: 'prod-a' });
      assert.equal(r.reason?.code, 'source_auth_rejected');
      assert.ok(Date.now() - t0 < 2000, 'the body was not waited for');
      e.a.fail = () => undefined;
      const before = sent(e);
      assert.equal((await e.call('host_state', {})).reason?.code, 'source_auth_rejected');
      assert.equal(sent(e), before, 'no request after the refusal');
    } finally { await e.close(); }
  });
}

test('ADS: kLazanLBStart and LazanLBStart, in any case, have their subtasks read; another operation does not (Codex P1-01)', async () => {
  const e = await setup();
  try {
    const cu = e.a.cluster.uuid as string;
    const ops = ['kLazanLBStart', 'klazanlbstart', 'KLAZANLBSTART', 'LazanLBStart', 'lazanlbstart', 'kLazanLBStop'];
    e.a.subtasks = ops.map((_, i) => ({ uuid: uuid(800 + i, 'f'), cluster_uuid: cu, operation_type: 'kVmMigrate', progress_status: 'Succeeded', parent_task_uuid: uuid(810 + i, 'f'), create_time_usecs: US(T0 + 30 * 60_000) }));
    e.a.tasks = [...e.a.tasks, ...ops.map((op, i) => ({ uuid: uuid(810 + i, 'f'), cluster_uuid: cu, operation_type: op, progress_status: 'Succeeded', create_time_usecs: US(T0 + (40 + i) * 60_000), subtask_uuid_list: [uuid(800 + i, 'f')] }))];
    const r = await e.call('recent_tasks', { cluster: 'prod-a', window: HOUR });
    assert.equal(r.status, 'ok');
    const by = new Map(r.facts.map((x) => [(x as Row).operation, x as Row]));
    for (const op of ops.slice(0, 5)) assert.equal(((by.get(op)!.subtaskRows as Row[]) ?? []).length, 1, op);
    assert.equal(by.get('kLazanLBStop')!.subtaskRows, undefined);
    assert.equal(e.a.requests.filter((q) => q.method === 'GET' && q.path.startsWith('/tasks/')).length, 5);
  } finally { await e.close(); }
});

test('a refusal in an optional read (an ADS subtask) is the answer of the call, not a note, and stops the reads after it', async () => {
  const e = await setup({ prism: { maxSubtaskReads: 3 } });
  try {
    const cu = e.a.cluster.uuid as string;
    const sid = (i: number) => uuid(780 + i, 'f');
    e.a.subtasks = [1, 2, 3].map((i) => ({ uuid: sid(i), cluster_uuid: cu, operation_type: 'kVmMigrate', progress_status: 'Succeeded', parent_task_uuid: uuid(77, 'f'), create_time_usecs: US(T0 + 30 * 60_000) }));
    e.a.tasks = [...e.a.tasks, { uuid: uuid(77, 'f'), cluster_uuid: cu, operation_type: 'kLazanLBStart', progress_status: 'Succeeded', create_time_usecs: US(T0 + 40 * 60_000), subtask_uuid_list: [sid(1), sid(2), sid(3)] }];
    e.a.fail = (p) => (p === `/tasks/${sid(1)}` ? 403 : undefined);
    const r = await e.call('recent_tasks', { cluster: 'prod-a', window: HOUR, operation: 'kLazanLBStart' });
    assert.equal(r.status, 'failed');
    assert.equal(r.reason?.code, 'source_auth_rejected');
    assert.deepEqual(e.a.requests.filter((q) => q.method === 'GET' && q.path.startsWith('/tasks/')).map((q) => q.path), [`/tasks/${sid(1)}`]);
  } finally { await e.close(); }
});

// ---- one request at a time to each Prism --------------------------------------------------------------------------

const withAuth = (fp: FakePrism) => fp.requests.filter((q) => q.auth?.startsWith('Basic ')).length;

for (const status of [401, 403]) {
  test(`calls that come together send the account to one Prism once: HTTP ${status} is met once, the other calls are refused without a request`, async () => {
    const e = await setup();
    try {
      e.a.delay = () => 200;
      e.a.fail = () => status;
      const rs = await Promise.all([1, 2, 3].map(() => e.call('cluster_summary', { cluster: 'prod-a' })));
      for (const r of rs) assert.equal(r.reason?.code, 'source_auth_rejected');
      assert.equal(withAuth(e.a), 1, 'one request with the account, not one per call');
      assert.equal(e.a.maxInFlight, 1);
      e.a.fail = () => undefined;
      const before = sent(e);
      assert.equal((await e.call('cluster_summary', {})).reason?.code, 'source_auth_rejected');
      assert.equal(sent(e), before, 'no request after the refusal');
    } finally { await e.close(); }
  });
}

test('calls that come together to two Prisms: each Prism is refused at most once, and nothing is sent after the refusal', async () => {
  const e = await setup();
  try {
    e.a.delay = () => 200; e.b.delay = () => 200;
    e.a.fail = () => 401; e.b.fail = () => 401;
    const rs = await Promise.all([1, 2, 3].map(() => e.call('cluster_summary', {})));
    for (const r of rs) assert.equal(r.reason?.code, 'source_auth_rejected');
    assert.ok(withAuth(e.a) <= 1 && withAuth(e.b) <= 1, `a ${withAuth(e.a)}, b ${withAuth(e.b)}`);
    assert.ok(e.a.maxInFlight <= 1 && e.b.maxInFlight <= 1);
    e.a.fail = () => undefined; e.b.fail = () => undefined;
    const before = sent(e);
    for (const [name, args] of EVERY_CALL) assert.equal((await e.call(name, args)).reason?.code, 'source_auth_rejected', name);
    assert.equal(sent(e), before, 'no request after the refusal, to any Prism');
  } finally { await e.close(); }
});

test('calls that come together are all answered; one request at a time to each Prism, the two Prisms at the same time', async () => {
  const e = await setup();
  try {
    e.a.delay = () => 30; e.b.delay = () => 30;
    const calls: [string, Record<string, unknown>][] = [
      ['cluster_summary', {}], ['host_state', {}], ['vm_state', { vm: 'vm-prod-a-1' }], ['alerts', { window: HOUR }], ['recent_tasks', { window: HOUR }], ['cluster_summary', {}],
    ];
    const rs = await Promise.all(calls.map(([n, a]) => e.call(n, a)));
    for (const [i, r] of rs.entries()) assert.notEqual(r.status, 'failed', calls[i]![0]);
    assert.equal(e.a.maxInFlight, 1);
    assert.equal(e.b.maxInFlight, 1);
    // the two Prisms were read at the same time: some request to b started while one to a was being answered
    e.a.maxInFlight = 0; e.b.maxInFlight = 0;
    let both = false;
    e.a.delay = () => { if (e.b.inFlight > 0) both = true; return 100; };
    e.b.delay = () => { if (e.a.inFlight > 0) both = true; return 100; };
    await e.call('cluster_summary', {});
    assert.ok(both, 'the two Prisms are not read one after the other');
  } finally { await e.close(); }
});

test('a call that waits its turn ends at its deadline, and the requests after it still run', async () => {
  const e = await setup({ prism: { requestTimeoutMs: 500 } });
  try {
    e.a.fail = (p) => (p === '/cluster' ? 'hang' : undefined);
    const t0 = Date.now();
    const rs = await Promise.all([1, 2].map(() => e.call('cluster_summary', { cluster: 'prod-a' })));
    for (const r of rs) { assert.equal(r.status, 'failed'); assert.notEqual(r.reason?.code, 'source_auth_rejected'); }
    assert.equal(e.a.maxInFlight, 1);
    assert.ok(Date.now() - t0 < 5000);
    e.a.fail = () => undefined;
    assert.equal((await e.call('cluster_summary', { cluster: 'prod-a' })).status, 'ok', 'the queue is not left blocked');
  } finally { await e.close(); }
});

// the accepted limit (Ran 2026-12-23): a request given up on its timeout is not known to be refused, so the next one is
// sent; once a refusal is answered in time, nothing more is sent
test('a refusal slower than the request timeout is not seen: the next call sends the account; after a refusal seen, nothing', async () => {
  const e = await setup({ prism: { requestTimeoutMs: 500 } });
  try {
    let n = 0;
    e.a.delay = () => (n++ === 0 ? 900 : 0);
    e.a.fail = () => 401;
    const rs = await Promise.all([1, 2].map(() => e.call('cluster_summary', { cluster: 'prod-a' })));
    assert.equal(rs[0]!.reason?.code, 'timeout');
    assert.equal(rs[1]!.reason?.code, 'source_auth_rejected');
    assert.equal(withAuth(e.a), 2, 'the timed-out request and the next one both carried the account');
    assert.equal(e.a.maxInFlight, 1, 'the next was sent only after the client gave up the first');
    const before = sent(e);
    assert.equal((await e.call('cluster_summary', {})).reason?.code, 'source_auth_rejected');
    assert.equal(sent(e), before, 'no request after the refusal seen');
  } finally { await e.close(); }
});

test('other failures (500, timeout, redirect) do not stop the client', async () => {
  const e = await setup({ prism: { requestTimeoutMs: 500 } });
  try {
    for (const f of [500 as const, 'hang' as const, 'redirect' as const]) {
      e.a.fail = () => f;
      assert.notEqual((await e.call('host_state', { cluster: 'prod-a' })).reason?.code, 'source_auth_rejected');
    }
    e.a.fail = () => undefined;
    assert.equal((await e.call('host_state', { cluster: 'prod-a' })).status, 'ok');
  } finally { await e.close(); }
});

test('config: unverifiedTlsHosts names https cluster hosts only, once each', () => {
  const dir = tempDir();
  const parse = (hosts: string[], url = 'https://pe-a.example.local:9440') => prismConfigSchema.safeParse({
    common: commonConfig(dir), prism: { usernameFile: 'u', passwordFile: 'p', unverifiedTlsHosts: hosts },
    clusters: { a: { url, clusterUuid: uuid(1, 'c') }, b: { url: 'https://pe-b.example.local:9440', clusterUuid: uuid(2, 'c') } },
  }).success;
  assert.equal(parse(['pe-a.example.local']), true);
  assert.equal(parse(['PE-A.example.local', 'pe-b.example.local']), true);
  assert.equal(parse(['pe-c.example.local']), false, 'not a cluster host');
  assert.equal(parse(['pe-a.example.local', 'pe-a.example.local']), false, 'twice');
  assert.equal(parse(['127.0.0.1'], 'http://127.0.0.1:9440'), false, 'a plain http cluster');
  assert.equal(parse([]), false, 'an empty list');
});

test('unverifiedTlsHosts: a self-signed certificate is accepted only for the hosts named; the refusal stop still holds', async () => {
  const tlsOpt = { tls: makeCert() };
  const a = await startFakePrism(syntheticCluster(1, 'prod-a'), tlsOpt);
  const b = await startFakePrism(syntheticCluster(2, 'prod-b'), tlsOpt);
  const dir = tempDir();
  writeFileSync(join(dir, 'user'), PRISM_USER);
  writeFileSync(join(dir, 'pass'), PRISM_PASS);
  const mk = (hosts?: string[]) => prismConfigSchema.parse({
    common: commonConfig(dir),
    prism: { usernameFile: join(dir, 'user'), passwordFile: join(dir, 'pass'), requestTimeoutMs: 3000, ...(hosts ? { unverifiedTlsHosts: hosts } : {}) },
    // the same fake twice under two names: 127.0.0.1 is listed, localhost (the other cluster) is not
    clusters: { 'prod-a': { url: a.url, clusterUuid: a.cluster.uuid }, 'prod-b': { url: b.url.replace('127.0.0.1', 'localhost'), clusterUuid: b.cluster.uuid } },
  });
  const d = { signal: AbortSignal.timeout(10_000), remainingMs: () => 10_000 };
  try {
    const strict = prismClient(mk());
    await assert.rejects(strict.call('prod-a', 'GET', '/cluster', null, null, d), (e: { code?: string }) => e.code === 'source_unreachable', 'checked: a self-signed certificate is not trusted');
    assert.equal(a.requests.length, 0);
    const cfg = mk(['127.0.0.1']);
    const open = prismClient(cfg);
    const info = await open.call('prod-a', 'GET', '/cluster', null, null, d) as Row;
    assert.equal(info.uuid, a.cluster.uuid);
    assert.equal(a.requests.at(-1)?.auth, 'Basic ' + Buffer.from(`${PRISM_USER}:${PRISM_PASS}`).toString('base64'));
    await assert.rejects(open.call('prod-b', 'GET', '/cluster', null, null, d), (e: { code?: string }) => e.code === 'source_unreachable', 'a host not named keeps the check');
    assert.equal(b.requests.length, 0);
    assert.equal(sourceFetch(mk()), fetch, 'without the list the global fetch is used as before');
    a.fail = () => 401;
    await assert.rejects(open.call('prod-a', 'GET', '/hosts', null, null, d), (e: { code?: string }) => e.code === 'source_auth_rejected');
    a.fail = () => undefined;
    const before = a.requests.length;
    await assert.rejects(open.call('prod-a', 'GET', '/cluster', null, null, d), (e: { code?: string }) => e.code === 'source_auth_rejected');
    assert.equal(a.requests.length, before, 'no request after the refusal');
  } finally { await a.close(); await b.close(); }
});

// ---- rc.17: from when Prism still holds alerts ----------------------------------------------------------------------

const DAY = 86_400_000;
const HELD_UNKNOWN = 'every alert list was read completely, but Prism does not say how long it keeps alerts: the count is exact for the alerts it still holds, and alerts it already dropped are not known';
/** the requests that look for the oldest held alert: the alert list without a time range */
const heldReqs = (fp: FakePrism) => fp.requests.filter((q) => q.path === '/alerts' && q.query.start_time_in_usecs === undefined);
/** an old alert of the cluster of `fp`, created `days` before T0 (outside the one-hour window, so the counts do not change) */
const oldAlert = (fp: FakePrism, days: number, i = 0): Row => ({ ...fp.alerts[0]!, id: `old-${days}-${i}`, created_time_stamp_in_usecs: US(T0 - days * DAY - i * 60_000) });
// the full reason names no time; the time of a window that starts too early is said as other services say the oldest record a
// source holds, so d-1 converts it (its sentence list already has these words)
const FULL_ONE = 'every alert list was read completely; Prism still holds alerts older than the window start, so none in the window were dropped by age';
const FULL_EACH = 'every alert list was read completely; every cluster still holds alerts older than the window start, so none in the window were dropped by age';
const beforeReason = (...items: Array<[string, string]>) => `every alert list was read completely, so the count is exact for the alerts Prism still holds; ${items.map(([c, t]) => `for cluster ${c} the window starts before the oldest record the source holds (${t}); the part before it has no data`).join('; ')}; Prism may have dropped older alerts there, or there were none`;
/** a window from `ms` to the end of HOUR */
const fromMs = (ms: number) => ({ start: new Date(ms).toISOString(), end: HOUR.end });

test('rc.17 alerts: a window inside what Prism still holds is full; one request without a time range, page 1 of 100', async () => {
  const e = await setup();
  try {
    e.a.alerts.push(oldAlert(e.a, 10));
    const r = await e.call('alerts', { cluster: 'prod-a', window: HOUR });
    assert.equal(r.status, 'ok');
    assert.deepEqual([r.count.value, r.count.precision], [3, 'exact']);
    assert.equal(r.coverage.source, 'full');
    assert.equal(r.coverage.reason, FULL_ONE);
    assert.deepEqual(heldReqs(e.a).map((q) => q.query), [{ page: '1', count: '100' }]);
    assert.equal(heldReqs(e.b).length, 0, 'a cluster not asked is not read');
    // the same answer as before apart from the coverage
    assert.ok(r.limitations.every((l) => !/how long/.test(l)));
  } finally { await e.close(); }
});

test('rc.17 alerts: a window that starts before the oldest held alert stays unknown and says from when Prism holds alerts', async () => {
  const e = await setup();
  try {
    // the oldest alert of the synthetic cluster is 10 minutes after the window start
    const r = await e.call('alerts', { cluster: 'prod-a', window: HOUR });
    assert.equal(r.status, 'ok');
    assert.deepEqual([r.count.value, r.count.precision, r.coverage.source], [3, 'exact', 'unknown']);
    assert.equal(r.coverage.reason, beforeReason(['prod-a', '2026-01-01T00:10:00.000Z']));
  } finally { await e.close(); }
});

test('rc.17 alerts: no alert held (total 0), a failed read (500) or a list without a total keeps today\'s reason; the tool still answers', async () => {
  const e = await setup();
  try {
    e.a.alerts = [];
    const none = await e.call('alerts', { cluster: 'prod-a', window: HOUR });
    assert.deepEqual([none.status, none.count.value, none.count.precision, none.coverage.source, none.coverage.reason], ['ok', 0, 'exact', 'unknown', HELD_UNKNOWN]);
    e.a.alerts = syntheticCluster(1, 'prod-a').alerts;
    e.a.alerts.push(oldAlert(e.a, 10));
    e.a.fail = (p, q) => (p === '/alerts' && q.start_time_in_usecs === undefined ? 500 : undefined);
    const failed = await e.call('alerts', { cluster: 'prod-a', window: HOUR });
    assert.deepEqual([failed.status, failed.count.value, failed.count.precision, failed.coverage.source, failed.coverage.reason], ['ok', 3, 'exact', 'unknown', HELD_UNKNOWN]);
    assert.ok(!JSON.stringify(failed).includes('synthetic failure'));
    // a failure is not kept: the next call asks again, and now it is known
    e.a.fail = () => undefined;
    const before = heldReqs(e.a).length;
    assert.equal((await e.call('alerts', { cluster: 'prod-a', window: HOUR })).coverage.source, 'full');
    assert.equal(heldReqs(e.a).length, before + 1);
  } finally { await e.close(); }
  const t = await setup();
  try {
    t.a.edit = (p, q, b) => (p === '/alerts' && q.start_time_in_usecs === undefined ? { entities: b.entities } : b);
    const noTotal = await t.call('alerts', { cluster: 'prod-a', window: HOUR });
    assert.deepEqual([noTotal.coverage.source, noTotal.coverage.reason], ['unknown', HELD_UNKNOWN]);
  } finally { await t.close(); }
});

test('rc.17 alerts: more than 100 alerts held: the last page is read for the oldest; an order that does not check out is unknown', async () => {
  const e = await setup();
  try {
    // 4 recent + 250 old (the oldest 20 days and 249 minutes before T0): page 1 and page 3 (54 rows)
    for (let i = 0; i < 250; i++) e.a.alerts.push(oldAlert(e.a, 20, i));
    const r = await e.call('alerts', { cluster: 'prod-a', window: HOUR });
    assert.equal(r.coverage.source, 'full');
    assert.equal(r.coverage.reason, FULL_ONE);
    assert.deepEqual(heldReqs(e.a).map((q) => [q.query.page, q.query.count]), [['1', '100'], ['3', '100']]);
    // the oldest found is the earliest row of the last page: a window from it is full, a minute earlier is not
    const oldest = T0 - 20 * DAY - 249 * 60_000;
    assert.equal((await e.call('alerts', { cluster: 'prod-a', window: fromMs(oldest) })).coverage.source, 'full');
    assert.equal(heldReqs(e.a).length, 4, 'a full answer is never given from what was kept: both pages are read again');
    assert.equal((await e.call('alerts', { cluster: 'prod-a', window: fromMs(oldest - 60_000) })).coverage.reason, beforeReason(['prod-a', new Date(oldest).toISOString()]));
    assert.equal(heldReqs(e.a).length, 4, 'a window that starts before what was kept is unknown either way: no request');
  } finally { await e.close(); }
  const orders: Array<[string, (q: Record<string, string>, b: { entities: Row[]; metadata: Row }) => unknown, number]> = [
    // page 1 not newest first: the last page cannot be trusted to hold the oldest, so it is not even asked
    ['page 1 oldest first', (q, b) => (q.page === '1' ? { ...b, entities: [...b.entities].reverse() } : b), 1],
    ['last page mixed', (q, b) => (q.page === '3' ? { ...b, entities: [b.entities[1], b.entities[0], ...b.entities.slice(2)] } : b), 2],
    ['last page newer than page 1', (q, b) => (q.page === '3' ? { ...b, entities: b.entities.map((x) => ({ ...x, created_time_stamp_in_usecs: US(T0 + 50 * 60_000) })) } : b), 2],
    ['total changed between the pages', (q, b) => (q.page === '3' ? { ...b, metadata: { ...b.metadata, grand_total_entities: 255 } } : b), 2],
    ['last page short', (q, b) => (q.page === '3' ? { ...b, entities: b.entities.slice(1) } : b), 2],
  ];
  for (const [name, edit, asked] of orders) {
    const m = await setup();
    try {
      for (let i = 0; i < 250; i++) m.a.alerts.push(oldAlert(m.a, 20, i));
      m.a.edit = (p, q, b) => (p === '/alerts' && q.start_time_in_usecs === undefined ? edit(q, b) : b);
      const r = await m.call('alerts', { cluster: 'prod-a', window: HOUR });
      assert.deepEqual([r.status, r.count.precision, r.coverage.source, r.coverage.reason], ['ok', 'exact', 'unknown', HELD_UNKNOWN], name);
      assert.equal(heldReqs(m.a).length, asked, name);
    } finally { await m.close(); }
  }
  // all held alerts on page 1: their order does not matter, the earliest is the oldest
  const one = await setup();
  try {
    one.a.alerts.push(oldAlert(one.a, 10));
    one.a.edit = (p, q, b) => (p === '/alerts' && q.start_time_in_usecs === undefined ? { ...b, entities: [...b.entities].reverse() } : b);
    assert.equal((await one.call('alerts', { cluster: 'prod-a', window: HOUR })).coverage.reason, FULL_ONE);
  } finally { await one.close(); }
});

for (const status of [401, 403]) {
  test(`rc.17 alerts: a refusal (HTTP ${status}) on the oldest-alert read refuses the call as any refusal does, and stops every request`, async () => {
    const e = await setup();
    try {
      e.a.fail = (p, q) => (p === '/alerts' && q.start_time_in_usecs === undefined ? status : undefined);
      const r = await e.call('alerts', { window: HOUR });
      assert.equal(r.status, 'failed');
      assert.equal(r.reason?.code, 'source_auth_rejected');
      assert.equal(r.facts.length, 0);
      e.a.fail = () => undefined;
      const before = sent(e);
      for (const [name, args] of EVERY_CALL) assert.equal((await e.call(name, args)).reason?.code, 'source_auth_rejected', name);
      assert.equal(sent(e), before, 'no request after the refusal');
    } finally { await e.close(); }
  });
}

test('rc.17 alerts: a kept oldest alert is used only for a window that starts before it; a full answer is read again in the call', async () => {
  let clock = Date.parse('2026-12-30T00:00:00Z');
  const e = await setup({ now: () => clock });
  try {
    // the oldest alert held is 10 minutes after the start of HOUR: unknown, and kept for an hour
    const ask = () => e.call('alerts', { cluster: 'prod-a', window: HOUR });
    assert.equal((await ask()).coverage.reason, beforeReason(['prod-a', '2026-01-01T00:10:00.000Z']));
    assert.equal(heldReqs(e.a).length, 1);
    clock += 59 * 60_000;
    assert.equal((await ask()).coverage.reason, beforeReason(['prod-a', '2026-01-01T00:10:00.000Z']));
    assert.equal(heldReqs(e.a).length, 1, 'within the hour, a window before what was kept: no request');
    clock += 2 * 60_000;
    assert.equal((await ask()).coverage.source, 'unknown');
    assert.equal(heldReqs(e.a).length, 2, 'after the hour: asked again');
    // a window inside what is held (an older alert, once what was kept has expired; Prism itself never adds older ones): every
    // full answer reads again, within the hour too
    e.a.alerts.push(oldAlert(e.a, 10));
    clock += 61 * 60_000;
    assert.equal((await ask()).coverage.reason, FULL_ONE);
    clock += 10 * 60_000;
    assert.equal((await ask()).coverage.reason, FULL_ONE);
    assert.equal(heldReqs(e.a).length, 4, 'full is said only from a read made in the call');
    // the alerts read in the window are always read: only the oldest held alert is kept
    assert.ok(e.a.requests.filter((q) => q.path === '/alerts' && q.query.start_time_in_usecs !== undefined).length >= 5);
  } finally { await e.close(); }
  // two cluster names on one Prism and one cluster UUID are read once
  const m = await setup({ many: 2 });
  try {
    m.a.alerts.push(oldAlert(m.a, 10));
    m.b.alerts.push(oldAlert(m.b, 10));
    const r = await m.call('alerts', { window: HOUR });
    assert.equal(r.coverage.source, 'full');
    assert.equal(heldReqs(m.a).length, 1);
    assert.equal(heldReqs(m.b).length, 1);
  } finally { await m.close(); }
});

test('rc.17 alerts: two clusters with different oldest alerts: a window before one of them names only that one, before both names both', async () => {
  const e = await setup();
  try {
    e.a.alerts.push(oldAlert(e.a, 10));
    e.b.alerts.push(oldAlert(e.b, 20));
    const r = await e.call('alerts', { window: HOUR });
    assert.equal(r.coverage.source, 'full');
    assert.equal(r.coverage.reason, FULL_EACH);
    const wide = await e.call('alerts', { window: { start: '2025-12-17T00:00:00Z', end: '2026-01-01T01:00:00Z' } });
    assert.deepEqual([wide.count.precision, wide.coverage.source], ['exact', 'unknown']);
    assert.equal(wide.coverage.reason, beforeReason(['prod-a', '2025-12-22T00:00:00.000Z']));
    const wider = await e.call('alerts', { window: { start: '2025-12-11T00:00:00Z', end: '2026-01-01T01:00:00Z' } });
    assert.equal(wider.coverage.reason, beforeReason(['prod-a', '2025-12-22T00:00:00.000Z'], ['prod-b', '2025-12-12T00:00:00.000Z']));
    assert.equal(heldReqs(e.a).length, 1, 'prod-a: the later windows start before what was kept, no request');
    assert.equal(heldReqs(e.b).length, 2, 'prod-b: read again where it would be full (wide), not where it starts before it (wider)');
  } finally { await e.close(); }
});

test('rc.17 alerts: alerts dropped within the hour after a full answer: the next answer is not full (Codex P1-01: 4 -> 3 -> 3)', async () => {
  let clock = Date.parse('2026-12-30T00:00:00Z');
  const e = await setup({ now: () => clock });
  try {
    const start = T0 - 7 * DAY;
    const win = fromMs(start);
    // one alert a minute before the window start, one a minute after it (in the window)
    e.a.alerts.push({ ...e.a.alerts[0]!, id: 'edge-before', created_time_stamp_in_usecs: US(start - 60_000) });
    e.a.alerts.push({ ...e.a.alerts[0]!, id: 'edge-in', created_time_stamp_in_usecs: US(start + 60_000) });
    const first = await e.call('alerts', { cluster: 'prod-a', window: win });
    assert.deepEqual([first.count.value, first.count.precision, first.coverage.source], [4, 'exact', 'full']);
    // Prism drops the two oldest, one of them in the window
    e.a.alerts = e.a.alerts.filter((a) => !String(a.id).startsWith('edge-'));
    clock += 59 * 60_000;
    const second = await e.call('alerts', { cluster: 'prod-a', window: win });
    assert.deepEqual([second.count.value, second.count.precision, second.coverage.source], [3, 'exact', 'unknown']);
    assert.equal(second.coverage.reason, beforeReason(['prod-a', '2026-01-01T00:10:00.000Z']));
    assert.ok(!/none in the window were dropped/.test(JSON.stringify(second)));
    clock += 2 * 60_000;
    const third = await e.call('alerts', { cluster: 'prod-a', window: win });
    assert.deepEqual([third.count.value, third.coverage.source, third.coverage.reason], [3, 'unknown', second.coverage.reason]);
  } finally { await e.close(); }
  // two clusters, one kept as it was and one cleaned: the answer is not full
  let c2 = Date.parse('2026-12-30T00:00:00Z');
  const m = await setup({ now: () => c2 });
  try {
    m.a.alerts.push(oldAlert(m.a, 10));
    m.b.alerts.push(oldAlert(m.b, 10));
    assert.equal((await m.call('alerts', { window: HOUR })).coverage.reason, FULL_EACH);
    m.b.alerts = m.b.alerts.filter((a) => !String(a.id).startsWith('old-'));
    c2 += 30 * 60_000;
    const r = await m.call('alerts', { window: HOUR });
    assert.equal(r.coverage.source, 'unknown');
    assert.equal(r.coverage.reason, beforeReason(['prod-b', '2026-01-01T00:10:00.000Z']));
  } finally { await m.close(); }
  // a full answer that cannot be read again in the call (less than two seconds left) keeps today's reason
  let c3 = Date.parse('2026-12-30T00:00:00Z');
  const t = await setup({ now: () => c3 });
  try {
    t.a.alerts.push(oldAlert(t.a, 10));
    assert.equal((await t.call('alerts', { cluster: 'prod-a', window: HOUR })).coverage.source, 'full');
    t.a.fail = (p, q) => (p === '/alerts' && q.start_time_in_usecs === undefined ? 500 : undefined);
    c3 += 5 * 60_000;
    const r = await t.call('alerts', { cluster: 'prod-a', window: HOUR });
    assert.deepEqual([r.coverage.source, r.coverage.reason], ['unknown', HELD_UNKNOWN], 'what was kept never makes it full');
  } finally { await t.close(); }
});

test('rc.17 alerts: page 1 with more rows than the total it gives is not trusted (Codex P1-01)', async () => {
  const e = await setup();
  try {
    e.a.alerts.push(oldAlert(e.a, 10));
    e.a.edit = (p, q, b) => (p === '/alerts' && q.start_time_in_usecs === undefined ? { ...b, metadata: { ...b.metadata, grand_total_entities: 1 } } : b);
    const r = await e.call('alerts', { cluster: 'prod-a', window: HOUR });
    assert.deepEqual([r.count.precision, r.coverage.source, r.coverage.reason], ['exact', 'unknown', HELD_UNKNOWN]);
  } finally { await e.close(); }
});

test('rc.17 alerts: a read in parts asks from when Prism holds alerts only in the part that completes the count, for every cluster', async () => {
  // ten clusters: the first part reads eight (not complete: a cursor), the last part the other two and completes the count
  const e = await setup();
  const n = await ninePlusTwo(e);
  try {
    for (const fp of [e.a, e.b, ...n.extra]) fp.alerts.push(oldAlert(fp, 10));
    n.extra[0]!.alerts.push(oldAlert(n.extra[0]!, 15));
    const parts = await allParts(e, 'alerts', { window: HOUR, limit: 100 });
    assert.equal(parts.length, 2);
    assert.equal(parts[0]!.coverage.source, 'partial');
    assert.deepEqual([parts[1]!.count.precision, parts[1]!.coverage.source], ['exact', 'full']);
    assert.equal(parts[1]!.coverage.reason, FULL_EACH);
    for (const fp of [e.a, e.b, ...n.extra]) assert.equal(heldReqs(fp).length, 1, 'read once, in the last part');
  } finally { await n.close(); await e.close(); }
  // a list read across parts (page limit) is a lower bound: nothing is asked
  const p = await setup({ prism: { pageSize: 2, maxPages: 1 } });
  try {
    p.a.alerts.push(oldAlert(p.a, 10));
    const parts = await allParts(p, 'alerts', { cluster: 'prod-a', window: HOUR });
    assert.ok(parts.length > 1);
    assert.equal(parts.at(-1)!.coverage.source, 'partial');
    assert.equal(heldReqs(p.a).length, 0);
  } finally { await p.close(); }
});
