// A fake Prism Element v2 for tests (synthetic clusters, hosts, VMs, alerts and tasks only). It pages lists like Prism:
// hosts and alerts by page/count, VMs by offset/length (at most 100), alerts filtered by a time range whose end is
// inclusive, tasks/list as a POST. Every request is recorded; hooks let a test break a page.
import { createServer, type Server } from 'node:http';
import { createServer as createTlsServer } from 'node:https';
import { once } from 'node:events';
import type { AddressInfo } from 'node:net';

export type Row = Record<string, unknown>;
const BASE = '/PrismGateway/services/rest/v2.0';
export const T0 = Date.parse('2026-01-01T00:00:00Z');
export const US = (ms: number) => ms * 1000;

export interface Req { method: string; path: string; query: Record<string, string>; auth: string | undefined; body: unknown }

export interface FakePrism {
  url: string;
  requests: Req[];
  cluster: Row;
  hosts: Row[];
  vms: Row[];
  alerts: Row[];
  tasks: Row[];
  /** tasks that GET /tasks/<uuid> answers but tasks/list does not list (subtasks, as Prism keeps them) */
  subtasks: Row[];
  /** return a status to answer with instead of the data (e.g. 401 on page 2), or 'hang' / 'redirect', or
   * 'refuse-hang-401' / 'refuse-hang-403' (that status, with a body that starts and never ends) */
  fail: (path: string, query: Record<string, string>) => number | 'hang' | 'redirect' | 'refuse-hang-401' | 'refuse-hang-403' | undefined;
  /** change a list answer before it is sent (e.g. another total, a repeated page) */
  edit: (path: string, query: Record<string, string>, body: { entities: Row[]; metadata: Row }) => unknown;
  /** the most VMs one page holds, whatever length asks (Prism may give fewer than asked) */
  pageCap: number | null;
  /** milliseconds to wait before answering a request (0: at once) */
  delay: (path: string, query: Record<string, string>) => number;
  /** requests being answered now, and the most there ever were at one time */
  inFlight: number;
  maxInFlight: number;
  close(): Promise<void>;
}

export function uuid(n: number, prefix = 'a'): string {
  const h = n.toString(16).padStart(12, '0');
  return `${prefix.repeat(8)}-0000-4000-8000-${h}`;
}

/** opts.tls: serve https with this (self-signed) certificate instead of plain http */
export async function startFakePrism(init: { cluster: Row; hosts?: Row[]; vms?: Row[]; alerts?: Row[]; tasks?: Row[] }, opts: { tls?: { key: string; cert: string } } = {}): Promise<FakePrism> {
  const fake: FakePrism = {
    url: '', requests: [], cluster: init.cluster, hosts: init.hosts ?? [], vms: init.vms ?? [], alerts: init.alerts ?? [], tasks: init.tasks ?? [], subtasks: [],
    fail: () => undefined, edit: (_p, _q, b) => b, pageCap: null, delay: () => 0, inFlight: 0, maxInFlight: 0, close: async () => {},
  };
  const handler = async (req: import('node:http').IncomingMessage, res: import('node:http').ServerResponse) => {
    const u = new URL(req.url ?? '/', 'http://x');
    const query = Object.fromEntries(u.searchParams.entries());
    const chunks: Buffer[] = [];
    for await (const c of req) chunks.push(c as Buffer);
    let body: unknown;
    try { body = chunks.length ? JSON.parse(Buffer.concat(chunks).toString('utf8')) : undefined; } catch { body = 'not json'; }
    const path = u.pathname.startsWith(BASE) ? u.pathname.slice(BASE.length) : u.pathname;
    fake.requests.push({ method: req.method ?? '', path, query, auth: req.headers.authorization, body });
    fake.maxInFlight = Math.max(fake.maxInFlight, ++fake.inFlight);
    res.on('close', () => { fake.inFlight--; });
    const wait = fake.delay(path, query);
    if (wait > 0) await new Promise((r) => setTimeout(r, wait));
    const json = (code: number, b: unknown) => { res.writeHead(code, { 'content-type': 'application/json' }); res.end(JSON.stringify(b)); };
    const f = fake.fail(path, query);
    if (f === 'hang') return;
    if (f === 'refuse-hang-401' || f === 'refuse-hang-403') { res.writeHead(Number(f.slice(-3)), { 'content-type': 'application/json' }); res.write('{"message":"'); return; }
    if (f === 'redirect') { res.writeHead(302, { location: 'http://127.0.0.1:9/elsewhere' }); return res.end(); }
    if (typeof f === 'number') return json(f, { message: 'synthetic failure with password=hunter2 that must not be echoed' });
    const list = (all: Row[], start: number, count: number, cap: number | null = null) => {
      const entities = all.slice(start, start + Math.min(count, cap ?? count));
      return fake.edit(path, query, { entities, metadata: { grand_total_entities: all.length, total_entities: entities.length, end_index: start + entities.length } });
    };
    if (req.method === 'GET' && path === '/cluster') return json(200, fake.cluster);
    if (req.method === 'GET' && path === '/hosts') {
      const page = Number(query.page), count = Number(query.count);
      return json(200, list(fake.hosts, (page - 1) * count, count));
    }
    if (req.method === 'GET' && path === '/vms') {
      const offset = Number(query.offset), length = Math.min(100, Number(query.length));
      return json(200, list(fake.vms, offset, length, fake.pageCap));
    }
    if (req.method === 'GET' && path === '/alerts') {
      const page = Number(query.page), count = Number(query.count);
      if (query.start_time_in_usecs === undefined && query.end_time_in_usecs === undefined) {
        // rc.17: like Prism (probe of 2026-12-30): without a time range, every alert it holds, newest first
        const at = (a: Row) => (typeof a.created_time_stamp_in_usecs === 'number' ? a.created_time_stamp_in_usecs : 0);
        return json(200, list([...fake.alerts].sort((x, y) => at(y) - at(x)), (page - 1) * count, count));
      }
      const s = Number(query.start_time_in_usecs), e = Number(query.end_time_in_usecs);
      // like Prism: the end of the range is inclusive
      const hit = fake.alerts.filter((a) => typeof a.created_time_stamp_in_usecs !== 'number' || ((a.created_time_stamp_in_usecs as number) >= s && (a.created_time_stamp_in_usecs as number) <= e));
      return json(200, list(hit, (page - 1) * count, count));
    }
    if (req.method === 'POST' && path === '/tasks/list') {
      const count = Number((body as Row)?.count ?? 0);
      // like a real cluster: asked for fewer tasks than it holds, it gives the newest ones, oldest first, and both totals equal the number returned
      const sorted = [...fake.tasks].sort((x, y) => Number(x.create_time_usecs ?? 0) - Number(y.create_time_usecs ?? 0));
      const entities = count >= sorted.length ? sorted : sorted.slice(sorted.length - count);
      return json(200, fake.edit(path, query, { entities, metadata: { total_entities: entities.length, grand_total_entities: entities.length } }));
    }
    if (req.method === 'GET' && path.startsWith('/tasks/')) {
      const one = [...fake.tasks, ...fake.subtasks].find((t) => t.uuid === path.slice('/tasks/'.length));
      return one ? json(200, one) : json(404, { message: 'no such task' });
    }
    return json(404, { message: 'no such endpoint' });
  };
  const server: Server = opts.tls ? createTlsServer(opts.tls, handler) : createServer(handler);
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  fake.url = `${opts.tls ? 'https' : 'http'}://127.0.0.1:${(server.address() as AddressInfo).port}`;
  fake.close = () => new Promise((r) => { server.closeAllConnections(); server.close(() => r()); });
  return fake;
}

/** A small synthetic cluster: three hosts, a few VMs, alerts and tasks around T0. */
export function syntheticCluster(n: number, name: string): { cluster: Row; hosts: Row[]; vms: Row[]; alerts: Row[]; tasks: Row[] } {
  const cu = uuid(n, 'c');
  const host = (i: number, extra: Row = {}): Row => ({
    uuid: uuid(n * 100 + i, 'b'), name: `node-${n}${i}`, cluster_uuid: cu, state: 'NORMAL', host_in_maintenance_mode: false, is_degraded: false,
    hypervisor_state: 'kAcropolisNormal', acropolis_connection_state: 'kConnected',
    hypervisor_address: `192.0.2.${n * 10 + i}`, service_vmexternal_ip: `198.51.100.${n * 10 + i}`, ipmi_address: `203.0.113.${n * 10 + i}`, num_vms: 1, ...extra,
  });
  const hosts = [host(1), host(2, { host_in_maintenance_mode: true }), host(3, { is_degraded: true, state: 'kDegraded' })];
  const vm = (i: number, extra: Row = {}): Row => ({
    uuid: uuid(n * 100 + i, 'd'), name: `vm-${name}-${i}`, power_state: 'on', host_uuid: hosts[(i - 1) % 3]!.uuid, num_vcpus: 2, memory_mb: 4096, ...extra,
  });
  const vms = [vm(1), vm(2), vm(3, { power_state: 'off', host_uuid: undefined }), vm(4, { name: 'shared-name' })];
  const alert = (i: number, minutes: number, severity: string, extra: Row = {}): Row => ({
    id: `alert-${n}-${i}`, cluster_uuid: cu, created_time_stamp_in_usecs: US(T0 + minutes * 60_000), severity,
    alert_title: 'Disk {disk_id} on {node} is slow', message: 'Disk {disk_id} latency is high', context_types: ['disk_id', 'node'], context_values: [`${i}`, hosts[0]!.name],
    affected_entities: [{ entity_type: 'node', uuid: hosts[0]!.uuid, entity_name: hosts[0]!.name }], resolved: false, acknowledged: false,
    last_occurrence_time_stamp_in_usecs: US(T0 + minutes * 60_000), alert_type_uuid: 'A1001', ...extra,
  });
  const alerts = [
    alert(1, 10, 'kCritical'),
    alert(2, 20, 'kWarning', { affected_entities: [], resolved: true }),
    alert(3, 30, 'kInfo'),
    alert(4, 40, 'kWarning', { affected_entities: [{ entity_type: 'host', uuid: hosts[1]!.uuid, entity_name: hosts[1]!.name }] }),
  ];
  const task = (i: number, minutes: number, op: string, status: string, extra: Row = {}): Row => ({
    uuid: uuid(n * 1000 + i, 'e'), cluster_uuid: cu, operation_type: op, progress_status: status, percentage_complete: 100,
    create_time_usecs: US(T0 + minutes * 60_000), complete_time_usecs: US(T0 + minutes * 60_000 + 5000),
    entity_list: [{ entity_type: 'vm', entity_id: vms[0]!.uuid }, { entity_type: 'node', entity_id: hosts[0]!.uuid }], message: 'done', ...extra,
  });
  const tasks = [
    task(1, 50, 'VmMigrate', 'Succeeded'),
    task(2, 15, 'VmPowerOn', 'kFailed', { message: 'failed with token=xxxxxxxxxxxx in the log', entity_list: [{ entity_type: 'vm', entity_id: vms[1]!.uuid }] }),
    task(3, -120, 'VmMigrate', 'Succeeded'),
  ];
  return { cluster: { uuid: cu, name, version: '6.10.1', num_nodes: 3, hypervisor_types: ['kKvm'] }, hosts, vms, alerts, tasks };
}
