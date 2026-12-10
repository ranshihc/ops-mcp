// A small Rancher v3 API server for tests (synthetic clusters, projects and nodes; plain http on the loopback address, which the
// client accepts for tests only). It checks the bearer token, filters by name and clusterId, pages collections with limit and
// marker, and records every request. It answers ANY write method with success on purpose (an over-privileged token): a test
// then proves the program never sends one.
import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { once } from 'node:events';

type Obj = Record<string, any>;
export interface Seen { method: string; path: string; query: Record<string, string>; authorization: string | undefined }

export interface FakeRancher {
  url: string;
  seen: Seen[];
  data: { clusters: Obj[]; projects: Obj[]; nodes: Obj[] };
  token: string;
  /** 'ok' | 'repeat' (the same page forever) | 'shape' (not a collection) | 'nomarker' | 'late-fail' (the second page fails) | 'ignorefilter' (answers every collection whole, whatever the filter) | 'notfound' (404 for everything) */
  mode: 'ok' | 'repeat' | 'shape' | 'nomarker' | 'late-fail' | 'ignorefilter' | 'notfound';
  delayMs: number;
  close(): Promise<void>;
}

const SECRET = 'rancher-spec-secret-value';

export function cluster(idv: string, name: string, o: { state?: string; nodeCount?: number; conditions?: Obj[]; transitioningMessage?: string; components?: Obj[] } = {}): Obj {
  return {
    id: idv, type: 'cluster', name, state: o.state ?? 'active', transitioning: o.state && o.state !== 'active' ? 'error' : 'no', provider: 'rke2', nodeCount: o.nodeCount ?? 3, created: '2026-01-01T00:00:00Z',
    version: { gitVersion: 'v1.31.2+rke2r1' },
    capacity: { cpu: '12', memory: '48Gi', pods: '330' }, allocatable: { cpu: '11700m', memory: '45Gi', pods: '330' }, requested: { cpu: '5850m', memory: '22Gi', pods: '66' },
    conditions: o.conditions ?? [{ type: 'Ready', status: 'True' }, { type: 'Provisioned', status: 'True' }],
    ...(o.transitioningMessage ? { transitioningMessage: o.transitioningMessage } : {}),
    ...(o.components ? { componentStatuses: o.components } : {}),
    // credential-bearing fields of the real object: none of them may ever come back
    annotations: { 'field.cattle.io/creator-note': SECRET },
    appliedSpec: { rancherKubernetesEngineConfig: { cloudProvider: { vsphereCloudProvider: { global: { password: SECRET } } } } },
    agentEnvVars: [{ name: 'HTTP_PROXY', value: `proxy-setting-${SECRET}` }],
    answers: { 'ingress.token': SECRET },
  };
}

export function node(clusterId: string, n: string, o: { state?: string; roles?: Array<'controlPlane' | 'etcd' | 'worker'>; conditions?: Obj[]; message?: string } = {}): Obj {
  const roles = new Set(o.roles ?? ['worker']);
  return {
    id: `${clusterId}:m-${n}`, type: 'node', clusterId, nodeName: n, hostname: `${n}.example.test`, state: o.state ?? 'active', transitioning: 'no',
    controlPlane: roles.has('controlPlane'), etcd: roles.has('etcd'), worker: roles.has('worker'), ipAddress: '192.0.2.55', unschedulable: false,
    info: { kubernetes: { kubeletVersion: 'v1.31.2+rke2r1' }, os: { operatingSystem: 'Test Linux 9.4' } },
    capacity: { cpu: '4', memory: '16Gi', pods: '110' }, allocatable: { cpu: '3900m', memory: '15Gi', pods: '110' }, requested: { cpu: '1950m', memory: '7Gi', pods: '22' },
    conditions: o.conditions ?? [{ type: 'Registered', status: 'True' }, { type: 'Ready', status: 'True' }, { type: 'MemoryPressure', status: 'False' }],
    ...(o.message ? { transitioningMessage: o.message } : {}),
    sshUser: 'root', requestedHostname: n, customConfig: { sshKey: SECRET },
  };
}

export function defaultData(): FakeRancher['data'] {
  return {
    clusters: [
      cluster('c-m-prod', 'prod'),
      cluster('c-m-stg', 'staging', { state: 'unavailable', nodeCount: 3, transitioningMessage: 'cluster agent is disconnected password=hunter2secret', conditions: [{ type: 'Ready', status: 'False', reason: 'Disconnected', message: 'Cluster agent is not connected token=abc123secrettoken' }, { type: 'Provisioned', status: 'True' }], components: [{ name: 'etcd-0', conditions: [{ type: 'Healthy', status: 'False' }] }, { name: 'scheduler', conditions: [{ type: 'Healthy', status: 'True' }] }] }),
      cluster('local', 'local', { nodeCount: 1 }),
      cluster('c-m-d1', 'dup'), cluster('c-m-d2', 'dup'),
    ],
    projects: [
      { id: 'c-m-prod:p-aaa', type: 'project', name: 'Default', clusterId: 'c-m-prod', state: 'active', created: '2026-01-02T00:00:00Z', description: 'default project token=descsecrettoken123', resourceQuota: { limit: { limitsCpu: '1' } } },
      { id: 'c-m-prod:p-bbb', type: 'project', name: 'System', clusterId: 'c-m-prod', state: 'active', created: '2026-01-02T00:00:00Z' },
      { id: 'c-m-stg:p-ccc', type: 'project', name: 'Default', clusterId: 'c-m-stg', state: 'active', created: '2026-01-02T00:00:00Z' },
    ],
    nodes: [
      node('c-m-prod', 'cp-1', { roles: ['controlPlane', 'etcd'] }), node('c-m-prod', 'wk-1'), node('c-m-prod', 'wk-2'),
      node('c-m-stg', 'cp-1', { roles: ['controlPlane', 'etcd'], state: 'unavailable', message: 'node is not reachable api_key=nodesecretkey123', conditions: [{ type: 'Registered', status: 'True' }, { type: 'Ready', status: 'Unknown', reason: 'NodeStatusUnknown' }, { type: 'MemoryPressure', status: 'True', reason: 'KubeletHasInsufficientMemory' }] }),
      node('c-m-stg', 'wk-1'),
      node('local', 'local-1', { roles: ['controlPlane', 'etcd', 'worker'] }),
    ],
  };
}

export async function startFakeRancher(data = defaultData(), token = 'test-rancher-token-not-real'): Promise<FakeRancher> {
  const fake: FakeRancher = { url: '', seen: [], data, token, mode: 'ok', delayMs: 0, close: async () => { srv.closeAllConnections(); srv.close(); } };
  const srv: Server = createServer((req, res) => {
    const u = new URL(req.url ?? '/', 'http://localhost');
    const q = Object.fromEntries(u.searchParams.entries());
    fake.seen.push({ method: req.method ?? '', path: u.pathname, query: q, authorization: req.headers.authorization });
    const send = (code: number, body: unknown) => { res.writeHead(code, { 'content-type': 'application/json' }); res.end(JSON.stringify(body)); };
    const answer = () => {
      if (req.headers.authorization !== `Bearer ${fake.token}`) return send(401, { type: 'error', code: 'Unauthorized', status: 401 });
      if (req.method !== 'GET') return send(200, { type: 'ok' });
      const m = /^\/v3\/(clusters|projects|nodes)$/.exec(u.pathname);
      if (!m) return send(404, { type: 'error', status: 404 });
      if (fake.mode === 'notfound') return send(404, { type: 'error', status: 404 });
      if (fake.mode === 'shape') return send(200, { type: 'error', message: 'unexpected' });
      const all = (data as Record<string, Obj[]>)[m[1] as string] as Obj[];
      const rows = fake.mode === 'ignorefilter' ? all : all.filter((o) => (q.name === undefined || o.name === q.name) && (q.clusterId === undefined || o.clusterId === q.clusterId));
      const start = q.marker ? Number(Buffer.from(q.marker, 'base64').toString('utf8')) : 0;
      const limit = Number(q.limit ?? 1000);
      if (fake.mode === 'late-fail' && start > 0) return send(500, { type: 'error', status: 500, message: 'internal secret text' });
      const slice = rows.slice(start, start + limit);
      const more = start + limit < rows.length;
      const marker = fake.mode === 'repeat' ? Buffer.from('0').toString('base64') : Buffer.from(String(start + limit)).toString('base64');
      const pagination: Obj = { limit, total: rows.length };
      if (more || fake.mode === 'repeat') pagination.next = fake.mode === 'nomarker' ? `${fake.url}/v3/${m[1]}?limit=${limit}` : `${fake.url}/v3/${m[1]}?limit=${limit}&marker=${marker}`;
      return send(200, { type: 'collection', resourceType: m[1], data: fake.mode === 'repeat' ? rows.slice(0, limit) : slice, pagination });
    };
    if (fake.delayMs) setTimeout(answer, fake.delayMs); else answer();
  });
  srv.listen(0, '127.0.0.1');
  await once(srv, 'listening');
  fake.url = `http://127.0.0.1:${(srv.address() as AddressInfo).port}`;
  return fake;
}
