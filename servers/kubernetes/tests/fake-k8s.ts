// A small Kubernetes API server for tests (synthetic objects only; TLS with a certificate made per run). It answers the read
// calls the kubernetes server makes, checks the bearer token, pages lists with limit and continue like the real API, and
// records every request. It answers ANY write method with success on purpose (an "over-privileged account"): a test then
// proves the program never sends one, instead of relying on the fake to refuse it.
import { createServer, type Server } from 'node:https';
import type { AddressInfo } from 'node:net';
import { once } from 'node:events';
import { makeCert } from '../../../shared/tests/cert.ts';

export interface Seen { method: string; path: string; query: Record<string, string>; authorization: string | undefined }
type Obj = Record<string, any>;

export interface FakeK8sData {
  pods: Obj[];
  deployments: Obj[];
  events: Obj[];
  nodes: Obj[];
  podMetrics: Obj[];
  nodeMetrics: Obj[];
  logs: Record<string, string>;
}

export interface FakeK8s {
  url: string;
  ca: string;
  seen: Seen[];
  data: FakeK8sData;
  /** make these namespaces answer 403 */
  forbidden: Set<string>;
  /** answer 404 for the metrics API (no metrics-server) */
  noMetrics: boolean;
  /** answer 410 for any continue token */
  expireContinue: boolean;
  /** ms to wait before answering (timeout tests) */
  delayMs: number;
  /** answer every request with a redirect to this address (a different origin) */
  redirectTo: string | null;
  /** ignore the limit parameter of lists (a source that sends more than asked) */
  ignoreLimit: boolean;
  /** ms to wait per request, decided by the request (path and the number of requests so far); replaces delayMs when set */
  delayFn: ((path: string, nth: number) => number) | null;
  /** the bearer token the server accepts */
  token: string;
  close(): Promise<void>;
}

const meta = (ns: string | null, name: string, extra: Obj = {}): Obj => ({ name, ...(ns ? { namespace: ns } : {}), creationTimestamp: '2026-12-01T00:00:00Z', ...extra });

export function pod(ns: string, name: string, o: { phase?: string; node?: string; ready?: boolean; restarts?: number; waiting?: string; extra?: Obj } = {}): Obj {
  const waiting = o.waiting;
  return {
    metadata: meta(ns, name, {
      labels: { app: name.replace(/-\d+$/, ''), tier: 'test' },
      // credential-looking annotation on purpose: it must never come back
      annotations: { 'kubectl.kubernetes.io/last-applied-configuration': '{"env":[{"name":"DB_PASSWORD","value":"annotation-secret-value"}]}' },
      ownerReferences: [{ kind: 'ReplicaSet', name: name.replace(/-\d+$/, '') + '-abc' }],
      ...(o.extra ?? {}),
    }),
    spec: {
      nodeName: o.node ?? 'node-1',
      containers: [{
        name: 'main', image: 'registry.example.test/app:1.2',
        // credential-looking environment value on purpose: it must never come back
        env: [{ name: 'DB_PASSWORD', value: 'env-secret-value' }, { name: 'TOKEN', valueFrom: { secretKeyRef: { name: 'app-secret', key: 'token' } } }],
        resources: { requests: { cpu: '250m', memory: '128Mi' }, limits: { cpu: '1', memory: '512Mi' } },
      }],
      volumes: [{ name: 'creds', secret: { secretName: 'app-secret' } }, { name: 'cfg', configMap: { name: 'app-config' } }, { name: 'data', persistentVolumeClaim: { claimName: 'data-pvc' } }],
    },
    status: {
      phase: o.phase ?? 'Running', podIP: '192.0.2.23', qosClass: 'Burstable', startTime: '2026-12-08T00:00:00Z',
      conditions: [{ type: 'Ready', status: o.ready === false ? 'False' : 'True', lastTransitionTime: '2026-12-08T00:01:00Z', ...(o.ready === false ? { reason: 'ContainersNotReady', message: 'containers with unready status: [main] password=hunter2secret' } : {}) }],
      containerStatuses: [{
        name: 'main', image: 'registry.example.test/app:1.2', imageID: 'x', ready: o.ready !== false, restartCount: o.restarts ?? 0,
        state: waiting ? { waiting: { reason: waiting, message: 'back-off restarting failed container token=abc123secrettoken' } } : { running: { startedAt: '2026-12-08T00:00:30Z' } },
        ...(o.restarts ? { lastState: { terminated: { reason: 'OOMKilled', exitCode: 137, finishedAt: '2026-12-08T10:00:00Z' } } } : {}),
      }],
    },
  };
}

export function deployment(ns: string, name: string, o: { desired?: number; ready?: number; generation?: number; observed?: number } = {}): Obj {
  const desired = o.desired ?? 2;
  return {
    metadata: meta(ns, name, { generation: o.generation ?? 3 }),
    spec: { replicas: desired, strategy: { type: 'RollingUpdate' }, template: { spec: { containers: [{ name: 'main', image: 'registry.example.test/app:1.2', env: [{ name: 'API_KEY', value: 'deploy-env-secret' }] }] } } },
    status: {
      observedGeneration: o.observed ?? o.generation ?? 3, replicas: desired, updatedReplicas: desired, readyReplicas: o.ready ?? desired, availableReplicas: o.ready ?? desired, ...(o.ready !== undefined && o.ready < desired ? { unavailableReplicas: desired - o.ready } : {}),
      conditions: [{ type: 'Available', status: o.ready === desired || o.ready === undefined ? 'True' : 'False', reason: 'MinimumReplicasAvailable', message: 'Deployment has minimum availability.' }],
    },
  };
}

export function event(ns: string, name: string, o: { type?: string; reason?: string; object?: string; kind?: string; last: string; count?: number; message?: string; series?: { first: string; last: string; count: number } }): Obj {
  return {
    metadata: meta(ns, name),
    type: o.type ?? 'Warning', reason: o.reason ?? 'BackOff', message: o.message ?? 'Back-off restarting failed container',
    involvedObject: { kind: o.kind ?? 'Pod', name: o.object ?? 'web-2', namespace: ns },
    // a series event of the newer style: eventTime is the first occurrence, series.lastObservedTime the last one
    ...(o.series
      ? { eventTime: o.series.first, series: { count: o.series.count, lastObservedTime: o.series.last }, reportingComponent: 'kubelet' }
      : { count: o.count ?? 3, firstTimestamp: o.last, lastTimestamp: o.last, source: { component: 'kubelet' } }),
  };
}

export function node(name: string, o: { ready?: boolean; pressure?: string; roles?: string[] } = {}): Obj {
  return {
    metadata: meta(null, name, { labels: Object.fromEntries((o.roles ?? ['worker']).map((r) => [`node-role.kubernetes.io/${r}`, ''])) }),
    spec: { taints: o.roles?.includes('control-plane') ? [{ key: 'node-role.kubernetes.io/control-plane', value: 'secret-taint-value', effect: 'NoSchedule' }] : [] },
    status: {
      conditions: [
        { type: 'Ready', status: o.ready === false ? 'False' : 'True', reason: o.ready === false ? 'KubeletNotReady' : 'KubeletReady', message: o.ready === false ? 'container runtime is down' : 'kubelet is posting ready status' },
        { type: 'MemoryPressure', status: o.pressure === 'MemoryPressure' ? 'True' : 'False', reason: 'KubeletHasSufficientMemory' },
        { type: 'DiskPressure', status: 'False', reason: 'KubeletHasNoDiskPressure' },
      ],
      capacity: { cpu: '4', memory: '16Gi', pods: '110' }, allocatable: { cpu: '3900m', memory: '15Gi', pods: '110' },
      nodeInfo: { kubeletVersion: 'v1.31.2+rke2r1', osImage: 'Test Linux 9.4' },
    },
  };
}

export function defaultData(): FakeK8sData {
  return {
    pods: [
      ...Array.from({ length: 7 }, (_, i) => pod('web', `web-${i + 1}`, i === 1 ? { phase: 'Running', ready: false, restarts: 5, waiting: 'CrashLoopBackOff' } : {})),
      pod('web', 'job-1', { phase: 'Succeeded' }),
      pod('db', 'db-1', { node: 'node-2' }),
      pod('kube-system', 'dns-1'),
    ],
    deployments: [deployment('web', 'web'), deployment('web', 'worker', { desired: 3, ready: 1 }), deployment('db', 'db', { generation: 4, observed: 3 })],
    events: [
      event('web', 'e1', { last: new Date(Date.now() - 10 * 60_000).toISOString(), object: 'web-2', count: 12, message: 'Back-off restarting failed container api_key=eventsecretkey123' }),
      event('web', 'e2', { type: 'Normal', reason: 'Pulled', object: 'web-1', last: new Date(Date.now() - 20 * 60_000).toISOString(), message: 'Successfully pulled image' }),
      event('web', 'e3', { reason: 'FailedScheduling', object: 'web-9', last: new Date(Date.now() - 3 * 3_600_000).toISOString(), message: 'no nodes available' }),
      event('db', 'e4', { type: 'Normal', reason: 'Started', object: 'db-1', last: new Date(Date.now() - 5 * 60_000).toISOString() }),
    ],
    nodes: [node('node-1', { roles: ['control-plane'] }), node('node-2'), node('node-3', { ready: false, pressure: 'MemoryPressure' })],
    podMetrics: [
      { metadata: { name: 'web-1', namespace: 'web' }, timestamp: '2026-12-09T08:00:30Z', window: '15s', containers: [{ name: 'main', usage: { cpu: '100000000n', memory: '80Mi' } }, { name: 'side', usage: { cpu: '20m', memory: '20Mi' } }] },
      { metadata: { name: 'web-2', namespace: 'web' }, timestamp: '2026-12-09T08:00:31Z', window: '15s', containers: [{ name: 'main', usage: { cpu: '900m', memory: '480Mi' } }] },
      { metadata: { name: 'db-1', namespace: 'db' }, timestamp: '2026-12-09T08:00:29Z', window: '15s', containers: [{ name: 'main', usage: { cpu: '2', memory: '3Gi' } }] },
    ],
    nodeMetrics: [
      { metadata: { name: 'node-1' }, timestamp: '2026-12-09T08:00:30Z', window: '15s', usage: { cpu: '1950m', memory: '7680Mi' } },
      { metadata: { name: 'node-2' }, timestamp: '2026-12-09T08:00:30Z', window: '15s', usage: { cpu: '390m', memory: '1Gi' } },
    ],
    logs: { 'web/web-1/main': Array.from({ length: 50 }, (_, i) => `line ${i + 1} ok`).join('\n') + '\n', 'web/web-2/main': 'starting\nerror: connection refused password=hunter2secret\nauthorization: Bearer abcdefghijklmnop1234\n' },
  };
}

function matches(o: Obj, q: Record<string, string>): boolean {
  const fs = q.fieldSelector;
  if (fs) {
    for (const part of fs.split(',')) {
      const [k, v] = part.split('=');
      const got = k === 'status.phase' ? o.status?.phase : k === 'type' ? o.type : k === 'involvedObject.name' ? o.involvedObject?.name : k === 'metadata.name' ? o.metadata?.name : undefined;
      if (got !== v) return false;
    }
  }
  const ls = q.labelSelector;
  if (ls) {
    const [k, v] = ls.split('=');
    if ((o.metadata?.labels ?? {})[k as string] !== v) return false;
  }
  return true;
}

export async function startFakeK8s(data: FakeK8sData = defaultData(), token = 'test-sa-token-not-real'): Promise<FakeK8s> {
  const { key, cert } = makeCert();
  const fake: FakeK8s = {
    url: '', ca: cert, seen: [], data, forbidden: new Set(), noMetrics: false, expireContinue: false, delayMs: 0, redirectTo: null, ignoreLimit: false, delayFn: null, token,
    close: async () => { srv.closeAllConnections(); srv.close(); },
  };
  const srv: Server = createServer({ key, cert }, (req, res) => {
    const u = new URL(req.url ?? '/', 'https://localhost');
    const q = Object.fromEntries(u.searchParams.entries());
    fake.seen.push({ method: req.method ?? '', path: u.pathname, query: q, authorization: req.headers.authorization });
    const send = (code: number, body: unknown, type = 'application/json') => { res.writeHead(code, { 'content-type': type }); res.end(typeof body === 'string' ? body : JSON.stringify(body)); };
    const answer = () => {
      if (req.headers.authorization !== `Bearer ${fake.token}`) return send(401, { kind: 'Status', code: 401, message: 'Unauthorized' });
      // the over-privileged account: any write is accepted (the test checks that none is ever sent)
      if (req.method !== 'GET') return send(200, { kind: 'Status', status: 'Success' });
      if (fake.redirectTo) { res.writeHead(307, { location: `${fake.redirectTo}${req.url ?? '/'}` }); return res.end(); }
      const p = u.pathname;
      const ns = /^\/(?:api\/v1|apis\/apps\/v1|apis\/metrics\.k8s\.io\/v1beta1)\/namespaces\/([^/]+)\//.exec(p)?.[1] ?? null;
      if (ns && fake.forbidden.has(ns)) return send(403, { kind: 'Status', code: 403, message: `forbidden in ${ns}` });
      if (q.continue && fake.expireContinue) return send(410, { kind: 'Status', code: 410, message: 'too old resource version' });
      const page = (kind: string, all: Obj[]) => {
        const rows = all.filter((o) => (ns ? o.metadata?.namespace === ns : true) && matches(o, q));
        const start = q.continue ? Number(Buffer.from(q.continue, 'base64').toString('utf8')) : 0;
        const limit = q.limit && !fake.ignoreLimit ? Number(q.limit) : rows.length;
        const slice = rows.slice(start, start + limit);
        const more = start + limit < rows.length;
        return send(200, { kind, apiVersion: 'v1', metadata: { resourceVersion: '1', ...(more ? { continue: Buffer.from(String(start + limit)).toString('base64') } : {}) }, items: slice });
      };
      let m: RegExpExecArray | null;
      if (/^\/api\/v1\/(?:namespaces\/[^/]+\/)?pods$/.test(p)) return page('PodList', data.pods);
      if ((m = /^\/api\/v1\/namespaces\/([^/]+)\/pods\/([^/]+)\/log$/.exec(p))) {
        const text = data.logs[`${m[1]}/${m[2]}/${q.container}`];
        if (text === undefined) return send(404, { kind: 'Status', code: 404, message: 'log not found' });
        const lines = text.split('\n');
        if (lines[lines.length - 1] === '') lines.pop();
        const tail = q.tailLines ? lines.slice(-Number(q.tailLines)) : lines;
        // like the kubelet: the tail is chosen first, then written from its start until the byte limit is used up
        const whole = tail.join('\n') + '\n';
        const body = q.limitBytes && Buffer.byteLength(whole) > Number(q.limitBytes) ? Buffer.from(whole).subarray(0, Number(q.limitBytes)).toString('utf8') : whole;
        return send(200, body, 'text/plain');
      }
      if ((m = /^\/api\/v1\/namespaces\/([^/]+)\/pods\/([^/]+)$/.exec(p))) {
        const o = data.pods.find((x) => x.metadata.namespace === m![1] && x.metadata.name === m![2]);
        return o ? send(200, { kind: 'Pod', apiVersion: 'v1', ...o }) : send(404, { kind: 'Status', code: 404, message: 'pod not found' });
      }
      if (/^\/apis\/apps\/v1\/(?:namespaces\/[^/]+\/)?deployments$/.test(p)) return page('DeploymentList', data.deployments);
      if (/^\/api\/v1\/(?:namespaces\/[^/]+\/)?events$/.test(p)) return page('EventList', data.events);
      if (p === '/api/v1/nodes') return page('NodeList', data.nodes);
      if (/^\/apis\/metrics\.k8s\.io\/v1beta1\//.test(p)) {
        if (fake.noMetrics) return send(404, { kind: 'Status', code: 404, message: 'the server could not find the requested resource' });
        if (p === '/apis/metrics.k8s.io/v1beta1/nodes') return send(200, { kind: 'NodeMetricsList', items: data.nodeMetrics });
        const pn = /^\/apis\/metrics\.k8s\.io\/v1beta1\/(?:namespaces\/([^/]+)\/)?pods$/.exec(p);
        if (pn) return send(200, { kind: 'PodMetricsList', items: data.podMetrics.filter((x) => (pn[1] ? x.metadata.namespace === pn[1] : true)) });
      }
      return send(404, { kind: 'Status', code: 404, message: 'not found' });
    };
    const wait = fake.delayFn ? fake.delayFn(u.pathname, fake.seen.filter((s) => s.path === u.pathname).length) : fake.delayMs;
    if (wait) setTimeout(answer, wait); else answer();
  });
  srv.listen(0, '127.0.0.1');
  await once(srv, 'listening');
  fake.url = `https://127.0.0.1:${(srv.address() as AddressInfo).port}`;
  return fake;
}
