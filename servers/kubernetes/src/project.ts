// Fixed field projections of Kubernetes objects. Only the fields named here ever leave the server; everything else of an
// object (environment variables, volume sources and contents, annotations, owner references beyond kind and name, secrets
// referenced by name) is not copied. Texts the cluster composes (condition and state messages, event messages, logs) go
// only into sourceText fields, masked and cut, and only when the deployer left sourceText on.
import type { CoreV1Event, V1Container, V1ContainerState, V1ContainerStatus, V1Deployment, V1Node, V1Pod } from '@kubernetes/client-node';
import { redactText } from '../../../shared/src/redact.ts';

type Fact = Record<string, unknown>;
const CODE = /^[A-Za-z0-9_.:-]{1,64}$/;

/** A machine-readable reason or type (CamelCase codes); anything that does not look like one is dropped. */
export function code(v: unknown): string | null {
  return typeof v === 'string' && CODE.test(v) ? v : null;
}

/** a version string such as v1.31.2+rke2r1 */
export function version(v: unknown): string | null {
  return typeof v === 'string' && /^v?[0-9A-Za-z][0-9A-Za-z.+_-]{0,63}$/.test(v) ? v : null;
}

function time(v: unknown): string | null {
  if (v instanceof Date) return Number.isNaN(v.getTime()) ? null : v.toISOString();
  if (typeof v === 'string') { const t = Date.parse(v); return Number.isFinite(t) ? new Date(t).toISOString() : null; }
  return null;
}

export { bytes, cores, quantity } from '../../../shared/src/quantity.ts';
import { bytes, cores, quantity } from '../../../shared/src/quantity.ts';

export interface Texts { enabled: boolean; maxBytes: number }
/** a text copied from the cluster, masked and cut; null when the deployer switched text off */
export function text(t: Texts, v: unknown): string | null {
  if (!t.enabled || typeof v !== 'string' || !v) return null;
  return redactText(v, t.maxBytes).text;
}

function stateOf(s: V1ContainerState | undefined): { kind: 'running' | 'waiting' | 'terminated' | 'unknown'; reason: string | null; exitCode: number | null; since: string | null } {
  if (s?.running) return { kind: 'running', reason: null, exitCode: null, since: time(s.running.startedAt) };
  if (s?.waiting) return { kind: 'waiting', reason: code(s.waiting.reason), exitCode: null, since: null };
  if (s?.terminated) return { kind: 'terminated', reason: code(s.terminated.reason), exitCode: Number.isInteger(s.terminated.exitCode) ? s.terminated.exitCode : null, since: time(s.terminated.finishedAt) };
  return { kind: 'unknown', reason: null, exitCode: null, since: null };
}

const owner = (o: { ownerReferences?: Array<{ kind?: string; name?: string }> } | undefined) => {
  const r = o?.ownerReferences?.[0];
  return r?.kind && r?.name ? { kind: code(r.kind), name: r.name.slice(0, 253) } : null;
};

/** one line per pod */
export function podRow(p: V1Pod): Fact {
  const statuses = p.status?.containerStatuses ?? [];
  const total = p.spec?.containers?.length ?? statuses.length;
  const reasons = new Set<string>();
  for (const cs of statuses) {
    const st = stateOf(cs.state);
    if (st.kind !== 'running' && st.reason) reasons.add(st.reason);
  }
  if (p.status?.reason) { const r = code(p.status.reason); if (r) reasons.add(r); }
  return {
    namespace: p.metadata?.namespace ?? null,
    name: p.metadata?.name ?? null,
    phase: code(p.status?.phase),
    ready: `${statuses.filter((c) => c.ready).length}/${total}`,
    restarts: statuses.reduce((n, c) => n + (c.restartCount ?? 0), 0),
    node: p.spec?.nodeName ?? null,
    startedAt: time(p.status?.startTime),
    owner: owner(p.metadata),
    reasons: [...reasons].sort(),
    ...(p.metadata?.deletionTimestamp ? { terminating: true } : {}),
  };
}

function resources(c: V1Container): Fact {
  const pick = (m: Record<string, string> | undefined) => ({ cpuCores: cores(m?.cpu), memoryBytes: bytes(m?.memory) });
  return { requests: pick(c.resources?.requests), limits: pick(c.resources?.limits) };
}

function containerFact(c: V1Container, cs: V1ContainerStatus | undefined, withResources: boolean): Fact {
  const last = cs?.lastState ? stateOf(cs.lastState) : null;
  return {
    name: c.name,
    // an image reference can carry credentials in its registry part: masked like any text from the cluster
    image: redactText(c.image ?? '', 300).text,
    ready: cs?.ready ?? null,
    restarts: cs?.restartCount ?? null,
    state: cs ? stateOf(cs.state) : null,
    ...(last && last.kind !== 'unknown' ? { lastState: last } : {}),
    ...(withResources ? { resources: resources(c) } : {}),
  };
}

/** The volume kind only (secret, configMap, persistentVolumeClaim, ...); never the source's name or contents. */
function volumeKind(v: Record<string, unknown>): string {
  return Object.keys(v).find((k) => k !== 'name' && v[k] !== undefined) ?? 'unknown';
}

export function podDetail(p: V1Pod, t: Texts): Fact {
  const spec = p.spec;
  const byName = new Map((p.status?.containerStatuses ?? []).map((c) => [c.name, c]));
  const initByName = new Map((p.status?.initContainerStatuses ?? []).map((c) => [c.name, c]));
  const labels = Object.entries(p.metadata?.labels ?? {}).slice(0, 20).map(([k, v]) => ({ key: k.slice(0, 253), value: String(v).slice(0, 63) }));
  const messages: Array<{ where: string; text: string }> = [];
  const add = (where: string, msg: unknown) => { const x = text(t, msg); if (x) messages.push({ where, text: x }); };
  const conditions = (p.status?.conditions ?? []).map((c) => {
    if (c.status !== 'True' || c.type === 'ContainersReady' || c.type === 'Ready') add(`condition ${String(c.type)}`, c.message);
    return { type: code(c.type), status: code(c.status), reason: code(c.reason), since: time(c.lastTransitionTime) };
  });
  for (const cs of [...(p.status?.containerStatuses ?? []), ...(p.status?.initContainerStatuses ?? [])]) {
    add(`container ${cs.name} state`, cs.state?.terminated?.message ?? cs.state?.waiting?.message);
    add(`container ${cs.name} last state`, cs.lastState?.terminated?.message);
  }
  return {
    ...podRow(p),
    qosClass: code(p.status?.qosClass),
    podIP: p.status?.podIP ?? null,
    containers: (spec?.containers ?? []).map((c) => containerFact(c, byName.get(c.name), true)),
    initContainers: (spec?.initContainers ?? []).map((c) => containerFact(c, initByName.get(c.name), false)),
    conditions,
    volumes: (spec?.volumes ?? []).map((v) => ({ name: v.name, kind: volumeKind(v as unknown as Record<string, unknown>) })),
    labels,
    ...(t.enabled ? { sourceText: { messages } } : {}),
  };
}

/**
 * The Kubernetes completion rule of a Deployment rollout: the controller has seen the latest generation, and every replica is an
 * updated one (no old replica left) and available. A generation that is seen is not a finished rollout.
 */
export function rolloutOf(d: V1Deployment): { state: 'complete' | 'generation_not_observed' | 'in_progress'; pending: boolean } {
  const s = d.status;
  const desired = d.spec?.replicas ?? 1;
  const updated = s?.updatedReplicas ?? 0;
  if ((s?.observedGeneration ?? 0) < (d.metadata?.generation ?? 0)) return { state: 'generation_not_observed', pending: true };
  const complete = updated === desired && (s?.replicas ?? 0) === updated && (s?.availableReplicas ?? 0) === updated;
  return { state: complete ? 'complete' : 'in_progress', pending: !complete };
}

export function deploymentRow(d: V1Deployment, t: Texts): Fact {
  const s = d.status;
  const rollout = rolloutOf(d);
  const messages: Array<{ condition: string; text: string }> = [];
  const conditions = (s?.conditions ?? []).map((c) => {
    const x = text(t, c.message);
    if (x) messages.push({ condition: String(c.type), text: x });
    return { type: code(c.type), status: code(c.status), reason: code(c.reason) };
  });
  return {
    namespace: d.metadata?.namespace ?? null,
    name: d.metadata?.name ?? null,
    desired: d.spec?.replicas ?? null,
    ready: s?.readyReplicas ?? 0,
    available: s?.availableReplicas ?? 0,
    updated: s?.updatedReplicas ?? 0,
    unavailable: s?.unavailableReplicas ?? 0,
    paused: d.spec?.paused === true,
    strategy: code(d.spec?.strategy?.type),
    rolloutPending: rollout.pending,
    rolloutState: rollout.state,
    conditions,
    images: (d.spec?.template?.spec?.containers ?? []).map((c) => ({ container: c.name, image: redactText(c.image ?? '', 300).text })),
    ...(t.enabled ? { sourceText: { messages } } : {}),
  };
}

export function eventRow(e: CoreV1Event, t: Texts): Fact {
  // the last occurrence: of a repeated (series) event it is series.lastObservedTime, and eventTime is only the first occurrence
  const seen = [time(e.series?.lastObservedTime), time(e.lastTimestamp), time(e.eventTime)].filter((x): x is string => x !== null).sort();
  const last = seen.length ? (seen[seen.length - 1] as string) : (time(e.firstTimestamp) ?? time(e.metadata?.creationTimestamp));
  return {
    namespace: e.metadata?.namespace ?? e.involvedObject?.namespace ?? null,
    type: code(e.type),
    reason: code(e.reason),
    object: { kind: code(e.involvedObject?.kind), name: e.involvedObject?.name?.slice(0, 253) ?? null },
    count: e.series?.count ?? e.count ?? 1,
    firstAt: time(e.firstTimestamp) ?? time(e.eventTime),
    lastAt: last,
    component: code(e.reportingComponent ?? e.source?.component),
    ...(t.enabled ? { sourceText: { message: text(t, e.message) } } : {}),
  };
}

const NODE_PROBLEMS = new Set(['MemoryPressure', 'DiskPressure', 'PIDPressure', 'NetworkUnavailable']);

export function nodeRow(n: V1Node, t: Texts): Fact {
  const conds = n.status?.conditions ?? [];
  const ready = conds.find((c) => c.type === 'Ready');
  const problems = conds.filter((c) => NODE_PROBLEMS.has(String(c.type)) && c.status !== 'False').map((c) => ({ type: code(c.type), status: code(c.status), reason: code(c.reason) }));
  const roles = Object.keys(n.metadata?.labels ?? {}).filter((k) => k.startsWith('node-role.kubernetes.io/')).map((k) => k.slice('node-role.kubernetes.io/'.length)).filter((r) => r && CODE.test(r)).sort();
  const pick = (m: Record<string, string> | undefined) => ({ cpuCores: cores(m?.cpu), memoryBytes: bytes(m?.memory), pods: quantity(m?.pods) });
  const readyMsg = text(t, ready?.message);
  return {
    name: n.metadata?.name ?? null,
    ready: ready ? code(ready.status) : 'Unknown',
    readyReason: code(ready?.reason),
    problems,
    unschedulable: n.spec?.unschedulable === true,
    roles,
    kubeletVersion: version(n.status?.nodeInfo?.kubeletVersion),
    osImage: n.status?.nodeInfo?.osImage ? redactText(n.status.nodeInfo.osImage, 100).text : null,
    capacity: pick(n.status?.capacity),
    allocatable: pick(n.status?.allocatable),
    taints: (n.spec?.taints ?? []).slice(0, 10).map((x) => ({ key: x.key.slice(0, 253), effect: code(x.effect) })),
    ...(readyMsg ? { sourceText: { readyMessage: readyMsg } } : {}),
  };
}
