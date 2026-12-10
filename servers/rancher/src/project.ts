// Fixed field projections of Rancher objects. Only the fields named here leave the server: the cluster spec and applied spec,
// provider configuration, annotations, agent environment, answers and credentials of an object are never copied. Message
// texts composed by Rancher go only into sourceText fields, masked and cut, and only when the deployer left sourceText on.
import { bytes, cores, quantity } from '../../../shared/src/quantity.ts';
import { redactText } from '../../../shared/src/redact.ts';
import type { Row } from './client.ts';

type Fact = Record<string, unknown>;
const CODE = /^[A-Za-z0-9_.:-]{1,64}$/;
/** the id Rancher gives an object: letters, digits and ":", "-", "_", "." only (it is used in a later request) */
export const ID = /^[A-Za-z0-9:_.-]{1,100}$/;

export function code(v: unknown): string | null {
  return typeof v === 'string' && CODE.test(v) ? v : null;
}
/** a version string such as v1.31.2+rke2r1 */
export function version(v: unknown): string | null {
  return typeof v === 'string' && /^v?[0-9A-Za-z][0-9A-Za-z.+_-]{0,63}$/.test(v) ? v : null;
}

export function id(v: unknown): string | null {
  return typeof v === 'string' && ID.test(v) ? v : null;
}
const name = (v: unknown): string | null => (typeof v === 'string' && v ? v.replace(/[\u0000-\u001f\u007f]/g, '').slice(0, 253) : null);
function time(v: unknown): string | null {
  if (typeof v !== 'string') return null;
  const t = Date.parse(v);
  return Number.isFinite(t) ? new Date(t).toISOString() : null;
}

export interface Texts { enabled: boolean; maxBytes: number }
export function text(t: Texts, v: unknown): string | null {
  if (!t.enabled || typeof v !== 'string' || !v) return null;
  return redactText(v, t.maxBytes).text;
}

const res = (m: Record<string, string> | undefined) => ({ cpuCores: cores(m?.cpu), memoryBytes: bytes(m?.memory), pods: quantity(m?.pods) });
const share = (used: number | null, of: number | null) => (used !== null && of ? Math.round((used / of) * 1000) / 10 : null);

/** Kubernetes node conditions where "False" is the healthy value; every other condition type is healthy when "True". */
const PRESSURE = new Set(['MemoryPressure', 'DiskPressure', 'PIDPressure', 'NetworkUnavailable']);

export function problems(conds: unknown, t: Texts): { list: Array<{ type: string | null; status: string | null; reason: string | null }>; messages: Array<{ condition: string; text: string }> } {
  const list: Array<{ type: string | null; status: string | null; reason: string | null }> = [];
  const messages: Array<{ condition: string; text: string }> = [];
  for (const c of Array.isArray(conds) ? (conds as Row[]) : []) {
    const type = code(c.type);
    const healthy = PRESSURE.has(String(c.type)) ? c.status === 'False' : c.status === 'True';
    if (healthy || !type) continue;
    list.push({ type, status: code(c.status), reason: code(c.reason) });
    const m = text(t, c.message);
    if (m) messages.push({ condition: type, text: m });
  }
  return { list, messages };
}

export function clusterRow(c: Row, t: Texts): Fact {
  const p = problems(c.conditions, t);
  const tm = text(t, c.transitioningMessage);
  const sourceText = t.enabled ? { ...(tm ? { transitioningMessage: tm } : {}), messages: p.messages } : undefined;
  return {
    id: id(c.id),
    name: name(c.name),
    state: code(c.state),
    transitioning: code(c.transitioning),
    provider: code(c.provider),
    kubernetesVersion: version(c.version?.gitVersion),
    nodeCount: Number.isInteger(c.nodeCount) ? c.nodeCount : null,
    createdAt: time(c.created),
    capacity: res(c.capacity),
    allocatable: res(c.allocatable),
    requested: res(c.requested),
    conditionsNotHealthy: p.list,
    ...(sourceText ? { sourceText } : {}),
  };
}

export function projectRow(p: Row, t: Texts): Fact {
  const d = text(t, p.description);
  return {
    id: id(p.id),
    name: name(p.name),
    clusterId: id(p.clusterId),
    state: code(p.state),
    createdAt: time(p.created),
    ...(t.enabled ? { sourceText: { description: d } } : {}),
  };
}

export function nodeRow(n: Row, t: Texts): Fact {
  const p = problems(n.conditions, t);
  const roles = [n.controlPlane === true ? 'controlplane' : null, n.etcd === true ? 'etcd' : null, n.worker === true ? 'worker' : null].filter((x): x is string => x !== null);
  const tm = text(t, n.transitioningMessage);
  return {
    id: id(n.id),
    name: name(n.nodeName) ?? name(n.hostname) ?? name(n.name),
    state: code(n.state),
    transitioning: code(n.transitioning),
    roles,
    kubeletVersion: version(n.info?.kubernetes?.kubeletVersion),
    os: n.info?.os?.operatingSystem ? redactText(String(n.info.os.operatingSystem), 100).text : null,
    address: typeof n.ipAddress === 'string' && /^[0-9a-fA-F:.]{3,45}$/.test(n.ipAddress) ? n.ipAddress : null,
    unschedulable: n.unschedulable === true,
    capacity: res(n.capacity),
    allocatable: res(n.allocatable),
    requested: res(n.requested),
    conditionsNotHealthy: p.list,
    ...(t.enabled ? { sourceText: { ...(tm ? { transitioningMessage: tm } : {}), messages: p.messages } } : {}),
  };
}

export { share };
