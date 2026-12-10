// Kubernetes resource quantities ("250m", "128Mi", "1500000n", "2") as numbers, shared by the kubernetes and rancher servers:
// cores for cpu, bytes for memory, a plain count otherwise. A value that does not look like a quantity is null, never guessed.
const MULT: Record<string, number> = { n: 1e-9, u: 1e-6, m: 1e-3, k: 1e3, M: 1e6, G: 1e9, T: 1e12, P: 1e15, E: 1e18, Ki: 1024, Mi: 1024 ** 2, Gi: 1024 ** 3, Ti: 1024 ** 4, Pi: 1024 ** 5, Ei: 1024 ** 6 };

export function quantity(q: unknown): number | null {
  if (typeof q !== 'string' && typeof q !== 'number') return null;
  const m = /^([0-9]+(?:\.[0-9]+)?)(n|u|m|k|M|G|T|P|E|Ki|Mi|Gi|Ti|Pi|Ei)?$/.exec(String(q).trim());
  if (!m) return null;
  const v = Number(m[1]) * (m[2] ? (MULT[m[2]] as number) : 1);
  // 120000000n is 0.12 cores, not 0.12000000000000001
  return Number.isFinite(v) ? Number(v.toPrecision(12)) : null;
}

export function cores(q: unknown): number | null {
  const v = quantity(q);
  return v === null ? null : Math.round(v * 1000) / 1000;
}

export function bytes(q: unknown): number | null {
  const v = quantity(q);
  return v === null ? null : Math.round(v);
}
