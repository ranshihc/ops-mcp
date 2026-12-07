// PromQL building and series arithmetic. Pure functions. Caller values only ever enter a query as an escaped,
// anchored, case-insensitive regular expression inside a label matcher.
import { ToolError } from '../../../shared/src/errors.ts';

/** PromQL double-quoted string escaping. */
export function escStr(s: string): string {
  return s.replace(/\\/g, '\\\\').replace(/"/g, '\\"').replace(/\n/g, '\\n').replace(/\r/g, '\\r');
}
/** RE2 literal escaping. */
export function escRe(s: string): string {
  return s.replace(/[\\.^$|?*+()[\]{}]/g, '\\$&');
}
function labelValueOk(v: string): boolean {
  return v.length > 0 && v.length <= 256 && !/[\u0000-\u001f]/.test(v);
}

/** label equals value, case-insensitive. */
export function ieq(label: string, value: string): string {
  if (!labelValueOk(value)) throw new ToolError('invalid_param', 'invalid_target', 'invalid target value');
  return `${label}=~"${escStr('(?i)^' + escRe(value) + '$')}"`;
}

/** label matches any of the globs ("*" only), case-insensitive; used to apply a caller's target scope inside the query. */
export function globsSelector(label: string, globs: string[]): string {
  if (!globs.length) throw new Error('empty scope');
  const alt = globs.map((g) => g.split('*').map(escRe).join('.*')).join('|');
  return `${label}=~"${escStr('(?i)^(?:' + alt + ')$')}"`;
}

/** label is one of the exact values (case-sensitive, as returned by Prometheus). */
export function anyOf(label: string, values: string[]): string {
  if (!values.length || values.some((v) => !labelValueOk(v))) throw new Error('invalid label list');
  return `${label}=~"${escStr('^(?:' + values.map(escRe).join('|') + ')$')}"`;
}

/** Fill a deployer formula with the selector (a list of matchers joined by commas, or ''). */
export function fill(template: string, selector: string): string {
  return template.split('{{,sel}}').join(selector ? ',' + selector : '').split('{{sel}}').join(selector);
}

/** Drop NaN and infinities (evaluated once). */
export function finite(expr: string): string {
  return `((${expr}) > -Inf) < +Inf`;
}

export interface Grid { a: number; b: number; stepMs: number; g0: number; gL: number; n: number }

/** Evaluation grid of a half-open window [a, b): the multiples of step inside it. */
export function grid(aMs: number, bMs: number, stepMs: number): Grid {
  if (!(Number.isSafeInteger(aMs) && Number.isSafeInteger(bMs) && Number.isSafeInteger(stepMs) && stepMs > 0 && bMs > aMs)) throw new Error('bad grid');
  const g0 = Math.ceil(aMs / stepMs) * stepMs;
  const gL = Math.floor((bMs - 1) / stepMs) * stepMs;
  const n = g0 <= gL ? (gL - g0) / stepMs + 1 : 0;
  return { a: aMs, b: bMs, stepMs, g0, gL, n };
}

export function stepFor(steps: Array<{ maxMs: number; stepMs: number }>, overStepMs: number, lengthMs: number): number {
  for (const s of steps) if (lengthMs <= s.maxMs) return s.stepMs;
  return overStepMs;
}

export interface SeriesStats {
  valid: number; expected: number; offGrid: number; invalid: number;
  avg?: number; max?: number; min?: number; peakTime?: string; last?: number | null; firstTime?: string; lastTime?: string;
}

/** Statistics of one range-query series on the grid; points off the grid or not finite are counted, not used. */
export function seriesStats(values: Array<[number | string, string]>, g: Grid): SeriesStats {
  const pts = new Map<number, number>();
  let off = 0, bad = 0;
  for (const v of values ?? []) {
    const t = Math.round(Number(v[0]) * 1000);
    if (!Number.isFinite(t) || t < g.a || t >= g.b || (t - g.g0) % g.stepMs !== 0) { off++; continue; }
    const x = Number(v[1]);
    if (!Number.isFinite(x)) { bad++; continue; }
    if (!pts.has(t)) pts.set(t, x);
  }
  const ok = [...pts.entries()].sort((p, q) => p[0] - q[0]);
  if (!ok.length) return { valid: 0, expected: g.n, offGrid: off, invalid: bad };
  const xs = ok.map((p) => p[1]);
  const max = Math.max(...xs), min = Math.min(...xs);
  const peak = ok.find((p) => p[1] === max)![0];
  const lastPt = ok[ok.length - 1]!;
  return {
    valid: ok.length, expected: g.n, offGrid: off, invalid: bad,
    avg: xs.reduce((s, x) => s + x, 0) / xs.length, max, min,
    peakTime: new Date(peak).toISOString(),
    last: lastPt[0] === g.gL ? lastPt[1] : null,
    firstTime: new Date(ok[0]![0]).toISOString(), lastTime: new Date(lastPt[0]).toISOString(),
  };
}

export function round(x: number | undefined | null, digits = 2): number | null {
  if (x === undefined || x === null || !Number.isFinite(x)) return null;
  const f = 10 ** digits;
  return Math.round(x * f) / f;
}

export function dur(ms: number): string {
  if (!Number.isSafeInteger(ms) || ms <= 0) throw new Error('bad duration');
  return ms + 'ms';
}
