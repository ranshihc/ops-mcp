// A fake Prometheus HTTP API for tests (synthetic targets only). It does not implement PromQL: it recognises the few
// query shapes the tools send, applies the label matchers it finds (as regular expressions, like Prometheus does), and
// evaluates them over a small synthetic data set. Every received query is recorded so tests can inspect it.
import { createServer, type Server } from 'node:http';
import { once } from 'node:events';
import type { AddressInfo } from 'node:net';

export const T0 = Date.parse('2026-01-01T00:00:00Z');
const MIN = 60_000;

/** layer -> label and present targets */
export const LAYERS = {
  host: { label: 'instance', targets: ['web-01', 'web-02', 'db-01', 'app-1', 'APP-1', 'idle-01'] },
  vm: { label: 'vm', targets: ['vm-a', 'vm-b'] },
} as const;

/** targets that have metric data but are not present in their layer (the presence formula does not list them) */
export const METRIC_ONLY = { host: [], vm: ['vm-c'] } as const;

/** synthetic value of a single-series metric for a target at a time, or null for no sample */
export function data(metric: string, target: string, t: number): number | null {
  if (metric === 'cpu_idle') {
    switch (target) {
      case 'web-01': return t === T0 + 30 * MIN ? 90 : 50;
      case 'web-02': return 20;
      case 'db-01': return (t / MIN) % 2 === 0 ? 70 : null;
      case 'app-1': return 10;
      case 'APP-1': return 11;
      case 'vm-a': return 33;
      case 'vm-c': return 44;
      default: return null;
    }
  }
  if (metric === 'mem_used') return target === 'web-01' ? 40 : target === 'web-02' ? 80 : null;
  return null;
}

/** samples of every series of a target at a time; disk_used has one series per device */
export function samples(metric: string, target: string, t: number): Array<{ device?: string; v: number }> {
  if (metric === 'disk_used') {
    const out: Array<{ device?: string; v: number }> = [];
    if (target === 'web-01') out.push({ device: 'sda', v: 30 }, { device: 'sdb', v: 95 });
    if (target === 'web-02') out.push({ device: 'sda', v: 60 });
    // db-01 reports only every other minute: it is never at the top, but its gap must still show in the coverage
    if (target === 'db-01' && (t / MIN) % 2 === 0) out.push({ device: 'sda', v: 50 });
    return out;
  }
  const v = data(metric, target, t);
  return v === null ? [] : [{ v }];
}

export type Mode = 'normal' | 'bad_data' | 'prom_timeout' | 'html' | 'redirect' | 'slow' | 'big' | 'auth' | 'wrong_type';

export interface Fake {
  url: string;
  queries: Array<{ path: string; params: Record<string, string>; auth: string | undefined }>;
  mode: Mode;
  /** rc.17: queries matching this fail as bad_data (one layer failing while the others answer); null = none */
  failQuery: RegExp | null;
  /** queries matching this are never answered (a slow layer) */
  slowQuery?: RegExp | null;
  /** queries matching this get HTTP 200 and the first byte of the body, then nothing (stalled after the headers) */
  stallQuery?: RegExp | null;
  /** queries matching this get HTTP 200 and the first byte of the body, then the connection is closed */
  cutQuery?: RegExp | null;
  close(): Promise<void>;
}

function unescapePromStr(s: string): string {
  return s.replace(/\\(.)/g, (_, c: string) => (c === 'n' ? '\n' : c === 'r' ? '\r' : c));
}

function matchersOf(q: string): Array<{ label: string; re: RegExp }> {
  const out: Array<{ label: string; re: RegExp }> = [];
  for (const m of q.matchAll(/([a-zA-Z_][a-zA-Z0-9_]*)=~"((?:[^"\\]|\\.)*)"/g)) {
    let p = unescapePromStr(m[2]!);
    let flags = '';
    if (p.startsWith('(?i)')) { flags = 'i'; p = p.slice(4); }
    // Prometheus anchors every regex matcher
    out.push({ label: m[1]!, re: new RegExp('^(?:' + p + ')$', flags) });
  }
  return out;
}

function layerOf(q: string): keyof typeof LAYERS {
  return /\bvm=~/.test(q) ? 'vm' : 'host';
}

function targetsOf(q: string): string[] {
  const layer = LAYERS[layerOf(q)];
  const ms = matchersOf(q).filter((m) => m.label === layer.label);
  return layer.targets.filter((t) => ms.every((m) => m.re.test(t)));
}

/** targets a metric query may return: the present ones and the metric-only ones */
function metricTargetsOf(q: string): string[] {
  const layer = LAYERS[layerOf(q)];
  const ms = matchersOf(q).filter((m) => m.label === layer.label);
  return [...layer.targets, ...METRIC_ONLY[layerOf(q)]].filter((t) => ms.every((m) => m.re.test(t)));
}

function metricOf(q: string): string | null {
  return q.includes('cpu_idle') ? 'cpu_idle' : q.includes('mem_used') ? 'mem_used' : q.includes('disk_used') ? 'disk_used' : null;
}

const combine = (how: string, xs: number[]) => how === 'sum' ? xs.reduce((a, b) => a + b, 0)
  : how === 'avg' ? xs.reduce((a, b) => a + b, 0) / xs.length : how === 'max' ? Math.max(...xs) : Math.min(...xs);

interface FakeSeries { labels: Record<string, string>; pts: Array<[number, number]> }

/** series of the query on the grid start..end: one per target and device, or one per target under "<agg> by (label)" */
function seriesOn(q: string, start: number, end: number, step: number): FakeSeries[] {
  const layer = LAYERS[layerOf(q)];
  const metric = metricOf(q);
  if (!metric) return [];
  const rollup = /\b(max|min|avg|sum) by \((\w+)\) \(/.exec(q);
  const out: FakeSeries[] = [];
  for (const target of metricTargetsOf(q)) {
    const byDevice = new Map<string, Array<[number, number]>>();
    const combined: Array<[number, number]> = [];
    for (let t = start; t <= end; t += step) {
      const now = samples(metric, target, t);
      if (rollup) { if (now.length) combined.push([t, combine(rollup[1]!, now.map((x) => x.v))]); continue; }
      for (const x of now) { const k = x.device ?? ''; const a = byDevice.get(k) ?? []; a.push([t, x.v]); byDevice.set(k, a); }
    }
    if (rollup) { if (combined.length) out.push({ labels: { [layer.label]: target }, pts: combined }); continue; }
    for (const [device, pts] of byDevice) out.push({ labels: { [layer.label]: target, ...(device ? { device } : {}) }, pts });
  }
  return out;
}

const vec = (metric: Record<string, string>, t: number, v: number) => ({ metric, value: [t / 1000, String(v)] });

function evalInstant(q: string, tMs: number): unknown[] {
  const sub = /\[(\d+)ms:(\d+)ms\]/.exec(q);
  const R = sub ? Number(sub[1]) : 0, S = sub ? Number(sub[2]) : MIN;
  // a subquery [R:S] evaluated at t covers the multiples of S in (t - R, t] (left-open, as in Prometheus 3)
  const from = tMs - R + S;
  const targets = targetsOf(q);
  const perOf = (qq: string, fn: (xs: number[]) => number) => seriesOn(qq, from, tMs, S).map((x) => ({ labels: x.labels, v: fn(x.pts.map((p) => p[1])) }));
  const per = (fn: (xs: number[]) => number) => perOf(q, fn);
  const agg = (name: string) => (xs: number[]) => combine(name, xs);
  const scalar = (n: number) => (n ? [vec({}, tMs, n)] : []);
  let m: RegExpExecArray | null;
  // set difference of the roster (presence) and the targets with data, compared on the target label
  if ((m = /^count\((.*) unless on \((\w+)\) (.*)\)$/.exec(q))) {
    const setOf = (side: string) => /^count by \(\w+\) \(max_over_time\(/.test(side) ? targetsOf(side)
      : /^count_over_time\(/.test(side) ? perOf(side, (xs) => xs.length).map((x) => x.labels[m![2]!]!) : (() => { throw new Error('fake prometheus: unknown set: ' + side); })();
    const b = new Set(setOf(m[3]!));
    return scalar(setOf(m[1]!).filter((x) => !b.has(x)).length);
  }
  if (/^count\(count by \(\w+\) \(max_over_time\(/.test(q)) return scalar(targets.length);
  if ((m = /^count\(count_over_time\(.*\) < (\d+)\)$/.exec(q))) { const n = Number(m[1]); return scalar(per((xs) => xs.length).filter((x) => x.v < n).length); }
  if (/^count\(count_over_time\(/.test(q)) return scalar(per((xs) => xs.length).length);
  if ((m = /^count\((avg|max|min)_over_time\(.*\) ([<>]) (-?[\d.]+)\)$/.exec(q))) {
    const thr = Number(m[3]);
    return scalar(per(agg(m[1]!)).filter((x) => (m![2] === '>' ? x.v > thr : x.v < thr)).length);
  }
  // presence of one target (metric_stats); checked after the threshold count, which also starts with count(max_over_time(
  if (/^count\(max_over_time\(/.test(q)) return scalar(targets.length);
  if ((m = /^(topk|bottomk)\((\d+), (avg|max|min)_over_time\(.*\)(?: ([<>]) (-?[\d.]+))?\)$/.exec(q))) {
    let s = per(agg(m[3]!));
    if (m[4]) { const thr = Number(m[5]); s = s.filter((x) => (m![4] === '>' ? x.v > thr : x.v < thr)); }
    s.sort((a, b) => (m![1] === 'topk' ? b.v - a.v : a.v - b.v));
    return s.slice(0, Number(m[2])).map((x) => vec(x.labels, tMs, x.v));
  }
  if (/^count_over_time\(/.test(q)) return per((xs) => xs.length).map((x) => vec(x.labels, tMs, x.v));
  // rc.20: the statistic of every target, and the roster as one series per target
  if ((m = /^(avg|max|min)_over_time\(/.exec(q))) return per(agg(m[1]!)).map((x) => vec(x.labels, tMs, x.v));
  if (/^count by \(\w+\) \(max_over_time\(/.test(q)) return targets.map((t) => vec({ [LAYERS[layerOf(q)].label]: t }, tMs, 1));
  if (/^count by\((\w+)\)\(/.test(q)) return targets.map((t) => vec({ [LAYERS[layerOf(q)].label]: t }, tMs, 1));
  throw new Error('fake prometheus: unknown query shape: ' + q);
}

function evalRange(q: string, start: number, end: number, step: number): unknown[] {
  return seriesOn(q, start, end, step).map((x) => ({ metric: x.labels, values: x.pts.map(([ts, v]) => [ts / 1000, String(v)]) }));
}

export async function startFake(): Promise<Fake> {
  const fake: Fake = { url: '', queries: [], mode: 'normal', failQuery: null, close: async () => {} };
  const server: Server = createServer((req, res) => {
    const u = new URL(req.url ?? '/', 'http://x');
    const params = Object.fromEntries(u.searchParams.entries());
    fake.queries.push({ path: u.pathname, params, auth: req.headers.authorization });
    const json = (code: number, body: unknown) => { res.writeHead(code, { 'content-type': 'application/json' }); res.end(JSON.stringify(body)); };
    if (fake.slowQuery?.test(params.query ?? '')) return;
    if (fake.stallQuery?.test(params.query ?? '')) { res.writeHead(200, { 'content-type': 'application/json' }); res.write('{'); return; }
    if (fake.cutQuery?.test(params.query ?? '')) { res.writeHead(200, { 'content-type': 'application/json' }); res.write('{'); setTimeout(() => res.socket?.destroy(), 20); return; }
    if (fake.failQuery?.test(params.query ?? '')) return json(400, { status: 'error', errorType: 'bad_data', error: 'parse error: secret-looking text that must not be echoed' });
    switch (fake.mode) {
      case 'bad_data': return json(400, { status: 'error', errorType: 'bad_data', error: 'parse error: secret-looking text that must not be echoed' });
      case 'prom_timeout': return json(503, { status: 'error', errorType: 'timeout', error: 'query timed out in expression evaluation' });
      case 'html': res.writeHead(502, { 'content-type': 'text/html' }); return res.end('<html>bad gateway</html>');
      case 'redirect': res.writeHead(302, { location: 'http://127.0.0.1:9/elsewhere' }); return res.end();
      case 'slow': return; // never answers
      case 'big': return json(200, { status: 'success', data: { resultType: 'vector', result: [{ metric: { x: 'y'.repeat(30_000) }, value: [0, '1'] }] } });
      case 'auth': return json(401, { status: 'error', errorType: 'unauthorized', error: 'no' });
      case 'wrong_type': return json(200, { status: 'success', data: { resultType: 'scalar', result: [0, '1'] } });
      default: break;
    }
    try {
      const q = params.query ?? '';
      if (u.pathname === '/api/v1/query') {
        return json(200, { status: 'success', data: { resultType: 'vector', result: evalInstant(q, Math.round(Number(params.time) * 1000)) } });
      }
      if (u.pathname === '/api/v1/query_range') {
        const step = Number(String(params.step).replace(/s$/, '')) * 1000;
        return json(200, { status: 'success', data: { resultType: 'matrix', result: evalRange(q, Math.round(Number(params.start) * 1000), Math.round(Number(params.end) * 1000), step) } });
      }
      return json(404, { status: 'error', errorType: 'not_found', error: 'no such endpoint' });
    } catch (e) {
      return json(400, { status: 'error', errorType: 'bad_data', error: String((e as Error).message) });
    }
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  fake.url = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  fake.close = () => new Promise((r) => { server.closeAllConnections(); server.close(() => r()); });
  return fake;
}
