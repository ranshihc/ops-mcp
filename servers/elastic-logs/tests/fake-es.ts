// A small fake Elasticsearch for the tests (synthetic documents only). It evaluates the query and aggregation shapes the
// elastic-logs program sends (bool, range, term, terms, prefix, wildcard, match_phrase; filter, max, terms, cardinality),
// sorts and pages with search_after, and keeps point-in-time snapshots, so a test checks what the program really selects and
// reads, not only that it sent something. Every request is logged for the read-only evidence test.
import { createServer, type IncomingMessage, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';

export type Doc = Record<string, unknown>;

export interface FakeEs {
  url: string;
  docs: Doc[];
  log: Array<{ method: string; path: string; body: any }>;
  /** point-in-time ids opened and not yet closed */
  open: Set<string>;
  opened: number;
  /** behaviour switches for a test */
  opts: {
    status?: number;            // answer every search with this HTTP status
    statusFor?: (body: any, path: string) => number | null;
    timedOut?: boolean;
    shardsFailed?: number;
    totalGte?: boolean;         // total.relation "gte"
    noPit?: boolean;            // refuse to open a point in time
    rotatePit?: boolean;        // name a new point in time id in every answer
    errorBound?: number;        // doc_count_error_upper_bound of terms aggregations
    otherCount?: number;        // sum_other_doc_count of terms aggregations
    onlyAggs?: string[];        // errorBound / otherCount apply to these terms aggregations only (by default to all)
    repeatHit?: boolean;        // a page starts again with the last hit of the page before
    pitOpenStatus?: number;     // answer the opening of a point in time with this HTTP status
    noSort?: boolean;           // hits carry no sort values
    capHits?: number;           // a page holds at most this many hits, whatever size was asked (the total stays whole)
    delayMs?: number;
    delayFor?: (body: any, path: string) => number; // answer this request this late (over delayMs)
    pitOpenDelayMs?: number;    // the opening of a point in time answers this late
    pitCloseDelayMs?: number;   // the closing answers this late
    closeBody?: unknown;        // answer the closing with 200 and this body
    tamper?: (answer: any, request: any) => void; // change a search answer before it is sent
    pitStatus?: number;         // answer searches that use a point in time with this status
  };
  expectAuth: string;
  close(): Promise<void>;
}

const num = (v: unknown) => (typeof v === 'string' ? Date.parse(v) : Number(v));

function get(doc: Doc, path: string): unknown {
  return Object.hasOwn(doc, path) ? doc[path] : undefined;
}
function values(doc: Doc, path: string): unknown[] {
  const v = get(doc, path);
  return v === undefined ? [] : Array.isArray(v) ? v : [v];
}

function matches(doc: Doc, q: any): boolean {
  const [kind, spec] = Object.entries(q)[0] as [string, any];
  if (kind === 'match_all') return true;
  if (kind === 'exists') return values(doc, spec.field).length > 0;
  if (kind === 'bool') {
    const f = (spec.filter ?? []).concat(spec.must ?? []);
    if (!f.every((x: any) => matches(doc, x))) return false;
    if ((spec.must_not ?? []).some((x: any) => matches(doc, x))) return false;
    if (spec.should) {
      const n = spec.should.filter((x: any) => matches(doc, x)).length;
      if (n < (spec.minimum_should_match ?? 1)) return false;
    }
    return true;
  }
  const [field, raw] = Object.entries(spec)[0] as [string, any];
  // an argument may be a value or { value, case_insensitive }
  const ci = typeof raw === 'object' && raw !== null && !Array.isArray(raw) && raw.case_insensitive === true;
  const arg = typeof raw === 'object' && raw !== null && !Array.isArray(raw) && 'value' in raw ? raw.value : raw;
  // Elasticsearch folds ASCII letters only in a case_insensitive keyword query
  const fold = (x: unknown) => (ci ? String(x).replace(/[A-Z]/g, (c) => c.toLowerCase()) : String(x));
  const vs = values(doc, field);
  switch (kind) {
    case 'range': return vs.some((v) => (arg.gte === undefined || num(v) >= num(arg.gte)) && (arg.lt === undefined || num(v) < num(arg.lt)));
    case 'term': return vs.some((v) => fold(v) === fold(arg));
    case 'terms': return vs.some((v) => (spec[field] as unknown[]).map(String).includes(String(v)));
    case 'prefix': return vs.some((v) => fold(v).startsWith(fold(arg)));
    case 'wildcard': {
      const re = new RegExp('^' + String(arg).split('*').map((p) => p.replace(/[.+?^${}()|[\]\\]/g, '\\$&')).join('.*') + '$');
      return vs.some((v) => re.test(String(v)));
    }
    // an analyzed text field: a word of the query is a word of the text (any case)
    case 'match': return vs.some((v) => String(v).toLowerCase().split(/[^a-z0-9]+/).includes(String(arg).toLowerCase()));
    // a phrase of an analyzed text field: its words in a row among the words of the text, as the standard tokenizer splits
    // them (a backslash, a colon or a bracket is no part of a word, so "for D\jdoe from" and "for D\\jdoe from" are the
    // same words; a dot between letters or digits is part of one)
    case 'match_phrase': {
      const q = words(String(arg));
      return q.length > 0 && vs.some((v) => { const w = words(String(v)); return w.some((_, i) => q.every((x, k) => w[i + k] === x)); });
    }
    default: throw new Error('fake ES: unsupported query ' + kind);
  }
}

const words = (t: string): string[] => (t.toLowerCase().match(/[\p{L}\p{N}_]+(?:[.'][\p{L}\p{N}_]+)*/gu) ?? []);

function runAggs(docs: Doc[], aggs: Record<string, any>, opts: FakeEs['opts']): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [name, a] of Object.entries(aggs)) {
    const sub = a.aggs ?? {};
    if (a.filter) {
      const d = docs.filter((x) => matches(x, a.filter));
      out[name] = { doc_count: d.length, ...runAggs(d, sub, opts) };
    } else if (a.top_hits) {
      const t = a.top_hits;
      const field = Object.keys(t.sort[0])[0] as string;
      const dir = t.sort[0][field].order === 'asc' ? 1 : -1;
      const picked = [...docs].sort((p, q) => dir * (num(get(p, field)) - num(get(q, field)))).slice(0, t.size);
      out[name] = { hits: { total: { value: docs.length, relation: 'eq' }, hits: picked.map((d) => ({ _index: String(d._index ?? 'logs-1'), _id: String(d._id ?? docs.indexOf(d)), _source: Object.fromEntries(Object.entries(d).filter(([k]) => !t._source || t._source.includes(k))) })) } };
    } else if (a.max) {
      const ms = docs.flatMap((x) => values(x, a.max.field)).map(num).filter(Number.isFinite);
      out[name] = ms.length ? { value: Math.max(...ms), value_as_string: new Date(Math.max(...ms)).toISOString() } : { value: null };
    } else if (a.missing) {
      const d = docs.filter((x) => !values(x, a.missing.field).length);
      out[name] = { doc_count: d.length, ...runAggs(d, sub, opts) };
    } else if (a.value_count) {
      out[name] = { value: docs.reduce((n, x) => n + values(x, a.value_count.field).length, 0) };
    } else if (a.cardinality) {
      out[name] = { value: new Set(docs.flatMap((x) => values(x, a.cardinality.field)).map(String)).size };
    } else if (a.terms) {
      const t = a.terms;
      const groups = new Map<string, Doc[]>();
      for (const x of docs) {
        let vs = values(x, t.field).map(String);
        if (!vs.length && t.missing !== undefined) vs = [String(t.missing)];
        for (const v of vs) groups.set(v, [...(groups.get(v) ?? []), x]);
      }
      const sorted = [...groups.entries()].sort((p, q) => q[1].length - p[1].length || p[0].localeCompare(q[0]));
      const kept = sorted.slice(0, t.size);
      const rest = sorted.slice(t.size).reduce((n, [, g]) => n + g.length, 0);
      out[name] = {
        doc_count_error_upper_bound: !opts.onlyAggs || opts.onlyAggs.includes(name) ? (opts.errorBound ?? 0) : 0,
        sum_other_doc_count: (!opts.onlyAggs || opts.onlyAggs.includes(name) ? (opts.otherCount ?? 0) : 0) || rest,
        buckets: kept.map(([key, g]) => ({ key, doc_count: g.length, ...runAggs(g, sub, opts) })),
      };
    } else throw new Error('fake ES: unsupported aggregation ' + name);
  }
  return out;
}

/** an index name or a comma list of names and patterns ("*" only) */
function inIndex(doc: Doc, patterns: string): boolean {
  const escape = (x: string) => x.replace(/[.+?^${}()|[\]\\]/g, '\\$&');
  return patterns.split(',').some((p) => new RegExp('^' + p.split('*').map(escape).join('.*') + '$').test(String(doc._index ?? '')));
}

async function readBody(req: IncomingMessage): Promise<any> {
  const chunks: Buffer[] = [];
  for await (const c of req) chunks.push(c as Buffer);
  const t = Buffer.concat(chunks).toString('utf8');
  return t ? JSON.parse(t) : undefined;
}

export async function startFakeEs(docs: Doc[], expectAuth: string): Promise<FakeEs> {
  const snapshots = new Map<string, Doc[]>();
  const fake = { docs, log: [], open: new Set<string>(), opened: 0, opts: {}, expectAuth } as unknown as FakeEs;
  let seq = 0;
  const server: Server = createServer(async (req, res) => {
    const send = (status: number, body: unknown) => { res.writeHead(status, { 'content-type': 'application/json' }); res.end(JSON.stringify(body)); };
    const body = await readBody(req).catch(() => undefined);
    const path = req.url ?? '';
    fake.log.push({ method: req.method ?? '', path, body });
    if (req.headers.authorization !== fake.expectAuth) return send(401, { error: { type: 'security_exception' } });
    const late = fake.opts.delayFor?.(body, path) ?? fake.opts.delayMs;
    if (late) await new Promise((r) => setTimeout(r, late));
    const pitOpen = /^\/([^/]+)\/_pit\?keep_alive=\d+[sm]$/.exec(path);
    if (req.method === 'POST' && pitOpen) {
      if (fake.opts.pitOpenStatus) return send(fake.opts.pitOpenStatus, { error: { type: 'security_exception' } });
      if (fake.opts.noPit) return send(400, { error: { type: 'illegal_argument_exception' } });
      if (fake.opts.pitOpenDelayMs) await new Promise((r) => setTimeout(r, fake.opts.pitOpenDelayMs));
      const id = `pit-${++seq}-${'x'.repeat(12)}`;
      snapshots.set(id, fake.docs.filter((d) => inIndex(d, pitOpen[1] as string)).map((d) => ({ ...d })));
      fake.open.add(id);
      fake.opened++;
      return send(200, { id });
    }
    if (req.method === 'DELETE' && path === '/_pit') {
      if (fake.opts.pitCloseDelayMs) await new Promise((r) => setTimeout(r, fake.opts.pitCloseDelayMs));
      const ok = snapshots.delete(body?.id) && fake.open.delete(body?.id);
      if (fake.opts.closeBody !== undefined) return send(200, fake.opts.closeBody);
      return send(ok ? 200 : 404, { succeeded: ok, num_freed: ok ? 1 : 0 });
    }
    const searchIn = /^\/([^/]+)\/_search$/.exec(path);
    const isSearch = req.method === 'POST' && (path === '/_search' || searchIn !== null);
    if (!isSearch) return send(405, { error: 'not allowed' });
    const forced = fake.opts.status ?? fake.opts.statusFor?.(body, path) ?? null;
    if (forced) return send(forced, { error: { type: 'forced' } });
    let pool = searchIn ? fake.docs.filter((d) => inIndex(d, searchIn[1] as string)) : fake.docs;
    let pitId: string | null = null;
    if (body?.pit) {
      if (fake.opts.pitStatus) return send(fake.opts.pitStatus, { error: { type: 'search_context_missing_exception' } });
      const snap = snapshots.get(body.pit.id);
      if (!snap) return send(404, { error: { type: 'search_context_missing_exception' } });
      pool = snap;
      pitId = body.pit.id;
    }
    const hitsAll = pool.map((d, i) => ({ d, i })).filter(({ d }) => matches(d, body.query));
    const aggs = body.aggs ? runAggs(hitsAll.map((h) => h.d), body.aggs, fake.opts) : undefined;
    let ordered = hitsAll;
    let page: Array<Record<string, unknown>> = [];
    if (body.sort) {
      const timeField = Object.keys(body.sort[0])[0] as string;
      ordered = [...hitsAll].sort((a, b) => num(get(a.d, timeField)) - num(get(b.d, timeField)) || a.i - b.i);
      if (body.search_after) {
        const [t, i] = body.search_after as [number, number];
        ordered = ordered.filter((h) => num(get(h.d, timeField)) > t || (num(get(h.d, timeField)) === t && h.i > i));
      }
      const fields = body._source as string[] | undefined;
      const fmt = ({ d, i }: { d: Doc; i: number }) => ({
        _index: String(d._index ?? 'logs-1'), _id: String(d._id ?? i),
        _source: Object.fromEntries(Object.entries(d).filter(([k]) => !fields || fields.includes(k))),
        sort: [num(get(d, timeField)), i],
      });
      page = ordered.slice(0, Math.min(body.size ?? 10, fake.opts.capHits ?? Infinity)).map(fmt);
      const prev = fake.opts.repeatHit && body.search_after ? hitsAll.find((h) => h.i === (body.search_after as [number, number])[1]) : undefined;
      if (prev) page.unshift(fmt(prev));
      if (fake.opts.noSort) page = page.map((h) => ({ ...h, sort: undefined }));
    }
    let newPit = pitId;
    if (pitId && fake.opts.rotatePit) {
      newPit = `${pitId.slice(0, 20)}-r${++seq}`;
      snapshots.set(newPit, snapshots.get(pitId) as Doc[]);
      fake.open.delete(pitId); snapshots.delete(pitId); fake.open.add(newPit);
    }
    const answer: any = {
      took: 1, timed_out: fake.opts.timedOut ?? false,
      _shards: { total: 3, successful: 3 - (fake.opts.shardsFailed ?? 0), skipped: 0, failed: fake.opts.shardsFailed ?? 0 },
      ...(newPit ? { pit_id: newPit } : {}),
      // a real cluster leaves the total out when it is not asked for (track_total_hits: false)
      hits: { ...(body?.track_total_hits === false ? {} : { total: { value: hitsAll.length, relation: fake.opts.totalGte ? 'gte' : 'eq' } }), hits: page },
      ...(aggs ? { aggregations: aggs } : {}),
    };
    fake.opts.tamper?.(answer, body);
    send(200, answer);
  });
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
  fake.url = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  fake.close = () => new Promise<void>((r) => { server.closeAllConnections?.(); server.close(() => r()); });
  return fake;
}

/** one Windows logon record */
export function winDoc(o: { time: string; host: string; account: string; domain?: string; type?: string; event?: string; id?: string; ip?: string }): Doc {
  return {
    _index: 'winlogbeat-1', '@timestamp': o.time, 'event.code': o.event ?? '4624', 'host.name': o.host,
    'winlog.event_data.TargetUserName': o.account, 'winlog.event_data.TargetDomainName': o.domain ?? 'EXAMPLE',
    'winlog.event_data.LogonType': o.type ?? '10', ...(o.id ? { _id: o.id } : {}), ...(o.ip ? { 'winlog.event_data.IpAddress': o.ip } : {}),
  };
}

/** one Linux sshd line */
export function sshDoc(o: { time: string; host: string; account: string; from?: string; method?: string; id?: string; message?: string }): Doc {
  return {
    _index: 'filebeat-1', '@timestamp': o.time, 'host.name': o.host,
    message: o.message ?? `Dec  1 10:00:00 ${o.host} sshd[100]: Accepted ${o.method ?? 'publickey'} for ${o.account} from ${o.from ?? '192.0.2.10'} port 50000 ssh2`,
    ...(o.id ? { _id: o.id } : {}),
  };
}

/** one Windows System or Application event record */
export function eventDoc(o: { time: string; host: string; level?: string; provider?: string; id?: string; channel?: string; message?: string; _id?: string }): Doc {
  return {
    _index: 'winlogbeat-1', '@timestamp': o.time, 'host.name': o.host, 'log.level': o.level ?? 'error', 'winlog.channel': o.channel ?? 'System',
    'winlog.provider_name': o.provider ?? 'Disk', 'event.code': o.id ?? '7', message: o.message ?? 'The device has a bad block.', ...(o._id ? { _id: o._id } : {}),
  };
}

/** one Linux system log line (no level field) */
export function syslogDoc(o: { time: string; host: string; message: string; file?: string }): Doc {
  return { _index: 'syslog-1', '@timestamp': o.time, 'host.name': o.host, 'log.file.path': o.file ?? '/var/log/messages', message: o.message };
}

/** one ESXi syslog line */
export function esxiDoc(o: { time: string; host: string; severity?: number; process?: string; sub?: string; message: string }): Doc {
  return {
    _index: 'esxi-1', '@timestamp': o.time, 'host.name': o.host, 'log.syslog.severity.code': o.severity ?? 3, 'process.name': o.process ?? 'vmkernel',
    ...(o.sub ? { 'esxi.sub': o.sub } : {}), message: o.message,
  };
}

/** one Windows Security record about an account */
export function secDoc(o: { time: string; host: string; code: string; target: string; domain?: string; subject?: string; status?: string; main?: string; outcome?: string; ip?: string; workstation?: string; channel?: string }): Doc {
  return {
    _index: 'winlogbeat-1', '@timestamp': o.time, 'host.name': o.host, 'winlog.channel': o.channel ?? 'Security', 'event.code': o.code,
    'winlog.event_data.TargetUserName': o.target, 'winlog.event_data.TargetDomainName': o.domain ?? 'EXAMPLE',
    ...(o.subject ? { 'winlog.event_data.SubjectUserName': o.subject } : {}), ...(o.status ? { 'winlog.event_data.SubStatus': o.status } : {}), ...(o.main ? { 'winlog.event_data.Status': o.main } : {}), ...(o.outcome ? { 'event.outcome': o.outcome } : {}),
    ...(o.ip ? { 'winlog.event_data.IpAddress': o.ip } : {}), ...(o.workstation ? { 'winlog.event_data.WorkstationName': o.workstation } : {}),
  };
}
