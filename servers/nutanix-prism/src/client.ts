// Prism Element v2 client (read requests only: GET lists and details, POST tasks/list, which Prism uses for reading).
// HTTP Basic on every request; no Prism session is created. Lists are read page by page until the source's own total is
// reached; anything that leaves the list unproven (a total that is missing or changes, repeated pages, rows without an
// id, rows of another cluster, a page limit, the deadline, a failed later page) is reported, never hidden.
// The account may be shared with other programs (a directory account can be locked by repeated refusals), and one account
// is used for every cluster: the first HTTP 401 or 403 from any cluster stops the client. Requests still in flight are
// cancelled, no request is sent after it to any cluster, and every tool answers source_auth_rejected until the
// service is restarted. The refusal is taken from the status line, before the body is read. guardRefusal makes a
// refusal that a tool met in one cluster, a later page or an optional read the answer of that call.
// At most one request is in flight to a Prism at a time (calls that come together wait their turn), so two calls cannot
// both send the account before a refusal that is answered in time: after the first refusal seen, no request carries the
// account. A request given up on its timeout (or its deadline) before Prism answered ends its turn: Prism may still have
// counted it as a refused login, and the next request is then sent. Different Prisms are still read at the same time.
import { createHash } from 'node:crypto';
import { Agent, fetch as undiciFetch } from 'undici';
import { ToolError } from '../../../shared/src/errors.ts';
import { basicAuthHeader, httpStatusError, originOf, requestJson, type Fetch } from '../../../shared/src/http.ts';
import { errorResult } from '../../../shared/src/result.ts';
import type { ToolDef } from '../../../shared/src/server.ts';
import type { PrismConfig } from './config.ts';

export const API = 'prism-element-v2';
const BASE = '/PrismGateway/services/rest/v2.0';
const LABEL = 'Prism';
/** a list stops paging when less than this is left before the tool deadline */
const MARGIN_MS = 1000;

export type Row = Record<string, unknown>;

export interface Deadline {
  signal: AbortSignal;
  remainingMs(): number;
}

export interface Stop {
  kind: 'time' | 'pages' | 'error';
  reason: string;
}

/**
 * Where reading one list stopped, so a later call can go on from there (kept in the encrypted cursor state). A later
 * call does not trust the row number alone: Prism gives no snapshot, so it looks for the last row read (the anchor) near
 * where it was and goes on after it; when the anchor is gone, the list moved between the parts and the read stops.
 */
export interface ListPos {
  /** index of the next row to read (every row before it was read) */
  r: number;
  /** distinct rows counted so far (ids seen plus rows without an id) */
  h: number;
  /** the total the source gave first, or null */
  t: number | null;
  /** 1 when a page came without a total */
  m: 0 | 1;
  /** resumes in a row that failed on their first request */
  f: number;
  /** a short hash of the id of the last row with an id that was read, or null */
  a: string | null;
  /** the index that row had */
  ai: number;
}

export interface ListResult {
  /** rows of this cluster read in this call, unique by id within the call, in the order Prism gave them */
  rows: Row[];
  /** for each row of `rows`, where a later call would go on if the answer stopped right after that row */
  at: ListPos[];
  /** the source's latest total (grand_total_entities), or null when it did not give one */
  total: number | null;
  /** why paging stopped early, or null when it ran to the end */
  stop: Stop | null;
  /** where a later call can go on reading (stopped by the deadline, the page limit or a failed page), else null */
  next: ListPos | null;
  /** distinct rows counted so far, earlier calls included */
  have: number;
  /** ids seen again on a later page (the list shifted while it was read) */
  duplicates: number;
  /** rows without an id (cannot be counted or told apart) */
  noId: number;
  /** rows whose cluster_uuid names another cluster */
  foreign: number;
  /** other reasons the list is not proven complete */
  notes: string[];
}

export interface PrismClient {
  /** one request to a registered cluster; returns the JSON body of a 2xx answer, throws a ToolError otherwise */
  call(cluster: string, method: 'GET' | 'POST', path: string, query: Record<string, string | number> | null, body: unknown, d: Deadline): Promise<unknown>;
  lastSuccessAt(): string | null;
  /** the first refusal of the credentials (HTTP 401 or 403, any cluster); from then on no request is sent */
  refused(): { status: number; at: string } | null;
}

/**
 * The fetch of the client: the global fetch (certificate and host name checked; a private CA is given to Node with
 * NODE_EXTRA_CA_CERTS), except for an https request to a host named in prism.unverifiedTlsHosts, which goes over TLS with
 * no certificate check at all (its own dispatcher; every other host keeps the checks).
 */
export function sourceFetch(cfg: PrismConfig): Fetch {
  const hosts = new Set((cfg.prism.unverifiedTlsHosts ?? []).map((h) => h.toLowerCase()));
  if (!hosts.size) return fetch;
  const unverified = new Agent({ connect: { rejectUnauthorized: false } });
  return (url, init) => {
    const u = new URL(url);
    return u.protocol === 'https:' && hosts.has(u.hostname)
      ? undiciFetch(url, { ...(init as Parameters<typeof undiciFetch>[1]), dispatcher: unverified }) as unknown as Promise<Response>
      : fetch(url, init);
  };
}

export function prismClient(cfg: PrismConfig, fetchImpl: Fetch = sourceFetch(cfg)): PrismClient {
  const auth = basicAuthHeader(cfg.prism.usernameFile, cfg.prism.passwordFile, 'Prism');
  let last: string | null = null;
  let refusal: { status: number; at: string } | null = null;
  const stopAll = new AbortController();
  const latch = (status: number): { status: number; at: string } => {
    const r = (refusal ??= { status, at: new Date().toISOString() });
    stopAll.abort();
    return r;
  };
  // the refusal is taken from the status line, before the body is read: a refusal whose body is too large, cut off or slow
  // still stops the client (the body is not needed and is not read)
  const guarded: Fetch = async (url, init) => {
    const res = await fetchImpl(url, init);
    if (res.status === 401 || res.status === 403) {
      latch(res.status);
      await res.body?.cancel().catch(() => {});
      throw new Error('refused');
    }
    return res;
  };
  // one queue per Prism (its origin: two cluster names on one url are one Prism); a request starts only when the one
  // before it has ended, and is not sent if the account was refused meanwhile or the call's deadline passed
  const turns = new Map<string, Promise<void>>();
  const takeTurn = async (origin: string, signal: AbortSignal): Promise<() => void> => {
    const before = turns.get(origin) ?? Promise.resolve();
    let done!: () => void;
    const mine = new Promise<void>((r) => { done = r; });
    const tail = before.then(() => mine);
    turns.set(origin, tail);
    void tail.then(() => { if (turns.get(origin) === tail) turns.delete(origin); });
    if (!signal.aborted) {
      await new Promise<void>((resolve) => {
        const off = () => { signal.removeEventListener('abort', off); resolve(); };
        signal.addEventListener('abort', off);
        void before.then(off);
      });
    }
    if (signal.aborted) { done(); return () => {}; }   // gave up waiting: the turn is passed on when the one before ends
    return done;
  };
  return {
    lastSuccessAt: () => last,
    refused: () => (refusal ? { ...refusal } : null),
    async call(cluster, method, path, query, body, d) {
      if (refusal) throw refusedError(refusal);
      const c = cfg.clusters[cluster];
      if (!c) throw new Error('unregistered cluster');
      const origin = originOf(c.url);
      const signal = AbortSignal.any([d.signal, stopAll.signal]);
      const endTurn = await takeTurn(origin, signal);
      try {
        // checked again after the wait: a refusal of another call, or the deadline, while this one waited
        if (refusal) throw refusedError(refusal);
        const left = d.remainingMs() - 200;
        if (left <= 0 || d.signal.aborted) throw new ToolError('failed', 'timeout', 'the tool deadline passed');
        const qs = query ? '?' + new URLSearchParams(Object.entries(query).map(([k, v]) => [k, String(v)])).toString() : '';
        let res;
        try {
          res = await requestJson(guarded, {
            method, url: origin + BASE + path + qs, body: body ?? undefined,
            headers: { authorization: auth }, timeoutMs: Math.min(cfg.prism.requestTimeoutMs, left),
            maxBytes: cfg.prism.maxResponseBytes, signal, label: LABEL,
          });
        } catch (err) {
          if (refusal) throw refusedError(refusal);   // refused, or cancelled because another request was refused
          throw err;
        }
        if (res.status === 401 || res.status === 403) throw refusedError(latch(res.status));   // not reached (guarded throws first)
        if (res.status < 200 || res.status > 299) throw httpStatusError(res.status, LABEL);
        if (!res.body || typeof res.body !== 'object' || Array.isArray(res.body)) throw new ToolError('failed', 'source_shape', 'the Prism answer is not a JSON object');
        last = new Date().toISOString();
        return res.body;
      } finally {
        endTurn();
      }
    },
  };
}

// its own code, not source_permission_denied: the caller can tell from the code alone that the server has stopped
function refusedError(r: { status: number; at: string }): ToolError {
  return new ToolError('failed', 'source_auth_rejected',
    `${LABEL} refused the credentials (HTTP ${r.status}) at ${r.at}; no request is sent to Prism until the service is restarted`);
}

/**
 * The answer of a call that met a refusal, or that starts after one, is source_auth_rejected, whatever the tool made of
 * the failed request (one cluster of several, a later page, an optional read): a refusal is never hidden in a partial or
 * ok answer.
 */
export function guardRefusal(tools: ToolDef[], client: PrismClient): ToolDef[] {
  return tools.map((t): ToolDef => ({
    ...t,
    async handler(args, ctx) {
      const denied = () => {
        const err = refusedError(client.refused() as { status: number; at: string });
        return errorResult({ requestId: ctx.requestId, system: t.system }, err.status, err.code, err.message);
      };
      if (client.refused()) return denied();
      try {
        const r = await t.handler(args, ctx);
        return client.refused() ? denied() : r;
      } catch (err) {
        if (client.refused()) return denied();
        throw err;
      }
    },
  }));
}

function safeInt(v: unknown): number | null {
  return typeof v === 'number' && Number.isSafeInteger(v) && v >= 0 ? v : null;
}

export interface ListSpec {
  path: string;
  /** page/count (hosts, alerts) or offset/length (vms) */
  paging: 'page' | 'offset';
  query?: Record<string, string | number>;
  /** the field that identifies a row */
  idField: string;
}

/** A list position at the start. */
export function startPos(): ListPos {
  return { r: 0, h: 0, t: null, m: 0, f: 0, a: null, ai: 0 };
}

/** pages fetched at most to find the anchor of a continued read */
export const SEEK_FETCHES = 8;

/** the short hash a position keeps of a row id (ids come from the source and can be long) */
export function anchorOf(id: string): string {
  return createHash('sha256').update(id).digest('base64url').slice(0, 12);
}

/**
 * Read one list of one cluster from `from` (or the start) to its end, or until the deadline, the page limit or a
 * failed page stops it; then `next` says where to go on. A failure of the very first request of a new read is thrown.
 * The end is reached when the source's total is reached, or a page is empty, or (without a usable total) a page is
 * short; an offset list whose page is short while its total says more keeps reading from the rows actually received.
 * A continued read first finds its anchor (the last row read) and goes on after it, so rows that moved because rows
 * were added or removed in front of it are neither skipped nor read twice. An offset list is first asked at the
 * anchor's own offset, then half a page around it, page after page as the source gives them (short pages included); a
 * page list looks in the page that held it and one neighbour. When the anchor is not found near where it was, the list
 * changed too much between the parts and the read stops without a way to go on.
 */
export async function readList(client: PrismClient, cfg: PrismConfig, cluster: string, spec: ListSpec, d: Deadline, from: ListPos | null = null): Promise<ListResult> {
  const want = cfg.clusters[cluster]!.clusterUuid;
  const size = cfg.prism.pageSize;
  const pos: ListPos = { ...(from ?? startPos()) };
  const out: ListResult = { rows: [], at: [], total: null, stop: null, next: null, have: pos.h, duplicates: 0, noId: 0, foreign: 0, notes: [] };
  const seen = new Set<string>();
  let totalChanged = false;
  let last: number | null = pos.t;
  // a continued read must find its anchor first; without one (no row with an id was read) the row number is trusted
  let seek = from !== null && pos.r > 0 && pos.a !== null;
  const unchecked = from !== null && pos.r > 0 && pos.a === null;
  let alt: number | null = null;
  let seekFetches = 0;
  // pages read for rows; the page fetched to find the anchor does not count, so a part always moves on
  let used = 0;
  const stopAt = (kind: Stop['kind'], reason: string, resume: boolean) => {
    out.stop = { kind, reason };
    out.next = resume ? { ...pos } : null;
  };
  for (let n = 0; ; n++) {
    if (used >= cfg.prism.maxPages) { stopAt('pages', `the list needs more than ${cfg.prism.maxPages} pages of ${size} in one call`, true); break; }
    if (n > 0 && d.remainingMs() < MARGIN_MS) { stopAt('time', `the deadline came after ${n} pages`, true); break; }
    // the first row asked: the anchor's neighbourhood while it is sought, else the next row
    let start = pos.r;
    if (!seek) used++;
    if (seek) { start = alt ?? pos.ai; seekFetches++; }
    const base = spec.paging === 'page' ? Math.floor(start / size) * size : start;
    const q: Record<string, number> = spec.paging === 'page' ? { page: base / size + 1, count: size } : { offset: base, length: size };
    const where = spec.paging === 'page' ? `page ${base / size + 1}` : `offset ${base}`;
    let body: unknown;
    try {
      body = await client.call(cluster, 'GET', spec.path, { ...(spec.query ?? {}), ...q }, null, d);
    } catch (e) {
      if ((n === 0 && from === null) || !(e instanceof ToolError)) throw e;
      pos.f = n === 0 ? pos.f + 1 : 0;
      // a list that keeps failing where it stopped is not offered again after the second try
      stopAt(e.code === 'timeout' ? 'time' : 'error', `${where} failed: ${e.message}`, pos.f < 2);
      break;
    }
    const b = body as { entities?: unknown; metadata?: Record<string, unknown> };
    if (!Array.isArray(b.entities)) {
      if (n === 0 && from === null) throw new ToolError('failed', 'source_shape', 'the Prism answer has no entities list');
      stopAt('error', `${where} has no entities list`, false);
      break;
    }
    pos.f = 0;
    const t = safeInt(b.metadata?.grand_total_entities);
    if (t === null) pos.m = 1;
    else {
      if (from === null && n === 0) pos.t = t;
      // `last` starts at the total an earlier part saw first, so a change between parts is caught too
      if (last !== null && t !== last) totalChanged = true;
      last = t;
    }
    const ents = b.entities;
    let begin = Math.max(0, pos.r - base);
    if (seek) {
      const k = ents.findIndex((e) => !!e && typeof e === 'object' && typeof (e as Row)[spec.idField] === 'string' && anchorOf((e as Row)[spec.idField] as string) === pos.a);
      if (k < 0) {
        // a page list may have moved its anchor onto the neighbouring page: look there once
        if (spec.paging === 'page' && alt === null && ents.length) {
          const other = pos.ai - base >= size / 2 ? base + size : base - size;
          if (other >= 0) { alt = other; continue; }
        }
        // an offset list: after its own offset, the rows from half a page before it on, as many as each page gives
        if (spec.paging === 'offset') {
          const half = Math.floor(size / 2);
          const lo = Math.max(0, pos.ai - half);
          const nxt: number = alt === null ? (lo < pos.ai ? lo : pos.ai + ents.length) : base + ents.length;
          if (nxt !== base && (alt === null || ents.length > 0) && nxt <= pos.ai + half && seekFetches < SEEK_FETCHES) { alt = nxt; continue; }
        }
        stopAt('error', 'the list changed between the parts: the last row read before is no longer near where it was, so the rest cannot be read without skipping or repeating rows; ask again without the cursor', false);
        break;
      }
      seek = false;
      begin = k + 1;
      pos.ai = base + k;
      // rows that moved in front of the anchor were added after the read began; they are not part of it
      pos.r = base + begin;
    }
    let processed = 0, fresh = 0;
    for (let i = begin; i < ents.length; i++) {
      processed++;
      const e = ents[i];
      pos.r = base + i + 1;
      if (!e || typeof e !== 'object') { out.noId++; pos.h++; continue; }
      const row = e as Row;
      const id = row[spec.idField];
      if (typeof id !== 'string' || !id) { out.noId++; pos.h++; continue; }
      if (seen.has(id)) { out.duplicates++; continue; }
      seen.add(id);
      fresh++;
      pos.h++;
      pos.a = anchorOf(id);
      pos.ai = base + i;
      const cu = row.cluster_uuid;
      if (typeof cu === 'string' && cu && cu !== want) { out.foreign++; continue; }
      out.rows.push(row);
      out.at.push({ ...pos });
    }
    pos.r = Math.max(pos.r, base + ents.length);
    if (processed && !fresh) { stopAt('error', `${where} held only rows already read (the source repeated a page)`, false); break; }
    if (!ents.length) break;
    // the end is where the list's total puts it now (rows removed before an earlier part's anchor are not counted twice)
    if (last !== null && pos.r >= last) break;
    if (ents.length < size && !(spec.paging === 'offset' && last !== null && pos.r < last)) break;
  }
  out.have = pos.h;
  out.total = last;
  if (unchecked) out.notes.push('no row with an id was read before this part, so where it went on could not be checked');
  if (pos.m) out.notes.push('Prism did not give the list total on every page');
  else if (last === null) out.notes.push('Prism did not give the list total');
  if (last !== null && pos.h < last && !out.stop) out.notes.push(`Prism reports ${last} rows but gave ${pos.h}`);
  if (last !== null && pos.h > last) out.notes.push(`Prism gave ${pos.h} rows, more than the ${last} it reports`);
  if (totalChanged) out.notes.push('the list total changed while the list was read');
  if (out.duplicates) out.notes.push(`${out.duplicates} rows came twice (the list shifted while it was read)`);
  if (out.noId) out.notes.push(`${out.noId} rows had no ${spec.idField} and were left out`);
  if (out.foreign) out.notes.push(`${out.foreign} rows belong to another cluster (is this endpoint a Prism Central?) and were left out`);
  return out;
}

/**
 * GET /cluster and check that the endpoint answers for the cluster it was registered as. Every tool does this before
 * it reads a cluster's lists, so rows without a cluster_uuid are known to come from that cluster.
 */
export async function checkIdentity(client: PrismClient, cfg: PrismConfig, cluster: string, d: Deadline): Promise<Row> {
  const info = await client.call(cluster, 'GET', '/cluster', null, null, d) as Row;
  if (info.uuid !== cfg.clusters[cluster]!.clusterUuid) {
    throw new ToolError('failed', 'source_identity', `the endpoint registered as cluster ${cluster} answers for another cluster (is it a Prism Central?)`);
  }
  return info;
}

/** every reason a list is not complete, for limitations */
export function listReasons(r: ListResult, what: string): string[] {
  const out = r.stop ? [`${what}: ${r.stop.reason}`] : [];
  return out.concat(r.notes.map((n) => `${what}: ${n}`));
}

export const HOSTS: ListSpec = { path: '/hosts', paging: 'page', idField: 'uuid' };
export const VMS: ListSpec = { path: '/vms', paging: 'offset', idField: 'uuid', query: { include_vm_disk_config: 'false', include_vm_nic_config: 'false' } };
export function alertsSpec(startUs: number, endUs: number): ListSpec {
  return { path: '/alerts', paging: 'page', idField: 'id', query: { start_time_in_usecs: startUs, end_time_in_usecs: endUs } };
}
