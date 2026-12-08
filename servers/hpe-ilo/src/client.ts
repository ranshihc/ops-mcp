// Redfish client for HPE iLO (GET only). HTTP Basic on every request: no Redfish session is created, so nothing is left
// on the iLO and no session slot is used. Only paths under /redfish/v1/ of the registered iLO are read; an entry
// reference that points anywhere else is not followed. One iLO is read by one call at a time (TargetLocks).
import { createHash } from 'node:crypto';
import { ToolError } from '../../../shared/src/errors.ts';
import { basicAuthHeader, httpStatusError, originOf, requestJson, type Fetch } from '../../../shared/src/http.ts';
import type { IloConfig } from './config.ts';

const LABEL = 'the iLO';
/** paging stops when less than this is left before the deadline */
const MARGIN_MS = 1000;
export const SYSTEM_PATH = '/redfish/v1/Systems/1';
export const CHASSIS_PATH = '/redfish/v1/Chassis/1';
export const IML_PATH = '/redfish/v1/Systems/1/LogServices/IML/Entries';

export type Row = Record<string, unknown>;

export interface Deadline {
  signal: AbortSignal;
  remainingMs(): number;
}

export interface IloClient {
  /** GET one Redfish path of a registered iLO; returns the JSON object of a 2xx answer, throws a ToolError otherwise */
  get(target: string, path: string, d: Deadline): Promise<Row>;
  lastSuccessAt(): string | null;
}

/** A Redfish path this client may read: under /redfish/v1/, no dot segments, no query, no doubled slashes. */
export function safePath(p: string): boolean {
  return /^\/redfish\/v1\/[A-Za-z0-9_\-./]*$/.test(p) && !/(^|\/)\.\.?(\/|$)/.test(p) && !p.includes('//');
}

export function iloClient(cfg: IloConfig, fetchImpl: Fetch = fetch): IloClient {
  const auth = basicAuthHeader(cfg.ilo.usernameFile, cfg.ilo.passwordFile, 'iLO');
  let last: string | null = null;
  return {
    lastSuccessAt: () => last,
    async get(target, path, d) {
      const t = cfg.targets[target];
      if (!t) throw new Error('unregistered target');
      const [p, q] = path.split('?', 2) as [string, string | undefined];
      if (!safePath(p)) throw new Error('unsafe Redfish path');
      const left = d.remainingMs() - 200;
      if (left <= 0) throw new ToolError('failed', 'timeout', 'the tool deadline passed');
      const res = await requestJson(fetchImpl, {
        method: 'GET', url: originOf(t.url) + p + (q ? '?' + q : ''), headers: { authorization: auth, 'odata-version': '4.0' },
        timeoutMs: Math.min(cfg.ilo.requestTimeoutMs, left), maxBytes: cfg.ilo.maxResponseBytes, signal: d.signal, label: LABEL,
      });
      if (res.status < 200 || res.status > 299) throw httpStatusError(res.status, LABEL);
      if (!res.body || typeof res.body !== 'object' || Array.isArray(res.body)) throw new ToolError('failed', 'source_shape', 'the iLO answer is not a JSON object');
      last = new Date().toISOString();
      return res.body as Row;
    },
  };
}

/** One call at a time per iLO; waiting counts against the caller's deadline. */
export class TargetLocks {
  #tails = new Map<string, Promise<void>>();

  async run<T>(key: string, waitMs: number, fn: () => Promise<T>): Promise<T> {
    const prev = this.#tails.get(key) ?? Promise.resolve();
    let release!: () => void;
    const mine = new Promise<void>((r) => { release = r; });
    const tail = prev.then(() => mine);
    this.#tails.set(key, tail);
    void tail.then(() => { if (this.#tails.get(key) === tail) this.#tails.delete(key); });
    let timer: NodeJS.Timeout | undefined;
    const got = await Promise.race([
      prev.then(() => true),
      new Promise<boolean>((r) => { timer = setTimeout(() => r(false), Math.max(0, waitMs)); }),
    ]);
    clearTimeout(timer);
    if (!got) {
      // give up our place: the next caller waits for the one before us, not for us
      void prev.then(release);
      throw new ToolError('failed', 'target_busy', 'another call is reading this iLO; ask again shortly');
    }
    try {
      return await fn();
    } finally {
      release();
    }
  }
}

/** Where reading an IML stopped, so a later call can go on (kept in the encrypted cursor state). */
export interface ImlPos {
  /** entries (and references) consumed so far: the next $skip */
  h: number;
  /** the iLO's next-page link to follow (a path under the IML, with its query), or null to page by $skip */
  nl: string | null;
  /** the first member of that page not consumed yet */
  i: number;
  /** resumes in a row that failed on their first request */
  f: number;
  /** pages in a row that gave no entry (an iLO whose links go on without entries is stopped) */
  e: number;
  /** short hashes of the last pages asked (earlier parts included): a next link back to one of them is a loop */
  v?: string[];
  /** pages asked for this log in all parts of the read so far: the read ends when it reaches maxQueryPages, whatever the links do */
  q?: number;
  /** elements consumed that were not entries (all parts so far): they count in h (the $skip) but are not entries of the log */
  u?: number;
}

export interface ImlRead {
  /** entries read in this call */
  entries: Row[];
  pages: number;
  /** why reading stopped before the end of the log, or null */
  stop: { kind: 'time' | 'pages' | 'error'; reason: string } | null;
  /** where a later call can go on (stopped by the deadline, a page or reference limit, or a failed page), else null */
  next: ImlPos | null;
  /** references that were not read (failed or refused) */
  refsUnread: number;
  /** Members@odata.count as the iLO gave it (the latest value), or null */
  totalReported: number | null;
  /** entries consumed so far, earlier calls included */
  consumed: number;
  /** reasons the log is not proven read to its end (missing or changing size, more entries than its size, a bad link) */
  notes: string[];
}

/** pages in a row without entries after which a read that follows next links is stopped */
export const EMPTY_RUN = 3;

export function imlStart(): ImlPos {
  return { h: 0, nl: null, i: 0, f: 0, e: 0 };
}

/** paging parameters a next link may carry with a short plain value */
const NEXT_QUERY = /^(\$skip|\$top|\$expand|page|skip|top)$/;
/** continuation tokens (Redfish $skiptoken) whose value is the source's own and is passed back as it came */
const NEXT_TOKEN = /^(\$skiptoken|skiptoken)$/;
/** the characters a query value may hold as written (percent-encoded or not), without & # or spaces */
const RAW_VALUE = /^[A-Za-z0-9\-._~%!$'()*+,;=:@/?]{1,400}$/;
/** the longest next link that is followed (it is kept in the cursor) */
export const MAX_NEXT_LINK = 512;
/** pages asked whose hashes a position keeps across parts, to catch next links that go round */
export const LINK_MEMORY = 16;
/** the same where the cursor has to stay small (a tight response limit): rounds of more pages end at maxQueryPages or the log size */
export const SHORT_LINK_MEMORY = 4;
const pageHash = (path: string) => createHash('sha256').update(path).digest('base64url').slice(0, 8);

/**
 * The iLO's next-page link, if it may be followed: the IML entry collection of the same iLO, with only paging
 * parameters or a continuation token in its query; a token is kept exactly as the iLO wrote it. Anything else (another
 * host or path, user info, a fragment, other parameters) is refused.
 */
export function nextPath(ref: unknown, origin: string): string | null {
  if (typeof ref !== 'string' || !ref || ref.length > MAX_NEXT_LINK) return null;
  let u: URL;
  try { u = new URL(ref, origin); } catch { return null; }
  if (u.origin !== origin || u.hash || u.username || u.password) return null;
  if (u.pathname !== IML_PATH && u.pathname !== IML_PATH + '/') return null;
  const parts: string[] = [];
  // the query as the iLO wrote it (URL parsing would re-encode some characters)
  const qi = ref.indexOf('?');
  for (const raw of (qi < 0 ? '' : ref.slice(qi + 1)).split('&').filter(Boolean)) {
    const eq = raw.indexOf('=');
    if (eq < 1) return null;
    let k: string, v: string;
    try { k = decodeURIComponent(raw.slice(0, eq)); v = decodeURIComponent(raw.slice(eq + 1)); } catch { return null; }
    if (NEXT_TOKEN.test(k)) { if (!RAW_VALUE.test(raw.slice(eq + 1))) return null; }
    else if (!NEXT_QUERY.test(k) || !/^[A-Za-z0-9.]{1,20}$/.test(v)) return null;
    parts.push(raw);
  }
  return u.pathname + (parts.length ? '?' + parts.join('&') : '');
}

/**
 * The elements of one IML page, as the iLO gave them: expanded members (Items on older iLOs, Members on newer), else the
 * bare references. Elements that are not objects are kept in place (the position and the size check count what the iLO
 * gave); the reader counts them as unreadable instead of dropping them without a trace.
 */
export function pickMembers(body: Row): { members: unknown[]; expanded: boolean; malformed: boolean } {
  const all = ['Items', 'Members'].map((k) => body[k]);
  // a valid empty list (an empty log or an empty page) is an answer; a page with no list at all (missing, an object, a string) is not
  const malformed = !all.some((v) => Array.isArray(v));
  const lists = all.filter((v): v is unknown[] => Array.isArray(v) && v.length > 0);
  for (const arr of lists) {
    const first = arr.find(isRow);
    if (first && Object.keys(first).some((k) => k !== '@odata.id')) return { members: arr, expanded: true, malformed };
  }
  if (lists.length) return { members: lists[0]!, expanded: false, malformed };
  return { members: [], expanded: true, malformed };
}

function isRow(v: unknown): v is Row {
  return !!v && typeof v === 'object' && !Array.isArray(v);
}

/** The path of an entry reference if it may be followed: a /redfish/v1/ path of the same iLO, nothing else. */
export function refPath(ref: unknown, origin: string): string | null {
  if (typeof ref !== 'string' || !ref) return null;
  let p = ref;
  if (/^[a-z]+:\/\//i.test(ref)) {
    let u: URL;
    try { u = new URL(ref); } catch { return null; }
    if (u.origin !== origin || u.search || u.hash) return null;
    p = u.pathname;
  }
  return safePath(p) && p.startsWith(IML_PATH + '/') ? p : null;
}

/**
 * Read the IML of one iLO from `from` (or the start), page by page, following references when the iLO does not expand
 * them. The iLO's next-page link is followed when it gives one; otherwise pages are asked by $skip of the entries
 * consumed so far, until the log size (Members@odata.count) is reached or a page is empty, or (without a size) a page
 * is short. The deadline, the page limit, the reference limit or a failed page stop the read where a later call can go
 * on. A failure of the very first request of a new read is thrown.
 */
export async function readIml(client: IloClient, cfg: IloConfig, target: string, d: Deadline, from: ImlPos | null = null, firstTotal: number | null = null, memory = LINK_MEMORY): Promise<ImlRead> {
  const size = cfg.ilo.pageSize;
  const origin = originOf(cfg.targets[target]!.url);
  const pos: ImlPos = { ...(from ?? imlStart()) };
  const out: ImlRead = { entries: [], pages: 0, stop: null, next: null, refsUnread: 0, totalReported: null, consumed: pos.h, notes: [] };
  let refsRead = 0;
  let unreadable = 0, badPages = 0;
  let total: number | null = firstTotal;
  let sawNoTotal = false, changed = false;
  // pages asked in this and the last parts: a next link back to one of them would go round for ever
  const visited = new Set<string>(Array.isArray(pos.v) ? pos.v : []);
  const asked = (path: string) => {
    const h = pageHash(path);
    visited.add(h);
    pos.v = [...(Array.isArray(pos.v) ? pos.v : []).filter((x) => x !== h), h].slice(-memory);
    pos.q = (pos.q ?? 0) + 1;
  };
  const stopAt = (kind: 'time' | 'pages' | 'error', reason: string, resume: boolean) => {
    out.stop = { kind, reason };
    out.next = resume ? { ...pos } : null;
  };
  for (let n = 0; ; n++) {
    // the limit of the whole question, not of one part: links that never end (no log size, a round longer than the page memory) end here
    if ((pos.q ?? 0) >= cfg.ilo.maxQueryPages) { stopAt('error', `this read has asked ${pos.q} pages over all its parts, the most one question follows (maxQueryPages); the read was stopped and what it found is kept`, false); break; }
    if (n >= cfg.ilo.maxPages) { stopAt('pages', `the log needs more than ${cfg.ilo.maxPages} pages of ${size} entries in one call`, true); break; }
    if (n > 0 && d.remainingMs() < MARGIN_MS) { stopAt('time', `the deadline came after ${n} pages`, true); break; }
    const path = pos.nl ?? `${IML_PATH}/?$expand=.&$top=${size}&$skip=${pos.h}`;
    asked(path);
    let body: Row;
    try {
      body = await client.get(target, path, d);
    } catch (e) {
      if ((n === 0 && from === null) || !(e instanceof ToolError)) throw e;
      pos.f = n === 0 ? pos.f + 1 : 0;
      stopAt(e.code === 'timeout' ? 'time' : 'error', `a page failed: ${e.message}`, pos.f < 2);
      break;
    }
    pos.f = 0;
    const c = body['Members@odata.count'];
    const t = typeof c === 'number' && Number.isSafeInteger(c) && c >= 0 ? c : null;
    if (t === null) sawNoTotal = true;
    else {
      if (total !== null && t !== total) changed = true;
      total = t;
    }
    const picked = pickMembers(body);
    const { members, expanded } = picked;
    if (picked.malformed) badPages++;
    out.pages++;
    const startAt = pos.nl ? pos.i : 0;
    let cut = -1;
    for (let m = startAt; m < members.length; m++) {
      const e = members[m];
      // an element that is not an object cannot be an entry: it is counted, and the read is not taken as complete
      if (!isRow(e)) { unreadable++; pos.u = (pos.u ?? 0) + 1; continue; }
      if (expanded) { out.entries.push(e); continue; }
      const p = refPath(e['@odata.id'], origin);
      if (!p || cfg.ilo.maxRefs === 0) { out.refsUnread++; continue; }
      if (refsRead >= cfg.ilo.maxRefs || d.remainingMs() < MARGIN_MS) { cut = m; break; }
      refsRead++;
      try {
        out.entries.push(await client.get(target, p, d));
      } catch (err) {
        if (!(err instanceof ToolError)) throw err;
        out.refsUnread++;
      }
    }
    if (cut >= 0) {
      pos.h += cut - startAt;
      if (pos.nl) pos.i = cut;
      // a call that could not take a single entry does not offer the same stop again and again
      pos.f = cut > startAt || n > 0 ? 0 : pos.f + 1;
      stopAt(refsRead >= cfg.ilo.maxRefs ? 'pages' : 'time', refsRead >= cfg.ilo.maxRefs ? `more than ${cfg.ilo.maxRefs} entries had to be fetched one by one in one call` : `the deadline came while entries were fetched one by one`, pos.f < 2);
      break;
    }
    pos.h += members.length - startAt;
    pos.i = 0;
    // the position moves only when entries are consumed; pages without any are counted
    pos.e = members.length > startAt ? 0 : pos.e + 1;
    const link = body['Members@odata.nextLink'];
    if (link !== undefined && link !== null) {
      const np = nextPath(link, origin);
      if (!np) { pos.nl = null; stopAt('error', 'the iLO gave a next-page link outside its IML; it was not followed', false); break; }
      if (visited.has(pageHash(np))) { stopAt('error', 'the iLO\'s next-page link leads back to a page already read, so the read cannot move on', false); break; }
      if (pos.e >= EMPTY_RUN) { stopAt('error', `the iLO gave ${EMPTY_RUN} pages in a row without entries but with a next-page link; the read was stopped`, false); break; }
      // links that lead round through more pages than the memory holds still give more entries than the log has
      if (total !== null && pos.h - (pos.u ?? 0) > total) { stopAt('error', `the iLO's next-page links gave ${pos.h - (pos.u ?? 0)} entries, more than the ${total} the log holds, so they do not lead on through the log; the read was stopped`, false); break; }
      pos.nl = np;
      continue;
    }
    pos.nl = null;
    if (!members.length) break;
    if (total !== null) { if (pos.h >= total) break; continue; }
    if (members.length < size) break;
  }
  out.consumed = pos.h;
  out.totalReported = total;
  if (badPages) out.notes.push(`${badPages} log pages had no list of entries (Members and Items are missing or not lists) and were left out, so the count cannot be taken as complete`);
  if (unreadable) out.notes.push(`${unreadable} elements of the log pages are not entries (not objects) and were left out, so the count cannot be taken as complete`);
  if (sawNoTotal) out.notes.push('the iLO did not give the log size (Members@odata.count) on every page, so the end of the log cannot be confirmed');
  if (total !== null && pos.h < total && !out.stop) out.notes.push(`the iLO reports ${total} entries but gave ${pos.h}`);
  if (total !== null && pos.h - (pos.u ?? 0) > total) out.notes.push(`the iLO gave ${pos.h - (pos.u ?? 0)} entries, more than the ${total} it reports`);
  if (changed) out.notes.push('the log size changed while the log was read');
  return out;
}
