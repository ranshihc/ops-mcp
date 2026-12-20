// Successful-logon questions over Elasticsearch: the requests (fixed templates, values escaped by the JSON body, never
// composed into text) and the rules that turn the answers into facts, counts and limitations. Pure functions only.
//
// Windows: one aggregation over the successful-logon event (system and computer accounts left out at the source; the
// logon types of a person and the network type counted apart), then one question about what the source holds at all.
// Linux: the sshd "Accepted" lines are read page by page through a point in time (a consistent read view) and every
// record is parsed and counted by the program. A count is exact only when the whole set was read through one view.
import { ToolError } from '../../../shared/src/errors.ts';
import { IPV4 } from '../../../shared/src/params.ts';
import type { EsPage } from './client.ts';
import type { LinuxRules, WindowsRules } from './config.ts';

export type Direction = 'by_account' | 'by_host';
export type Fact = Record<string, unknown>;

export interface AccountAsk { name: string; domain: string | null; upn: string | null }
export interface LogonAsk {
  direction: Direction;
  account: AccountAsk | null;
  host: string | null;
  /** the effective window, absolute times; every request uses it (never "now minus n days") */
  window: { start: string; end: string };
  /**
   * The asked host is matched by its whole name (in any case) and never as the first label of a longer name. Set for a caller
   * limited to some hosts: the scope was checked against the name as asked, so the query must not reach other names.
   */
  exactHost: boolean;
}

export interface SourcePart {
  source: 'windows' | 'linux';
  status: 'ok' | 'failed';
  error: { code: string; message: string } | null;
  facts: Fact[];
  count: { value: number | null; precision: 'exact' | 'lower_bound' | 'unknown' };
  /** true when the count and every list of this source are whole */
  complete: boolean;
  limitations: string[];
  truncated: { byRows: boolean; byTime: boolean };
  lastAt: string | null;
}

// ---------------------------------------------------------------- asked values

const NAME_BAD = /[\s\\"/[\]:;|=,+*?<>@]/;
const UPN_SUFFIX = /^[A-Za-z0-9.-]{1,253}$/;
const DOMAIN = /^[A-Za-z0-9][A-Za-z0-9._-]{0,252}$/;

/** An account as a person writes it: jdoe, DOMAIN\jdoe or jdoe@example.local. */
export function parseAccount(value: unknown): AccountAsk {
  if (typeof value !== 'string') throw new ToolError('invalid_param', 'invalid_type', 'account must be a string');
  const v = value.trim();
  const bad = () => new ToolError('invalid_param', 'invalid_text', 'account must look like jdoe, DOMAIN\\jdoe or jdoe@example.local (no spaces or wildcards)');
  if (!v || v.length > 256 || /[\u0000-\u001f\u007f]/.test(v)) throw bad();
  const bs = v.split('\\');
  if (bs.length > 2) throw bad();
  if (bs.length === 2) {
    const [d, n] = bs as [string, string];
    if (!DOMAIN.test(d) || !n || NAME_BAD.test(n)) throw bad();
    return { name: n, domain: d, upn: null };
  }
  const at = v.split('@');
  if (at.length > 2) throw bad();
  if (at.length === 2) {
    const [n, u] = at as [string, string];
    if (!n || NAME_BAD.test(n) || !UPN_SUFFIX.test(u)) throw bad();
    return { name: n, domain: null, upn: u };
  }
  if (NAME_BAD.test(v)) throw bad();
  return { name: v, domain: null, upn: null };
}

/** a value as given, in lower case and in upper case: Elasticsearch folds only ASCII letters in a case_insensitive keyword query, so a name with other letters is also tried in these forms */
export function variants(name: string): string[] {
  return [...new Set([name, name.toLowerCase(), name.toUpperCase()])];
}

/** the value of a dotted path in a source document (a flat key with dots is tried first) */
export function pick(src: Record<string, unknown> | undefined, path: string): unknown {
  if (!src || typeof src !== 'object') return undefined;
  if (Object.hasOwn(src, path)) return src[path];
  let v: unknown = src;
  for (const k of path.split('.')) {
    if (v === null || typeof v !== 'object') return undefined;
    v = (v as Record<string, unknown>)[k];
  }
  return v;
}

export function sameHost(a: unknown, b: unknown): boolean {
  const x = String(a ?? '').toLowerCase();
  const y = String(b ?? '').toLowerCase();
  return !!x && !!y && (x === y || x.startsWith(y + '.') || y.startsWith(x + '.'));
}

const shortName = (h: string): string => h.trim().toLowerCase().split('.')[0] as string;

// ---------------------------------------------------------------- requests

export type Query = Record<string, unknown>;

export const range = (field: string, w: LogonAsk['window']): Query => ({ range: { [field]: { gte: w.start, lt: w.end } } });

/**
 * A host name matches itself in any case and, unless exact, as the first label of a longer name; an address matches the
 * address field. A caller limited to some hosts is always exact (see LogonAsk.exactHost).
 */
export function hostQuery(host: string, field: string, ipField: string, exact: boolean): Query {
  if (IPV4.test(host)) return { term: { [ipField]: host } };
  // case_insensitive (Elasticsearch 7.10 and later): a name recorded in any mix of cases is the same host
  const name: Query = { term: { [field]: { value: host, case_insensitive: true } } };
  const longer: Query = { prefix: { [field]: { value: host + '.', case_insensitive: true } } };
  return { bool: { should: exact ? [name] : [name, longer], minimum_should_match: 1 } };
}

/** whether a record's host is the asked host (the program's own check, after the source has selected the records) */
function hostMatches(ask: LogonAsk, host: string): boolean {
  const asked = ask.host as string;
  if (IPV4.test(asked)) return true;
  return ask.exactHost ? host.toLowerCase() === asked.toLowerCase() : sameHost(host, asked);
}

/** the value in each of its forms, each matched without regard to ASCII case */
export function ciTerms(field: string, value: string): Query {
  return { bool: { should: variants(value).map((v) => ({ term: { [field]: { value: v, case_insensitive: true } } })), minimum_should_match: 1 } };
}

function winExclude(w: WindowsRules): Query[] {
  return [
    { terms: { [w.accountField]: w.systemAccounts } },
    { wildcard: { [w.accountField]: '*$' } }, // computer accounts end in "$"
    ...w.excludePrefixes.map((p) => ({ prefix: { [w.accountField]: p } })),
  ];
}

function winSplit(w: WindowsRules): Record<string, unknown> {
  return {
    human: { filter: { terms: { [w.logonTypeField]: w.humanTypes } }, aggs: { last: { max: { field: w.timeField } }, types: { terms: { field: w.logonTypeField, size: 10 } } } },
    net: { filter: { term: { [w.logonTypeField]: w.networkType } }, aggs: { last: { max: { field: w.timeField } } } },
  };
}

export function winMainBody(w: WindowsRules, ask: LogonAsk): Query {
  const filter: Query[] = [range(w.timeField, ask.window), { term: { [w.eventField]: w.event } }];
  let by: Query;
  if (ask.direction === 'by_account') {
    const a = ask.account as AccountAsk;
    filter.push(ciTerms(w.accountField, a.name));
    if (a.domain) filter.push(ciTerms(w.domainField, a.domain));
    by = { terms: { field: w.hostField, size: w.hostTerms, order: [{ _count: 'desc' }, { _key: 'asc' }] }, aggs: winSplit(w) };
  } else {
    filter.push(hostQuery(ask.host as string, w.hostField, w.ipField, ask.exactHost));
    by = {
      terms: { field: w.accountField, size: w.accountTerms, order: [{ _count: 'desc' }, { _key: 'asc' }] },
      aggs: { dom: { terms: { field: w.domainField, size: 5, missing: '__none__' }, aggs: winSplit(w) } },
    };
  }
  return {
    size: 0, track_total_hits: true,
    query: { bool: { filter, must_not: winExclude(w) } },
    aggs: {
      ...winSplit(w), by,
      // an account asked without a domain is the account of that name in every domain: keep the domains apart
      ...(ask.direction === 'by_account' ? { doms: { terms: { field: w.domainField, size: 10, missing: '__none__' }, aggs: winSplit(w) } } : {}),
    },
  };
}

/** what the source holds at all in the window: did the asked host send any Windows record, or from how many hosts are there records */
export function winObserveBody(w: WindowsRules, ask: LogonAsk): Query {
  const base = range(w.timeField, ask.window);
  if (ask.direction === 'by_host') return { size: 0, track_total_hits: true, query: { bool: { filter: [base, hostQuery(ask.host as string, w.hostField, w.ipField, ask.exactHost)] } } };
  return { size: 0, track_total_hits: true, query: { bool: { filter: [base] } }, aggs: { hosts: { cardinality: { field: w.hostField } } } };
}

/**
 * The domains an account is read with when the read is narrowed (null: not narrowed; the program matches every accepted line).
 * A plain account name of plain characters narrows the read to the lines "for <account> from" and, for each configured line
 * domain (accountDomains), "for <domain>\<account> from"; a line that writes it with another domain or a realm is then not a
 * candidate (the answer says so). An account asked with one of the configured domains reads its own lines and the lines without
 * a domain (the same name only); a line of another domain or notation would never count for it. Any other account asked with a
 * domain or as a user principal name is not narrowed.
 */
export function narrowDomains(l: LinuxRules, ask: LogonAsk): string[] | null {
  if (ask.direction !== 'by_account') return null;
  const a = ask.account as AccountAsk;
  if (a.upn !== null || !new RegExp(l.accountPhrase).test(a.name)) return null;
  // each domain once, in its configured spelling (the source and the program compare without regard to case)
  const known = l.accountDomains.filter((d, i, all) => all.findIndex((x) => x.toLowerCase() === d.toLowerCase()) === i);
  if (a.domain === null) return known;
  const asked = known.find((d) => d.toLowerCase() === (a.domain as string).toLowerCase());
  return asked === undefined ? null : [asked];
}

function linQuery(l: LinuxRules, ask: LogonAsk): Query {
  const f: Query[] = [range(l.timeField, ask.window), { match_phrase: { [l.messageField]: 'Accepted' } }, { match_phrase: { [l.messageField]: 'sshd' } }];
  const doms = narrowDomains(l, ask);
  if (ask.direction === 'by_host') f.push(hostQuery(ask.host as string, l.hostField, l.ipField, ask.exactHost));
  else if (doms !== null) {
    const n = (ask.account as AccountAsk).name;
    const phrases = [`for ${n} from`, ...doms.map((d) => `for ${d}\\${n} from`)];
    f.push(phrases.length === 1
      ? { match_phrase: { [l.messageField]: phrases[0] } }
      : { bool: { should: phrases.map((p) => ({ match_phrase: { [l.messageField]: p } })), minimum_should_match: 1 } });
  }
  return { bool: { filter: f } };
}

export type SortValue = [number | string, number | string];

/** the body of one page: through a point in time (pit given) or, when none could be opened, a scan of the index; size is at most pageSize */
export function linPageBody(l: LinuxRules, ask: LogonAsk, after: SortValue | null, pit: string | null, size: number = l.pageSize): Query {
  const body: Query = {
    size: Math.max(1, Math.min(size, l.pageSize)), track_total_hits: true, query: linQuery(l, ask), _source: [l.timeField, l.hostField, l.messageField],
    ...(after ? { search_after: after } : {}),
  };
  if (pit !== null) return { ...body, pit: { id: pit, keep_alive: l.pitKeepAlive }, sort: [{ [l.timeField]: 'asc' }, { _shard_doc: 'asc' }] };
  return { ...body, sort: [{ [l.timeField]: 'asc' }, { _doc: 'asc' }] };
}

export function linObserveBody(l: LinuxRules, ask: LogonAsk): Query {
  return { size: 0, track_total_hits: true, query: { bool: { filter: [range(l.timeField, ask.window), hostQuery(ask.host as string, l.hostField, l.ipField, ask.exactHost)] } } };
}

/** the sort values of the last hit of a page, when they can be used to continue (two short scalars) */
export function lastSort(page: EsPage): SortValue | null {
  const s = page.hits.length ? page.hits[page.hits.length - 1]?.sort : null;
  if (!Array.isArray(s) || s.length !== 2) return null;
  const ok = (x: unknown) => Number.isSafeInteger(x) || (typeof x === 'string' && x.length <= 64);
  return s.every(ok) ? (s as SortValue) : null;
}

// ---------------------------------------------------------------- failed page

/** the error of a page that cannot be used at all, in fixed words */
export function pageError(page: EsPage): { code: string; message: string } {
  if (page.status !== 200) return { code: 'source_error', message: `Elasticsearch answered HTTP ${page.status}` };
  if (!page.parsed) return { code: 'source_shape', message: 'the Elasticsearch answer is not a JSON object' };
  return { code: 'source_page_unreliable', message: `the Elasticsearch answer is not exact: ${page.reasons.join('; ')}` };
}

function failedPart(source: 'windows' | 'linux', error: { code: string; message: string }): SourcePart {
  return { source, status: 'failed', error, facts: [], count: { value: null, precision: 'unknown' }, complete: false, limitations: [], truncated: { byRows: false, byTime: false }, lastAt: null };
}
export { failedPart };

// ---------------------------------------------------------------- Windows

export const buckets = (a: any): any[] => (Array.isArray(a?.buckets) ? a.buckets : []);
export const others = (a: any): number => Number(a?.sum_other_doc_count) || 0;
export const errBound = (a: any): number => Number(a?.doc_count_error_upper_bound) || 0;
export function maxTime(a: any): string | null {
  const v = a?.last;
  if (!v) return null;
  if (typeof v.value_as_string === 'string') return v.value_as_string;
  return Number.isFinite(v.value) ? new Date(v.value).toISOString() : null;
}
function split(b: any) {
  const h = b?.human ?? {};
  const n = b?.net ?? {};
  return {
    humanLogons: Number(h.doc_count) || 0,
    humanLastAt: maxTime(h),
    byLogonType: buckets(h.types).map((t) => ({ type: String(t.key), count: Number(t.doc_count) || 0 })),
    networkLogons: Number(n.doc_count) || 0,
    networkLastAt: maxTime(n),
  };
}

export function assembleWindows(w: WindowsRules, ask: LogonAsk, main: EsPage, observe: EsPage | null, dcs: readonly string[], listShown: number): SourcePart {
  if (!main.ok) return failedPart('windows', pageError(main));
  const ag = main.aggregations ?? {};
  // the totals and every bucket carry their counts, or the answer cannot be read: a missing number is not a zero
  const counted = (b: any): boolean => Number.isSafeInteger(b?.human?.doc_count) && Number.isSafeInteger(b?.net?.doc_count);
  const byAcc = ask.direction === 'by_account';
  const shapeOk = counted(ag) && Array.isArray(ag.by?.buckets) && buckets(ag.by).every((b) => (byAcc ? counted(b) : Array.isArray(b?.dom?.buckets) && b.dom.buckets.every(counted)))
    && (!byAcc || (Array.isArray(ag.doms?.buckets) && ag.doms.buckets.every(counted)));
  if (!shapeOk) return failedPart('windows', { code: 'source_shape', message: 'the Elasticsearch answer lacks a count or a group of the aggregation' });
  const isDc = (h: string) => dcs.some((d) => d.toLowerCase() === shortName(h));
  const tot = split(ag);
  const rows: Array<Record<string, unknown> & { humanLogons: number; networkLogons: number }> = [];
  let innerCut = false;
  let innerApprox = false;
  if (ask.direction === 'by_account') {
    for (const b of buckets(ag.by)) {
      const x = split(b);
      if (x.humanLogons || x.networkLogons) rows.push({ host: String(b.key), domainController: isDc(String(b.key)), ...x });
    }
  } else {
    for (const b of buckets(ag.by)) {
      // the domain buckets of an account are a list too: their "other" or error bound makes the account list incomplete
      if (others(b.dom) > 0) innerCut = true;
      if (errBound(b.dom) > 0) innerApprox = true;
      for (const d of buckets(b.dom)) {
        const x = split(d);
        if (x.humanLogons || x.networkLogons) rows.push({ account: String(b.key), domain: d.key === '__none__' ? null : String(d.key), ...x });
      }
    }
  }
  rows.sort((a, b) => b.humanLogons - a.humanLogons || b.networkLogons - a.networkLogons || String(a.host ?? a.account).localeCompare(String(b.host ?? b.account)));
  const cut = others(ag.by) > 0 || innerCut;
  const approx = errBound(ag.by) > 0 || innerApprox;
  const byAccount = ask.direction === 'by_account';
  const domCut = byAccount && others(ag.doms) > 0;
  const domApprox = byAccount && errBound(ag.doms) > 0;
  // the split by domain must hold every logon the total holds (a missing domain is a group of its own)
  const domSum = byAccount ? buckets(ag.doms).reduce((n, b) => n + (Number(b?.human?.doc_count) || 0), 0) : 0;
  const domSumNet = byAccount ? buckets(ag.doms).reduce((n, b) => n + (Number(b?.net?.doc_count) || 0), 0) : 0;
  const domGap = byAccount && !domCut && !domApprox && (domSum !== tot.humanLogons || domSumNet !== tot.networkLogons);
  const domains = byAccount ? buckets(ag.doms).map((b) => ({ domain: b.key === '__none__' ? null : String(b.key), ...split(b) })) : null;
  const shown = rows.slice(0, listShown);
  // logons the source counted but put in no group (a record without a host or account value): the list does not hold them
  const attributed = rows.reduce((n, r) => n + r.humanLogons, 0);
  const attributedNet = rows.reduce((n, r) => n + r.networkLogons, 0);
  const unattributed = !cut && !approx ? Math.max(0, tot.humanLogons - attributed) : 0;
  const unattributedNet = !cut && !approx ? Math.max(0, tot.networkLogons - attributedNet) : 0;
  // an account asked as a user principal name cannot be matched to a Windows domain: its logons are the same name only (P1-03)
  const unconfirmed = byAccount && !!ask.account?.upn;
  const limitations: string[] = [];
  const unitName = byAccount ? 'hosts' : 'accounts';
  if (others(ag.by) > 0) limitations.push(`Windows: more ${unitName} than the aggregation limit; the list holds only the first ${byAccount ? w.hostTerms : w.accountTerms}. The logon total is still the whole count of the source`);
  if (innerCut) limitations.push('Windows: some accounts have more domains than the aggregation limit; the account list is incomplete. The logon total is still the whole count of the source');
  if (approx) limitations.push(`Windows: the per-${byAccount ? 'host' : 'account'} counts are approximations of the source aggregation; the list can miss entries and its order may be inexact. The logon total is still the whole count of the source`);
  if (domCut || domApprox) limitations.push(`Windows: the split of this account name by domain ${domCut ? 'has more domains than the aggregation limit' : ''}${domCut && domApprox ? ' and ' : ''}${domApprox ? 'is approximate' : ''}; the counts per domain are ${domCut ? 'incomplete' : 'inexact'}. The logon total is still the whole count of the source`);
  if (unattributedNet > 0) limitations.push(`Windows: ${unattributedNet} of the ${tot.networkLogons} network logons have no ${byAccount ? 'host' : 'account'} value in the source and are not in the list. The logon totals are still the whole counts of the source`);
  if (domGap) limitations.push('Windows: the split of this account name by domain does not add up to the totals of the source, so the counts per domain are incomplete. The logon totals are still the whole counts of the source');
  if (unattributed > 0) limitations.push(`Windows: ${unattributed} of the ${tot.humanLogons} logons have no ${byAccount ? 'host' : 'account'} value in the source and are not in the list. The logon total is still the whole count of the source`);
  if (unconfirmed) limitations.push(`The suffix of ${ask.account?.name}@${ask.account?.upn} is not a Windows domain name, so Windows logons cannot be confirmed as that identity: ${tot.humanLogons} logons of the account named ${ask.account?.name} in any domain are listed as same-name logons and not counted (the count is a lower bound)`);
  if (rows.length > shown.length) limitations.push(`Windows: ${rows.length} rows found, ${shown.length} listed (listShown); the counts cover all of them`);
  const facts: Fact[] = [{
    kind: 'logon_summary', source: 'windows', direction: ask.direction,
    humanLogons: tot.humanLogons, humanLastAt: tot.humanLastAt, byLogonType: tot.byLogonType, networkLogons: tot.networkLogons, networkLastAt: tot.networkLastAt,
    recordsMatched: main.total, rows: rows.length, listCut: cut, listApproximate: approx, unattributedLogons: unattributed, unattributedNetworkLogons: unattributedNet,
    ...(byAccount ? { identityConfirmed: !unconfirmed, sameNameLogons: unconfirmed ? tot.humanLogons : null } : {}),
    ...(domains ? { domains, domainsCut: domCut, domainsApproximate: domApprox, upnSuffix: ask.account?.upn ?? null } : { targetIsDomainController: isDc(ask.host as string) }),
  }];
  shown.forEach((r, i) => facts.push({ kind: 'logon_row', source: 'windows', rank: i + 1, ...r, ...(unconfirmed ? { sameNameOnly: true } : {}) }));
  if (ask.direction === 'by_host') {
    facts.push({ kind: 'logon_observe', source: 'windows', scope: 'host', status: observe?.ok ? 'ok' : observe ? 'failed' : 'not_run', records: observe?.ok ? observe.total : null });
  } else {
    const est = observe?.ok ? Number(observe.aggregations?.hosts?.value) : NaN;
    facts.push({ kind: 'logon_observe', source: 'windows', scope: 'all_hosts', status: observe?.ok && Number.isFinite(est) ? 'ok' : observe ? 'failed' : 'not_run', hostsEstimate: Number.isFinite(est) ? est : null });
  }
  const times = rows.map((r) => r.humanLastAt as string | null).filter((t): t is string => !!t).sort();
  const listWhole = !cut && !approx && !domCut && !domApprox && unattributed === 0 && unattributedNet === 0 && !domGap && rows.length <= shown.length;
  const complete = listWhole && !unconfirmed;
  return {
    source: 'windows', status: 'ok', error: null, facts, complete, limitations,
    count: unconfirmed ? { value: 0, precision: 'lower_bound' } : { value: tot.humanLogons, precision: 'exact' },
    truncated: { byRows: !listWhole, byTime: false }, lastAt: times.length ? (times[times.length - 1] as string) : tot.humanLastAt,
  };
}

// ---------------------------------------------------------------- Linux

/** what the reading loop found: the pages in order and how the loop ended */
export interface LinuxRead {
  /** a point in time was opened and every read page used it (false: no usable one, the read was a scan of the index) */
  pit: boolean;
  /** the point in time was closed (null: none was opened) */
  closed: boolean | null;
  /** the read pages, in order; a page that could not be read at all is a null entry */
  reads: Array<EsPage | null>;
  /** the loop stopped with records left because the time ran out */
  stopped: boolean;
  /** a full page had no usable sort value, so the read could not go on */
  stalled: boolean;
  /** the error of the first read that failed completely (no answer), for the failure message */
  firstError: { code: string; message: string } | null;
  observe: EsPage | null;
}

/** after how many records one question stops reading (the count of candidates is still the source's own) */
export function readDone(l: LinuxRules, reads: Array<EsPage | null>): boolean {
  const last = reads[reads.length - 1];
  if (!last || !last.ok) return true;
  const got = reads.reduce((n, p) => n + (p?.hits.length ?? 0), 0);
  return last.hits.length < l.pageSize || got >= l.maxRecords || (last.total !== null && got >= last.total);
}

const prefixKind = (d: string): 'dns' | 'nb' => (d.includes('.') ? 'dns' : 'nb');
const acctOf = (a: string): string => {
  const i = a.lastIndexOf('\\');
  const b = i >= 0 ? a.slice(i + 1) : a;
  const j = b.indexOf('@');
  return (j > 0 ? b.slice(0, j) : b).toLowerCase();
};
/** the domain a log line's account names, and the notation it was written in (a NetBIOS name, a DNS name or a realm are not the same kind) */
function recordDomain(a: string): { d: string; kind: 'dns' | 'nb' | 'upn' } | null {
  const i = a.lastIndexOf('\\');
  if (i > 0) {
    const d = a.slice(0, i).toLowerCase();
    return { d, kind: prefixKind(d) };
  }
  const j = a.indexOf('@');
  return j > 0 ? { d: a.slice(j + 1).toLowerCase(), kind: 'upn' } : null;
}

const cap = (s: string, n: number) => (s.length > n ? s.slice(0, n) : s);

/**
 * The account as sshd named it. OpenSSH escapes its syslog message (strnvis without VIS_NOSLASH), so a backslash of the account
 * is written twice: DOMAIN\jdoe is logged as DOMAIN\\jdoe (seen on hosts joined through an AD bridge). Only that
 * pair is undone; any other escape (an octal \ooo of a byte, \t) is left as written, so such a name never passes for another.
 * A single backslash, of a source that does not escape, stays as it is.
 */
export const sshdAccount = (a: string): string => a.replace(/\\\\/g, '\\');

export function assembleLinux(l: LinuxRules, ask: LogonAsk, read: LinuxRead, dcs: readonly string[], listShown: number): SourcePart {
  const re = new RegExp(l.regex);
  const first = read.reads.find((p) => p !== null) ?? null;
  if (!first) return failedPart('linux', read.firstError ?? { code: 'timeout', message: 'no record was read: the time ran out' });
  // an answer that is an error (nothing read) is a failed source; a page with records but a failed precondition is read as a lower bound
  if (!first.parsed || (!first.ok && first.hits.length === 0)) return failedPart('linux', pageError(first));
  const candidates = first.ok ? first.total : null;
  const seen = new Set<string>();
  let retrieved = 0, dup = 0, unparsed = 0, matched = 0, otherRecords = 0, nameOnly = 0;
  const rows = new Map<string, { key: string; value: number; nameOnly: number; last: string | null; methods: Array<{ method: string; count: number }>; from: string[] }>();
  const detail: Array<Record<string, unknown>> = [];
  const byAccount = ask.direction === 'by_account';
  const want = byAccount ? (ask.account as AccountAsk).name.toLowerCase() : null;
  // An account asked with a domain (DOMAIN\jdoe) or as a user principal name keeps it. A record naming another domain is another
  // account. A record naming none (the usual sshd "for jdoe") is the same NAME only: listed, never counted as the asked person.
  // A domain is compared only with one of its own notation (NetBIOS with NetBIOS, realm with realm): there is no configured map
  // between them, so a record of another notation is the same name only, never confirmed by a shared first label.
  const askDom = byAccount && ask.account?.domain ? ask.account.domain.toLowerCase() : null;
  const askUpn = byAccount && ask.account?.upn ? ask.account.upn.toLowerCase() : null;
  const askD = askDom ?? askUpn;
  const askKind = askUpn ? 'upn' : askDom ? prefixKind(askDom) : null;
  const doms = narrowDomains(l, ask);
  // a plain name read through the phrases of configured line domains: the phrase only selects candidates, the account the
  // line actually names must be the name itself or <configured domain>\<name> (the same text in any case); anything else is
  // another record, never counted (P1-02)
  const literal = byAccount && askD === null && doms !== null && doms.length > 0
    ? new Set([want as string, ...doms.map((d) => `${d}\\${want}`.toLowerCase())]) : null;
  // an account asked with a configured domain is read through two phrases only: a same-name record written in another notation
  // (a DNS domain or a realm) is not read, so it cannot be known that there is none (P1-01)
  const otherNotationsUnread = askD !== null && doms !== null;
  for (const p of read.reads) {
    if (!p || !p.parsed) continue;
    for (const h of p.hits) {
      const key = `${h._index}/${h._id}`;
      if (seen.has(key)) { dup++; continue; }
      seen.add(key);
      retrieved++;
      const m = re.exec(cap(String(pick(h._source, l.messageField) ?? ''), 2000));
      if (!m || m[2] === undefined) { unparsed++; continue; }
      const method = cap(String(m[1] ?? ''), 32);
      const acct = cap(sshdAccount(m[2]), 128);
      const from = cap(String(m[3] ?? ''), 64);
      const hostRaw = pick(h._source, l.hostField);
      const host = hostRaw === undefined || hostRaw === null || hostRaw === '' ? null : cap(String(hostRaw), 253);
      const time = pick(h._source, l.timeField);
      if (byAccount && acct.toLowerCase() !== want && acctOf(acct) !== want) { otherRecords++; continue; }
      if (literal && !literal.has(acct.toLowerCase())) { otherRecords++; continue; }
      let same = false;
      if (askD !== null) {
        const d = recordDomain(acct);
        const verdict = d === null || d.kind !== askKind ? 'same_name' : d.d === askD ? 'confirmed' : 'other';
        if (verdict === 'other') { otherRecords++; continue; }
        same = verdict === 'same_name';
      }
      if (!byAccount && host && !hostMatches(ask, host)) { otherRecords++; continue; }
      matched++;
      if (same) nameOnly++;
      const k = byAccount ? (host ?? '(host unknown)') : acct;
      const r = rows.get(k) ?? { key: k, value: 0, nameOnly: 0, last: null, methods: [], from: [] };
      r.value++;
      if (same) r.nameOnly++;
      if (typeof time === 'string' && (!r.last || time > r.last)) r.last = time;
      const mm = r.methods.find((x) => x.method === method);
      if (mm) mm.count++; else r.methods.push({ method, count: 1 });
      if (r.from.length < 5 && !r.from.includes(from)) r.from.push(from);
      rows.set(k, r);
      detail.push({ kind: 'logon_event', source: 'linux', time: typeof time === 'string' ? time : null, host, account: acct, from, method, ...(same ? { sameNameOnly: true } : {}) });
    }
  }
  const anyFail = read.reads.some((p) => p === null || !p.ok);
  // a read that stopped at the limit with exactly the candidates the source counted is a whole read
  const capped = retrieved >= l.maxRecords && !(candidates !== null && retrieved >= candidates);
  const stopped = read.stopped;
  // every page of one read view must give the same total; a total that moves means the view was not stable
  const totals = read.reads.filter((p): p is EsPage => p !== null && p.ok).map((p) => p.total);
  const totalsAgree = totals.every((t) => t === totals[0]);
  const complete = read.pit && !anyFail && !capped && !stopped && !read.stalled && totalsAgree && candidates !== null && retrieved === candidates;
  const readAll = complete && unparsed === 0;
  const exact = readAll && nameOnly === 0 && !otherNotationsUnread;
  const identity = askDom ? `${ask.account?.domain}\\${ask.account?.name}` : askUpn ? `${ask.account?.name}@${ask.account?.upn}` : null;
  const why: string[] = [];
  if (!read.pit) why.push('no consistent read view could be opened, so paged results are only a lower bound');
  if (anyFail) why.push('some pages could not be read');
  if (capped) why.push(`more candidates than the read limit of ${l.maxRecords} records`);
  if (stopped) why.push('the time ran out before everything was read');
  if (read.stalled) why.push('a page had no sort value to continue from');
  if (!totalsAgree) why.push('the source total differed between pages');
  if (candidates !== null && retrieved < candidates && !capped && !stopped && !anyFail && !read.stalled && totalsAgree) why.push('fewer records were read than the source counted');
  if (unparsed) why.push(`${unparsed} records could not be parsed`);
  const conf = (r: { value: number; nameOnly: number }) => r.value - r.nameOnly;
  const list = [...rows.values()].sort((a, b) => conf(b) - conf(a) || b.value - a.value || a.key.localeCompare(b.key));
  const shown = list.slice(0, listShown);
  const isDc = (h: string) => dcs.some((d) => d.toLowerCase() === shortName(h));
  const facts: Fact[] = [{
    kind: 'logon_summary', source: 'linux', direction: ask.direction, matched, candidates, retrieved, duplicates: dup, otherRecords, unparsed,
    eventsListed: Math.min(detail.length, listShown), complete: exact, consistentView: read.pit, capped, stopped, reasons: why, narrowedBySource: !byAccount || doms !== null,
    ...(doms !== null && doms.length ? { domainsRead: doms } : {}),
    ...(otherNotationsUnread ? { otherNotationsRead: false } : {}),
    ...(identity ? { identity, sameNameOnly: nameOnly, everyRecordParsed: readAll } : {}),
    ...(!byAccount ? { targetIsDomainController: isDc(ask.host as string) } : {}),
  }];
  shown.forEach((r, i) => facts.push({
    kind: 'logon_row', source: 'linux', rank: i + 1, [byAccount ? 'host' : 'account']: r.key, logons: r.value, lastAt: r.last, methods: r.methods, from: r.from,
    ...(byAccount && isDc(r.key) ? { domainController: true } : {}), ...(askD !== null ? { sameNameOnly: r.nameOnly } : {}), complete: exact,
  }));
  if (!byAccount) facts.push({ kind: 'logon_observe', source: 'linux', scope: 'host', status: read.observe?.ok ? 'ok' : read.observe ? 'failed' : 'not_run', records: read.observe?.ok ? read.observe.total : null });
  detail.sort((a, b) => String(b.time).localeCompare(String(a.time)));
  facts.push(...detail.slice(0, listShown));
  const limitations: string[] = [];
  if (!readAll && why.length) limitations.push(`Linux: the successful-logon records are not complete: ${why.join('; ')}`);
  if (nameOnly) limitations.push(`Linux: ${nameOnly} records name the account without a domain or in a notation that cannot be matched (a NetBIOS name and a realm have no configured map): they are the same NAME ${ask.account?.name} only, so they cannot be confirmed as ${identity}; they are listed as same-name records and not counted`);
  // a plain name narrowed by the phrase leaves out the lines of other domains and realms; an account asked with a configured
  // domain leaves out the same-name lines of other notations, so its count is only the confirmed logons of the lines read
  if (otherNotationsUnread) limitations.push(`Linux: only lines that write the account as "for ${ask.account?.name} from" or "for ${doms?.[0]}\\${ask.account?.name} from" were read; a line that writes the same name in another notation (a DNS domain or a realm) was not read, so same-name records of that kind are not known. The count is the confirmed logons of ${identity} among the lines read (a lower bound)`);
  if (doms !== null && askD === null) {
    const n = ask.account?.name;
    limitations.push(doms.length === 0
      ? `Linux: only lines that name the account as "for ${n} from" were read; a line that writes it with a domain or realm (DOMAIN\\${n}, ${n}@realm) is not counted. Ask as DOMAIN\\account or account@realm to read every accepted line and match them`
      : `Linux: only lines that name the account as "for ${n} from" or with the domain ${doms.join(', ')} ("for ${doms[0]}\\${n} from") were read and counted; a line that writes it with another domain or a realm (OTHER\\${n}, ${n}@realm) is not counted`);
  }
  if (read.pit && read.closed === false) limitations.push(`the read view was not closed; it expires by itself after ${l.pitKeepAlive}`);
  if (list.length > shown.length) limitations.push(`Linux: ${list.length} rows found, ${shown.length} listed (listShown); the counts cover all records read`);
  if (detail.length > listShown) limitations.push(`Linux: ${detail.length} records matched, the newest ${listShown} are listed one by one (listShown); the counts cover all records read`);
  // a whole read of a narrowed set with no confirmed record is a confirmed zero, still a lower bound (other notations unread)
  const value = exact ? matched : (retrieved || matched || readAll) ? matched - nameOnly : null;
  const times = list.map((r) => r.last).filter((t): t is string => !!t).sort();
  return {
    source: 'linux', status: 'ok', error: null, facts,
    count: { value, precision: exact ? 'exact' : value !== null ? 'lower_bound' : 'unknown' },
    complete: exact, limitations, truncated: { byRows: capped || list.length > shown.length || detail.length > listShown, byTime: stopped },
    lastAt: times.length ? (times[times.length - 1] as string) : null,
  };
}
