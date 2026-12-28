// Account events (account_events): what the Windows Security log says happened to one account in a window: lockouts (4740),
// failed logons (4625, by status code), password changes and resets (4723, 4724), disabling and enabling (4725, 4722).
// One aggregation counts each kind (exact, from the source) and lists, per kind, the newest examples and the main reasons
// and origins. A second question says which hosts sent any Security record at all, so a controller that does not send its
// log is visible. Pure functions only.
import type { EsPage } from './client.ts';
import type { AccountEventsConfig } from './config.ts';
import { counted, failedEventPart, hitsOf, hostCoverage, listOk, pickPath, bucketKey, type EventPart } from './events.ts';
import { buckets, ciTerms, errBound, others, pageError, range, type AccountAsk, type Fact, type Query } from './logons.ts';

export const ACCOUNT_KINDS = ['lockout', 'failed_logon', 'password_change', 'password_reset', 'disabled', 'enabled'] as const;
export type AccountKind = typeof ACCOUNT_KINDS[number];

export interface AccountEventAsk {
  account: AccountAsk;
  kinds: AccountKind[];
  window: { start: string; end: string };
}

/** rc.14: the kinds that can be asked without an account (answered by account: who was locked out, who failed to sign in) */
export const BY_ACCOUNT_KINDS = ['lockout', 'failed_logon'] as const satisfies readonly AccountKind[];
export interface AccountsAsk {
  kinds: AccountKind[];
  window: { start: string; end: string };
}

/** why a logon failed, by the status code Windows records (the sub status when there is one) */
const STATUS_LABEL: Record<string, string> = {
  '0xc000006a': 'wrong password',
  '0xc0000064': 'no such account',
  '0xc000006d': 'logon failed (bad account or authentication information)',
  '0xc0000234': 'account locked out',
  '0xc0000072': 'account disabled',
  '0xc0000071': 'password expired',
  '0xc0000224': 'password must be changed at next logon',
  '0xc0000070': 'not allowed from this workstation',
  '0xc000006f': 'outside the allowed logon hours',
  '0xc0000193': 'account expired',
  '0xc000015b': 'logon type not granted',
  '0xc0000133': 'clocks of the computers are too far apart',
};
export const statusLabel = (code: string): string | null => STATUS_LABEL[code.toLowerCase()] ?? null;

const term = (field: string, v: string): Query => ({ term: { [field]: v } });

/** the fields kept of an example, per kind (the message text is never copied) */
function exampleFields(A: AccountEventsConfig, kind: AccountKind): string[] {
  const base = [A.timeField, A.hostField, A.accountField];
  if (kind === 'failed_logon') return [...base, A.statusField, A.subStatusField, A.sourceIpField, A.workstationField];
  if (kind === 'lockout') return [...base, A.domainField];
  return [...base, A.subjectField, ...(isAttempt(kind) ? [A.outcomeField] : [])];
}

/** 4723 and 4724 are written for an attempt, successful or not */
const isAttempt = (k: AccountKind): boolean => k === 'password_change' || k === 'password_reset';

/** a sub status of zero says nothing: the status is the reason then */
// the values are compared as written (case aside), not trimmed: the query and the program use this one rule
const ZERO_CODES = ['0x0', '0x00000000', '0', ''];
const zero = (v: unknown): boolean => v === undefined || v === null || ZERO_CODES.includes(String(v).toLowerCase());
const reasonCode = (A: AccountEventsConfig, s: unknown): string | null => {
  const sub = pickPath(s, A.subStatusField);
  if (!zero(sub)) return String(sub);
  const main = pickPath(s, A.statusField);
  return main === undefined || main === null ? null : String(main);
};
const subUsable = (A: AccountEventsConfig): Query => ({
  bool: { filter: [{ exists: { field: A.subStatusField } }], must_not: ZERO_CODES.map((z) => ({ term: { [A.subStatusField]: { value: z, case_insensitive: true } } })) },
});

/** the details counted per kind: [name of the list, the field] */
function detailLists(A: AccountEventsConfig, kind: AccountKind): Array<[string, string]> {
  if (kind === 'failed_logon') return [['fromAddresses', A.sourceIpField], ['workstations', A.workstationField]];
  if (kind === 'lockout') return [['callerComputers', A.domainField]];
  return [['doneBy', A.subjectField]];
}

export function accountMainBody(A: AccountEventsConfig, ask: AccountEventAsk, searchTimeoutMs: number): Query {
  const code = (k: AccountKind): string => A.events[k];
  const filter: Query[] = [range(A.timeField, ask.window), term(A.channelField, A.channel), ciTerms(A.accountField, ask.account.name)];
  const domain = ask.account.domain;
  // a lockout names, in the domain field, the computer that caused it: the account's domain cannot be checked for it
  if (domain === null) {
    filter.push({ terms: { [A.eventField]: ask.kinds.map(code) } });
  } else {
    const rest = ask.kinds.filter((k) => k !== 'lockout').map(code);
    filter.push({
      bool: {
        should: [
          ...(ask.kinds.includes('lockout') ? [term(A.eventField, code('lockout'))] : []),
          ...(rest.length ? [{ bool: { filter: [{ terms: { [A.eventField]: rest } }, ciTerms(A.domainField, domain)] } }] : []),
        ],
        minimum_should_match: 1,
      },
    });
  }
  const aggs: Record<string, unknown> = { hosts: { terms: { field: A.hostField, size: A.hostTerms } } };
  for (const k of ask.kinds) {
    aggs[`k_${k}`] = {
      filter: term(A.eventField, code(k)),
      aggs: {
        last: { max: { field: A.timeField } },
        latest: { top_hits: { size: A.detailShown, sort: [{ [A.timeField]: { order: 'desc' } }], _source: exampleFields(A, k) } },
        ...Object.fromEntries(detailLists(A, k).map(([name, f]) => [name, { terms: { field: f, size: A.groupTerms } }])),
        // the audit result of an attempt: two fixed, exclusive conditions (the ECS values), independent of the size of any list
        ...(isAttempt(k) ? {
          out_success: { filter: { term: { [A.outcomeField]: { value: 'success', case_insensitive: true } } } },
          out_failure: { filter: { term: { [A.outcomeField]: { value: 'failure', case_insensitive: true } } } },
        } : {}),
        ...(k === 'failed_logon' ? {
          reasons_sub: { filter: subUsable(A), aggs: { codes: { terms: { field: A.subStatusField, size: A.groupTerms } } } },
          reasons_main: { filter: { bool: { must_not: [subUsable(A)] } }, aggs: { codes: { terms: { field: A.statusField, size: A.groupTerms } } } },
        } : {}),
      },
    };
  }
  return { size: 0, track_total_hits: true, timeout: `${Math.max(1, Math.round(searchTimeoutMs / 1000))}s`, query: { bool: { filter } }, aggs };
}

/** which hosts sent any Security record in the window */
export function accountObserveBody(A: AccountEventsConfig, ask: { window: { start: string; end: string } }, searchTimeoutMs: number): Query {
  return {
    size: 0, track_total_hits: true, timeout: `${Math.max(1, Math.round(searchTimeoutMs / 1000))}s`,
    query: { bool: { filter: [range(A.timeField, ask.window), term(A.channelField, A.channel)] } },
    aggs: { hosts: { terms: { field: A.hostField, size: A.hostTerms } } },
  };
}

const shortName = (h: string): string => h.trim().toLowerCase().split('.')[0] as string;

/** when a controller may hide lockouts, the directory still knows who is locked now (rc.15) */
const DIRECTORY_HINT = 'who is locked out right now, and since when, is kept by the directory itself and does not depend on these logs: ask locked_accounts of the windows-ad service, when it is connected';

/** a controller that sends no Security record hides the events it recorded: the coverage fact and its notes */
function securityCoverage(pages: { observe: EsPage | null }, dcs: readonly string[]): { fact: Fact; notes: string[]; complete: boolean; hidden: boolean } {
  const cov = hostCoverage(pages.observe, 'records');
  const seen = new Set((cov.rows ?? []).map((r) => shortName(String(r.host))));
  const silent = cov.complete ? dcs.filter((d) => !seen.has(d.toLowerCase())) : [];
  const notes: string[] = [];
  if (silent.length) notes.push(`${silent.join(', ')} sent no Security records in the window: events recorded only there are not in the answer`);
  if (!cov.complete) notes.push(`which hosts sent Security records is not fully known (${cov.reason}): a domain controller that sends no log would hide its events, and none is named as silent`);
  return { fact: { kind: 'security_coverage', status: cov.status, complete: cov.complete, ...(cov.reason ? { reason: cov.reason } : {}), ...(cov.rows ? { hostsSendingRecords: cov.rows.length } : {}), ...(cov.complete ? { domainControllersWithoutRecords: silent } : {}) }, notes, complete: cov.complete, hidden: silent.length > 0 || !cov.complete };
}

// ------------------------------------------------------------ rc.14: lockouts and failed logons of every account

/** raw account names read by the question without an account: the names are merged case aside only after they are read, so the
 *  order is proven only when every name was read (no name left in the source's "other" count) */
export const ACCOUNT_READ = 500;

/** the main question without an account: exact counts per kind, the events that name no account, the latest event of all, and the
 *  accounts with the most events (names merged, case aside, afterwards) */
export function accountsMainBody(A: AccountEventsConfig, ask: AccountsAsk, accountTerms: number, searchTimeoutMs: number): Query {
  const code = (k: AccountKind): string => A.events[k];
  const filter: Query[] = [range(A.timeField, ask.window), term(A.channelField, A.channel), { terms: { [A.eventField]: ask.kinds.map(code) } }];
  const perKind = (k: AccountKind): Record<string, unknown> => ({
    filter: term(A.eventField, code(k)),
    aggs: { last: { max: { field: A.timeField } }, ...(k === 'lockout' ? { callers: { terms: { field: A.domainField, size: A.groupTerms } } } : {}) },
  });
  return {
    size: 0, track_total_hits: true, timeout: `${Math.max(1, Math.round(searchTimeoutMs / 1000))}s`, query: { bool: { filter } },
    aggs: {
      ...Object.fromEntries(ask.kinds.map((k) => [`n_${k}`, { filter: term(A.eventField, code(k)) }])),
      last_all: { max: { field: A.timeField } },
      no_account: { missing: { field: A.accountField } },
      accounts: {
        terms: { field: A.accountField, size: accountTerms },
        aggs: { last: { max: { field: A.timeField } }, hosts: { terms: { field: A.hostField, size: A.groupTerms } }, ...Object.fromEntries(ask.kinds.map((k) => [`k_${k}`, perKind(k)])) },
      },
    },
  };
}

const lastOf = (a: any): string | null => a?.value_as_string ?? (Number.isFinite(a?.value) ? new Date(a.value).toISOString() : null);
const later = (x: string | null, y: string | null): string | null => (x === null ? y : y === null ? x : (Date.parse(y) > Date.parse(x) ? y : x));
const addTo = (m: Map<string, number>, k: string, n: number): void => { m.set(k, (m.get(k) ?? 0) + n); };
const listOf = (m: Map<string, number>, key: string) => [...m.entries()].sort((x, y) => y[1] - x[1] || (x[0] < y[0] ? -1 : 1)).map(([v, count]) => ({ [key]: v, count }));

export function assembleAccountsEvents(A: AccountEventsConfig, ask: AccountsAsk, dcs: readonly string[], listShown: number, pages: { main: EsPage; observe: EsPage | null }): EventPart {
  const main = pages.main;
  if (!main.ok) return failedEventPart('windows', pageError(main));
  const ag = main.aggregations ?? {};
  const bad = (): EventPart => failedEventPart('windows', { code: 'source_shape', message: 'the Elasticsearch answer lacks a count or a list of the aggregation' });
  if (!listOk(ag.accounts) || !counted(ag.no_account) || ask.kinds.some((k) => !counted(ag[`n_${k}`]))) return bad();
  const perKind = Object.fromEntries(ask.kinds.map((k) => [k, ag[`n_${k}`].doc_count as number])) as Record<AccountKind, number>;
  const total = ask.kinds.reduce((n, k) => n + perKind[k], 0);
  // each record has one event id: the kinds must add up to the records of the search
  if (main.total !== null && main.total !== total) return failedEventPart('windows', { code: 'source_shape', message: `the kinds hold ${total} events and the search found ${main.total} records: the classification does not add up (check the event ids of the configuration)` });
  let approx = errBound(ag.accounts) > 0;
  // every record names one account or none: the read names, the names not read and the records without a name add up to the
  // records found, or the grouping does not cover them all (several names in one record, or an inconsistent answer)
  const unattributed = ag.no_account.doc_count as number;
  const inBuckets = (buckets(ag.accounts) as any[]).reduce((n, b) => n + (b.doc_count as number), 0);
  const grouped = inBuckets + others(ag.accounts) + unattributed;
  const groupingOff = grouped !== total;
  if (groupingOff) approx = true;
  type Row = { name: string; events: number; kinds: Map<AccountKind, number>; last: string | null; lastLockout: string | null; hosts: Map<string, number>; callers: Map<string, number>; hostsCut: boolean; callersCut: boolean };
  const rows = new Map<string, Row>();
  for (const b of buckets(ag.accounts) as any[]) {
    const name = bucketKey(b);
    // the same account is written in more than one case (JDoe, jdoe): one row
    const key = name.toLowerCase();
    const r: Row = rows.get(key) ?? { name, events: 0, kinds: new Map(), last: null, lastLockout: null, hosts: new Map(), callers: new Map(), hostsCut: false, callersCut: false };
    if (!listOk(b.hosts)) return bad();
    r.events += b.doc_count as number;
    r.last = later(r.last, lastOf(b.last));
    for (const h of buckets(b.hosts)) addTo(r.hosts, bucketKey(h), h.doc_count as number);
    if (others(b.hosts) > 0) r.hostsCut = true;
    if (errBound(b.hosts) > 0) approx = true;
    for (const k of ask.kinds) {
      const a = b[`k_${k}`];
      if (!counted(a)) return bad();
      if (a.doc_count) r.kinds.set(k, (r.kinds.get(k) ?? 0) + (a.doc_count as number));
      if (k === 'lockout') {
        if (!listOk(a.callers)) return bad();
        r.lastLockout = a.doc_count ? later(r.lastLockout, lastOf(a.last)) : r.lastLockout;
        for (const c of buckets(a.callers)) addTo(r.callers, bucketKey(c), c.doc_count as number);
        if (others(a.callers) > 0) r.callersCut = true;
        if (errBound(a.callers) > 0) approx = true;
      }
    }
    rows.set(key, r);
  }
  const sorted = [...rows.values()].sort((x, y) => y.events - x.events || (x.name.toLowerCase() < y.name.toLowerCase() ? -1 : 1));
  const shown = sorted.slice(0, listShown);
  // the source list stops at its size: more names exist than were read, and an account whose names were merged case aside may
  // hold more events than the read part shows, so the order is only among the names read
  const sourceCut = others(ag.accounts) > 0;
  const subCut = shown.some((r) => r.hostsCut || r.callersCut);
  const cut = sourceCut || sorted.length > shown.length || unattributed > 0 || subCut;
  const limitations: string[] = [];
  const facts: Fact[] = [{
    kind: 'account_events_by_account', kinds: ask.kinds, events: total,
    ...(ask.kinds.includes('lockout') ? { lockouts: perKind.lockout } : {}), ...(ask.kinds.includes('failed_logon') ? { failedLogons: perKind.failed_logon } : {}),
    accountsListed: shown.length, accountsCut: sourceCut || sorted.length > shown.length, unattributedEvents: unattributed,
    ...(sourceCut ? { orderAmongRead: true } : {}),
  }];
  const cov = securityCoverage(pages, dcs);
  facts.push(cov.fact);
  for (const r of shown) {
    facts.push({
      kind: 'account_event_account', account: r.name, events: r.events,
      ...(ask.kinds.includes('lockout') ? { lockouts: r.kinds.get('lockout') ?? 0, lastLockoutAt: r.lastLockout, callerComputers: listOf(r.callers, 'value') } : {}),
      ...(ask.kinds.includes('failed_logon') ? { failedLogons: r.kinds.get('failed_logon') ?? 0 } : {}),
      lastAt: r.last, recordedOn: listOf(r.hosts, 'host'),
    });
  }
  limitations.push(...cov.notes);
  if (cov.hidden && ask.kinds.includes('lockout')) limitations.push(DIRECTORY_HINT);
  limitations.push(sourceCut ? 'accounts are grouped by the name in the event, in any domain, case aside; ordered by events among the names read' : 'accounts are grouped by the name in the event, in any domain, case aside; most events first');
  if (unattributed > 0) limitations.push(`${unattributed} of the ${total} events name no account: they are in the counts per kind but under no account in the list`);
  if (groupingOff) limitations.push(`the accounts found cover ${grouped} records and the search found ${total}: the list may miss events`);
  if (ask.kinds.includes('failed_logon')) limitations.push('a failed logon names the account typed at sign-in, which may not exist; ask account_events with that account for the reasons and origins');
  if (ask.kinds.includes('lockout')) limitations.push('callerComputers is the computer each lockout names as its cause (where a domain would be)');
  if (sourceCut) limitations.push(`more account names have events than the ${ACCOUNT_READ} read; ${shown.length} accounts are listed, ordered among the names read only: an account with fewer events per name, or written in another case among the names not read, can hold more events. The counts per kind cover every event`);
  else if (cut) limitations.push(`${sorted.length} accounts have events; the ${shown.length} with the most are listed (listShown). The counts per kind cover every account`);
  if (subCut) limitations.push(`recordedOn and callerComputers hold at most ${A.groupTerms} entries each: for some accounts not every host or computer is listed`);
  if (approx) limitations.push('the lists of accounts, hosts and computers are approximations of the source aggregation; their order may be inexact. The counts per kind are still the whole counts of the source');
  limitations.push('Account events are recorded by the domain controllers (and the computer involved) in their Security log: an event is only here when the host that recorded it sends its log');
  const complete = !cut && !approx && cov.complete;
  return {
    source: 'windows', status: 'ok', error: null, facts, complete, limitations,
    count: { value: total, precision: 'exact' },
    truncated: { byRows: cut, byTime: false },
    // the latest of every event found, not only of the accounts listed
    lastAt: total > 0 ? lastOf(ag.last_all) : null,
  };
}

export function assembleAccountEvents(A: AccountEventsConfig, ask: AccountEventAsk, dcs: readonly string[], pages: { main: EsPage; observe: EsPage | null }): EventPart {
  const main = pages.main;
  if (!main.ok) return failedEventPart('windows', pageError(main));
  const ag = main.aggregations ?? {};
  const bad = (): EventPart => failedEventPart('windows', { code: 'source_shape', message: 'the Elasticsearch answer lacks a count or a list of the aggregation' });
  if (!listOk(ag.hosts)) return bad();
  const limitations: string[] = [];
  const kindFacts: Fact[] = [];
  const examples: Fact[] = [];
  const times: number[] = [];
  let total = 0;
  let sameName = 0;
  let listsApprox = false;
  const upn = ask.account.upn !== null;
  const lockoutUnchecked = ask.account.domain !== null;
  for (const k of ask.kinds) {
    const a = ag[`k_${k}`];
    if (!counted(a) || !Array.isArray(hitsOf(a?.latest))) return bad();
    const lists: Record<string, unknown[]> = {};
    for (const [name] of detailLists(A, k)) {
      if (!listOk(a[name])) return bad();
      if (errBound(a[name]) > 0) listsApprox = true;
      // a status code is written in more than one case in real logs (0xC000006A, 0xc000006a): they are one reason
      const merged = new Map<string, number>();
      for (const b of buckets(a[name])) {
        const key = name === 'reasons' ? bucketKey(b).toLowerCase() : bucketKey(b);
        merged.set(key, (merged.get(key) ?? 0) + (b.doc_count as number));
      }
      lists[name] = [
        ...[...merged.entries()].sort((x, y) => y[1] - x[1] || (x[0] < y[0] ? -1 : 1)).map(([key, count]) => (name === 'reasons' ? { status: key, meaning: statusLabel(key), count } : { value: key, count })),
        ...(others(a[name]) > 0 ? [{ value: '(others)', count: others(a[name]) }] : []),
      ];
    }
    const n = a.doc_count as number;
    if (k === 'failed_logon') {
      const rs = a.reasons_sub, rm = a.reasons_main;
      if (!counted(rs) || !counted(rm) || !listOk(rs.codes) || !listOk(rm.codes) || rs.doc_count + rm.doc_count !== n) return bad();
      const merged = new Map<string, number>();
      let listed = 0;
      for (const src of [rs.codes, rm.codes]) {
        if (errBound(src) > 0) listsApprox = true;
        for (const b of buckets(src)) {
          // a status code is written in more than one case in real logs (0xC000006A, 0xc000006a): they are one reason
          const key = bucketKey(b).toLowerCase();
          merged.set(key, (merged.get(key) ?? 0) + (b.doc_count as number));
          listed += b.doc_count as number;
        }
      }
      const rest = n - listed;
      lists.reasons = [
        ...[...merged.entries()].sort((x, y) => y[1] - x[1] || (x[0] < y[0] ? -1 : 1)).map(([key, count]) => ({ status: key, meaning: statusLabel(key), count })),
        ...(rest > 0 ? [{ status: null, meaning: 'no status code in these records, or beyond the list size', count: rest }] : []),
      ];
    }
    if (isAttempt(k)) {
      // the audit result of an attempt: only what the source says (event.outcome); records without it stay unknown
      if (!counted(a.out_success) || !counted(a.out_failure)) return bad();
      const succeeded = a.out_success.doc_count as number, failed = a.out_failure.doc_count as number;
      if (succeeded + failed > n) return bad();
      lists.attempts = [{ succeeded, failed, unknown: n - succeeded - failed }];
    }
    total += n;
    // names the account in some other domain too, or cannot say which domain it is: counted apart, never as the asked account
    const unconfirmed = upn || (lockoutUnchecked && k === 'lockout');
    if (unconfirmed) sameName += n;
    const last = a.last?.value_as_string ?? (Number.isFinite(a.last?.value) ? new Date(a.last.value).toISOString() : null);
    kindFacts.push({ kind: 'account_event_kind', event: k, code: A.events[k], count: n, lastAt: last, ...(isAttempt(k) ? { meaning: 'attempts: the event is written for a successful and for a failed attempt' } : {}), ...(unconfirmed ? { sameNameOnly: true } : {}), ...lists });
    for (const h of hitsOf(a.latest) as any[]) {
      const s = h?._source ?? {};
      const status = reasonCode(A, s);
      const outcomeRaw = pickPath(s, A.outcomeField);
      const outcomeText = typeof outcomeRaw === 'string' ? outcomeRaw.toLowerCase() : '';
      const outcome = outcomeText === 'success' ? 'succeeded' : outcomeText === 'failure' ? 'failed' : 'unknown';
      examples.push({
        kind: 'account_event_example', event: k, time: pickPath(s, A.timeField) ?? null, recordedOn: pickPath(s, A.hostField) ?? null,
        ...(k === 'failed_logon' ? { reason: status === null ? null : statusLabel(status) ?? status, statusCode: status, sourceAddress: pickPath(s, A.sourceIpField) ?? null, workstation: pickPath(s, A.workstationField) ?? null } : {}),
        ...(k === 'lockout' ? { callerComputer: pickPath(s, A.domainField) ?? null } : {}),
        ...(k !== 'failed_logon' && k !== 'lockout' ? { doneBy: pickPath(s, A.subjectField) ?? null } : {}),
        ...(isAttempt(k) ? { outcome } : {}),
        ...(unconfirmed ? { sameNameOnly: true } : {}),
      });
    }
  }
  // each record has one event id: the kinds must add up to the records of the search; if they do not, the classification cannot be trusted
  // (no count of any kind, confirmed or same-name, is derived from it)
  const gap = main.total !== null && main.total !== total;
  if (gap) return failedEventPart('windows', { code: 'source_shape', message: `the kinds hold ${total} events and the search found ${main.total} records: the classification does not add up (check the event ids of the configuration)` });
  if (ask.kinds.some(isAttempt)) limitations.push('password changes and resets (4723, 4724) are written for every attempt, also a failed one: the counts are attempts, and the outcome is only what the event.outcome field of the source says (unknown when it has none)');
  examples.sort((a, b) => String(b.time).localeCompare(String(a.time)));
  const shown = examples.slice(0, A.detailShown);
  for (const e of shown) { const t = Date.parse(String(e.time)); if (Number.isFinite(t)) times.push(t); }
  const hostRows = buckets(ag.hosts).map((b: any) => ({ host: bucketKey(b), events: b.doc_count as number }));
  const hostsCut = others(ag.hosts) > 0;
  const hostsApprox = errBound(ag.hosts) > 0;
  const identity = ask.account.domain ? `${ask.account.domain}\\${ask.account.name}` : upn ? `${ask.account.name}@${ask.account.upn}` : ask.account.name;
  const confirmed = total - sameName;
  const facts: Fact[] = [{
    kind: 'account_event_summary', account: ask.account.name, identity, identityBasis: upn ? 'suffix_is_not_a_domain' : ask.account.domain ? 'domain_checked_except_lockouts' : 'name_in_any_domain',
    events: total, confirmedEvents: confirmed, sameNameEvents: sameName, kinds: ask.kinds, recordedOn: hostRows, recordedOnCut: hostsCut, recordedOnApproximate: hostsApprox,
  }, ...kindFacts];
  // which hosts sent any Security record: a controller that sends none hides the events it recorded
  const cov = securityCoverage(pages, dcs);
  facts.push(cov.fact);
  limitations.push(...cov.notes);
  if (cov.hidden && ask.kinds.includes('lockout')) limitations.push(DIRECTORY_HINT);
  facts.push(...shown);
  if (upn) limitations.push(`The suffix of ${identity} is not a Windows domain name, so no event can be confirmed as that identity: ${total} events of the account named ${ask.account.name} in any domain are listed as same-name events and not counted (the count is a lower bound)`);
  else if (lockoutUnchecked && ask.kinds.includes('lockout')) limitations.push(`a lockout names the computer that caused it where the domain would be, so its domain cannot be checked: lockouts of any account named ${ask.account.name} are listed as same-name events and not counted`);
  if (total > shown.length) limitations.push(`the ${shown.length} newest of the ${total} events are listed as examples; the counts per kind cover all of them`);
  if (hostsCut) limitations.push(`more hosts than the aggregation limit; the list of hosts that recorded the events holds only the first ${A.hostTerms}. The counts are still the whole counts of the source`);
  if (listsApprox) limitations.push('some lists (reasons, addresses, computers) are approximations of the source aggregation; their order may be inexact. The counts are still the whole counts of the source');
  limitations.push('Account events are recorded by the domain controllers (and the computer involved) in their Security log: an event is only here when the host that recorded it sends its log');
  if (hostsApprox) limitations.push('the counts by host that recorded the events are approximations of the source aggregation; the list can miss hosts. The counts are still the whole counts of the source');
  const complete = !hostsCut && !hostsApprox && !listsApprox && cov.complete && !upn && !(lockoutUnchecked && ask.kinds.includes('lockout'));
  return {
    source: 'windows', status: 'ok', error: null, facts, complete, limitations,
    count: { value: confirmed, precision: sameName > 0 ? 'lower_bound' : 'exact' },
    truncated: { byRows: !complete, byTime: false },
    lastAt: times.length ? new Date(Math.max(...times)).toISOString() : null,
  };
}
