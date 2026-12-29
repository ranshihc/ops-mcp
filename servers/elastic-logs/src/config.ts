// elastic-logs configuration. The indices and the field names are settings: the defaults are the Elastic Common Schema /
// Winlogbeat names, a site changes them to match its own mapping. Nothing about an index or a field is built from what a
// caller gives; callers give only values (an account, a host, a time window).
import { z } from 'zod';
import { commonSchema } from '../../../shared/src/config.ts';
import { sourceUrlSchema } from '../../../shared/src/http.ts';

/** an index name or pattern as Elasticsearch writes it: letters, digits, "_", ".", "-", "*" and "," (a list); never a path or a query */
const INDEX = /^[A-Za-z0-9_.*][A-Za-z0-9_.*,-]{0,199}$/;
const FIELD = /^[A-Za-z0-9_@][A-Za-z0-9_.@-]{0,127}$/;
const KEEP_ALIVE = /^([1-9]\d{0,2})([sm])$/;

export const indexSchema = z.string().regex(INDEX).refine((s) => !s.includes('..') && !s.includes(',,') && !s.startsWith(',') && !s.endsWith(','), 'not an index name or pattern');
const field = (d: string) => z.string().regex(FIELD).default(d);

/** the longest time a point in time may be kept without being used: it holds index segments open on the cluster */
export const MAX_KEEP_ALIVE_MS = 5 * 60_000;
export function keepAliveMs(v: string): number {
  const m = KEEP_ALIVE.exec(v);
  if (!m) return NaN;
  return Number(m[1]) * (m[2] === 's' ? 1000 : 60_000);
}

const windowsSchema = z.object({
  index: indexSchema,
  timeField: field('@timestamp'),
  /** the field holding the Windows event id, and the id of a successful logon */
  eventField: field('event.code'),
  event: z.string().regex(/^\d{1,6}$/).default('4624'),
  accountField: field('winlog.event_data.TargetUserName'),
  domainField: field('winlog.event_data.TargetDomainName'),
  logonTypeField: field('winlog.event_data.LogonType'),
  /** interactive types (2 console, 7 unlock, 10 remote desktop, 11 cached) are counted as logons of a person; type 3 is reported apart */
  humanTypes: z.array(z.string().regex(/^\d{1,2}$/)).min(1).max(10).default(['2', '7', '10', '11']),
  networkType: z.string().regex(/^\d{1,2}$/).default('3'),
  hostField: field('host.name'),
  ipField: field('host.ip'),
  /** accounts that are never a person (matched exactly); computer accounts (a name ending in "$") are always left out */
  systemAccounts: z.array(z.string().min(1).max(64)).max(50).default(['SYSTEM', 'ANONYMOUS LOGON', 'LOCAL SERVICE', 'NETWORK SERVICE']),
  excludePrefixes: z.array(z.string().min(1).max(32)).max(20).default(['DWM-', 'UMFD-']),
  /** most hosts (by account) or accounts (by host) listed; more is reported as a cut list, the counts stay whole */
  hostTerms: z.number().int().min(1).max(500).default(100),
  accountTerms: z.number().int().min(1).max(500).default(100),
  /**
   * the address a logon came from (on a domain controller: the machine the account was verified from). A value in
   * noSourceValues (no address, the host itself) is not a source; such logons are counted apart as having no source.
   */
  sourceIpField: field('winlog.event_data.IpAddress'),
  noSourceValues: z.array(z.string().min(1).max(64)).min(1).max(10).default(['-', '127.0.0.1', '::1']),
  /** most source addresses listed in one answer (the logon totals stay whole) */
  sourceTerms: z.number().int().min(1).max(100).default(20),
}).strict();

const linuxSchema = z.object({
  index: indexSchema,
  timeField: field('@timestamp'),
  hostField: field('host.name'),
  ipField: field('host.ip'),
  messageField: field('message'),
  /** an account matching this is searched by the phrase "for <account> from" (it narrows the read); any other account is found by the program */
  accountPhrase: z.string().min(1).max(100).default('^[A-Za-z0-9_]+$'),
  /**
   * NetBIOS domain names the hosts write before an account in an sshd line (DOMAIN\jdoe). A plain account name also reads and
   * counts the lines "for <domain>\<account> from" of these domains; an account asked with one of them reads only its own lines.
   * A line without a domain stays what it is (it may be a local account): never taken as one of these domains.
   */
  accountDomains: z.array(z.string().regex(/^[A-Za-z0-9][A-Za-z0-9_-]{0,14}$/)).max(10).default([]),
  /** a successful sshd logon line: groups 1 method, 2 account, 3 source address */
  regex: z.string().min(1).max(300).default('Accepted (\\S+) for (\\S+) from (\\S+) port \\d+'),
  /** records read per page, and most records read for one question (more is reported as an incomplete read) */
  pageSize: z.number().int().min(10).max(5000).default(500),
  maxRecords: z.number().int().min(10).max(100_000).default(5000),
  /** how long a point in time (a consistent read view) is kept between pages; at most 5 minutes */
  pitKeepAlive: z.string().regex(KEEP_ALIVE).default('1m'),
}).strict().superRefine((l, ctx) => {
  let groups = 0;
  try {
    // an empty alternative always matches, so the result array has one slot per capture group
    groups = (new RegExp(l.regex + '|').exec('') as RegExpExecArray).length - 1;
  } catch {
    ctx.addIssue({ code: 'custom', path: ['regex'], message: 'not a regular expression' });
    return;
  }
  if (groups < 3) ctx.addIssue({ code: 'custom', path: ['regex'], message: 'needs three capture groups: method, account, source address' });
  try {
    new RegExp(l.accountPhrase);
  } catch {
    ctx.addIssue({ code: 'custom', path: ['accountPhrase'], message: 'not a regular expression' });
  }
  if (!(keepAliveMs(l.pitKeepAlive) <= MAX_KEEP_ALIVE_MS)) ctx.addIssue({ code: 'custom', path: ['pitKeepAlive'], message: 'at most 5m' });
  if (l.maxRecords < l.pageSize) ctx.addIssue({ code: 'custom', path: ['maxRecords'], message: 'not less than pageSize' });
});

// ---------------------------------------------------------------- platform and operating system events (host_events, vmotion_events)

const word = z.string().regex(/^[A-Za-z0-9][A-Za-z0-9 _.-]{0,39}$/);
const levelValue = z.string().regex(/^[A-Za-z0-9_-]{1,20}$/);
const levelsOf = (error: string[], warning: string[]) => z.object({
  error: z.array(levelValue).min(1).max(20).default(error),
  warning: z.array(levelValue).min(1).max(20).default(warning),
}).strict().default({ error, warning });

const eventsWindows = z.object({
  index: indexSchema,
  timeField: field('@timestamp'),
  hostField: field('host.name'),
  ipField: field('host.ip'),
  levelField: field('log.level'),
  channelField: field('winlog.channel'),
  providerField: field('winlog.provider_name'),
  eventField: field('event.code'),
  messageField: field('message'),
  /** event log channels read (a record of another channel is never counted) */
  channels: z.array(z.string().regex(/^[A-Za-z0-9 _.-]{1,64}$/)).min(1).max(10).default(['System', 'Application']),
  /** the values of the level field that count as an error and as a warning */
  levels: levelsOf(['critical', 'error'], ['warning']),
}).strict();

const eventsLinux = z.object({
  index: indexSchema,
  timeField: field('@timestamp'),
  hostField: field('host.name'),
  ipField: field('host.ip'),
  fileField: field('log.file.path'),
  messageField: field('message'),
  /** Linux system logs have no level field: a line is an error or a warning when its message holds one of these words (an error word wins) */
  rules: z.object({
    error: z.array(word).min(1).max(30).default(['error', 'fail', 'failed', 'critical', 'panic', 'fatal']),
    warning: z.array(word).min(1).max(30).default(['warn', 'warning']),
  }).strict().default({ error: ['error', 'fail', 'failed', 'critical', 'panic', 'fatal'], warning: ['warn', 'warning'] }),
}).strict();

const routineRule = z.object({
  process: z.string().min(1).max(100),
  sub: z.string().min(1).max(100).optional(),
  phrase: z.string().min(1).max(200).optional(),
}).strict();

const esxiSchema = z.object({
  index: indexSchema,
  timeField: field('@timestamp'),
  hostField: field('host.name'),
  ipField: field('host.ip'),
  levelField: field('log.syslog.severity.code'),
  processField: field('process.name'),
  /** the field with the component a line comes from (needed to find vMotion lines); not set: vmotion_events is off */
  subField: z.string().regex(FIELD).optional(),
  messageField: field('message'),
  /** syslog severities: 0..3 are errors, 4 is a warning */
  levels: levelsOf(['0', '1', '2', '3'], ['4']),
  /** routine messages left out of the counts (and counted apart): a line of this process (and component, and phrase) */
  routine: z.array(routineRule).max(50).default([]),
  vmotion: z.object({
    /** the lines of a migration: the component field starts with one of these, or equals one of these */
    subPrefixes: z.array(z.string().min(1).max(100)).max(20).default([]),
    subTerms: z.array(z.string().min(1).max(100)).max(20).default([]),
    /** most lines read for one question (more is reported as a lower bound) */
    maxLines: z.number().int().min(10).max(10_000).default(2000),
  }).strict().optional(),
}).strict().superRefine((e, ctx) => {
  if (e.vmotion) {
    if (e.subField === undefined) ctx.addIssue({ code: 'custom', path: ['subField'], message: 'vmotion needs subField' });
    if (e.vmotion.subPrefixes.length + e.vmotion.subTerms.length === 0) ctx.addIssue({ code: 'custom', path: ['vmotion'], message: 'give subPrefixes or subTerms' });
  }
});

const eventsSchema = z.object({
  windows: eventsWindows.optional(),
  linux: eventsLinux.optional(),
  esxi: esxiSchema.optional(),
  /** most example records, and the longest message copied from the source, in bytes */
  detailShown: z.number().int().min(1).max(50).default(10),
  messageBytes: z.number().int().min(50).max(4000).default(400),
  /** most hosts and most groups (process or provider) listed; more is reported as a cut list, the counts stay whole */
  hostTerms: z.number().int().min(1).max(2000).default(1000),
  groupTerms: z.number().int().min(1).max(50).default(10),
  /** a window that starts more than this many days ago also asks what the oldest record is (a window before it has no data, not "no events") */
  earliestCheckDays: z.number().int().min(1).max(366).default(20),
  /** the time the source may spend on one search before it answers with what it has (such an answer is not exact) */
  searchTimeoutMs: z.number().int().min(1000).max(60_000).default(8000),
  /** false: answers carry counts and structured fields only, no message text copied from the source (sourceText) */
  sourceText: z.boolean().default(true),
}).strict().refine((e) => e.windows !== undefined || e.linux !== undefined || e.esxi !== undefined, 'configure at least one of windows, linux, esxi');

// ---------------------------------------------------------------- account events (Windows Security log)

const accountEventsSchema = z.object({
  index: indexSchema,
  timeField: field('@timestamp'),
  hostField: field('host.name'),
  eventField: field('event.code'),
  channelField: field('winlog.channel'),
  channel: z.string().regex(/^[A-Za-z0-9 _.-]{1,64}$/).default('Security'),
  /** the account the event is about (for a lockout the field holds the account, and the domain field the computer that caused it) */
  accountField: field('winlog.event_data.TargetUserName'),
  domainField: field('winlog.event_data.TargetDomainName'),
  /** who did it (a password change, a reset, a disable, an enable) */
  subjectField: field('winlog.event_data.SubjectUserName'),
  /** a failed logon: why (the status code; the sub status refines it when it holds a value other than zero) and from where */
  statusField: field('winlog.event_data.Status'),
  subStatusField: field('winlog.event_data.SubStatus'),
  /** whether an audited attempt (a password change or reset) succeeded or failed: ECS event.outcome */
  outcomeField: field('event.outcome'),
  sourceIpField: field('winlog.event_data.IpAddress'),
  workstationField: field('winlog.event_data.WorkstationName'),
  /** the Windows event ids of each kind of account event */
  events: z.object({
    lockout: z.string().regex(/^\d{1,6}$/).default('4740'),
    failed_logon: z.string().regex(/^\d{1,6}$/).default('4625'),
    password_change: z.string().regex(/^\d{1,6}$/).default('4723'),
    password_reset: z.string().regex(/^\d{1,6}$/).default('4724'),
    disabled: z.string().regex(/^\d{1,6}$/).default('4725'),
    enabled: z.string().regex(/^\d{1,6}$/).default('4722'),
  }).strict().default({ lockout: '4740', failed_logon: '4625', password_change: '4723', password_reset: '4724', disabled: '4725', enabled: '4722' }),
  hostTerms: z.number().int().min(1).max(2000).default(100),
  groupTerms: z.number().int().min(1).max(50).default(5),
  detailShown: z.number().int().min(1).max(50).default(10),
}).strict().superRefine((a, ctx) => {
  const codes = Object.values(a.events);
  if (new Set(codes).size !== codes.length) ctx.addIssue({ code: 'custom', path: ['events'], message: 'each kind of account event needs its own event id (two kinds share one)' });
});

export const elasticConfigSchema = z.object({
  common: commonSchema,
  elastic: z.object({
    /** the cluster address, e.g. https://elastic.example.local:9200 */
    url: sourceUrlSchema,
    /** an API key (the file holds the base64 "id:key" value), or a user name and password; one of the two */
    apiKeyFile: z.string().min(1).optional(),
    usernameFile: z.string().min(1).optional(),
    passwordFile: z.string().min(1).optional(),
    requestTimeoutMs: z.number().int().min(500).max(120_000).default(20_000),
    /** largest answer read, in bytes */
    maxResponseBytes: z.number().int().min(10_000).max(100_000_000).default(20_000_000),
  }).strict().superRefine((e, ctx) => {
    const basic = e.usernameFile !== undefined || e.passwordFile !== undefined;
    if (e.apiKeyFile !== undefined && basic) ctx.addIssue({ code: 'custom', path: ['apiKeyFile'], message: 'give an API key or a user name and password, not both' });
    if (e.apiKeyFile === undefined && (e.usernameFile === undefined || e.passwordFile === undefined)) {
      ctx.addIssue({ code: 'custom', path: ['usernameFile'], message: 'give apiKeyFile, or usernameFile and passwordFile' });
    }
  }),
  logon: z.object({
    windows: windowsSchema.optional(),
    linux: linuxSchema.optional(),
  }).strict().refine((l) => l.windows !== undefined || l.linux !== undefined, 'configure at least one of windows, linux').optional(),
  events: eventsSchema.optional(),
  accountEvents: accountEventsSchema.optional(),
  /** host names (first label, any case) of domain controllers; a logon row on one of them is marked, because a controller sees the logons of the domain's accounts */
  domainControllers: z.array(z.string().regex(/^[A-Za-z0-9_-]{1,63}$/)).max(200).default([]),
  maxWindowDays: z.number().int().min(1).max(366).default(31),
  /** most rows (hosts, accounts, records) listed in one answer */
  listShown: z.number().int().min(1).max(500).default(50),
  /** a Linux read keeps 3 seconds of this for the questions after the pages (what the source holds, closing the read view) */
  toolTimeoutMs: z.number().int().min(4000).max(180_000).default(30_000),
}).strict().refine((c) => c.logon !== undefined || c.events !== undefined || c.accountEvents !== undefined, 'configure at least one of logon, events, accountEvents');

export type ElasticConfig = z.infer<typeof elasticConfigSchema>;
export type WindowsRules = z.infer<typeof windowsSchema>;
export type LinuxRules = z.infer<typeof linuxSchema>;
export type EventsConfig = z.infer<typeof eventsSchema>;
export type EventsWindows = z.infer<typeof eventsWindows>;
export type EventsLinux = z.infer<typeof eventsLinux>;
export type EventsEsxi = z.infer<typeof esxiSchema>;
export type AccountEventsConfig = z.infer<typeof accountEventsSchema>;
