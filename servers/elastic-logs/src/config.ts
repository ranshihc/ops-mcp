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
}).strict();

const linuxSchema = z.object({
  index: indexSchema,
  timeField: field('@timestamp'),
  hostField: field('host.name'),
  ipField: field('host.ip'),
  messageField: field('message'),
  /** an account matching this is searched by the phrase "for <account> from" (it narrows the read); any other account is found by the program */
  accountPhrase: z.string().min(1).max(100).default('^[A-Za-z0-9_]+$'),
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
  }).strict().refine((l) => l.windows !== undefined || l.linux !== undefined, 'configure at least one of windows, linux'),
  /** host names (first label, any case) of domain controllers; a logon row on one of them is marked, because a controller sees the logons of the domain's accounts */
  domainControllers: z.array(z.string().regex(/^[A-Za-z0-9_-]{1,63}$/)).max(200).default([]),
  maxWindowDays: z.number().int().min(1).max(366).default(31),
  /** most rows (hosts, accounts, records) listed in one answer */
  listShown: z.number().int().min(1).max(500).default(50),
  /** a Linux read keeps 3 seconds of this for the questions after the pages (what the source holds, closing the read view) */
  toolTimeoutMs: z.number().int().min(4000).max(180_000).default(30_000),
}).strict();

export type ElasticConfig = z.infer<typeof elasticConfigSchema>;
export type WindowsRules = z.infer<typeof windowsSchema>;
export type LinuxRules = z.infer<typeof linuxSchema>;
