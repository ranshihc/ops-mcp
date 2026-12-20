// elastic-logs tools (read only): successful logons of one account (on which hosts) and on one host (by which accounts),
// from Windows event records and Linux sshd lines held in Elasticsearch. Search and point-in-time requests only, with
// fixed templates; every value a caller gives is a value inside a request body, never part of a query text or a path.
// Scopes: "logsources" (windows, linux) limits which log sources a caller may read; "hosts" limits the hosts a caller may
// ask about. A caller restricted to some hosts may not ask by account, because that answer lists hosts.
import { z } from 'zod';
import { ToolError } from '../../../shared/src/errors.ts';
import { isIpv4, nameOrIp, oneOf, timeWindow } from '../../../shared/src/params.ts';
import { baseResult, errorResult, exactCount, lowerBoundCount, settleStatus, type ToolResult } from '../../../shared/src/result.ts';
import type { ToolContext, ToolDef } from '../../../shared/src/server.ts';
import { guardRefusal, type Deadline, type EsClient, type EsPage } from './client.ts';
import type { ElasticConfig } from './config.ts';
import {
  assembleLinux, assembleWindows, failedPart, lastSort, linObserveBody, linPageBody, parseAccount, readDone, winMainBody, winObserveBody,
  type Direction, type LinuxRead, type LogonAsk, type SortValue, type SourcePart,
} from './logons.ts';

const SYSTEM = 'elasticsearch';
const API = 'search';
type SourceName = 'windows' | 'linux';
/** time kept back from the tool deadline for the questions after the reads (what the source holds at all, closing the read view) */
const RESERVE_MS = 3000;
/** the longest the close of a read view is waited for */
const CLOSE_MS = 2000;
/** a page is not started with less time left than this */
const MIN_PAGE_MS = 800;
const FAILED_PAGE: EsPage = { ok: false, parsed: false, status: 0, reasons: ['the request failed'], aggregations: null, hits: [], total: null, pitId: null };

const windowInput = z.object({
  last: z.string().max(8).optional().describe('e.g. "24h", "7d"; or give start and end'),
  start: z.string().max(40).optional().describe('ISO 8601 with zone'),
  end: z.string().max(40).optional().describe('ISO 8601 with zone'),
}).strict();

export function logonTools(cfg: ElasticConfig, client: EsClient): ToolDef[] {
  const lc = cfg.logon;
  if (lc === undefined) return [];
  const configured: SourceName[] = [...(lc.windows ? ['windows' as const] : []), ...(lc.linux ? ['linux' as const] : [])];
  const init = (ctx: ToolContext) => ({ requestId: ctx.requestId, system: SYSTEM, api: API });
  const sourceArg = z.enum(['both', ...configured] as [string, ...string[]]).optional()
    .describe(`which log source: ${configured.join(', ')}, or both (default)`);

  /** a deadline for the reads: the tool's own minus the time kept for the questions that follow */
  const readDeadline = (ctx: ToolContext): Deadline => ({ signal: ctx.signal, remainingMs: () => ctx.remainingMs() - RESERVE_MS });
  const lateDeadline = (ctx: ToolContext): Deadline => ({ signal: ctx.signal, remainingMs: () => ctx.remainingMs() - 300 });

  async function windowsPart(ask: LogonAsk, ctx: ToolContext): Promise<SourcePart> {
    const w = lc?.windows as NonNullable<NonNullable<ElasticConfig['logon']>['windows']>;
    try {
      const main = await client.search(w.index, winMainBody(w, ask), lateDeadline(ctx));
      if (!main.ok) return assembleWindows(w, ask, main, null, cfg.domainControllers, cfg.listShown);
      let observe: EsPage | null = null;
      if (ctx.remainingMs() > MIN_PAGE_MS) {
        try { observe = await client.search(w.index, winObserveBody(w, ask), lateDeadline(ctx)); } catch (e) { if (!(e instanceof ToolError)) throw e; observe = FAILED_PAGE; }
      }
      return assembleWindows(w, ask, main, observe, cfg.domainControllers, cfg.listShown);
    } catch (e) {
      if (e instanceof ToolError) return failedPart('windows', { code: e.code, message: e.message });
      throw e;
    }
  }

  async function linuxPart(ask: LogonAsk, ctx: ToolContext): Promise<SourcePart> {
    const l = lc?.linux as NonNullable<NonNullable<ElasticConfig['logon']>['linux']>;
    const d = readDeadline(ctx);
    const read: LinuxRead = { pit: false, closed: null, reads: [], stopped: false, stalled: false, firstError: null, observe: null };
    let pit: string | null = null;
    try {
      pit = await client.openPit(l.index, l.pitKeepAlive, d);
    } catch (e) {
      if (!(e instanceof ToolError)) throw e;
      if (e.code === 'timeout') return failedPart('linux', { code: e.code, message: e.message });
    }
    read.pit = pit !== null;
    let after: SortValue | null = null;
    const maxPages = Math.ceil(l.maxRecords / l.pageSize) + 2;
    try {
      for (let n = 0; n < maxPages; n++) {
        if (read.reads.length && d.remainingMs() < MIN_PAGE_MS) { read.stopped = true; break; }
        let page: EsPage;
        try {
          const got = read.reads.reduce((n, p) => n + (p?.hits.length ?? 0), 0);
          const body = linPageBody(l, ask, after, pit, l.maxRecords - got);
          page = pit !== null ? await client.searchPit(body, d) : await client.search(l.index, body, d);
        } catch (e) {
          if (!(e instanceof ToolError)) throw e;
          read.reads.push(null);
          read.firstError ??= { code: e.code, message: e.message };
          break;
        }
        read.reads.push(page);
        if (page.pitId !== null && pit !== null) pit = page.pitId;
        if (readDone(l, read.reads)) break;
        after = lastSort(page);
        if (after === null) { read.stalled = true; break; }
      }
      if (!read.reads.length) read.stopped = true;
    } finally {
      if (pit !== null) {
        // The close is tried even when the reads used their time (the read view holds index segments open until it expires), but it
        // never waits past the tool's own deadline: the Windows answer and the pages already read must still be delivered.
        const budget = Math.min(CLOSE_MS, ctx.remainingMs() - 400);
        const closeD = (ms: number): Deadline => ({ signal: AbortSignal.timeout(ms), remainingMs: () => ms });
        if (budget >= 200) {
          try { read.closed = await client.closePit(pit, closeD(budget)); } catch { read.closed = false; }
        } else {
          // no time to wait for the answer: ask once and say it is unconfirmed
          void client.closePit(pit, closeD(CLOSE_MS)).catch(() => false);
          read.closed = false;
        }
      }
    }
    if (ask.direction === 'by_host' && ctx.remainingMs() > MIN_PAGE_MS) {
      try { read.observe = await client.search(l.index, linObserveBody(l, ask), lateDeadline(ctx)); } catch (e) { if (!(e instanceof ToolError)) throw e; read.observe = FAILED_PAGE; }
    }
    return assembleLinux(l, ask, read, cfg.domainControllers, cfg.listShown);
  }

  async function logons(direction: Direction, args: Record<string, unknown>, ctx: ToolContext): Promise<ToolResult> {
    const account = direction === 'by_account' ? parseAccount(args.account) : null;
    const host = direction === 'by_host' ? nameOrIp(args.host, 'host').value : null;
    const pw = timeWindow(args.window, cfg.maxWindowDays);
    const wanted: SourceName[] = args.source === undefined || args.source === 'both' ? configured : [oneOf(args.source, configured, 'source')];

    const hostScope = ctx.caller.scopePatterns('hosts');
    if (hostScope !== null) {
      if (direction === 'by_account') throw new ToolError('denied', 'scope_not_granted', 'this caller may read the logons of some hosts only, so it may not ask by account (the answer lists hosts)');
      if (isIpv4(host as string)) throw new ToolError('denied', 'scope_not_granted', 'this caller may read the logons of some hosts only, so it must ask by host name, not by address');
      if (!ctx.caller.allowsScope('hosts', host as string)) throw new ToolError('denied', 'scope_not_granted', 'this caller may not ask about this host');
    }
    const allowed = wanted.filter((s) => ctx.caller.allowsScope('logsources', s));
    if (!allowed.length) throw new ToolError('denied', 'scope_not_granted', 'this caller may not read the requested log source');
    const denied = wanted.filter((s) => !allowed.includes(s));

    const ask: LogonAsk = { direction, account, host, window: pw.effective, exactHost: hostScope !== null };
    const parts = await Promise.all(allowed.map((s) => (s === 'windows' ? windowsPart(ask, ctx) : linuxPart(ask, ctx))));

    const usable = parts.filter((p) => p.status === 'ok');
    if (!usable.length) {
      const first = parts[0]?.error as { code: string; message: string };
      return parts.length === 1
        ? errorResult(init(ctx), 'failed', first.code, first.message)
        : errorResult(init(ctx), 'failed', 'source_all_failed', `every log source failed: ${parts.map((p) => `${p.source}: ${p.error?.code}`).join(', ')}`);
    }
    const r = baseResult(init(ctx));
    for (const p of usable) r.facts.push(...p.facts);
    const failed = parts.length - usable.length;
    const known = usable.filter((p) => p.count.value !== null);
    const total = known.reduce((n, p) => n + (p.count.value as number), 0);
    const unit = 'successful logons';
    const population = usable.map((p) => (p.source === 'windows' ? 'Windows: logon types of a person (not network logons, not system or computer accounts)' : 'Linux: sshd accepted logins')).join('; ');
    const allExact = failed === 0 && denied.length === 0 && known.length === usable.length && usable.every((p) => p.count.precision === 'exact');
    r.count = known.length ? (allExact ? exactCount(total, unit, population) : lowerBoundCount(total, unit, population)) : { value: null, precision: 'unknown', unit };
    const incomplete = usable.some((p) => !p.complete);
    r.coverage = {
      source: failed || denied.length || incomplete ? 'partial' : 'unknown',
      reason: failed || denied.length || incomplete
        ? 'not every requested log source was read completely'
        : 'this holds what the log sources contain; a host that sends no logs shows no logons',
      targets: {
        asked: wanted.length, queried: usable.length, failed, notAttempted: denied.length,
        items: [
          ...parts.map((p) => ({ source: p.source, status: p.status === 'ok' ? 'ok' : 'failed', ...(p.error ? { code: p.error.code } : {}) })),
          ...denied.map((s) => ({ source: s, status: 'not_attempted', code: 'scope_not_granted' })),
        ],
      },
      truncated: { byRows: usable.some((p) => p.truncated.byRows), byBytes: false, byTime: usable.some((p) => p.truncated.byTime), byPages: false },
    };
    for (const p of parts) if (p.error) r.limitations.push(`${p.source}: not read (${p.error.code}): ${p.error.message}`);
    if (denied.length) r.limitations.push(`not read, no scope for it: ${denied.join(', ')}`);
    for (const p of usable) r.limitations.push(...p.limitations);
    if (pw.clipped) r.limitations.push('the requested end is in the future; the window ends now');
    r.limitations.push('A count is of the records the log sources hold for the window; a host that sends no logs shows no logons, which is not proof that nobody logged on');
    const lasts = usable.map((p) => p.lastAt).filter((t): t is string => !!t).sort();
    r.time = { kind: 'window', window: { requested: pw.requested, effective: pw.effective, timezone: 'UTC' }, dataRange: { first: null, last: lasts.length ? (lasts[lasts.length - 1] as string) : null } };
    return settleStatus(r);
  }

  const common = { system: SYSTEM, timeoutMs: cfg.toolTimeoutMs };
  return guardRefusal([
    {
      ...common,
      name: 'logons_by_account',
      title: 'Successful logons of an account',
      description: 'On which hosts did this account log on successfully in a time window? Windows: counts of logons of a person (console, unlock, remote desktop, cached) and, apart, network logons, per host with the latest time. Linux: sshd accepted logins per host. Counts are exact only when the status is ok and the count precision is exact; a partial answer is a lower bound.',
      inputSchema: {
        account: z.string().max(256).describe('sign-in name: jdoe, DOMAIN\\jdoe or jdoe@example.local'),
        window: windowInput,
        source: sourceArg,
      },
      handler: (args, ctx) => logons('by_account', args, ctx),
    },
    {
      ...common,
      name: 'logons_by_host',
      title: 'Successful logons on a host',
      description: 'Which accounts logged on to this host successfully in a time window, with counts and the latest time? Also says whether the host sent any Windows or Linux records in the window at all. Counts are exact only when the status is ok and the count precision is exact; a partial answer is a lower bound.',
      inputSchema: {
        host: z.string().max(253).describe('host name, FQDN or IPv4 address'),
        window: windowInput,
        source: sourceArg,
      },
      handler: (args, ctx) => logons('by_host', args, ctx),
    },
  ], client);
}
