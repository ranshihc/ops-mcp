// inventory-sql tools: asset registry lookups over deployer-configured PostgreSQL views (read only).
import { createHash } from 'node:crypto';
import { z } from 'zod';
import { CURSOR_HELP } from '../../../shared/src/cursor.ts';
import { ToolError } from '../../../shared/src/errors.ts';
import { nameOrIp, plainText, timeWindow } from '../../../shared/src/params.ts';
import {
  baseResult, errorResult, exactCount, fitToBytes, noTruncation, settleStatus, stripControl, type ToolResult, type CoverageSource,
} from '../../../shared/src/result.ts';
import type { ToolContext, ToolDef } from '../../../shared/src/server.ts';
import type { InventoryConfig, ViewConfig } from './config.ts';
import type { Db, Row, RunStatement } from './db.ts';
import {
  countSql, HISTORY_CANDIDATES, HISTORY_PERIOD_ROWS, historySql, listSql, relationSql, resolveSql, SIMILAR_NAMES, similarSql, syncSql, type Filter, type ScopeKey,
} from './sql.ts';

const SYSTEM = 'postgresql';
const SCOPE = 'views';
const HISTORY_ID = 'history';

const scalar = z.union([z.string().max(256), z.number(), z.boolean()]);
const filterOf = (valueHelp: string) => z.object({
  field: z.string().max(63).describe('a field of the view'),
  // rc.17: empty / not_empty ask for rows with or without a value, so value is optional (required by every other op)
  op: z.enum(['eq', 'in', 'contains', 'gt', 'gte', 'lt', 'lte', 'empty', 'not_empty']).describe('empty / not_empty: the field has no value (null, or "" for text) / has one; give no value with them'),
  value: z.union([scalar, z.array(scalar).max(200)]).optional().describe(valueHelp),
}).strict();
const windowInput = z.object({
  last: z.string().max(8).optional().describe('e.g. "24h", "7d"; or give start and end'),
  start: z.string().max(40).optional().describe('ISO 8601 with zone'),
  end: z.string().max(40).optional().describe('ISO 8601 with zone'),
}).strict();

function iso(v: unknown): string | null {
  if (v instanceof Date) return v.toISOString();
  if (typeof v === 'string' && Number.isFinite(Date.parse(v))) return new Date(Date.parse(v)).toISOString();
  return null;
}
function num(v: unknown): number {
  const n = Number(v);
  if (!Number.isSafeInteger(n) || n < 0) throw new ToolError('failed', 'source_shape', 'the database returned an unexpected count');
  return n;
}
function one(rows: Row[]): Row {
  const r = rows[0];
  if (!r) throw new ToolError('failed', 'source_shape', 'the database returned no row');
  return r;
}

const SYNC_DETAILS = 5;
/** The reasons a sync coverage is not full: each listed while they are few; when many, how many of each kind, with the
 *  first few as examples, so the reason stays short however many scopes are involved. */
function syncSummary(unknown: string[], bad: string[]): string {
  const all = [...unknown, ...bad];
  if (all.length <= SYNC_DETAILS) return all.join('; ');
  const kinds = [unknown.length ? `${unknown.length} cannot be confirmed` : '', bad.length ? `${bad.length} failed or are out of date` : ''].filter(Boolean).join(' and ');
  return `${all.length} sync scopes are not complete (${kinds}); for example: ${all.slice(0, SYNC_DETAILS).join('; ')}; ${all.length - SYNC_DETAILS} more not listed`;
}

/** When each involved scope last completed, oldest first (the answer is as old as its oldest scope); when many, the
 *  first few and how many more, all of them later. */
const days = (n: number) => (n === 1 ? '1 day' : `${n} days`);
function syncTimes(done: { scope: string; at: string }[]): string {
  const all = [...done].sort((x, y) => x.at.localeCompare(y.at) || x.scope.localeCompare(y.scope)).map((d) => `${d.scope} at ${d.at}`);
  if (all.length <= SYNC_DETAILS) return all.join(', ');
  return `${all.slice(0, SYNC_DETAILS).join(', ')} and ${all.length - SYNC_DETAILS} more scopes, all later`;
}

/** The identity of a scope: its full kind and name, never shortened or trimmed. */
const scopeKey = (k: unknown, n: unknown) => JSON.stringify([k == null || k === '' ? null : String(k), n == null ? null : String(n)]);
/** A scope as the reader sees it: kind and name, each shortened when long. A shortened part ends with "…#" and a short
 *  digest of the full value, and a name with surrounding spaces or control characters is quoted, so two different scopes
 *  never read the same. */
function scopePart(v: unknown, max: number): string {
  const s = String(v);
  const shown = s.length > max ? `${s.slice(0, max)}…#${createHash('sha256').update(s).digest('hex').slice(0, 8)}` : s;
  // eslint-disable-next-line no-control-regex
  return /^\s|\s$|[\u0000-\u001f\u007f]/.test(s) ? JSON.stringify(shown) : shown;
}
const scopeLabel = (k: unknown, n: unknown) => [k == null || k === '' ? '' : scopePart(k, 32), n == null ? '' : scopePart(n, 64)].filter(Boolean).join(' ');

/** Completeness of the registry itself (not of the real world): from the sync status when configured. */
export function syncCompleteness(view: ViewConfig, rows: Row[], snapshotMs: number, requested: ScopeKey[] = []): { source: CoverageSource; reason: string } {
  const s = view.sync;
  if (!s) {
    return { source: view.declaredCompleteness, reason: view.completenessNote ?? (view.declaredCompleteness === 'full'
      ? 'the deployer declares this inventory complete; values are as recorded, not live'
      : 'this inventory does not record whether it is complete; values are as recorded, not live') };
  }
  if (!rows.length) return { source: 'unknown', reason: 'no active sync scope is recorded, so completeness cannot be confirmed' };
  const unknown: string[] = [], bad: string[] = [], done: { scope: string; at: string }[] = [];
  // scopes are compared by their full values (kind and name as the database holds them); label is only for the reader
  const known = new Set(rows.map((r) => scopeKey(r.kind, r.scope))), knownNames = new Set(rows.map((r) => scopeKey(null, r.scope)));
  // a scope that rows name but the sync status does not know is not confirmed (rows name it by kind and name, or by name)
  for (const k of requested) {
    const paired = Array.isArray(k);
    const [kd, nm] = paired ? k : [null, k];
    if (nm == null || nm === '') { unknown.push(`${kd ? `some ${scopeLabel(null, kd)} rows` : 'some rows'} name no sync scope`); continue; }
    if (paired && (kd == null || kd === '')) { unknown.push(`some rows of scope ${scopeLabel(null, nm)} name no kind of source`); continue; }
    if (!(paired ? known : knownNames).has(scopeKey(paired ? kd : null, nm))) unknown.push(`scope ${scopeLabel(kd, nm)} has no sync record`);
  }
  for (const r of rows) {
    const scope = scopeLabel(r.kind, r.scope);
    if (r.scope == null || r.scope === '' || r.state == null) { unknown.push(`scope ${r.scope == null || r.scope === '' ? '(none)' : scope} has no sync record`); continue; }
    if (r.active === false) { unknown.push(`scope ${scope} is no longer synced`); continue; }
    const at = iso(r.completed_at);
    const last = at ? ` (last complete sync ${at})` : '';
    if (String(r.state) !== s.successValue) { bad.push(`scope ${scope}: last sync ended as "${String(r.state).slice(0, 40)}"${last}`); continue; }
    if (!at) { unknown.push(`scope ${scope} has no complete sync`); continue; }
    if (snapshotMs - Date.parse(at) > s.withinDays * 86_400_000) { bad.push(`scope ${scope}: no complete sync for more than ${days(s.withinDays)}${last}`); continue; }
    done.push({ scope, at });
  }
  if (unknown.length) return { source: 'unknown', reason: syncSummary(unknown, bad) };
  if (bad.length) return { source: 'partial', reason: syncSummary([], bad) };
  return { source: 'full', reason: `every involved sync scope completed within ${days(s.withinDays)}; last complete sync: ${syncTimes(done)}; values are as of the last sync, not live` };
}

function viewFor(cfg: InventoryConfig, ctx: ToolContext, viewId: unknown): [string, ViewConfig] {
  const v = plainText(viewId, 'view', 63);
  const view = Object.hasOwn(cfg.views, v) ? cfg.views[v] : undefined;
  if (!view) throw new ToolError('invalid_param', 'unknown_view', `unknown view; use one of: ${Object.keys(cfg.views).join(', ')}`);
  if (!ctx.caller.allowsScope(SCOPE, v)) throw new ToolError('denied', 'scope_not_granted', 'this caller may not read this view');
  return [v, view];
}

function filtersOf(input: unknown, max: number): Filter[] {
  if (input === undefined) return [];
  if (!Array.isArray(input) || input.length > max) throw new ToolError('invalid_param', 'too_many_filters', `at most ${max} filters`);
  return input as Filter[];
}

/** rc.17: where the records of a view come from, from the configuration. A model asked when the inventory last synced
 *  read the sync times in one result and still asked every other view: the reason now says that its scopes are the ones
 *  that fill the view, which views share the same sync status, and for a view without sync that it has none. */
export function sourceNote(cfg: InventoryConfig, viewId: string, view: ViewConfig, mayRead: (viewId: string) => boolean): string {
  if (!view.sync) return 'no sync status is configured for this view, so this reason gives no sync time';
  const object = view.sync.object;
  const shared = Object.entries(cfg.views).filter(([id, v]) => id !== viewId && v.sync?.object === object && mayRead(id)).map(([id]) => id);
  return 'this view is filled by automatic sync; the sync scopes in this reason are the ones that fill it'
    + (shared.length ? `; views ${shared.join(', ')} are filled from the same sync status` : '');
}

async function withSync(run: RunStatement, cfg: InventoryConfig, ctx: ToolContext, viewId: string, view: ViewConfig, scopesJson: unknown, snapshotMs: number) {
  const note = sourceNote(cfg, viewId, view, (id) => ctx.caller.allowsScope(SCOPE, id));
  const said = (c: { source: CoverageSource; reason: string }) => ({ source: c.source, reason: `${c.reason}; ${note}` });
  if (!view.sync) return said(syncCompleteness(view, [], snapshotMs));
  const scopes: ScopeKey[] = Array.isArray(scopesJson)
    ? scopesJson.map((x): ScopeKey => (Array.isArray(x) ? [x[0] == null ? null : String(x[0]), x[1] == null ? null : String(x[1])] : x == null ? null : String(x))) : [];
  return said(syncCompleteness(view, await run(syncSql(cfg.schema, view, scopes)), snapshotMs, scopes));
}

/** The deployer's sentences for the noted values a result filters on or holds (in its rows or group keys), each once:
 *  first those of the filter values, then those of the other values held, each part in the order of the configuration;
 *  then what one row of the view is. An eq / in filter on a string field matches regardless of case, as the SQL does. */
export function valueNotesFor(view: ViewConfig, objects: unknown[], filters: Filter[], withRowNote: boolean): string[] {
  const notes = view.valueNotes ?? {};
  const held = new Map<string, Set<string>>(), asked = new Map<string, Set<string>>();
  const mark = (to: Map<string, Set<string>>, field: string, v: unknown, lower: boolean) => {
    if (v === null || v === undefined || typeof v === 'object') return;
    let set = to.get(field);
    if (!set) to.set(field, (set = new Set()));
    set.add(lower ? String(v).toLowerCase() : String(v));
  };
  for (const o of objects) {
    if (!o || typeof o !== 'object') continue;
    for (const f of Object.keys(notes)) if (Object.hasOwn(o, f)) mark(held, f, (o as Record<string, unknown>)[f], false);
  }
  for (const f of filters) {
    if (!Object.hasOwn(notes, f.field) || (f.op !== 'eq' && f.op !== 'in')) continue;
    for (const v of Array.isArray(f.value) ? f.value : [f.value]) mark(asked, f.field, v, view.fields[f.field] === 'string');
  }
  const isAsked = (field: string, value: string) => asked.get(field)?.has(view.fields[field] === 'string' ? value.toLowerCase() : value) === true;
  const out: string[] = [];
  for (const askedPart of [true, false]) {
    for (const [field, byValue] of Object.entries(notes)) {
      for (const [value, text] of Object.entries(byValue)) {
        const a = isAsked(field, value);
        if (askedPart ? a : !a && held.get(field)?.has(value)) out.push(`${field} "${value}": ${text}`);
      }
    }
  }
  if (withRowNote && view.rowNote) out.push(view.rowNote);
  return out;
}

const bytesOf = (r: ToolResult) => Buffer.byteLength(JSON.stringify(stripControl(r)), 'utf8');

/** Largest i in [lo, hi] for which ok(i) holds, assuming ok is true up to some i and false after; lo when none does. */
function largestFrom(lo: number, hi: number, ok: (i: number) => boolean): number {
  while (lo < hi) {
    const mid = Math.ceil((lo + hi) / 2);
    if (ok(mid)) lo = mid; else hi = mid - 1;
  }
  return lo;
}

/**
 * Fit a result whose value notes depend on which rows (or groups, or candidates) it delivers. `build(k, notes)` returns
 * the whole result when only the first k of `total` items are delivered, carrying `notes`; `notesAt(k)` gives the notes
 * of exactly those k items and of the filters. The largest k that fits the byte budget is delivered, so a cursor built
 * for k never skips an item and a note never speaks of an item that was left out. When even the fewest items (one, or
 * none if `emptyOk`) do not fit with all their notes, notes are left out from the end and the result says how many;
 * when one item does not fit even without notes, that is a failed result asking for fewer fields.
 */
function fitNoted(total: number, maxBytes: number, notesAt: (k: number) => string[],
  build: (k: number, notes: string[]) => ToolResult, emptyOk: boolean): ToolResult {
  const make = (k: number, cap: number): ToolResult => {
    const all = notesAt(k);
    const shown = all.slice(0, cap);
    if (shown.length < all.length) shown.push(`${all.length - shown.length} of the ${all.length} value notes were left out by the ${maxBytes}-byte response limit; ask for fewer rows to see them`);
    return stripControl(build(k, shown)) as ToolResult;
  };
  const fits = (r: ToolResult) => bytesOf(r) <= maxBytes;
  const tooLarge = (r: ToolResult, code: string, message: string) =>
    errorResult({ requestId: r.requestId, system: r.source.system, ...(r.source.api ? { api: r.source.api } : {}) }, 'failed', code, message);
  // the whole result carries no cursor or cut note, so it can fit where a shorter cut one does not: try it first
  const whole = make(total, Number.POSITIVE_INFINITY);
  if (fits(whole)) return whole;
  const kMin = total > 0 && !emptyOk ? 1 : 0;
  let cap = Number.POSITIVE_INFINITY;
  if (kMin === total || !fits(make(kMin, cap))) {
    cap = largestFrom(0, notesAt(kMin).length, (c) => fits(make(kMin, c)));
    const capped = make(total, cap);
    if (fits(capped)) return capped;
    if (!fits(make(kMin, cap))) {
      return kMin === 1
        ? tooLarge(whole, 'row_too_large', `one record is larger than the ${maxBytes}-byte response limit; ask for fewer fields`)
        : tooLarge(whole, 'response_too_large', `even the shortest answer is larger than the ${maxBytes}-byte response limit; ask with narrower filters`);
    }
  }
  // the whole result does not fit (checked above): the largest cut one that does
  return make(largestFrom(kMin, Math.max(kMin, total - 1), (k) => fits(make(k, cap))), cap);
}

function staleNote(view: ViewConfig, stale: number): string[] {
  return view.freshness && stale > 0 ? [`${stale} matching records were not confirmed within ${view.freshness.staleDays} days`] : [];
}

export function inventoryTools(cfg: InventoryConfig, db: Db): ToolDef[] {
  const L = cfg.limits;
  const viewList = Object.entries(cfg.views).map(([id, v]) => `${id} (${v.label}: ${Object.keys(v.fields).filter((f) => !v.hiddenFields.includes(f)).join(', ')})`).join('; ');
  // count_assets names the views without repeating their fields when every caller that sees count_assets also sees
  // list_assets (whose description lists them); otherwise it keeps the full list
  const sees = (c: { tools: string[] }, t: string) => !cfg.common.disabledTools.includes(t) && (c.tools.includes('*') || c.tools.includes(t));
  const listShown = cfg.common.callers.every((c) => !sees(c, 'count_assets') || sees(c, 'list_assets'));
  // the values that carry a note, by name only (the sentence comes with a result that holds the value), so a filter can use them
  const noted = Object.entries(cfg.views).filter(([, v]) => v.valueNotes && Object.keys(v.valueNotes).length)
    .map(([id, v]) => `${id} ${Object.entries(v.valueNotes!).map(([f, byValue]) => `${f}=${Object.keys(byValue).join('|')}`).join(', ')}`);
  const filterInput = filterOf('a single value, or a list for "in"'
    + (noted.length ? `. Special values (the result explains them): ${noted.join('; ')}` : ''));
  const countViews = listShown ? `${Object.keys(cfg.views).join(', ')} (fields as listed in list_assets)` : viewList;
  const defaults = Object.entries(cfg.views).filter(([, v]) => v.defaultFields).map(([id, v]) => `${id}: ${v.defaultFields!.join(', ')}`);
  const fieldsHelp = defaults.length
    ? `fields to return; when omitted: ${defaults.join('; ')}${defaults.length < Object.keys(cfg.views).length ? '; other views: all visible fields' : ''}. Name any other visible field to get it`
    : 'fields to return (default: all visible)';
  const relList = Object.entries(cfg.relations).map(([id, r]) => `${id} (${r.label})`).join('; ');
  // the deployer's guide of each view, after the view list (a label is a short name; a guide may be a few sentences)
  const guides = Object.entries(cfg.views).filter(([, v]) => v.guide).map(([id, v]) => ` About ${id}: ${v.guide}`).join('');
  // rc.17: which views automatic sync fills and which have no sync status, said once from the configuration, so a model asked
  // when the inventory last synced makes one call instead of one per view (left out when no view has sync)
  const synced = Object.entries(cfg.views).filter(([, v]) => v.sync).map(([id]) => id);
  const noSync = Object.entries(cfg.views).filter(([, v]) => !v.sync).map(([id]) => id);
  const syncObjects = new Set(Object.values(cfg.views).flatMap((v) => (v.sync ? [v.sync.object] : [])));
  const syncLine = synced.length
    ? ` Views filled by automatic sync: ${synced.join(', ')}${synced.length > 1 && syncObjects.size === 1 ? ' (one shared sync status)' : ''}`
      + `${noSync.length ? `; no sync status configured: ${noSync.join(', ')}` : ''}; any result of a synced view gives the last complete sync time of each sync scope in coverage.reason.`
    : '';
  const common = { system: SYSTEM, timeoutMs: L.toolTimeoutMs };
  const init = (ctx: ToolContext) => ({ requestId: ctx.requestId, system: SYSTEM, api: 'sql' });
  const tx = <T>(ctx: ToolContext, fn: (run: RunStatement) => Promise<T>) => db.readOnly(Math.min(L.statementTimeoutMs, ctx.remainingMs()), fn);

  const tools: ToolDef[] = [
    {
      ...common,
      name: 'resolve_asset',
      title: 'Resolve an asset by name or IP',
      description: 'Find which registered asset(s) a host name, FQDN or IPv4 address refers to, across the inventory views. '
        + 'Use this first when a question names a machine. Returns candidates; "ambiguous" means several different assets match and the user must choose.',
      inputSchema: {
        name_or_ip: z.string().max(253).describe('host name, FQDN or IPv4 address'),
        view: z.string().max(63).optional().describe(`limit the search to one view: ${Object.keys(cfg.views).join(', ')}`),
      },
      async handler(args, ctx) {
        const t = nameOrIp(args.name_or_ip);
        let views = Object.entries(cfg.views).filter(([id]) => ctx.caller.allowsScope(SCOPE, id));
        if (args.view !== undefined) views = [viewFor(cfg, ctx, args.view)];
        if (!views.length) throw new ToolError('denied', 'scope_not_granted', 'this caller may not read any view');
        const st = resolveSql({ schema: cfg.schema, views, value: t.value, kind: t.kind, limit: L.maxResolveRows });
        if (!st) throw new ToolError('unsupported', 'no_matching_fields', `no view can be searched by ${t.kind === 'ip' ? 'IP' : 'name'}`);
        // rc.17: when nothing matches a name, the similar names are read in the same transaction (one more statement)
        const { row, similar } = await tx(ctx, async (run) => {
          const row = one(await run(st));
          const sim = num(row.total) === 0 && t.kind === 'name' ? similarSql({ schema: cfg.schema, views, value: t.value, limit: SIMILAR_NAMES }) : null;
          return { row, similar: sim ? (one(await run(sim)).similar as Array<{ name: unknown; views: unknown }> | undefined) ?? [] : null };
        });
        const total = num(row.total), assets = num(row.assets), hits = (row.rows as Array<Record<string, unknown>>) ?? [];
        const snapshot = iso(row.snapshot);
        const r = baseResult(init(ctx));
        r.time = { kind: 'snapshot', observedAt: snapshot };
        // the identity itself may be a hidden column: candidates carry only a number per distinct asset
        const assetNo = new Map<string, number>();
        for (const h of hits) if (!assetNo.has(String(h.asset))) assetNo.set(String(h.asset), assetNo.size + 1);
        r.facts = hits.map((h) => ({ asset: assetNo.get(String(h.asset)), view: h.view, key: h.key, label: cfg.views[String(h.view)]?.label, stale: h.stale === true, values: h.values }));
        r.count = exactCount(total, 'matching records');
        r.coverage = { source: 'full', reason: 'searched every granted view that has name or IP fields; values are as recorded, not live', truncated: { ...noTruncation(), byRows: hits.length < total } };
        if (total === 0) {
          // rc.17: say which kinds of records were searched (a datastore or an account name is not looked for here), and
          // offer the similar names, or say there are none, so the model asks the user instead of searching on its own
          const searched = views.filter(([, v]) => (t.kind === 'ip' ? v.ipFields : v.nameFields).length).map(([, v]) => v.label);
          const close = (similar ?? []).map((s) => ({
            similarName: String(s.name),
            views: Array.isArray(s.views) ? s.views.map(String) : [],
          }));
          const tail = t.kind === 'ip' ? ''
            : close.length ? `. No exact match; similar names: ${close.map((s) => s.similarName).join(', ')} (ask which one is meant)`
              : '. No similar name either';
          return errorResult(init(ctx), 'not_found', 'not_in_inventory',
            `"${t.value}" is not in the granted inventory views (searched: ${searched.join(', ')}); this says nothing about whether it exists${tail}`,
            { time: r.time, coverage: r.coverage, count: exactCount(0, 'matching records'),
              facts: close.map((s) => ({ ...s, labels: s.views.map((v) => cfg.views[v]?.label ?? v) })) });
        }
        const viewsHit = new Set(hits.map((h) => String(h.view)));
        if (assets > 1) {
          // decided on every matching record (not only the listed ones); records of different views are one asset only
          // when a configured shared identity says so
          const unlinked = viewsHit.size > 1 && [...viewsHit].some((v) => !cfg.views[v]?.identityField);
          r.status = 'ambiguous';
          r.reason = { code: 'multiple_assets', message: `${assets} different assets match` + (unlinked ? ' (records in different views are not linked by a shared identity, so they count as different assets)' : '') + '; ask which one is meant, using the facts\' asset numbers' };
          if (hits.length < total) r.limitations.push(`only ${hits.length} of ${total} matching records are listed; ask for a more specific name or the IP`);
        } else if (viewsHit.size > 1) {
          r.limitations.push('the same asset appears in several views (linked by the shared identity); each record is listed');
        }
        const stale = hits.filter((h) => h.stale === true).length;
        if (stale) r.limitations.push(`${stale} candidate records were not confirmed recently`);
        // the notes speak only of the candidates actually delivered
        const notesAt = (k: number) => [...new Set(hits.slice(0, k).map((h) => String(h.view)))].flatMap((v) => {
          const vc = cfg.views[v];
          return vc ? valueNotesFor(vc, hits.slice(0, k).filter((x) => String(x.view) === v).map((x) => x.values), [], false) : [];
        });
        return fitNoted(hits.length, ctx.maxResponseBytes, notesAt, (k, notes) => {
          const out: ToolResult = { ...r, facts: r.facts.slice(0, k), limitations: [...r.limitations, ...notes] };
          if (k < hits.length) {
            out.coverage = { ...r.coverage, truncated: { ...r.coverage.truncated, byBytes: true } };
            out.limitations.push(`response cut to ${k} of ${hits.length} candidate records by the ${ctx.maxResponseBytes}-byte response limit`);
          }
          return settleStatus(out);
        }, true);
      },
    },
    {
      ...common,
      name: 'list_assets',
      title: 'List assets of an inventory view',
      description: `List records of one inventory view with optional filters. Views: ${viewList}. `
        + `count is the exact number of matching records; use next_cursor (nextCursor) to page.${syncLine}${guides}`,
      inputSchema: {
        view: z.string().max(63),
        filters: z.array(filterInput).max(L.maxFilters).optional(),
        fields: z.array(z.string().max(63)).max(50).optional().describe(fieldsHelp),
        order_by: z.object({ field: z.string().max(63), direction: z.enum(['asc', 'desc']) }).strict().optional(),
        // rc.18 (round 9 F1b, PF1ab: "list them all" without a limit gave the first 20 of 33 / 38)
        limit: z.number().int().min(1).max(1000).optional().describe(`rows per page, default ${L.defaultRows}, at most ${L.maxRows}; when the user asks for the whole list, give a limit up to ${L.maxRows}`),
        cursor: z.string().max(1024).optional().describe(CURSOR_HELP),
      },
      async handler(args, ctx) {
        const [viewId, view] = viewFor(cfg, ctx, args.view);
        const requested = (args.limit as number | undefined) ?? L.defaultRows;
        const limit = Math.min(requested, L.maxRows);
        const offset = args.cursor !== undefined ? ctx.cursors.decode(args.cursor, ctx.caller.name, 'list_assets', args) : 0;
        const filters = filtersOf(args.filters, L.maxFilters);
        const st = listSql({
          schema: cfg.schema, viewId, view, filters, select: (args.fields as string[] | undefined) ?? view.defaultFields ?? [],
          ...(args.order_by ? { orderBy: args.order_by as { field: string; direction: 'asc' | 'desc' } } : {}),
          limit, offset, maxIn: L.maxIn,
        });
        const { row, completeness } = await tx(ctx, async (run) => {
          const row = one(await run(st));
          const snap = Date.parse(iso(row.snapshot) ?? '') || Date.now();
          return { row, completeness: await withSync(run, cfg, ctx, viewId, view, row.scopes, snap) };
        });
        const total = num(row.total), rows = (row.rows as Row[]) ?? [];
        const r = baseResult(init(ctx));
        r.time = { kind: 'snapshot', observedAt: iso(row.snapshot) };
        r.facts = rows;
        r.count = exactCount(total, 'records', `records of view ${viewId} matching the filters`);
        r.coverage = { source: completeness.source, reason: completeness.reason, truncated: { ...noTruncation(), byRows: requested > L.maxRows && offset + rows.length < total } };
        if (requested > L.maxRows) r.limitations.push(`page size capped at ${L.maxRows}`);
        r.limitations.push(...staleNote(view, num(row.stale)), ...(view.rowNote ? [view.rowNote] : []));
        // the cursor continues after the last row actually delivered (rows may be held back by the byte budget), and the
        // notes are those of the delivered rows and of the filters
        return fitNoted(rows.length, ctx.maxResponseBytes, (k) => valueNotesFor(view, rows.slice(0, k), filters, false), (k, notes) => {
          const out: ToolResult = {
            ...r, facts: rows.slice(0, k), limitations: [...r.limitations, ...notes],
            nextCursor: offset + k < total ? ctx.cursors.encode(ctx.caller.name, 'list_assets', args, offset + k) : null,
          };
          if (k < rows.length) {
            out.coverage = { ...r.coverage, truncated: { ...r.coverage.truncated, byBytes: true } };
            out.limitations.push(`this page holds ${k} of the ${rows.length} rows asked for because of the ${ctx.maxResponseBytes}-byte response limit; nextCursor continues with the next row`);
          }
          return settleStatus(out);
        }, false);
      },
    },
    {
      ...common,
      name: 'count_assets',
      title: 'Count assets of an inventory view',
      description: 'Count records of one inventory view, optionally grouped by up to 2 fields. It returns counts: the total, or the '
        + `count of each group with the group's values; only the ${L.maxGroups} largest groups are listed. `
        + (listShown ? 'To list records (names, IPs, a table), use list_assets. ' : '')
        + `Views: ${countViews}.${syncLine}${guides}`,
      inputSchema: {
        view: z.string().max(63),
        filters: z.array(filterInput).max(L.maxFilters).optional(),
        group_by: z.array(z.string().max(63)).max(2).optional(),
      },
      async handler(args, ctx) {
        const [viewId, view] = viewFor(cfg, ctx, args.view);
        const groupBy = (args.group_by as string[] | undefined) ?? [];
        const filters = filtersOf(args.filters, L.maxFilters);
        const st = countSql({ schema: cfg.schema, view, filters, groupBy, maxGroups: L.maxGroups, maxIn: L.maxIn });
        const { row, completeness } = await tx(ctx, async (run) => {
          const row = one(await run(st));
          const snap = Date.parse(iso(row.snapshot) ?? '') || Date.now();
          return { row, completeness: await withSync(run, cfg, ctx, viewId, view, row.scopes, snap) };
        });
        const groups = (row.groups as Array<{ key: unknown; count: unknown }>) ?? [];
        const groupTotal = num(row.group_total);
        const r = baseResult(init(ctx));
        r.time = { kind: 'snapshot', observedAt: iso(row.snapshot) };
        r.facts = groups.map((g) => ({ group: g.key, count: num(g.count) }));
        r.count = exactCount(num(row.total), 'records', `records of view ${viewId} matching the filters`);
        r.coverage = { source: completeness.source, reason: completeness.reason, truncated: { ...noTruncation(), byRows: groupTotal > groups.length } };
        if (groupTotal > groups.length) r.limitations.push(`only the ${groups.length} largest of ${groupTotal} groups are listed; the total count is exact`);
        r.limitations.push(...staleNote(view, num(row.stale)), ...(view.rowNote ? [view.rowNote] : []));
        // groups that do not fit the byte budget are left out (the total stays exact); notes follow the groups delivered
        return fitNoted(groups.length, ctx.maxResponseBytes, (k) => valueNotesFor(view, groups.slice(0, k).map((g) => g.key), filters, false), (k, notes) => {
          const out: ToolResult = { ...r, facts: r.facts.slice(0, k), limitations: [...r.limitations, ...notes] };
          if (k < groups.length) {
            out.coverage = { ...r.coverage, truncated: { ...r.coverage.truncated, byBytes: true } };
            out.limitations.push(`only ${k} of the ${groups.length} listed groups fit the ${ctx.maxResponseBytes}-byte response limit; the total count is exact`);
          }
          return settleStatus(out);
        }, true);
      },
    },
  ];

  if (Object.keys(cfg.relations).length) {
    tools.push({
      ...common,
      name: 'asset_relations',
      title: 'Related records of an asset',
      description: `Records related to an asset by name or IP through a configured relation. Relations: ${relList}.`,
      inputSchema: {
        relation: z.string().max(63),
        name_or_ip: z.string().max(253),
      },
      async handler(args, ctx) {
        const relId = plainText(args.relation, 'relation', 63);
        const rel = Object.hasOwn(cfg.relations, relId) ? cfg.relations[relId] : undefined;
        if (!rel) throw new ToolError('invalid_param', 'unknown_relation', `unknown relation; use one of: ${Object.keys(cfg.relations).join(', ')}`);
        if (!ctx.caller.allowsScope(SCOPE, relId)) throw new ToolError('denied', 'scope_not_granted', 'this caller may not read this relation');
        const t = nameOrIp(args.name_or_ip);
        const st = relationSql(cfg.schema, rel, t.value, t.kind, L.maxRows);
        if (!st) throw new ToolError('unsupported', 'no_matching_fields', `this relation cannot be searched by ${t.kind === 'ip' ? 'IP' : 'name'}`);
        const row = one(await tx(ctx, (run) => run(st)));
        const total = num(row.total), rows = (row.rows as Row[]) ?? [];
        const r = baseResult(init(ctx));
        r.time = { kind: 'snapshot', observedAt: iso(row.snapshot) };
        r.facts = rows;
        r.count = exactCount(total, 'relation rows', 'rows of the relation for this asset (rows are not assets)');
        r.coverage = { source: 'unknown', reason: 'relations are as recorded in the inventory, not verified live', truncated: { ...noTruncation(), byRows: rows.length < total } };
        if (rel.rule) r.limitations.push(rel.rule);
        if (total === 0) return errorResult(init(ctx), 'not_found', 'no_relation', `no ${rel.label} record for "${t.value}"`, { time: r.time });
        return r;
      },
    });
  }

  const h = cfg.history;
  if (h) {
    const historyTool = (name: 'location_history' | 'host_vm_history', by: 'guest' | 'host'): ToolDef => {
      const subjArg = by === 'guest' ? 'vm' : 'host';
      const keyArg = by === 'guest' ? 'vm_key' : 'host_key';
      const who = by === 'guest' ? 'VM' : 'host';
      return {
        ...common,
        name,
        title: by === 'guest' ? 'Where a VM was hosted over a period' : 'Which VMs a host carried over a period',
        description: (by === 'guest'
          ? 'Segments of the hosts a VM (guest) was registered on during a time window.'
          : 'VMs (guests) registered on a host during a time window, with their segments.')
          + ` Source: ${h.label}.${h.basis ? ' ' + h.basis : ''} Not live placement. `
          + `"ambiguous" means several ${who}s carried this name in the window, or none did and it was carried only at other times: ask which one is meant, then call again with ${keyArg}.`,
        inputSchema: {
          [subjArg]: z.string().max(253).describe(by === 'guest' ? 'VM name or IPv4' : 'host name'),
          [keyArg]: z.string().max(256).optional().describe(`the key of one ${who}, from the candidates of an earlier ambiguous answer`),
          window: windowInput,
        },
        async handler(args, ctx) {
          if (!ctx.caller.allowsScope(SCOPE, HISTORY_ID)) throw new ToolError('denied', 'scope_not_granted', 'this caller may not read the history');
          const t = nameOrIp(args[subjArg], subjArg);
          const key = args[keyArg] === undefined ? undefined : plainText(args[keyArg], keyArg, 256);
          const w = timeWindow(args.window, h.maxDays);
          const st = historySql({
            schema: cfg.schema, h, by, value: t.value, kind: t.kind, ...(key !== undefined ? { key } : {}),
            startIso: w.effective.start, endIso: w.effective.end, limit: L.maxRows,
          });
          if (!st) throw new ToolError('unsupported', 'no_matching_fields', `the history cannot be searched by ${t.kind === 'ip' ? 'IP' : 'name'}`);
          const row = one(await tx(ctx, (run) => run(st)));
          const total = num(row.total), rows = (row.rows as Row[]) ?? [];
          const chosen = num(row.keys_chosen), overall = num(row.keys_overall);
          const tol = h.maxGapHours * 3_600_000;
          const ws = Date.parse(w.effective.start), we = Date.parse(w.effective.end);
          // when each candidate carried the name or IP: its matching records, joined only where they overlap or touch.
          // The sampling tolerance is not used here: a short break may be a time with another name or IP, so a name
          // used twice with any break in between shows as two periods, never as one
          const periodsOf = (raw: unknown, rows: number) => {
            const out: Array<{ from: number; to: number }> = [];
            const list = (Array.isArray(raw) ? raw : []) as Array<Record<string, unknown>>;
            const recs = list.map((p) => ({ from: Date.parse(iso(p.from) ?? ''), to: Date.parse(iso(p.to) ?? '') }))
              .filter((p) => Number.isFinite(p.from) && Number.isFinite(p.to)).sort((a, b) => a.from - b.from);
            for (const p of recs) {
              const last = out[out.length - 1];
              if (last && p.from <= last.to) last.to = Math.max(last.to, p.to);
              else out.push({ ...p });
            }
            // the periods nearest the window first, at most 5, shown in time order
            const dist = (p: { from: number; to: number }) => (p.to < ws ? ws - p.to : p.from >= we ? p.from - we : 0);
            const near = [...out].sort((a, b) => dist(a) - dist(b)).slice(0, 5).sort((a, b) => a.from - b.from);
            return {
              periods: near.map((p) => ({ from: new Date(p.from).toISOString(), to: new Date(p.to).toISOString() })),
              // a selection when more than 5 periods exist or not every matching record was read (the database
              // returns the records nearest the window first, so a cut drops the farthest)
              complete: out.length <= 5 && list.length === rows,
              cut: list.length < rows,
            };
          };
          const subjects = ((row.subjects as Array<Record<string, unknown>>) ?? []).map((s) => {
            const p = periodsOf(s.matchPeriods, num(s.matchRows));
            return {
              key: String(s.key), name: s.name ?? null, firstSeen: iso(s.first), lastSeen: iso(s.last), inWindow: s.inWindow === true,
              carriedPeriods: p.periods, carriedPeriodsComplete: p.complete, carriedInWindow: s.matchInWindow === true, carriedRecordsCut: p.cut,
            };
          });
          const carried = (s: (typeof subjects)[number]) => `key ${s.key} carried "${t.value}" `
            + (s.carriedPeriods.map((p) => `from ${p.from} to ${p.to}`).join(', ') || 'at unknown times')
            + (s.carriedPeriods.length > 1 ? ' (with breaks between these periods)' : '')
            + (s.carriedPeriodsComplete ? '' : s.carriedRecordsCut
              ? ` (only the periods nearest the window are listed, from the ${HISTORY_PERIOD_ROWS} matching records nearest it; a listed period may go on beyond them)`
              : ' (only the periods nearest the window are listed)');
          const earliest = iso(row.earliest), latest = iso(row.latest);
          const label = `${who} "${t.value}"${key !== undefined ? ` (key ${key})` : ''}`;
          const time: ToolResult['time'] = { kind: 'window', window: { requested: w.requested, effective: w.effective, timezone: 'UTC' }, dataRange: { first: null, last: null } };
          const notes: string[] = [];
          if (w.clipped) notes.push('the window was cut at the current time');
          if (h.basis) notes.push(h.basis);

          if (overall === 0) {
            return errorResult(init(ctx), 'not_found', 'not_in_history',
              earliest === null ? 'the history holds no data at all' : `the history has no record of ${label}; this says nothing about where it ran`,
              { time, coverage: { source: 'unknown', reason: 'something missing from the history may still have existed; the history records only what was synced', truncated: noTruncation() }, limitations: notes });
          }
          if (chosen > 1) {
            const r = errorResult(init(ctx), 'ambiguous', 'multiple_assets',
              `${chosen} different ${who}s carried "${t.value}" in the window; ask which one is meant, then call again with ${keyArg}`,
              { time, limitations: notes });
            r.facts = subjects.filter((s) => s.carriedInWindow).slice(0, HISTORY_CANDIDATES);
            if (chosen > HISTORY_CANDIDATES) r.limitations.push(`only ${HISTORY_CANDIDATES} of ${chosen} candidates are listed; use a more specific name`);
            return r;
          }
          if (chosen === 0) {
            // no key given, and no record carries the name or IP inside the window: which VM had it then is not known
            const shown = subjects.slice(0, 5).map(carried).join('; ');
            const r = errorResult(init(ctx), 'ambiguous', 'matched_outside_window',
              `no ${who} carried "${t.value}" in the window; the history has it only at other times (${shown}). Ask whether one of these is meant, then call again with ${keyArg}`,
              { time, limitations: notes });
            r.facts = subjects.slice(0, HISTORY_CANDIDATES);
            if (overall > HISTORY_CANDIDATES) r.limitations.push(`only ${HISTORY_CANDIDATES} of ${overall} candidates are listed; use a more specific name`);
            return r;
          }

          const histStart = earliest ? Date.parse(earliest) : -Infinity, histEnd = latest ? Date.parse(latest) : Infinity;
          const reasons: string[] = [];
          if (ws < histStart) reasons.push(`the history starts at ${earliest}; the part of the window before that has no data`);
          if (we - tol > histEnd) reasons.push(`the history was last updated at ${latest}; the part of the window after that has no data`);
          const r = baseResult(init(ctx));
          r.time = time;
          r.facts = rows;
          r.count = exactCount(total, 'segments', `history segments of this ${who} overlapping the window`);
          r.limitations.push(...notes);

          const sel = key !== undefined ? subjects[0] : subjects.find((s) => s.carriedInWindow);
          if (!sel) throw new ToolError('failed', 'source_shape', 'the database returned an unexpected history summary');
          // a key the user chose: its records are used even when it carried the name only at other times, and that is said
          if (!sel.carriedInWindow) r.limitations.push(`${carried(sel)}, not in the window; the answer describes key ${sel.key}, as chosen`);
          if (!sel.inWindow) {
            // the chosen key is in the history, but none of its records falls in the window
            reasons.push(`the history has no record of ${label} in the window (recorded from ${sel.firstSeen} to ${sel.lastSeen}); it may not have existed then, or was not recorded`);
          } else {
            r.time.dataRange = { first: sel.firstSeen, last: sel.lastSeen };
            const first = Date.parse(sel.firstSeen ?? ''), last = Date.parse(sel.lastSeen ?? '');
            const onlyFrom = `the history records this ${who} only from ${sel.firstSeen}; before that it has no record (it may not have existed yet, or was not recorded)`;
            const lastSeen = `this ${who} was last recorded at ${sel.lastSeen}; after that the history has no record of it (it may have been removed, or was not recorded)`;
            {
              if (rows.length < total) reasons.push('too many segments to check the window for gaps');
              else {
                // walk the window (inside the history's own range) over the records that overlap it: a gap at the start,
                // between records or at the end longer than the tolerance is reported where it is
                const lo = Math.max(ws, histStart), hi = Math.min(we, histEnd);
                const gaps: Array<[number, number]> = [];
                let reach = lo;
                const ordered = [...rows].sort((a, b) => Date.parse(iso(a.from) ?? '') - Date.parse(iso(b.from) ?? ''));
                for (const seg of ordered) {
                  const f = Date.parse(iso(seg.from) ?? ''), l = Date.parse(iso(seg.to) ?? '');
                  if (f - reach > tol) gaps.push([reach, f]);
                  reach = Math.max(reach, l);
                }
                if (hi - reach > tol) gaps.push([reach, hi]);
                const inner: string[] = [];
                for (const [a, b] of gaps) {
                  if (a === lo && b === first) reasons.push(onlyFrom);
                  else if (a === last && b === hi) reasons.push(lastSeen);
                  else inner.push(`${new Date(a).toISOString()} to ${new Date(b).toISOString()}`);
                }
                const more = inner.length > 5 ? ` and ${inner.length - 5} more gaps` : '';
                if (inner.length) {
                  reasons.push(by === 'guest'
                    ? `no record of this VM from ${inner.slice(0, 5).join(', ')}${more}`
                    // the history holds VM records only: an empty host and a record that was not synced look the same
                    : `no VM recorded on this host from ${inner.slice(0, 5).join(', ')}${more}; the history cannot tell whether the host was empty then or the records are missing`);
                }
              }
            }
            const names = [...new Set(rows.map((x) => String(x[by === 'guest' ? h.guestNameFields[0]! : h.hostNameFields[0]!] ?? '')))].filter(Boolean);
            if (names.length > 1) r.limitations.push(`this ${who} was recorded under several names in the window (${names.slice(0, 5).join(', ')}); all its records are included`);
          }
          if (overall > 1) r.limitations.push(`${overall - 1} other ${who}(s) carried this name${key === undefined ? ' outside the window' : ''}; only key ${sel.key} is described`);
          if (by === 'host') {
            // a host's list is the VMs recorded on it: the history alone cannot show that every VM it carried was
            // recorded, so the list is never called complete, also when VM records cover the whole window. The time
            // covered by VM records is said first; the completeness of the list last
            if (!reasons.length) reasons.push('VM records of this host cover the whole window');
            reasons.push('the list holds the VMs recorded on this host; whether every VM it carried was recorded is not known, because the history has no separate sync or roster evidence for hosts');
          }
          r.coverage = {
            source: reasons.length ? 'partial' : 'full',
            reason: reasons.length ? reasons.join('; ') : `the history has records of this ${who} across the whole window`,
            truncated: { ...noTruncation(), byRows: rows.length < total },
          };
          return r;
        },
      };
    };
    tools.push(historyTool('location_history', 'guest'), historyTool('host_vm_history', 'host'));
  }
  return tools;
}
