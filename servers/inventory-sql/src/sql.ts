// SQL builders. Pure functions: identifiers come only from the validated config, every value is a $n parameter.
// Each builder returns one statement; the tool runs its statements in one REPEATABLE READ, READ ONLY transaction, so
// counts, rows and the snapshot time describe the same instant.
import { ToolError } from '../../../shared/src/errors.ts';
import { IPV4 } from '../../../shared/src/params.ts';
import { IDENT, type FieldType, type HistoryConfig, type RelationConfig, type ViewConfig } from './config.ts';

export interface Statement { text: string; values: unknown[] }
export type Operator = 'eq' | 'in' | 'contains' | 'gt' | 'gte' | 'lt' | 'lte' | 'empty' | 'not_empty';
/** value is left out for empty / not_empty (rc.17) and required for every other operator */
export interface Filter { field: string; op: Operator; value?: unknown }

/** rc.17: said wherever a filter is refused for an empty-looking value, so a model refused once knows the fix */
export const EMPTY_HINT = 'rows with no value are found with op "empty" (no value given)';
const IP_HINT = 'ip fields take eq or in with an IPv4 address; rows with no address are found with op "empty" (no value given)';
/** values a model sends when it means "no value" */
const emptyLike = (v: unknown) => typeof v === 'string' && ['', 'null', 'none'].includes(v.trim().toLowerCase());
const likeEscape = (s: string) => s.replace(/[\\%_]/g, '\\$&');

function id(x: string): string {
  if (!IDENT.test(x)) throw new Error('identifier not allowed');
  return x;
}

class Binds {
  readonly values: unknown[] = [];
  add(v: unknown): string { this.values.push(v); return '$' + this.values.length; }
}

const CAST: Record<FieldType, string> = { string: '', number: '::numeric', boolean: '::boolean', date: '::timestamptz', ip: '::inet' };

function typedOk(type: FieldType, v: unknown): boolean {
  if (type === 'boolean') return typeof v === 'boolean';
  if (type === 'number') return typeof v === 'number' && Number.isFinite(v);
  if (type === 'ip') return typeof v === 'string' && IPV4.test(v);
  if (type === 'date') return typeof v === 'string' && Number.isFinite(Date.parse(v)) && /(Z|[+-]\d{2}:\d{2})$/.test(v);
  return typeof v === 'string' && v.length > 0 && v.length <= 256 && !/[\u0000-\u001f]/.test(v);
}

/** Output expression of a column (inet as plain address text). */
function out(col: string, type: FieldType | undefined): string {
  return type === 'ip' ? `pg_catalog.host(v.${id(col)})` : `v.${id(col)}`;
}

function rowObject(fieldsOut: Record<string, FieldType>, names: string[]): string {
  if (!names.length) return `'{}'::jsonb`;
  // jsonb_build_object takes at most 100 arguments: chunk and concatenate
  const parts: string[] = [];
  for (let i = 0; i < names.length; i += 40) {
    parts.push('jsonb_build_object(' + names.slice(i, i + 40).map((f) => `'${id(f)}', ${out(f, fieldsOut[f])}`).join(', ') + ')');
  }
  return parts.join(' || ');
}

export function filterSql(view: ViewConfig, filters: Filter[], b: Binds, maxIn: number): string[] {
  const cond: string[] = [];
  for (const f of filters) {
    const type = view.fields[f.field];
    if (!type) throw new ToolError('invalid_param', 'unknown_field', `field ${f.field} is not filterable in this view`);
    const col = `v.${id(f.field)}`;
    // rc.17: "no value" is asked with its own operators (no bind value): NULL, and for a text field also ''. Before them a
    // model had no way to ask for rows without an IP and kept trying "" or "null" as the value
    if (f.op === 'empty' || f.op === 'not_empty') {
      if (f.value !== undefined) throw new ToolError('invalid_param', 'invalid_filter', 'empty and not_empty take no value; leave value out');
      const none = type === 'string' ? `(${col} IS NULL OR ${col}::text = '')` : `${col} IS NULL`;
      cond.push(f.op === 'empty' ? none : `NOT ${none}`);
      continue;
    }
    if (f.value === undefined) throw new ToolError('invalid_param', 'invalid_filter', `value is required for op ${f.op}`);
    // rc.17: the ip rule is checked first, so any refusal of an ip filter says what an ip field takes
    if (type === 'ip' && !['eq', 'in'].includes(f.op)) throw new ToolError('invalid_param', 'invalid_filter', `${f.field}: ${IP_HINT}`);
    const values = f.op === 'in' ? f.value : [f.value];
    if (!Array.isArray(values) || values.length < 1 || values.length > maxIn) throw new ToolError('invalid_param', 'invalid_filter', `"in" takes 1..${maxIn} values`);
    if (values.some((v) => !typedOk(type, v))) {
      if (type === 'ip') throw new ToolError('invalid_param', 'invalid_filter', `${f.field}: ${IP_HINT}`);
      if (type === 'string' && values.some((v) => v === '')) throw new ToolError('invalid_param', 'invalid_filter', `value of ${f.field} must not be empty; ${EMPTY_HINT}`);
      throw new ToolError('invalid_param', 'invalid_filter', `value of ${f.field} must be of type ${type}` + (type !== 'string' && values.some(emptyLike) ? `; ${EMPTY_HINT}` : ''));
    }
    if (['gt', 'gte', 'lt', 'lte'].includes(f.op) && !['number', 'date'].includes(type)) throw new ToolError('invalid_param', 'invalid_filter', 'comparisons need a number or date field');
    if (f.op === 'contains' && type !== 'string') throw new ToolError('invalid_param', 'invalid_filter', '"contains" needs a string field');
    if (f.op === 'in') {
      cond.push(type === 'string'
        ? `pg_catalog.lower(${col}::text) IN (${values.map((v) => `pg_catalog.lower(${b.add(String(v))})`).join(', ')})`
        : `${col} IN (${values.map((v) => b.add(v) + CAST[type]).join(', ')})`);
    } else if (f.op === 'eq') {
      cond.push(type === 'string' ? `pg_catalog.lower(${col}::text) = pg_catalog.lower(${b.add(String(f.value))})` : `${col} = ${b.add(f.value)}${CAST[type]}`);
    } else if (f.op === 'contains') {
      cond.push(`${col}::text ILIKE ${b.add('%' + likeEscape(String(f.value)) + '%')} ESCAPE '\\'`);
    } else {
      const op = { gt: '>', gte: '>=', lt: '<', lte: '<=' }[f.op];
      if (!op) throw new ToolError('invalid_param', 'invalid_filter', 'unknown operator');
      cond.push(`${col} ${op} ${b.add(f.value)}${CAST[type]}`);
    }
  }
  return cond;
}

function staleExpr(view: ViewConfig): string {
  return view.freshness ? `(v.${id(view.freshness.field)} IS NULL OR v.${id(view.freshness.field)} < pg_catalog.now() - make_interval(days => ${Number(view.freshness.staleDays)}))` : 'false';
}

function scopeAgg(view: ViewConfig): string {
  const s = view.sync;
  if (!s?.rowScopeField) return `'[]'::jsonb`;
  const key = s.rowKindField ? `jsonb_build_array(v.${id(s.rowKindField)}::text, v.${id(s.rowScopeField)}::text)` : `v.${id(s.rowScopeField)}::text`;
  return `(SELECT COALESCE(jsonb_agg(DISTINCT ${key}), '[]'::jsonb) FROM base v)`;
}

export interface ListQuery { schema: string; viewId: string; view: ViewConfig; filters: Filter[]; select: string[]; orderBy?: { field: string; direction: 'asc' | 'desc' }; limit: number; offset: number; maxIn: number }

export function listSql(q: ListQuery): Statement {
  const b = new Binds();
  const where = filterSql(q.view, q.filters, b, q.maxIn);
  const visible = Object.keys(q.view.fields).filter((f) => !q.view.hiddenFields.includes(f));
  const select = q.select.length ? q.select : visible;
  for (const f of select) if (!visible.includes(f)) throw new ToolError('invalid_param', 'unknown_field', `field ${f} cannot be returned`);
  if (q.orderBy && !visible.includes(q.orderBy.field)) throw new ToolError('invalid_param', 'unknown_field', `cannot order by ${q.orderBy.field}`);
  // rc.14: the key need not be unique (a list view over a relation object, e.g. one row per host and iLO): the visible fields
  // break ties, so pages read with offset never repeat or skip a row (hidden fields never set the order)
  const ties = visible.filter((f) => f !== q.view.key).map((f) => `v.${id(f)} NULLS LAST`);
  const order = [...(q.orderBy ? [`v.${id(q.orderBy.field)} ${q.orderBy.direction === 'desc' ? 'DESC' : 'ASC'} NULLS LAST`] : []), `v.${id(q.view.key)}`, ...ties].join(', ');
  const lim = b.add(q.limit), off = b.add(q.offset);
  const text = `WITH base AS (SELECT * FROM ${id(q.schema)}.${id(q.view.object)} v${where.length ? ' WHERE ' + where.join(' AND ') : ''})
SELECT pg_catalog.now() AS snapshot,
  (SELECT count(*) FROM base) AS total,
  (SELECT count(*) FROM base v WHERE ${staleExpr(q.view)}) AS stale,
  ${scopeAgg(q.view)} AS scopes,
  (SELECT COALESCE(jsonb_agg(x.r ORDER BY x.n), '[]'::jsonb) FROM (
     SELECT ${rowObject(q.view.fields, [...new Set(select)])} AS r, row_number() OVER (ORDER BY ${order}) AS n FROM base v ORDER BY n LIMIT ${lim} OFFSET ${off}
  ) x) AS rows`;
  return { text, values: b.values };
}

export interface CountQuery { schema: string; view: ViewConfig; filters: Filter[]; groupBy: string[]; maxGroups: number; maxIn: number }

export function countSql(q: CountQuery): Statement {
  const b = new Binds();
  const where = filterSql(q.view, q.filters, b, q.maxIn);
  const visible = Object.keys(q.view.fields).filter((f) => !q.view.hiddenFields.includes(f));
  for (const f of q.groupBy) if (!visible.includes(f)) throw new ToolError('invalid_param', 'unknown_field', `cannot group by ${f}`);
  const g = q.groupBy.map((f) => out(f, q.view.fields[f]));
  const groups = q.groupBy.length
    ? `(SELECT COALESCE(jsonb_agg(jsonb_build_object('key', x.k, 'count', x.c) ORDER BY x.c DESC, x.k::text), '[]'::jsonb) FROM (
         SELECT ${rowObject(q.view.fields, q.groupBy)} AS k, count(*) AS c FROM base v GROUP BY ${g.join(', ')} ORDER BY c DESC, 1 LIMIT ${b.add(q.maxGroups)}) x)`
    : `'[]'::jsonb`;
  const groupTotal = q.groupBy.length ? `(SELECT count(*) FROM (SELECT 1 FROM base v GROUP BY ${g.join(', ')}) y)` : '0';
  const text = `WITH base AS (SELECT * FROM ${id(q.schema)}.${id(q.view.object)} v${where.length ? ' WHERE ' + where.join(' AND ') : ''})
SELECT pg_catalog.now() AS snapshot,
  (SELECT count(*) FROM base) AS total,
  (SELECT count(*) FROM base v WHERE ${staleExpr(q.view)}) AS stale,
  ${scopeAgg(q.view)} AS scopes,
  ${groups} AS groups,
  ${groupTotal} AS group_total`;
  return { text, values: b.values };
}

function matchExpr(nameFields: string[], ipFields: string[], kind: 'ip' | 'name', bind: string): string | null {
  const fields = kind === 'ip' ? ipFields : nameFields;
  if (!fields.length) return null;
  // a name matches itself in any case and as the first label of an FQDN (web01 == WEB01.example.local)
  return '(' + fields.map((f) => kind === 'ip'
    ? `v.${id(f)} = ${bind}::inet`
    : `(pg_catalog.lower(v.${id(f)}::text) = pg_catalog.lower(${bind}) OR pg_catalog.lower(pg_catalog.split_part(v.${id(f)}::text, '.', 1)) = pg_catalog.lower(${bind}))`).join(' OR ') + ')';
}

export interface ResolveQuery { schema: string; views: Array<[string, ViewConfig]>; value: string; kind: 'ip' | 'name'; limit: number }

export function resolveSql(q: ResolveQuery): Statement | null {
  const b = new Binds();
  const v1 = b.add(q.value);
  const parts: string[] = [];
  for (const [viewId, view] of q.views) {
    const m = matchExpr(view.nameFields, view.ipFields, q.kind, v1);
    if (!m) continue;
    const visible = Object.keys(view.fields).filter((f) => !view.hiddenFields.includes(f));
    // asset identity: the shared identity when configured and present, otherwise this view's own row
    const own = `'k:${id(viewId)}:' || v.${id(view.key)}::text`;
    const asset = view.identityField ? `COALESCE('i:' || pg_catalog.lower(NULLIF(v.${id(view.identityField)}::text, '')), ${own})` : own;
    parts.push(`SELECT '${id(viewId)}'::text AS view_id, v.${id(view.key)}::text AS row_key, ${asset} AS asset_id, ${rowObject(view.fields, visible)} AS row_body, ${staleExpr(view)} AS stale FROM ${id(q.schema)}.${id(view.object)} v WHERE ${m}`);
  }
  if (!parts.length) return null;
  const lim = b.add(q.limit);
  // "assets" counts distinct identities over every hit, not only the rows returned
  return {
    text: `WITH hits AS (${parts.join('\nUNION ALL\n')})
SELECT pg_catalog.now() AS snapshot, (SELECT count(*) FROM hits) AS total, (SELECT count(DISTINCT asset_id) FROM hits) AS assets,
  (SELECT COALESCE(jsonb_agg(jsonb_build_object('view', h.view_id, 'key', h.row_key, 'asset', h.asset_id, 'values', h.row_body, 'stale', h.stale) ORDER BY h.view_id, h.row_key), '[]'::jsonb)
     FROM (SELECT * FROM hits ORDER BY view_id, row_key LIMIT ${lim}) h) AS rows`,
    values: b.values,
  };
}

/** rc.17: most similar names a resolve_asset that found nothing offers */
export const SIMILAR_NAMES = 5;

export interface SimilarQuery { schema: string; views: Array<[string, ViewConfig]>; value: string; limit: number }

/**
 * rc.17: names close to a name that matched nothing, in the same views and name fields resolve searches, so a model with a
 * one-character typo or a shortened name is offered the candidates instead of searching on its own. A name is close when
 * it contains the asked text, or the asked text contains it (names of 3 or more characters), or it starts with the asked
 * text less its last two characters (asked texts of 4 or more characters; this also covers less one). Plain SQL only:
 * pg_trgm / fuzzystrmatch may not be installed. Hidden name fields are left out, because a suggested name is a value
 * shown to the caller. Closest first: the smallest length difference (to the whole name or its first FQDN label), then
 * names that start with the asked text less its last character, then by name; one entry per name regardless of case.
 */
export function similarSql(q: SimilarQuery): Statement | null {
  const b = new Binds();
  const raw = b.add(q.value);
  const contains = b.add('%' + likeEscape(q.value) + '%');
  const near = b.add(likeEscape(q.value.slice(0, -1)) + '%');
  const prefix = q.value.length >= 4 ? b.add(likeEscape(q.value.slice(0, -2)) + '%') : null;
  const parts: string[] = [];
  for (const [viewId, view] of q.views) {
    for (const f of view.nameFields.filter((x) => !view.hiddenFields.includes(x))) {
      const c = `v.${id(f)}::text`;
      parts.push(`SELECT ${c} AS name, '${id(viewId)}'::text AS view_id FROM ${id(q.schema)}.${id(view.object)} v WHERE ${c} <> '' AND (${c} ILIKE ${contains} ESCAPE '\\'`
        + ` OR (pg_catalog.length(${c}) >= 3 AND pg_catalog.strpos(pg_catalog.lower(${raw}::text), pg_catalog.lower(${c})) > 0)`
        + `${prefix ? ` OR ${c} ILIKE ${prefix} ESCAPE '\\'` : ''})`);
    }
  }
  if (!parts.length) return null;
  const lim = b.add(q.limit);
  return {
    text: `WITH c AS (${parts.join('\nUNION ALL\n')}),
g AS (SELECT min(c.name) AS name, jsonb_agg(DISTINCT c.view_id ORDER BY c.view_id) AS views FROM c GROUP BY pg_catalog.lower(c.name)),
r AS (SELECT g.name, g.views,
    LEAST(pg_catalog.abs(pg_catalog.length(g.name) - pg_catalog.length(${raw}::text)), pg_catalog.abs(pg_catalog.length(pg_catalog.split_part(g.name, '.', 1)) - pg_catalog.length(${raw}::text))) AS d,
    CASE WHEN g.name ILIKE ${near} ESCAPE '\\' OR g.name ILIKE ${contains} ESCAPE '\\' THEN 0 ELSE 1 END AS p
  FROM g ORDER BY d, p, pg_catalog.lower(g.name), g.name LIMIT ${lim})
SELECT COALESCE(jsonb_agg(jsonb_build_object('name', r.name, 'views', r.views) ORDER BY r.d, r.p, pg_catalog.lower(r.name), r.name), '[]'::jsonb) AS similar FROM r`,
    values: b.values,
  };
}

export function relationSql(schema: string, rel: RelationConfig, value: string, kind: 'ip' | 'name', limit: number): Statement | null {
  const b = new Binds();
  const m = matchExpr(rel.subjectNameFields, rel.subjectIpFields, kind, b.add(value));
  if (!m) return null;
  const lim = b.add(limit);
  return {
    text: `WITH hits AS (SELECT v.${id(rel.key)}::text AS row_key, ${rowObject(rel.fields, Object.keys(rel.fields))} AS row_body FROM ${id(schema)}.${id(rel.object)} v WHERE ${m})
SELECT pg_catalog.now() AS snapshot, (SELECT count(*) FROM hits) AS total,
  (SELECT COALESCE(jsonb_agg(h.row_body ORDER BY h.row_key), '[]'::jsonb) FROM (SELECT * FROM hits ORDER BY row_key LIMIT ${lim}) h) AS rows`,
    values: b.values,
  };
}

/** Most distinct guests (or hosts) a history answer describes per name before it lists candidates. */
export const HISTORY_CANDIDATES = 20;
/** records of one candidate read to show when it carried the asked name or IP */
export const HISTORY_PERIOD_ROWS = 200;

export interface HistoryQuery {
  schema: string; h: HistoryConfig; by: 'guest' | 'host'; value: string; kind: 'ip' | 'name';
  /** the subject's stable key (guestKeyField / hostKeyField), once the user has chosen one */
  key?: string;
  startIso: string; endIso: string; limit: number;
}

/**
 * History segments of one subject (a guest by name / IP, or a host by name) overlapping [start, end), with what is
 * needed to judge the answer: the distinct subjects behind the name (inside the window and in the whole history), the
 * recorded range of each, and the range of the whole history table.
 */
export function historySql(q: HistoryQuery): Statement | null {
  const { h, by } = q;
  const b = new Binds();
  const m = by === 'guest' ? matchExpr(h.guestNameFields, h.guestIpFields, q.kind, b.add(q.value)) : matchExpr(h.hostNameFields, [], q.kind, b.add(q.value));
  if (!m) return null;
  const keyCol = `v.${id(by === 'guest' ? h.guestKeyField : h.hostKeyField)}`;
  const nameCol = `v.${id(by === 'guest' ? h.guestNameFields[0]! : h.hostNameFields[0]!)}`;
  // the name or IP only finds the subjects (their stable keys) and when each carried it. Without a key, only a key
  // that carried the name or IP inside the window is the subject; with a key (chosen by the user), that key, if it
  // ever carried it. Every record of the subject is then used, also records under an earlier name or IP
  const named = q.key === undefined ? m : `${m} AND ${keyCol}::text = ${b.add(q.key)}`;
  const s = b.add(q.startIso), e = b.add(q.endIso), lim = b.add(q.limit), cand = b.add(HISTORY_CANDIDATES + 1);
  const extra = Object.keys(h.fields);
  const body = rowObject(
    { [h.guestKeyField]: 'string', [h.hostKeyField]: 'string', ...Object.fromEntries(h.guestNameFields.map((f) => [f, 'string' as FieldType])), ...Object.fromEntries(h.hostNameFields.map((f) => [f, 'string' as FieldType])), ...h.fields },
    [...new Set([h.guestKeyField, ...h.guestNameFields, h.hostKeyField, ...h.hostNameFields, ...extra])],
  );
  const obj = `${id(q.schema)}.${id(h.object)}`;
  const from = `v.${id(h.fromField)}`, to = `v.${id(h.toField)}`;
  // a segment overlaps [start, end) when it began before end and was last seen at or after start
  return {
    text: `WITH named AS (SELECT ${keyCol} AS k, min(${from}) AS mf, max(${to}) AS ml,
    bool_or(${from} < ${e}::timestamptz AND ${to} >= ${s}::timestamptz) AS mw,
    -- the matching records nearest the window first (those in it at distance 0), so a cut keeps the relevant ones
    pg_catalog.to_jsonb((pg_catalog.array_agg(jsonb_build_object('from', ${from}, 'to', ${to}) ORDER BY
      CASE WHEN ${to} < ${s}::timestamptz THEN ${s}::timestamptz - ${to} WHEN ${from} >= ${e}::timestamptz THEN ${from} - ${e}::timestamptz ELSE interval '0' END,
      ${from}))[1:${HISTORY_PERIOD_ROWS}]) AS mp,
    count(*) AS mn
  FROM ${obj} v WHERE ${named} AND ${keyCol} IS NOT NULL GROUP BY ${keyCol}),
chosen AS (SELECT k FROM named WHERE ${q.key === undefined ? 'mw' : 'true'}),
subj AS (SELECT v.* FROM ${obj} v WHERE ${keyCol} IN (SELECT k FROM chosen)),
seg AS (SELECT v.*, ${body} AS row_body FROM subj v WHERE ${from} < ${e}::timestamptz AND ${to} >= ${s}::timestamptz)
SELECT pg_catalog.now() AS snapshot, (SELECT count(*) FROM seg) AS total,
  (SELECT min(${from}) FROM ${obj} v) AS earliest, (SELECT max(${to}) FROM ${obj} v) AS latest,
  (SELECT count(*) FROM chosen) AS keys_chosen,
  (SELECT count(*) FROM named) AS keys_overall,
  (SELECT COALESCE(jsonb_agg(jsonb_build_object('key', x.k, 'name', x.n, 'first', x.f, 'last', x.l, 'inWindow', x.w,
       'matchFirst', x.mf, 'matchLast', x.ml, 'matchInWindow', x.mw, 'matchPeriods', x.mp, 'matchRows', x.mn) ORDER BY x.mw DESC, x.ml DESC, x.k), '[]'::jsonb) FROM (
     SELECT n.k::text AS k, a.n, a.f, a.l, a.w, n.mf, n.ml, n.mw, n.mp, n.mn FROM named n JOIN (
       SELECT ${keyCol} AS k, (pg_catalog.array_agg(${nameCol}::text ORDER BY ${to} DESC))[1] AS n, min(${from}) AS f, max(${to}) AS l,
         bool_or(${from} < ${e}::timestamptz AND ${to} >= ${s}::timestamptz) AS w
       FROM ${obj} v WHERE ${keyCol} IN (SELECT k FROM named) GROUP BY ${keyCol}) a ON a.k = n.k
     ORDER BY n.mw DESC, n.ml DESC, n.k LIMIT ${cand}) x) AS subjects,
  (SELECT COALESCE(jsonb_agg(x.r ORDER BY x.f, x.k), '[]'::jsonb) FROM (
     SELECT v.row_body || jsonb_build_object('from', ${from}, 'to', ${to}) AS r, ${from} AS f, ${keyCol}::text AS k
     FROM seg v ORDER BY ${from}, ${keyCol} LIMIT ${lim}) x) AS rows`,
    values: b.values,
  };
}

/** A sync scope as the rows of a view name it: its name, or [kind, name] when the scope is keyed by both. */
/** A scope the matched rows name: by name, or by (kind, name); null where the row has no value. */
export type ScopeKey = string | null | [string | null, string | null];

export function syncSql(schema: string, view: ViewConfig, scopes: ScopeKey[]): Statement {
  const s = view.sync;
  if (!s) throw new Error('view has no sync config');
  const b = new Binds();
  const act = s.activeField ? `v.${id(s.activeField)}` : 'true';
  const kind = s.kindField ? `v.${id(s.kindField)}::text` : null;
  // the scopes the matched rows name; with no matched rows (or no scope column in the view), the active scopes decide
  // (a complete sync that found nothing is a complete "none")
  let involved = act;
  if (scopes.length) {
    const paired = s.rowKindField ? kind : null;
    const named = paired
      ? `(${kind}, v.${id(s.scopeField)}::text) IN (SELECT e->>0, e->>1 FROM jsonb_array_elements(${b.add(JSON.stringify(scopes))}::jsonb) e)`
      : `v.${id(s.scopeField)}::text = ANY(${b.add(scopes.filter((x): x is string => typeof x === 'string'))}::text[])`;
    // an active scope that has no row in the whole view is involved too: a source whose sync failed before it wrote
    // any row must not leave the answer looking complete
    const r = s.rowScopeField!;
    const empty = `(${act} AND NOT EXISTS (SELECT 1 FROM ${id(schema)}.${id(view.object)} r WHERE r.${id(r)}::text = v.${id(s.scopeField)}::text${
      paired ? ` AND r.${id(s.rowKindField!)}::text = ${paired}` : ''}))`;
    involved = `(${named} OR ${empty})`;
  }
  // a scope filter narrows them to the scopes of one kind of source
  const filter = s.scopeFilter ? ` AND v.${id(s.scopeFilter.field)}::text = ${b.add(s.scopeFilter.value)}` : '';
  return {
    text: `SELECT ${kind ? `${kind} AS kind, ` : ''}v.${id(s.scopeField)}::text AS scope, v.${id(s.stateField)}::text AS state, v.${id(s.completedAtField)} AS completed_at, ${act} AS active
FROM ${id(schema)}.${id(s.object)} v WHERE ${involved}${filter}`,
    values: b.values,
  };
}
