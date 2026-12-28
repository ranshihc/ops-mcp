// inventory-sql configuration. Every table / view / column name comes from here (checked as a plain SQL identifier);
// nothing a caller or a model sends is ever placed into SQL text.
import { z } from 'zod';
import { commonSchema, isLoopbackHost } from '../../../shared/src/config.ts';

export const IDENT = /^[a-z_][a-z0-9_]{0,62}$/;
const ident = z.string().regex(IDENT, 'must be a lower-case SQL identifier');
const fieldType = z.enum(['string', 'number', 'boolean', 'date', 'ip']);
const fields = z.record(ident, fieldType).refine((f) => Object.keys(f).length > 0, 'at least one field');

const syncSchema = z.object({
  /** the sync-status table or view */
  object: ident,
  /** column of the inventory view that names the sync scope of a row; leave it out when the view has no such column */
  rowScopeField: ident.optional(),
  /** only the sync scopes whose column equals this value are involved (e.g. platform = esxi): for a view whose rows
   *  carry no scope but are written by the syncs of one kind of source */
  scopeFilter: z.object({ field: ident, value: z.string().min(1).max(64) }).strict().optional(),
  /** when a scope is named by a kind of source and a name (e.g. platform + scope): the column of the sync-status object
   *  that holds the kind (it also names the scopes in the reason), and the column of the view that holds it (rows are
   *  then matched by kind and name; needs kindField and rowScopeField) */
  rowKindField: ident.optional(),
  kindField: ident.optional(),
  /** columns of the sync-status object */
  scopeField: ident,
  stateField: ident,
  successValue: z.string().default('success'),
  completedAtField: ident,
  activeField: ident.optional(),
  /** a scope whose last complete sync is older than this is "partial" */
  withinDays: z.number().int().min(1).max(365).default(3),
}).strict().refine((s) => !s.rowKindField || !!s.kindField, 'rowKindField needs kindField')
  .refine((s) => !s.rowKindField || !!s.rowScopeField, 'rowKindField needs rowScopeField');

export const viewSchema = z.object({
  object: ident,
  label: z.string().min(1).max(80),
  /** stable row key (also used as the tie-breaker of every order) */
  key: ident,
  /** optional column holding an identity shared by every view (e.g. a hardware or platform UUID). Records of different
   *  views with the same value are one asset; without it, matches in different views count as different assets */
  identityField: ident.optional(),
  fields,
  /** columns matched (case-insensitive, also by the first label of an FQDN) by resolve_asset */
  nameFields: z.array(ident).default([]),
  /** inet columns matched by resolve_asset */
  ipFields: z.array(ident).default([]),
  /** columns usable in filters but never returned */
  hiddenFields: z.array(ident).default([]),
  freshness: z.object({ field: ident, staleDays: z.number().int().min(1).max(3650) }).strict().optional(),
  /** how complete the inventory is, when there is no sync status to tell */
  declaredCompleteness: z.enum(['full', 'unknown']).default('unknown'),
  completenessNote: z.string().max(200).optional(),
  /** how to query the view, written for the model: the values a field holds, the filter that a usual question needs.
   *  Shown in the descriptions of list_assets and count_assets, so the model reads it before it calls them */
  guide: z.string().trim().min(1).max(600).optional(),
  /** fields list_assets returns when the caller names none (default: every visible field); any visible field can
   *  still be asked for by name */
  defaultFields: z.array(ident).min(1).max(50).optional(),
  /** what a value of a field means, written for the model: {field: {value: one sentence}}. A result that holds the
   *  value (a listed row, a counted group) or filters on it carries the sentence once, as a limitation */
  valueNotes: z.record(ident, z.record(z.string().min(1).max(64), z.string().trim().min(1).max(300))
    .refine((o) => Object.keys(o).length > 0, 'at least one value')).optional(),
  /** what one row of the view is (e.g. "one row per host and source"), carried once by list and count results */
  rowNote: z.string().trim().min(1).max(200).optional(),
  sync: syncSchema.optional(),
}).strict();

export const relationSchema = z.object({
  object: ident,
  label: z.string().min(1).max(80),
  key: ident,
  fields,
  subjectNameFields: z.array(ident).default([]),
  subjectIpFields: z.array(ident).default([]),
  /** one sentence explaining what a row means, returned as a limitation */
  rule: z.string().max(200).optional(),
}).strict();

export const historySchema = z.object({
  object: ident,
  label: z.string().min(1).max(80),
  /** identity of the guest (VM) a segment belongs to */
  guestKeyField: ident,
  guestNameFields: z.array(ident).min(1),
  guestIpFields: z.array(ident).default([]),
  /** identity of the host the guest was on; null host = the guest was on no registered host in that segment */
  hostKeyField: ident,
  hostNameFields: z.array(ident).min(1),
  fromField: ident,
  toField: ident,
  /** extra columns returned with each segment */
  fields: z.record(ident, fieldType).default({}),
  maxDays: z.number().int().min(1).max(3660).default(400),
  /** records of one guest (or host) further apart than this are a gap in the history; set it a little above the
   *  sampling interval (36 h for a daily sample) */
  maxGapHours: z.number().int().min(1).max(24 * 31).default(36),
  /** one sentence about how the history is recorded (e.g. "one sample a day"), returned as a limitation */
  basis: z.string().max(200).optional(),
}).strict();

export const inventoryConfigSchema = z.object({
  common: commonSchema,
  database: z.object({
    host: z.string().min(1),
    port: z.number().int().min(1).max(65535).default(5432),
    database: z.string().min(1),
    user: z.string().min(1),
    passwordFile: z.string().min(1),
    ssl: z.object({
      /** verify-full: TLS with certificate and host name checks (a private CA may be given in caFile);
       *  disable: no TLS, accepted only for a loopback host (tests, a local socket proxy) */
      mode: z.enum(['disable', 'verify-full']).default('verify-full'),
      caFile: z.string().optional(),
    }).strict().default({ mode: 'verify-full' }),
    poolSize: z.number().int().min(1).max(20).default(4),
  }).strict(),
  schema: ident.default('public'),
  views: z.record(ident, viewSchema).refine((v) => Object.keys(v).length > 0, 'at least one view'),
  relations: z.record(ident, relationSchema).default({}),
  history: historySchema.optional(),
  limits: z.object({
    defaultRows: z.number().int().min(1).max(1000).default(20),
    maxRows: z.number().int().min(1).max(1000).default(200),
    maxFilters: z.number().int().min(1).max(20).default(5),
    maxIn: z.number().int().min(1).max(200).default(20),
    maxResolveRows: z.number().int().min(1).max(200).default(20),
    maxGroups: z.number().int().min(1).max(500).default(50),
    statementTimeoutMs: z.number().int().min(100).max(120_000).default(8000),
    toolTimeoutMs: z.number().int().min(500).max(180_000).default(15000),
  }).strict().default({ defaultRows: 20, maxRows: 200, maxFilters: 5, maxIn: 20, maxResolveRows: 20, maxGroups: 50, statementTimeoutMs: 8000, toolTimeoutMs: 15000 }),
}).strict().superRefine((c, ctx) => {
  if (c.database.ssl.mode === 'disable' && !isLoopbackHost(c.database.host)) {
    ctx.addIssue({ code: 'custom', path: ['database', 'ssl', 'mode'], message: 'TLS can be switched off only for a loopback host' });
  }
  for (const [id, v] of Object.entries(c.views)) {
    const has = (f: string) => Object.hasOwn(v.fields, f) || v.hiddenFields.includes(f);
    for (const f of [v.key, ...v.nameFields, ...v.ipFields, ...(v.identityField ? [v.identityField] : [])]) if (!has(f)) ctx.addIssue({ code: 'custom', path: ['views', id], message: `field ${f} is not declared` });
    for (const f of v.ipFields) if (v.fields[f] !== 'ip') ctx.addIssue({ code: 'custom', path: ['views', id, 'ipFields'], message: `${f} must be of type ip` });
    const visible = (f: string) => Object.hasOwn(v.fields, f) && !v.hiddenFields.includes(f);
    for (const f of v.defaultFields ?? []) if (!visible(f)) ctx.addIssue({ code: 'custom', path: ['views', id, 'defaultFields'], message: `${f} is not a visible field` });
    for (const f of Object.keys(v.valueNotes ?? {})) if (!visible(f)) ctx.addIssue({ code: 'custom', path: ['views', id, 'valueNotes'], message: `${f} is not a visible field` });
    if (v.freshness && v.fields[v.freshness.field] !== 'date') ctx.addIssue({ code: 'custom', path: ['views', id, 'freshness'], message: 'freshness field must be a declared date field' });
    if (Object.hasOwn(c.relations, id) || id === 'history') ctx.addIssue({ code: 'custom', path: ['views', id], message: 'view ids, relation ids and "history" must be distinct' });
  }
  for (const [id, r] of Object.entries(c.relations)) {
    if (id === 'history') ctx.addIssue({ code: 'custom', path: ['relations', id], message: '"history" is reserved' });
    for (const f of [...r.subjectNameFields, ...r.subjectIpFields]) if (!Object.hasOwn(r.fields, f)) ctx.addIssue({ code: 'custom', path: ['relations', id], message: `field ${f} is not declared` });
  }
});

export type InventoryConfig = z.infer<typeof inventoryConfigSchema>;
export type ViewConfig = z.infer<typeof viewSchema>;
export type RelationConfig = z.infer<typeof relationSchema>;
export type HistoryConfig = z.infer<typeof historySchema>;
export type FieldType = z.infer<typeof fieldType>;
