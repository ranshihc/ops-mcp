// The one result shape every ops-mcp tool returns (schema/result.schema.json is the contract for all runtimes).
// The point of the shape: an answer must never sound more certain than the source allows. "0 rows from a complete
// query", "not finished" and "the source holds no data for that time" are three different results.

export type Status =
  | 'ok' | 'partial' | 'failed' | 'not_found' | 'ambiguous' | 'denied' | 'unsupported' | 'invalid_param';
export type Precision = 'exact' | 'lower_bound' | 'unknown' | 'not_applicable';
export type CoverageSource = 'full' | 'partial' | 'unknown';

export interface Span { start: string; end: string }
export interface Truncated { byRows: boolean; byBytes: boolean; byTime: boolean; byPages: boolean }
export interface TargetCoverage {
  asked: number; queried: number; failed: number; notAttempted: number;
  items?: Array<Record<string, unknown>>;
}
export interface ToolResult {
  requestId: string;
  status: Status;
  reason?: { code: string; message: string };
  facts: Array<Record<string, unknown>>;
  count: { value: number | null; precision: Precision; unit?: string; population?: string };
  coverage: { source: CoverageSource; reason?: string; targets?: TargetCoverage; truncated: Truncated };
  time: {
    kind: 'snapshot' | 'window' | 'none';
    observedAt?: string | null;
    window?: { requested: Span; effective: Span; timezone?: string };
    dataRange?: { first: string | null; last: string | null };
    sourceFreshness?: string | null;
  };
  limitations: string[];
  source: { system: string; api?: string; queriedAt: string };
  nextCursor: string | null;
}

const ERROR_STATUSES: ReadonlySet<Status> = new Set(['failed', 'denied', 'unsupported', 'invalid_param', 'not_found', 'ambiguous']);

export function noTruncation(): Truncated {
  return { byRows: false, byBytes: false, byTime: false, byPages: false };
}

export interface ResultInit {
  requestId: string;
  system: string;
  api?: string;
  queriedAt?: string;
}

/** A result with nothing known yet: callers fill facts, count and coverage. */
export function baseResult(init: ResultInit): ToolResult {
  return {
    requestId: init.requestId,
    status: 'ok',
    facts: [],
    count: { value: null, precision: 'unknown' },
    coverage: { source: 'unknown', truncated: noTruncation() },
    time: { kind: 'none' },
    limitations: [],
    source: { system: init.system, ...(init.api ? { api: init.api } : {}), queriedAt: init.queriedAt ?? new Date().toISOString() },
    nextCursor: null,
  };
}

/** A result that carries no facts: refused, unsupported, invalid, failed, not found or ambiguous. */
export function errorResult(init: ResultInit, status: Status, code: string, message: string, extra?: Partial<ToolResult>): ToolResult {
  if (!ERROR_STATUSES.has(status)) throw new Error('errorResult needs an error status');
  const r = baseResult(init);
  r.status = status;
  r.reason = { code, message };
  if (status === 'not_found') {
    // not_found is a complete answer about the asked object; it says nothing about the world outside the source
    r.count = { value: 0, precision: 'exact' };
  }
  return Object.assign(r, extra ?? {});
}

/** Count helpers keep the value / precision pair consistent (schema: unknown and not_applicable carry null). */
export function exactCount(value: number, unit?: string, population?: string): ToolResult['count'] {
  return { value: checkCount(value), precision: 'exact', ...(unit ? { unit } : {}), ...(population ? { population } : {}) };
}
export function lowerBoundCount(value: number, unit?: string, population?: string): ToolResult['count'] {
  return { value: checkCount(value), precision: 'lower_bound', ...(unit ? { unit } : {}), ...(population ? { population } : {}) };
}
export function unknownCount(unit?: string): ToolResult['count'] {
  return { value: null, precision: 'unknown', ...(unit ? { unit } : {}) };
}
export function notApplicableCount(): ToolResult['count'] {
  return { value: null, precision: 'not_applicable' };
}
function checkCount(v: number): number {
  if (!Number.isSafeInteger(v) || v < 0) throw new Error('count must be a non-negative integer');
  return v;
}

/** Remove NUL and other control characters a JSON consumer or a database may choke on (keeps \t \n \r). */
export function stripControl(value: unknown): unknown {
  if (typeof value === 'string') return value.replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f]/g, '');
  if (Array.isArray(value)) return value.map(stripControl);
  if (value && typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value)) out[k] = stripControl(v);
    return out;
  }
  return value;
}

function byteSize(r: ToolResult): number {
  return Buffer.byteLength(JSON.stringify(r), 'utf8');
}

/** Largest k in [0, n] for which fits(k) holds, assuming fits is monotone (true up to some k, false after). */
function largestFitting(n: number, fits: (k: number) => boolean): number {
  let lo = 0, hi = n;
  while (lo < hi) {
    const mid = Math.ceil((lo + hi) / 2);
    if (fits(mid)) lo = mid; else hi = mid - 1;
  }
  return lo;
}

/**
 * Enforce the byte budget of one response. Facts are dropped from the end (the caller orders them by importance);
 * a cut result is never "ok" and never an exact count of what is shown. Paged tools fit their page themselves
 * (fitPage) so the cursor continues from the last row delivered; if such a result still has to be cut here, its cursor
 * would skip the dropped rows, so the cursor is withdrawn and the result says so.
 */
export function fitToBytes(result: ToolResult, maxBytes: number): ToolResult {
  const clean = stripControl(result) as ToolResult;
  if (byteSize(clean) <= maxBytes) return clean;
  const total = clean.facts.length;
  const extra = [`response cut to ${'%k'} of ${total} facts by the ${maxBytes}-byte response limit`];
  if (clean.nextCursor !== null) extra.push('the page cursor was withdrawn because rows of this page were cut; ask again with fewer fields or a smaller limit');
  const make = (k: number): ToolResult => ({
    ...clean,
    facts: clean.facts.slice(0, k),
    nextCursor: null,
    coverage: { ...clean.coverage, truncated: { ...clean.coverage.truncated, byBytes: true } },
    limitations: [...clean.limitations, ...extra.map((s) => s.replace('%k', String(k)))],
    status: clean.status === 'ok' ? 'partial' : clean.status,
  });
  return make(largestFitting(total, (k) => byteSize(make(k)) <= maxBytes));
}

/**
 * Fit one page of rows into the byte budget before the cursor is made. `page` holds the rows of this page as facts,
 * in order, without a cursor; `cursorFor(k)` returns the cursor that continues after the first k rows (null when
 * nothing follows). Rows that do not fit are left for the next page, so paging never skips a row. A single row larger
 * than the whole budget cannot be delivered: that is a failed result asking for fewer fields.
 */
export function fitPage(page: ToolResult, maxBytes: number, cursorFor: (kept: number) => string | null): ToolResult {
  const total = page.facts.length;
  const make = (k: number): ToolResult => {
    const r: ToolResult = { ...page, facts: page.facts.slice(0, k), nextCursor: cursorFor(k), limitations: [...page.limitations] };
    if (k < total) {
      r.coverage = { ...page.coverage, truncated: { ...page.coverage.truncated, byBytes: true } };
      r.limitations.push(`this page holds ${k} of the ${total} rows asked for because of the ${maxBytes}-byte response limit; nextCursor continues with the next row`);
    }
    return stripControl(settleStatus(r)) as ToolResult;
  };
  const full = make(total);
  if (byteSize(full) <= maxBytes) return full;
  const k = largestFitting(total, (n) => byteSize(make(n)) <= maxBytes);
  if (k === 0 && total > 0) {
    return errorResult({ requestId: page.requestId, system: page.source.system, ...(page.source.api ? { api: page.source.api } : {}) },
      'failed', 'row_too_large', `one record is larger than the ${maxBytes}-byte response limit; ask for fewer fields`);
  }
  return make(k);
}

/**
 * Fit a result whose cursor resumes reading the source (it does not depend on which rows are shown): rows that do not
 * fit are dropped as in fitToBytes, but the cursor stays, because the counts it carries already include those rows.
 */
export function fitKeepingResume(result: ToolResult, maxBytes: number): ToolResult {
  const cursor = result.nextCursor;
  if (cursor === null) return fitToBytes(result, maxBytes);
  const fitted = fitToBytes({ ...result, nextCursor: null }, Math.max(1, maxBytes - cursor.length - 32));
  return { ...fitted, nextCursor: cursor };
}

/**
 * Fit a result whose rows, counts and cursor all depend on how many rows are delivered: `build(k)` returns the whole
 * result (status settled) when only the first k of `total` rows are delivered, with the cursor that goes on after the
 * k-th row. The largest k that fits the byte budget is delivered, so a later part never skips a row that was cut. A
 * single row larger than the whole budget cannot be delivered: that is a failed result asking for fewer fields.
 */
export function fitBuilt(total: number, maxBytes: number, build: (k: number) => ToolResult): ToolResult {
  const make = (k: number) => stripControl(build(k)) as ToolResult;
  const full = make(total);
  if (byteSize(full) <= maxBytes) return full;
  const k = largestFitting(total, (n) => byteSize(make(n)) <= maxBytes);
  if (k === 0 && total > 0) {
    return errorResult({ requestId: full.requestId, system: full.source.system, ...(full.source.api ? { api: full.source.api } : {}) },
      'failed', 'row_too_large', `one record is larger than the ${maxBytes}-byte response limit; ask for fewer fields`);
  }
  const r = make(k);
  // a result whose cursor is longer than the budget itself still cannot be sent whole
  return byteSize(r) <= maxBytes ? r : fitToBytes(r, maxBytes);
}

/** Status after the coverage is known: anything truncated or not fully covered is partial. */
export function settleStatus(r: ToolResult): ToolResult {
  if (r.status !== 'ok') return r;
  const t = r.coverage.truncated;
  if (t.byRows || t.byBytes || t.byTime || t.byPages || r.coverage.source === 'partial') r.status = 'partial';
  const tg = r.coverage.targets;
  if (tg && (tg.failed > 0 || tg.notAttempted > 0)) r.status = 'partial';
  return r;
}
