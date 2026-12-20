// Elasticsearch client (search only). Four requests exist and no others: search an index (POST /<index>/_search), open a
// point in time on it (POST /<index>/_pit), search by that point in time (POST /_search with its id), and close it
// (DELETE /_pit). The indices come from the configuration, the bodies are built by the program from fixed templates;
// nothing a caller gives reaches a path. Every page is checked before its numbers are used: a page that timed out, had a
// failed shard or holds only a lower bound of the total is not an exact page.
// The credentials may be shared with other programs (a directory account can be locked by repeated refusals): the first
// HTTP 401 or 403 stops the client. Requests still in flight are cancelled, no request is sent after it (no fallback, no
// closing of a read view: the cluster lets it expire), and every tool answers source_permission_denied until the service is
// restarted. The refusal is taken from the status line, before the body is read. guardRefusal makes a refusal that a tool
// met in an optional step the answer of that call.
import { ToolError } from '../../../shared/src/errors.ts';
import { basicAuthHeader, httpStatusError, originOf, requestJson, type Fetch } from '../../../shared/src/http.ts';
import { readSecretFile } from '../../../shared/src/config.ts';
import { errorResult } from '../../../shared/src/result.ts';
import type { ToolDef } from '../../../shared/src/server.ts';
import type { ElasticConfig } from './config.ts';

const LABEL = 'Elasticsearch';
const PIT_ID = /^[A-Za-z0-9+/=_-]{8,4096}$/;
const API_KEY = /^[A-Za-z0-9+/=_-]{8,512}$/;

export interface Deadline {
  signal: AbortSignal;
  remainingMs(): number;
}

export interface Hit {
  _index: string;
  _id: string;
  _source: Record<string, unknown>;
  sort?: unknown;
}

/** One checked answer of a search. ok is true only when every precondition of an exact page holds. */
export interface EsPage {
  ok: boolean;
  parsed: boolean;
  status: number;
  /** why the page is not exact (fixed texts, never source text) */
  reasons: string[];
  aggregations: Record<string, any> | null;
  hits: Hit[];
  /** the total hit count; null when the source did not give an exact number */
  total: number | null;
  /** the point in time id the answer names (it can change from page to page) */
  pitId: string | null;
}

export interface EsClient {
  search(index: string, body: Record<string, unknown>, d: Deadline): Promise<EsPage>;
  searchPit(body: Record<string, unknown>, d: Deadline): Promise<EsPage>;
  /** the id of a new point in time, or null when the cluster did not give one */
  openPit(index: string, keepAlive: string, d: Deadline): Promise<string | null>;
  /** true when the cluster confirmed the point in time was closed */
  closePit(id: string, d: Deadline): Promise<boolean>;
  lastSuccessAt(): string | null;
  /** the first refusal of the credentials (HTTP 401 or 403); from then on no request is sent */
  refused(): { status: number; at: string } | null;
}

/** Exact-page preconditions: HTTP 200, not timed out, every shard answered, the total is an exact number, not cut short. */
export function checkPage(status: number, body: unknown): EsPage {
  const page: EsPage = { ok: false, parsed: false, status, reasons: [], aggregations: null, hits: [], total: null, pitId: null };
  if (status !== 200) page.reasons.push(`HTTP ${status}`);
  if (!body || typeof body !== 'object' || Array.isArray(body)) {
    page.reasons.push('the answer is not a JSON object');
    return page;
  }
  page.parsed = true;
  const b = body as Record<string, any>;
  const shards = (b._shards ?? {}) as Record<string, unknown>;
  const total = b.hits?.total as { value?: unknown; relation?: unknown } | undefined;
  if (b.error) page.reasons.push('the source reported an error');
  if (b.timed_out !== false) page.reasons.push('the source search timed out');
  if (!(Number(shards.total) > 0)) page.reasons.push('the index pattern matched no index');
  if (Number(shards.failed) !== 0 || Number(shards.successful) !== Number(shards.total)) page.reasons.push('not every shard answered');
  if (!total || typeof total !== 'object' || total.relation !== 'eq' || !Number.isSafeInteger(total.value)) page.reasons.push('the total is not an exact number');
  if (b.terminated_early === true) page.reasons.push('the search stopped early');
  if (b.aggregations && typeof b.aggregations === 'object') page.aggregations = b.aggregations as Record<string, any>;
  if (Array.isArray(b.hits?.hits)) {
    page.hits = (b.hits.hits as unknown[]).filter((h): h is Hit => !!h && typeof h === 'object' && typeof (h as Hit)._index === 'string' && typeof (h as Hit)._id === 'string')
      .map((h) => ({ ...h, _source: h._source && typeof h._source === 'object' ? h._source : {} }));
  }
  if (total && Number.isSafeInteger(total.value)) page.total = total.value as number;
  if (typeof b.pit_id === 'string' && PIT_ID.test(b.pit_id)) page.pitId = b.pit_id;
  page.ok = page.reasons.length === 0;
  return page;
}

export function elasticClient(cfg: ElasticConfig, fetchImpl: Fetch = fetch): EsClient {
  const e = cfg.elastic;
  const auth = e.apiKeyFile !== undefined
    ? (() => {
      const key = readSecretFile(e.apiKeyFile, 'Elasticsearch API key');
      if (!API_KEY.test(key)) throw new Error('the Elasticsearch API key must be the base64 value of "id:key"');
      return `ApiKey ${key}`;
    })()
    : basicAuthHeader(e.usernameFile as string, e.passwordFile as string, 'Elasticsearch');
  const origin = originOf(e.url);
  let last: string | null = null;
  let refusal: { status: number; at: string } | null = null;
  const stopAll = new AbortController();
  const latch = (status: number): { status: number; at: string } => {
    const r = (refusal ??= { status, at: new Date().toISOString() });
    stopAll.abort();
    return r;
  };
  // the refusal is taken from the status line, before the body is read: a refusal whose body is too large, cut off or slow
  // still stops the client (the body is not needed and is not read)
  const guarded: Fetch = async (url, init) => {
    const res = await fetchImpl(url, init);
    if (res.status === 401 || res.status === 403) {
      latch(res.status);
      await res.body?.cancel().catch(() => {});
      throw new Error('refused');
    }
    return res;
  };

  async function call(method: 'POST' | 'DELETE', path: string, body: unknown, d: Deadline) {
    if (refusal) throw refusedError(refusal);
    const left = d.remainingMs() - 200;
    if (left <= 0) throw new ToolError('failed', 'timeout', 'the tool deadline passed');
    let res;
    try {
      res = await requestJson(guarded, {
        method, url: origin + path, body, headers: { authorization: auth },
        timeoutMs: Math.min(e.requestTimeoutMs, left), maxBytes: e.maxResponseBytes, signal: AbortSignal.any([d.signal, stopAll.signal]), label: LABEL,
      });
    } catch (err) {
      if (refusal) throw refusedError(refusal);   // cancelled because another request was refused
      throw err;
    }
    if (res.status === 401 || res.status === 403) {   // not reached (guarded throws first); kept as a second check
      throw refusedError(latch(res.status));
    }
    return res;
  }
  const searchPath = (index: string) => `/${index}/_search`;

  return {
    lastSuccessAt: () => last,
    refused: () => (refusal ? { ...refusal } : null),
    async search(index, body, d) {
      const res = await call('POST', searchPath(index), body, d);
      const page = checkPage(res.status, res.body);
      if (page.parsed && res.status === 200) last = new Date().toISOString();
      return page;
    },
    async searchPit(body, d) {
      const res = await call('POST', '/_search', body, d);
      const page = checkPage(res.status, res.body);
      if (page.parsed && res.status === 200) last = new Date().toISOString();
      return page;
    },
    async openPit(index, keepAlive, d) {
      const res = await call('POST', `/${index}/_pit?keep_alive=${keepAlive}`, undefined, d);
      const id = (res.body as { id?: unknown } | undefined)?.id;
      return res.status === 200 && typeof id === 'string' && PIT_ID.test(id) ? id : null;
    },
    async closePit(id, d) {
      if (!PIT_ID.test(id)) return false;
      const res = await call('DELETE', '/_pit', { id }, d);
      // the cluster's own word: a 200 without succeeded true is not a confirmed close
      return res.status === 200 && (res.body as { succeeded?: unknown } | undefined)?.succeeded === true;
    },
  };
}

function refusedError(r: { status: number; at: string }): ToolError {
  const e = httpStatusError(r.status, LABEL);
  return new ToolError(e.status, e.code, `${e.message} at ${r.at}; no request is sent to it until the service is restarted`);
}

/**
 * The answer of a call that met a refusal, or that starts after one, is source_permission_denied, whatever the tool made of
 * the failed request (an optional step that failed, a fallback that was not sent): a refusal is never hidden in a partial or
 * ok answer.
 */
export function guardRefusal(tools: ToolDef[], client: EsClient): ToolDef[] {
  return tools.map((t): ToolDef => ({
    ...t,
    async handler(args, ctx) {
      const denied = () => {
        const err = refusedError(client.refused() as { status: number; at: string });
        return errorResult({ requestId: ctx.requestId, system: t.system }, err.status, err.code, err.message);
      };
      if (client.refused()) return denied();
      try {
        const r = await t.handler(args, ctx);
        return client.refused() ? denied() : r;
      } catch (err) {
        if (client.refused()) return denied();
        throw err;
      }
    },
  }));
}
