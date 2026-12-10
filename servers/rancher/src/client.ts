// Rancher v3 API client: GET of collections only (clusters, projects, nodes). The Bearer token is read from its file for every
// call; redirects are refused, response size is capped, and errors become result codes without echoing Rancher text.
// A collection is read page by page (limit, marker) until the server reports no next page; a page limit, a failed later page
// or a repeated page leaves the list marked incomplete instead of looking complete.
import { readSecretFile } from '../../../shared/src/config.ts';
import { ToolError } from '../../../shared/src/errors.ts';
import { httpStatusError, requestJson, type Fetch } from '../../../shared/src/http.ts';
import type { RancherConfig } from './config.ts';

export type Row = Record<string, any>;
export const API = 'rancher-v3';
const LABEL = 'Rancher';

export interface Collection {
  rows: Row[];
  /** true when every page was read (no next page left, none failed, no page limit) */
  complete: boolean;
  /** why it is not complete, for the limitations */
  stopped: string | null;
}

export interface RancherApi {
  list(path: 'clusters' | 'projects' | 'nodes', filter: Record<string, string>, signal: AbortSignal): Promise<Collection>;
  lastSuccessAt(): string | null;
}

export function rancherApi(cfg: RancherConfig, fetchImpl: Fetch = fetch): RancherApi {
  const base = cfg.rancher.url.replace(/\/+$/, '');
  let last: string | null = null;

  function auth(): Record<string, string> {
    let token: string;
    try {
      token = readSecretFile(cfg.rancher.tokenFile, 'Rancher token');
    } catch {
      throw new ToolError('failed', 'source_permission_denied', 'the Rancher token file cannot be read');
    }
    return { authorization: `Bearer ${token}` };
  }

  async function page(path: string, query: Record<string, string>, signal: AbortSignal): Promise<{ data: Row[]; next: string | null }> {
    const url = `${base}/v3/${path}?${new URLSearchParams(query).toString()}`;
    const res = await requestJson(fetchImpl, { method: 'GET', url, headers: auth(), timeoutMs: cfg.rancher.requestTimeoutMs, maxBytes: cfg.rancher.maxResponseBytes, signal, label: LABEL });
    if (res.status === 404) throw new ToolError('failed', 'source_error', 'Rancher has no such API path (is this a Rancher server?)');
    if (res.status < 200 || res.status >= 300) throw httpStatusError(res.status, LABEL);
    const b = res.body as { type?: unknown; data?: unknown; pagination?: { next?: unknown } } | undefined;
    if (!b || b.type !== 'collection' || !Array.isArray(b.data)) throw new ToolError('failed', 'source_shape', 'the Rancher answer is not a collection');
    let next: string | null = null;
    if (typeof b.pagination?.next === 'string' && b.pagination.next) {
      try {
        // only the marker is taken from the link; the next request is built by this client against the configured address
        next = new URL(b.pagination.next, base).searchParams.get('marker');
      } catch {
        next = null;
      }
      if (!next) throw new ToolError('failed', 'source_shape', 'the Rancher answer announces a next page without a marker');
    }
    last = new Date().toISOString();
    return { data: b.data.filter((x): x is Row => !!x && typeof x === 'object'), next };
  }

  return {
    lastSuccessAt: () => last,
    async list(path, filter, signal) {
      const rows: Row[] = [];
      const markers = new Set<string>();
      let marker: string | null = null;
      for (let n = 0; n < cfg.rancher.maxPages; n++) {
        let got;
        try {
          got = await page(path, { ...filter, limit: String(cfg.rancher.pageSize), ...(marker ? { marker } : {}) }, signal);
        } catch (e) {
          // the first page failing fails the call; a later page failing leaves what was read, marked incomplete
          if (n === 0 || !(e instanceof ToolError)) throw e;
          return { rows, complete: false, stopped: `a later page could not be read (${e.code})` };
        }
        rows.push(...got.data);
        if (!got.next) return { rows, complete: true, stopped: null };
        if (markers.has(got.next)) return { rows, complete: false, stopped: 'Rancher repeated a page' };
        markers.add(got.next);
        marker = got.next;
      }
      return { rows, complete: false, stopped: `the list needs more than ${cfg.rancher.maxPages} pages` };
    },
  };
}
