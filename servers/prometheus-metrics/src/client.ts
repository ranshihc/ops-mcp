// Prometheus HTTP API client (read endpoints only: query, query_range). Redirects are refused; the response size is capped;
// errors become result codes without echoing source text beyond a short Prometheus error type. Every request goes straight to
// the configured host: an explicit direct dispatcher, so a proxy that Node takes from the environment (NODE_USE_ENV_PROXY,
// --use-env-proxy) or a global dispatcher set elsewhere is never used.
import { Agent, fetch as undiciFetch } from 'undici';
import { readSecretFile } from '../../../shared/src/config.ts';
import { ToolError } from '../../../shared/src/errors.ts';
import type { PromConfig } from './config.ts';

export interface Sample { metric: Record<string, string>; value: [number, string] }
export interface Series { metric: Record<string, string>; values: Array<[number, string]> }

export interface PromClient {
  instant(query: string, timeSec: number, signal: AbortSignal): Promise<Sample[]>;
  range(query: string, startSec: number, endSec: number, stepSec: number, signal: AbortSignal): Promise<Series[]>;
  lastSuccessAt(): string | null;
}

export type Fetch = (url: string, init: RequestInit) => Promise<Response>;

const direct = new Agent();
/** fetch on a direct connection; the default transport of promClient */
export const directFetch: Fetch = (url, init) =>
  undiciFetch(url, { ...(init as Parameters<typeof undiciFetch>[1]), dispatcher: direct }) as unknown as Promise<Response>;

export function promClient(cfg: PromConfig, fetchImpl: Fetch = directFetch): PromClient {
  const base = new URL(cfg.prometheus.url); // no query or fragment: the configuration refuses them
  const token = cfg.prometheus.bearerTokenFile ? readSecretFile(cfg.prometheus.bearerTokenFile, 'Prometheus token') : null;
  let last: string | null = null;

  async function call(path: string, params: Record<string, string>, expect: 'vector' | 'matrix', signal: AbortSignal): Promise<unknown[]> {
    const target = new URL(base.href);
    target.pathname = base.pathname.replace(/\/+$/, '') + path;
    target.search = new URLSearchParams({ ...params, timeout: Math.floor(cfg.prometheus.timeoutMs / 1000) + 's' }).toString();
    target.hash = '';
    const url = target.href;
    const timeout = AbortSignal.timeout(cfg.prometheus.timeoutMs);
    let res: Response;
    try {
      res = await fetchImpl(url, {
        method: 'GET', redirect: 'error',
        headers: { accept: 'application/json', ...(token ? { authorization: 'Bearer ' + token } : {}) },
        signal: AbortSignal.any([signal, timeout]),
      });
    } catch (e) {
      if (timeout.aborted || (e as Error)?.name === 'TimeoutError') throw new ToolError('failed', 'timeout', 'Prometheus did not answer in time');
      if (signal.aborted) throw new ToolError('failed', 'timeout', 'the tool deadline passed');
      throw new ToolError('failed', 'source_unreachable', 'Prometheus is not reachable');
    }
    const len = Number(res.headers.get('content-length') ?? 0);
    if (len > cfg.prometheus.maxResponseBytes) throw new ToolError('failed', 'source_response_too_large', 'the Prometheus response is too large; use a shorter window or a narrower scope');
    // rc.20 (Codex P1-01): the body is read under the same deadlines as the headers. A deadline that passes while the body
    // is read, or an answer that breaks off, is a source error like one before the headers, never an unexpected error
    // (which would drop the layers of a ranking that were read)
    let buf: Buffer;
    try {
      buf = Buffer.from(await res.arrayBuffer());
    } catch (e) {
      if (timeout.aborted || (e as Error)?.name === 'TimeoutError') throw new ToolError('failed', 'timeout', 'Prometheus did not answer in time');
      if (signal.aborted) throw new ToolError('failed', 'timeout', 'the tool deadline passed');
      throw new ToolError('failed', 'source_unreachable', 'the Prometheus answer broke off before its end');
    }
    if (buf.length > cfg.prometheus.maxResponseBytes) throw new ToolError('failed', 'source_response_too_large', 'the Prometheus response is too large; use a shorter window or a narrower scope');
    let body: { status?: string; errorType?: string; error?: string; data?: { resultType?: string; result?: unknown[] } };
    try {
      body = JSON.parse(buf.toString('utf8'));
    } catch {
      throw new ToolError('failed', res.ok ? 'source_shape' : 'source_error', res.ok ? 'Prometheus answered with something that is not JSON' : `Prometheus answered HTTP ${res.status}`);
    }
    if (body.status === 'error') {
      const type = String(body.errorType ?? '');
      const timedOut = type === 'timeout' || (type === 'execution' && /deadline|timed out/i.test(String(body.error ?? '')));
      if (timedOut) throw new ToolError('failed', 'timeout', 'the Prometheus query timed out');
      if (res.status === 401 || res.status === 403) throw new ToolError('failed', 'source_permission_denied', 'Prometheus refused the credentials');
      throw new ToolError('failed', 'source_error', `Prometheus error (${type.replace(/[^a-z_]/gi, '').slice(0, 30) || 'unknown'})`);
    }
    if (!res.ok) throw new ToolError('failed', res.status === 401 || res.status === 403 ? 'source_permission_denied' : 'source_error', `Prometheus answered HTTP ${res.status}`);
    if (body.status !== 'success' || !body.data || !Array.isArray(body.data.result)) throw new ToolError('failed', 'source_shape', 'the Prometheus answer has no data.result');
    if (body.data.resultType !== expect) throw new ToolError('failed', 'source_shape', `Prometheus returned ${String(body.data.resultType)}, expected ${expect}`);
    last = new Date().toISOString();
    return body.data.result;
  }

  return {
    lastSuccessAt: () => last,
    instant: async (query, timeSec, signal) => (await call('/api/v1/query', { query, time: timeSec.toFixed(3) }, 'vector', signal)) as Sample[],
    range: async (query, startSec, endSec, stepSec, signal) =>
      (await call('/api/v1/query_range', { query, start: startSec.toFixed(3), end: endSec.toFixed(3), step: stepSec + 's' }, 'matrix', signal)) as Series[],
  };
}
