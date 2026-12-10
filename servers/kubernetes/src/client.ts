// The only module that talks to the Kubernetes API. It builds the client library's API objects and calls exactly the read
// methods below (list and read of pods, pod logs, deployments, events, nodes, and the metrics API); nothing else of the
// library is imported (tests/kubernetes.test.ts checks this file's source). Errors become result codes without echoing
// cluster text.
import { readFileSync } from 'node:fs';
import { getGlobalDispatcher } from 'undici';
import { AppsV1Api, CoreV1Api, KubeConfig as KubeClientConfig, Metrics } from '@kubernetes/client-node';
import type { CoreV1Event, V1Deployment, V1Node, V1Pod } from '@kubernetes/client-node';
import { readSecretFile } from '../../../shared/src/config.ts';
import { ToolError } from '../../../shared/src/errors.ts';
import type { KubeConfig } from './config.ts';

export interface PageRequest { namespace?: string; limit: number; continueToken?: string; fieldSelector?: string; labelSelector?: string }
export interface Listed<T> { items: T[]; continueToken: string | null }
export interface Usage { cpu?: string; memory?: string }
/** NodeMetrics has one usage; PodMetrics has none of its own, only a usage per container. */
export interface MetricsItem { metadata?: { name?: string; namespace?: string }; timestamp?: string; window?: string; usage?: Usage; containers?: Array<{ name?: string; usage?: Usage }> }
export interface LogRequest { container?: string; tailLines: number; limitBytes: number; previous: boolean }

export interface KubeApi {
  listPods(cluster: string, r: PageRequest, signal: AbortSignal): Promise<Listed<V1Pod>>;
  readPod(cluster: string, namespace: string, name: string, signal: AbortSignal): Promise<V1Pod>;
  podLog(cluster: string, namespace: string, name: string, r: LogRequest, signal: AbortSignal): Promise<string>;
  listDeployments(cluster: string, r: PageRequest, signal: AbortSignal): Promise<Listed<V1Deployment>>;
  listEvents(cluster: string, r: PageRequest, signal: AbortSignal): Promise<Listed<CoreV1Event>>;
  listNodes(cluster: string, r: PageRequest, signal: AbortSignal): Promise<Listed<V1Node>>;
  podMetrics(cluster: string, namespace: string | undefined, signal: AbortSignal): Promise<MetricsItem[]>;
  nodeMetrics(cluster: string, signal: AbortSignal): Promise<MetricsItem[]>;
  lastSuccessAt(): string | null;
}

/** The result code of a failed call. Only the HTTP status and the error class are used, never the text. */
export function classify(e: unknown): ToolError {
  if (e instanceof ToolError) return e;
  const err = e as { code?: unknown; name?: string; message?: unknown; cause?: { code?: unknown } };
  // our own refusal: the generated client keeps its cause, the metrics client wraps it in a 500 that only keeps its message
  if (err?.cause?.code === ORIGIN_REFUSED || (typeof err?.message === 'string' && err.message.includes(ORIGIN_REFUSED_TEXT))) return new ToolError('failed', 'source_redirect', 'the cluster tried to send the request to another address; it was refused');
  const status = typeof err?.code === 'number' ? err.code : 0;
  if (status === 401 || status === 403) return new ToolError('failed', 'source_permission_denied', `the cluster refused the service account (HTTP ${status})`);
  if (status === 404) return new ToolError('not_found', 'unknown_target', 'the cluster has no such object (or the account may not see it)');
  if (status === 410) return new ToolError('invalid_param', 'cursor_expired', 'the page cursor is too old; start the list again');
  if (status === 429 || status >= 500) return new ToolError('failed', 'source_error', `the cluster answered HTTP ${status}`);
  if (status >= 400) return new ToolError('failed', 'source_error', `the cluster answered HTTP ${status}`);
  const code = String(err?.cause?.code ?? (typeof err?.code === 'string' ? err.code : ''));
  if (/CERT|SELF_SIGNED|UNABLE_TO_VERIFY|ERR_TLS|HOSTNAME_MISMATCH/.test(code)) return new ToolError('failed', 'source_tls_failed', 'the API server certificate was not accepted');
  if (err?.name === 'TimeoutError' || err?.name === 'AbortError' || /TIMEOUT/.test(code)) return new ToolError('failed', 'timeout', 'the cluster did not answer in time');
  return new ToolError('failed', 'source_unreachable', 'the cluster is not reachable');
}

/** the error code of a request that would leave the configured API server address (a redirect to another host) */
export const ORIGIN_REFUSED = 'OPS_MCP_ORIGIN_REFUSED';
const ORIGIN_REFUSED_TEXT = 'request to another origin refused';

interface Built { token: string; core: CoreV1Api; apps: AppsV1Api; metrics: Metrics }

export function kubeApi(cfg: KubeConfig): KubeApi {
  const built = new Map<string, Built>();
  let last: string | null = null;

  function api(cluster: string): Built {
    const def = cfg.clusters[cluster];
    if (!def) throw new ToolError('invalid_param', 'invalid_target', `unknown cluster "${cluster}"`);
    let token: string;
    try {
      token = readSecretFile(def.tokenFile, 'service account token');
    } catch {
      throw new ToolError('failed', 'source_permission_denied', 'the service account token file cannot be read');
    }
    const have = built.get(cluster);
    if (have && have.token === token) return have;
    const kc = new KubeClientConfig();
    kc.loadFromOptions({
      clusters: [{
        name: cluster, server: def.server.replace(/\/+$/, ''), skipTLSVerify: false,
        ...(def.caFile ? { caData: readFileSync(def.caFile).toString('base64') } : {}),
        ...(def.tlsServerName ? { tlsServerName: def.tlsServerName } : {}),
      }],
      users: [{ name: 'ops-mcp', token }],
      contexts: [{ name: cluster, cluster: cluster, user: 'ops-mcp' }],
      currentContext: cluster,
    });
    // The library's transport (the generated API and the metrics client) follows redirects. Every request of this client goes through
    // a dispatcher that refuses any other origin than the configured API server, so a redirect to another host never leaves.
    const origin = new URL(def.server).origin;
    const authenticate = kc.applySecurityAuthentication.bind(kc);
    kc.applySecurityAuthentication = async (ctx) => {
      await authenticate(ctx);
      const inner = ctx.getDispatcher() ?? getGlobalDispatcher();
      ctx.setDispatcher(inner.compose((dispatch) => (opts, handler) => {
        if (new URL(String(opts.origin)).origin !== origin) throw Object.assign(new Error(ORIGIN_REFUSED_TEXT), { code: ORIGIN_REFUSED });
        return dispatch(opts, handler);
      }));
    };
    const b: Built = { token, core: kc.makeApiClient(CoreV1Api), apps: kc.makeApiClient(AppsV1Api), metrics: new Metrics(kc) };
    built.set(cluster, b);
    return b;
  }

  /** One call, bounded by the per-call timeout and the tool deadline. */
  async function call<T>(signal: AbortSignal, run: () => Promise<T>): Promise<T> {
    const timeout = AbortSignal.timeout(cfg.timeoutMs);
    const stop = AbortSignal.any([signal, timeout]);
    let onAbort: (() => void) | undefined;
    const aborted = new Promise<never>((_, reject) => {
      onAbort = () => reject(timeout.aborted ? new ToolError('failed', 'timeout', 'the cluster did not answer in time') : new ToolError('failed', 'timeout', 'the tool deadline passed'));
      stop.addEventListener('abort', onAbort, { once: true });
    });
    try {
      const v = await Promise.race([run(), aborted]);
      last = new Date().toISOString();
      return v;
    } catch (e) {
      throw classify(e);
    } finally {
      if (onAbort) stop.removeEventListener('abort', onAbort);
    }
  }

  const sel = (r: PageRequest) => ({
    limit: r.limit,
    ...(r.continueToken ? { _continue: r.continueToken } : {}),
    ...(r.fieldSelector ? { fieldSelector: r.fieldSelector } : {}),
    ...(r.labelSelector ? { labelSelector: r.labelSelector } : {}),
  });
  const listed = <T extends { items: unknown[]; metadata?: { _continue?: string } }>(l: T) => ({
    items: l.items as T['items'], continueToken: l.metadata?._continue ? l.metadata._continue : null,
  });

  return {
    lastSuccessAt: () => last,
    listPods: (c, r, s) => call(s, async () => {
      const b = api(c);
      return listed(r.namespace ? await b.core.listNamespacedPod({ namespace: r.namespace, ...sel(r) }) : await b.core.listPodForAllNamespaces(sel(r)));
    }) as Promise<Listed<V1Pod>>,
    readPod: (c, ns, name, s) => call(s, () => api(c).core.readNamespacedPod({ namespace: ns, name })),
    podLog: (c, ns, name, r, s) => call(s, () => api(c).core.readNamespacedPodLog({
      namespace: ns, name, ...(r.container ? { container: r.container } : {}), tailLines: r.tailLines, limitBytes: r.limitBytes, previous: r.previous,
    })),
    listDeployments: (c, r, s) => call(s, async () => {
      const b = api(c);
      return listed(r.namespace ? await b.apps.listNamespacedDeployment({ namespace: r.namespace, ...sel(r) }) : await b.apps.listDeploymentForAllNamespaces(sel(r)));
    }) as Promise<Listed<V1Deployment>>,
    listEvents: (c, r, s) => call(s, async () => {
      const b = api(c);
      return listed(r.namespace ? await b.core.listNamespacedEvent({ namespace: r.namespace, ...sel(r) }) : await b.core.listEventForAllNamespaces(sel(r)));
    }) as Promise<Listed<CoreV1Event>>,
    listNodes: (c, r, s) => call(s, async () => listed(await api(c).core.listNode(sel(r)))) as Promise<Listed<V1Node>>,
    podMetrics: (c, ns, s) => call(s, async () => ((await api(c).metrics.getPodMetrics(ns)) as { items?: MetricsItem[] }).items ?? []),
    nodeMetrics: (c, s) => call(s, async () => ((await api(c).metrics.getNodeMetrics()) as { items?: MetricsItem[] }).items ?? []),
  };
}
