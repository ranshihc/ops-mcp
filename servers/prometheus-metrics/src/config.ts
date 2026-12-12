// prometheus-metrics configuration. PromQL formulas are written by the deployer; callers and models only pick a metric,
// a layer, a target and a window. "{{sel}}" in a formula is replaced by the program-built target selector
// (e.g. instance=~"(?i)^web-01$"), "{{,sel}}" by the same with a leading comma (or nothing).
import { z } from 'zod';
import { commonSchema, isLoopbackHost } from '../../../shared/src/config.ts';

const KEY = /^[a-z][a-z0-9_]{0,40}$/;
const LABEL = /^[a-zA-Z_][a-zA-Z0-9_]{0,62}$/;
const template = z.string().min(3).max(4000).refine((t) => t.includes('{{sel}}') || t.includes('{{,sel}}'), 'needs a {{sel}} or {{,sel}} placeholder');

export const promConfigSchema = z.object({
  common: commonSchema,
  prometheus: z.object({
    /** base address of Prometheus, with an optional path prefix (no query, no fragment). https (certificate checked; a private
     *  CA via NODE_EXTRA_CA_CERTS); plain http only for a loopback host, or for the one host named in plainHttpHost */
    url: z.string().url(),
    /** opt-in: the host name of url, written again, to accept plain http to that non-loopback host. Nothing on the
     *  connection is encrypted, so it is refused together with bearerTokenFile and with user info in the url. */
    plainHttpHost: z.string().min(1).max(253).optional(),
    /** optional file with a bearer token for Prometheus */
    bearerTokenFile: z.string().optional(),
    timeoutMs: z.number().int().min(500).max(120_000).default(15_000),
    /** largest Prometheus response read, in bytes */
    maxResponseBytes: z.number().int().min(10_000).max(100_000_000).default(20_000_000),
  }).strict().superRefine((p, ctx) => {
    const bad = (message: string, path: string) => ctx.addIssue({ code: 'custom', path: [path], message });
    let u: URL;
    try { u = new URL(p.url); } catch { return; } // the url check above reports it
    const host = u.hostname.toLowerCase().replace(/^\[|\]$/g, '');
    // a base url only: the API path and the query parameters are added by the client
    if (p.url.includes('?') || p.url.includes('#')) { bad('url is the base address only: no query (?) and no fragment (#)', 'url'); return; }
    if (p.plainHttpHost !== undefined && !(u.protocol === 'http:' && !isLoopbackHost(host))) {
      bad('plainHttpHost is only for a plain http url to a non-loopback host', 'plainHttpHost');
      return;
    }
    if (u.protocol === 'https:' || (u.protocol === 'http:' && isLoopbackHost(host))) return;
    if (u.protocol !== 'http:') { bad('use https; plain http is accepted only for a loopback host', 'url'); return; }
    if (p.plainHttpHost === undefined) { bad('use https; plain http is accepted only for a loopback host, or for the host named in plainHttpHost', 'url'); return; }
    if (p.plainHttpHost.toLowerCase() !== host) bad('plainHttpHost must be the host name of url', 'plainHttpHost');
    if (p.bearerTokenFile !== undefined) bad('a bearer token is never sent over plain http to a non-loopback host', 'bearerTokenFile');
    if (u.username !== '' || u.password !== '') bad('no user info in a plain http url', 'url');
  }),
  layers: z.record(z.string().regex(KEY), z.object({
    description: z.string().min(1).max(200),
    /** the label that names a target in this layer (e.g. instance, host, vm) */
    label: z.string().regex(LABEL),
    /** selector template listing the targets of this layer, e.g. up{job="node"{{,sel}}} */
    presence: template,
  }).strict()).refine((l) => Object.keys(l).length > 0, 'at least one layer'),
  metrics: z.record(z.string().regex(KEY), z.object({
    description: z.string().min(1).max(200),
    unit: z.string().min(1).max(20),
    /** one formula per layer that supports this metric */
    formulas: z.record(z.string().regex(KEY), template),
    /** how the series of one target (e.g. one per disk) are combined into the target's value at each step, for rankings */
    perTarget: z.enum(['max', 'min', 'avg', 'sum']).default('max'),
  }).strict()).refine((m) => Object.keys(m).length > 0, 'at least one metric'),
  /** query step by window length: the first entry whose maxMs >= window is used */
  steps: z.array(z.object({ maxMs: z.number().int().positive(), stepMs: z.number().int().min(1000).multipleOf(1000) }).strict()).min(1)
    .default([{ maxMs: 6 * 3_600_000, stepMs: 60_000 }, { maxMs: 2 * 86_400_000, stepMs: 300_000 }, { maxMs: 8 * 86_400_000, stepMs: 900_000 }]),
  overStepMs: z.number().int().min(1000).multipleOf(1000).default(3_600_000),
  maxWindowDays: z.number().int().min(1).max(400).default(31),
  maxTopN: z.number().int().min(1).max(500).default(50),
  /** most series a threshold or target list returns */
  maxSeries: z.number().int().min(1).max(10_000).default(500),
  toolTimeoutMs: z.number().int().min(1000).max(180_000).default(30_000),
}).strict().superRefine((c, ctx) => {
  for (const [m, def] of Object.entries(c.metrics)) {
    for (const layer of Object.keys(def.formulas)) {
      if (!Object.hasOwn(c.layers, layer)) ctx.addIssue({ code: 'custom', path: ['metrics', m, 'formulas', layer], message: 'unknown layer' });
    }
  }
});

export type PromConfig = z.infer<typeof promConfigSchema>;
