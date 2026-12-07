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
    /** https (certificate checked; a private CA via NODE_EXTRA_CA_CERTS); plain http only for a loopback host */
    url: z.string().url().refine((u) => {
      const p = new URL(u);
      return p.protocol === 'https:' || (p.protocol === 'http:' && isLoopbackHost(p.hostname));
    }, 'use https; plain http is accepted only for a loopback host'),
    /** optional file with a bearer token for Prometheus */
    bearerTokenFile: z.string().optional(),
    timeoutMs: z.number().int().min(500).max(120_000).default(15_000),
    /** largest Prometheus response read, in bytes */
    maxResponseBytes: z.number().int().min(10_000).max(100_000_000).default(20_000_000),
  }).strict(),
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
