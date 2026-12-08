// hpe-ilo configuration. Every iLO is registered by name with its address; callers and models name iLOs only by these
// names (or by a group of them), never by address. One read-only account (iLO Login privilege only) is used for every iLO.
import { z } from 'zod';
import { commonSchema } from '../../../shared/src/config.ts';
import { sourceUrlSchema } from '../../../shared/src/http.ts';

export const TARGET_KEY = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,62}$/;

export const iloConfigSchema = z.object({
  common: commonSchema,
  ilo: z.object({
    /** files holding the user name and password of the read-only iLO account */
    usernameFile: z.string().min(1),
    passwordFile: z.string().min(1),
    requestTimeoutMs: z.number().int().min(500).max(120_000).default(15_000),
    /** largest Redfish response read, in bytes */
    maxResponseBytes: z.number().int().min(10_000).max(100_000_000).default(20_000_000),
    /** IML entries per page ($top); iLO answers at most 200 */
    pageSize: z.number().int().min(1).max(200).default(200),
    /** most IML pages read for one iLO; a log that needs more is reported as incomplete */
    maxPages: z.number().int().min(1).max(100).default(10),
    /** most IML pages one question asks for one iLO over all its parts (cursor continuations); an end for links that never end */
    maxQueryPages: z.number().int().min(1).max(5000).default(200),
    /** most entry references fetched one by one when an iLO does not expand them (older iLO 4) */
    maxRefs: z.number().int().min(0).max(2000).default(200),
    /** IML times before this year are treated as invalid (an iLO without a set clock writes 2000 or 2001 dates) */
    minValidYear: z.number().int().min(1990).max(2100).default(2005),
    /** iLOs read at the same time by a multi-target tool */
    concurrency: z.number().int().min(1).max(32).default(4),
  }).strict(),
  targets: z.record(z.string().regex(TARGET_KEY), z.object({
    /** the iLO address, e.g. https://ilo-web-01.example.local */
    url: sourceUrlSchema,
    description: z.string().min(1).max(200).optional(),
  }).strict()).refine((t) => Object.keys(t).length > 0, 'at least one target'),
  /** named lists of targets for the multi-target tools */
  groups: z.record(z.string().regex(TARGET_KEY), z.array(z.string().regex(TARGET_KEY)).min(1).max(1000)).default({}),
  /** most targets one multi-target call reads; the rest are reported as not attempted */
  maxBatchTargets: z.number().int().min(1).max(200).default(20),
  maxWindowDays: z.number().int().min(1).max(3660).default(366),
  /** most events listed in one answer (the counts still cover all of them) */
  maxRows: z.number().int().min(1).max(1000).default(100),
  /** false: answers carry counts and structured fields only, no text copied from the source (sourceText) */
  sourceText: z.boolean().default(true),
  /** byte cap of one event message after masking */
  messageBytes: z.number().int().min(50).max(4000).default(500),
  toolTimeoutMs: z.number().int().min(1000).max(180_000).default(30_000),
}).strict().superRefine((c, ctx) => {
  for (const [g, names] of Object.entries(c.groups)) {
    names.forEach((n, i) => {
      if (!Object.hasOwn(c.targets, n)) ctx.addIssue({ code: 'custom', path: ['groups', g, i], message: 'unknown target' });
    });
  }
});

export type IloConfig = z.infer<typeof iloConfigSchema>;
