// rancher configuration. One Rancher server, read with one API token of a user that has read-only rights. The token lives in
// a file (for example a Docker secret); the config holds only its path.
import { z } from 'zod';
import { commonSchema } from '../../../shared/src/config.ts';
import { sourceUrlSchema } from '../../../shared/src/http.ts';

export const rancherConfigSchema = z.object({
  common: commonSchema,
  rancher: z.object({
    /** the Rancher address, e.g. https://rancher.example.local (https; certificate checked; a private CA via NODE_EXTRA_CA_CERTS) */
    url: sourceUrlSchema,
    /** file with the API token (Bearer) of the read-only user */
    tokenFile: z.string().min(1),
    requestTimeoutMs: z.number().int().min(500).max(120_000).default(15_000),
    /** largest Rancher response read, in bytes */
    maxResponseBytes: z.number().int().min(10_000).max(100_000_000).default(10_000_000),
    /** rows asked per page of a collection */
    pageSize: z.number().int().min(10).max(1000).default(100),
    /** most pages one list may take; a list that needs more is reported as incomplete */
    maxPages: z.number().int().min(1).max(200).default(20),
  }).strict(),
  /** most rows one answer lists (the count still covers every row read) */
  maxRows: z.number().int().min(1).max(500).default(100),
  /** false: answers carry codes, counts and structured fields only, no message text from Rancher */
  sourceText: z.boolean().default(true),
  messageBytes: z.number().int().min(50).max(2000).default(300),
  toolTimeoutMs: z.number().int().min(1000).max(180_000).default(30_000),
}).strict();

export type RancherConfig = z.infer<typeof rancherConfigSchema>;
