// kubernetes configuration. Clusters, their addresses and the service account token files live only in the deployer's config
// file; the token itself is read from a file (for example a Docker secret) and never appears in the config or in results.
import { z } from 'zod';
import { commonSchema } from '../../../shared/src/config.ts';

const KEY = /^[a-z][a-z0-9_-]{0,40}$/;

export const kubeConfigSchema = z.object({
  common: commonSchema,
  clusters: z.record(z.string().regex(KEY), z.object({
    description: z.string().min(1).max(200),
    /** the API server address; https only (the client library refuses plain http), no user info, query or fragment */
    server: z.string().url().max(300).refine((u) => {
      const p = new URL(u);
      return p.protocol === 'https:' && !p.username && !p.password && !p.search && !p.hash && (p.pathname === '/' || p.pathname === '');
    }, 'use an https address of the API server without user info, path, query or fragment'),
    /** PEM file of the CA that signed the API server certificate; without it Node's own CA list (and NODE_EXTRA_CA_CERTS) applies */
    caFile: z.string().min(1).optional(),
    /** the certificate name to check when the address uses an IP or a different name */
    tlsServerName: z.string().min(1).max(253).optional(),
    /** file with the service account token (read again for every call, so a rotated token is picked up) */
    tokenFile: z.string().min(1),
  }).strict()).refine((c) => Object.keys(c).length > 0, 'at least one cluster'),
  timeoutMs: z.number().int().min(500).max(120_000).default(15_000),
  /** most rows one page returns */
  maxRows: z.number().int().min(1).max(500).default(100),
  /** pod_logs_tail: most lines and bytes of one answer */
  logMaxLines: z.number().int().min(1).max(2000).default(500),
  logMaxBytes: z.number().int().min(1000).max(200_000).default(30_000),
  /** events: most events read from one namespace per call, and the longest window */
  eventsMaxScan: z.number().int().min(100).max(5000).default(1000),
  eventsMaxDays: z.number().int().min(1).max(31).default(7),
  /** false: no text copied from the cluster (pod logs, event and condition messages); the log tool is then not offered */
  sourceText: z.boolean().default(true),
  messageBytes: z.number().int().min(50).max(2000).default(300),
  toolTimeoutMs: z.number().int().min(1000).max(180_000).default(30_000),
}).strict();

export type KubeConfig = z.infer<typeof kubeConfigSchema>;
