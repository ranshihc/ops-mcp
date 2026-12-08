// nutanix-prism configuration. Each cluster is one Prism Element endpoint, registered by the deployer with the cluster's
// UUID: data from an endpoint that answers for another cluster (for example a Prism Central registered by mistake) is
// never counted as this cluster's. One read-only account (Prism Viewer) is used for every cluster.
import { z } from 'zod';
import { commonSchema } from '../../../shared/src/config.ts';
import { sourceUrlSchema } from '../../../shared/src/http.ts';

export const CLUSTER_KEY = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,62}$/;
export const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

export const prismConfigSchema = z.object({
  common: commonSchema,
  prism: z.object({
    /** files holding the user name and password of the Prism Viewer account */
    usernameFile: z.string().min(1),
    passwordFile: z.string().min(1),
    requestTimeoutMs: z.number().int().min(500).max(120_000).default(15_000),
    /** largest Prism response read, in bytes */
    maxResponseBytes: z.number().int().min(10_000).max(100_000_000).default(20_000_000),
    /** rows per page (Prism Element v2 returns at most 100 VMs per page) */
    pageSize: z.number().int().min(1).max(100).default(100),
    /** most pages one list may take; a list that needs more is reported as incomplete */
    maxPages: z.number().int().min(1).max(500).default(50),
    /**
     * tasks asked from tasks/list in one call; a list as long as this is reported as possibly cut. A real cluster (1782
     * tasks over 3.5 months) answered a smaller count with the newest tasks, oldest first, and both totals equal to the count.
     */
    maxTasks: z.number().int().min(1).max(5000).default(5000),
    /** most subtasks of listed load-balancer (ADS) tasks read, one request each, in one answer; 0 reads none */
    maxSubtaskReads: z.number().int().min(0).max(200).default(20),
  }).strict(),
  // at most 200 clusters: a cursor keeps one mark per cluster (see PART_CLUSTERS in tools.ts)
  clusters: z.record(z.string().regex(CLUSTER_KEY), z.object({
    /** the Prism Element address, e.g. https://prism-a.example.local:9440 */
    url: sourceUrlSchema,
    /** the cluster UUID as Prism Element reports it (GET /cluster) */
    clusterUuid: z.string().regex(UUID),
    description: z.string().min(1).max(200).optional(),
  }).strict()).refine((c) => Object.keys(c).length > 0, 'at least one cluster').refine((c) => Object.keys(c).length <= 200, 'at most 200 clusters'),
  maxWindowDays: z.number().int().min(1).max(400).default(31),
  /** most alerts, tasks or VMs listed in one answer (the count still covers all of them) */
  maxRows: z.number().int().min(1).max(1000).default(100),
  /** false: answers carry counts and structured fields only, no text copied from the source (sourceText) */
  sourceText: z.boolean().default(true),
  /** byte cap of one free-text field (alert and task messages) after masking */
  messageBytes: z.number().int().min(50).max(4000).default(500),
  toolTimeoutMs: z.number().int().min(1000).max(180_000).default(30_000),
}).strict();

export type PrismConfig = z.infer<typeof prismConfigSchema>;
