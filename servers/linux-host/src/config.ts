// linux-host configuration. Every host is registered by name with its address and the fingerprint(s) of its SSH host key;
// callers and models name hosts only by these names (or by a group of them), never by address. One dedicated account
// (no sudo, not in wheel) with one key file is used for every host; the key file is read again for every connection.
import { z } from 'zod';
import { commonSchema } from '../../../shared/src/config.ts';
import { IPV4 } from '../../../shared/src/params.ts';

export const HOST_KEY = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,62}$/;
/** the OpenSSH fingerprint of a host key, as printed by `ssh-keygen -lf` (SHA256, base64 without padding) */
export const FINGERPRINT = /^SHA256:[A-Za-z0-9+/]{43}$/;
const USER = /^[a-z_][a-z0-9_-]{0,31}$/;
const DNS_NAME = /^(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$/;

export const linuxHostConfigSchema = z.object({
  common: commonSchema,
  ssh: z.object({
    /** the dedicated account on every host (the one whose authorized_keys line has restrict,command=) */
    username: z.string().regex(USER),
    /** private key file of that account (OpenSSH or PEM format); read again for every connection */
    keyFile: z.string().min(1),
    /** file with the pass phrase of the key, if it has one */
    passphraseFile: z.string().min(1).optional(),
    connectTimeoutMs: z.number().int().min(1000).max(60_000).default(10_000),
    /** the longest one operation may take on a host after the connection is made */
    commandTimeoutMs: z.number().int().min(1000).max(120_000).default(30_000),
    /** most bytes read from one host for one operation (the host script caps the journal at 3,000,000) */
    maxOutputBytes: z.number().int().min(10_000).max(20_000_000).default(4_000_000),
  }).strict(),
  hosts: z.record(z.string().regex(HOST_KEY), z.object({
    /** DNS name or IPv4 address; only registered hosts are ever connected to */
    address: z.string().refine((a) => IPV4.test(a) || DNS_NAME.test(a), 'a DNS name or an IPv4 address'),
    port: z.number().int().min(1).max(65535).default(22),
    description: z.string().min(1).max(200).optional(),
    /** host key fingerprints that are accepted (more than one while a key is being replaced); there is no trust on first use */
    hostKeys: z.array(z.string().regex(FINGERPRINT)).min(1).max(6),
  }).strict()).refine((h) => Object.keys(h).length > 0, 'at least one host'),
  /** named lists of hosts for the tools */
  groups: z.record(z.string().regex(HOST_KEY), z.array(z.string().regex(HOST_KEY)).min(1).max(2000)).default({}),
  /** most hosts one call reads; the rest are read by nextCursor */
  maxBatchTargets: z.number().int().min(1).max(500).default(50),
  /** hosts read at the same time by one call */
  concurrency: z.number().int().min(1).max(500).default(50),
  /** most units or file systems listed per host (the counts still cover all of them) */
  maxRows: z.number().int().min(1).max(1000).default(100),
  /** journal_summary: the longest window, and the most entries read per host (newest first; the script allows 2000) */
  journalMaxDays: z.number().int().min(1).max(90).default(7),
  journalMaxLines: z.number().int().min(10).max(2000).default(1000),
  /** journal_summary: messages copied into one host's answer; 0 or sourceText false = counts only */
  journalSamples: z.number().int().min(0).max(50).default(5),
  /** false: answers carry counts and structured fields only, no text copied from the hosts (journal messages) */
  sourceText: z.boolean().default(true),
  /** byte cap of one journal message after masking */
  messageBytes: z.number().int().min(50).max(2000).default(300),
  toolTimeoutMs: z.number().int().min(1000).max(180_000).default(60_000),
}).strict().superRefine((c, ctx) => {
  for (const [g, names] of Object.entries(c.groups)) {
    names.forEach((n, i) => {
      if (!Object.hasOwn(c.hosts, n)) ctx.addIssue({ code: 'custom', path: ['groups', g, i], message: 'unknown host' });
    });
  }
});

export type LinuxHostConfig = z.infer<typeof linuxHostConfigSchema>;
