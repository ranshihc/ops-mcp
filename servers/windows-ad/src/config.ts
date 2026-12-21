// windows-ad configuration. Domains and their domain controllers are registered by name; callers and models name a
// domain only by its key, never by address. One read-only bind account is used for every controller. The directory is
// reached over TLS (LDAPS, or StartTLS on the plain port), with the certificate checked. The one opt-in exception is
// security "plain": plain LDAP to the controller hosts named one by one in plainLdapHosts, for directories whose
// controllers hold no certificate; the bind name, the password and every answer then cross the network unencrypted.
import { z } from 'zod';
import { commonSchema } from '../../../shared/src/config.ts';
import { isBelow, parseDn } from './dn.ts';

export const KEY = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,62}$/;
const DN = z.string().min(3).max(500).refine((v) => parseDn(v) !== null, 'a distinguished name such as DC=example,DC=local');

export const adConfigSchema = z.object({
  common: commonSchema,
  ldap: z.object({
    /** files holding the bind name (DN or user principal name) and the password of the read-only account */
    usernameFile: z.string().min(1),
    passwordFile: z.string().min(1),
    /** ldaps: TLS from the first byte (ldaps:// URLs); starttls: upgrade on the plain port (ldap:// URLs); plain: no TLS at
     *  all (ldap:// URLs), only to the hosts named in plainLdapHosts */
    security: z.enum(['ldaps', 'starttls', 'plain']).default('ldaps'),
    /** with security "plain" only, and then required: every controller host that may be reached over plain LDAP; each
     *  controller url's host must be listed, and each listed host must be a controller's (case is ignored) */
    plainLdapHosts: z.array(z.string().min(1).max(253)).min(1).max(16).optional(),
    connectTimeoutMs: z.number().int().min(200).max(60_000).default(5_000),
    requestTimeoutMs: z.number().int().min(500).max(120_000).default(15_000),
    /** after a controller rejected the bind, it is not bound again for this long (a loop of wrong passwords locks the account) */
    bindFailureCooldownSec: z.number().int().min(60).max(86_400).default(600),
    /** controllers asked at the same time by one call */
    concurrency: z.number().int().min(1).max(16).default(4),
  }).strict(),
  domains: z.record(z.string().regex(KEY), z.object({
    description: z.string().min(1).max(200).optional(),
    /** the naming context of the domain, e.g. DC=example,DC=local */
    baseDn: DN,
    /** domain controllers by name; the url must match ldap.security */
    controllers: z.record(z.string().regex(KEY), z.object({ url: z.string().min(1).max(300) }).strict())
      .refine((c) => Object.keys(c).length >= 1 && Object.keys(c).length <= 16, '1 to 16 controllers'),
  }).strict()).refine((d) => Object.keys(d).length > 0, 'at least one domain'),
  /** named organizational units: a caller whose "ous" scope lists the key may read objects below this DN */
  ous: z.record(z.string().regex(KEY), z.object({ domain: z.string().regex(KEY), dn: DN }).strict()).default({}),
  /** most rows one answer lists (counts say when more exist); 500 keeps a search under the default directory limit of 1000 */
  maxRows: z.number().int().min(1).max(500).default(100),
  /** false: answers carry structured fields only, no free text copied from the directory (sourceText) */
  sourceText: z.boolean().default(true),
  /** byte cap of one free-text value after masking */
  messageBytes: z.number().int().min(20).max(1000).default(200),
  toolTimeoutMs: z.number().int().min(1000).max(180_000).default(30_000),
}).strict().superRefine((c, ctx) => {
  const plain = c.ldap.security === 'plain';
  const listed = new Set((c.ldap.plainLdapHosts ?? []).map((h) => h.toLowerCase()));
  const used = new Set<string>();
  if (plain && c.ldap.plainLdapHosts === undefined) {
    ctx.addIssue({ code: 'custom', path: ['ldap', 'plainLdapHosts'], message: 'security plain needs plainLdapHosts: the controller hosts that may be reached over plain LDAP' });
  }
  if (!plain && c.ldap.plainLdapHosts !== undefined) {
    ctx.addIssue({ code: 'custom', path: ['ldap', 'plainLdapHosts'], message: 'plainLdapHosts is only for security plain' });
  }
  for (const [dk, d] of Object.entries(c.domains)) {
    for (const [ck, ctl] of Object.entries(d.controllers)) {
      const path = ['domains', dk, 'controllers', ck, 'url'];
      if (!controllerUrlOk(ctl.url, c.ldap.security)) {
        ctx.addIssue({ code: 'custom', path, message: c.ldap.security === 'ldaps' ? 'expected ldaps://host[:port]' : `expected ldap://host[:port] (security is ${c.ldap.security})` });
      } else if (plain) {
        const host = urlHost(ctl.url);
        used.add(host);
        if (!listed.has(host)) ctx.addIssue({ code: 'custom', path, message: 'this host is not named in ldap.plainLdapHosts' });
      }
    }
  }
  if (plain) {
    for (const h of listed) if (!used.has(h)) ctx.addIssue({ code: 'custom', path: ['ldap', 'plainLdapHosts'], message: `${h} is not the host of any controller` });
  }
  for (const [ok, o] of Object.entries(c.ous)) {
    const d = c.domains[o.domain];
    if (!d) ctx.addIssue({ code: 'custom', path: ['ous', ok, 'domain'], message: 'unknown domain' });
    else if (!isBelow(o.dn, d.baseDn)) {
      ctx.addIssue({ code: 'custom', path: ['ous', ok, 'dn'], message: 'the OU must be a place below the base DN of its domain (not the base DN itself)' });
    }
  }
});

const URL_RE = /^(ldaps?):\/\/([A-Za-z0-9.-]+|\[[0-9A-Fa-f:]+\])(?::(\d{1,5}))?$/;

/** ldaps://host[:port] or ldap://host[:port] (as the security mode says); no user info, path or query. */
export function controllerUrlOk(url: string, security: 'ldaps' | 'starttls' | 'plain'): boolean {
  const m = URL_RE.exec(url);
  if (!m) return false;
  if (m[1] !== (security === 'ldaps' ? 'ldaps' : 'ldap')) return false;
  return m[3] === undefined || (Number(m[3]) >= 1 && Number(m[3]) <= 65535);
}

/** the host of a controller url that passed controllerUrlOk, lower case */
export function urlHost(url: string): string {
  return (URL_RE.exec(url)?.[2] ?? '').toLowerCase();
}

/** the warning written at start when the directory is read without TLS (security plain), or null */
export function plainWarning(c: AdConfig): string | null {
  if (c.ldap.security !== 'plain') return null;
  return `the domain controllers (${[...new Set(c.ldap.plainLdapHosts ?? [])].length} named in plainLdapHosts) are read over plain LDAP (ldap.security plain): the bind name, the password and every answer cross the network unencrypted`;
}

export type AdConfig = z.infer<typeof adConfigSchema>;
