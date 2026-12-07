// Common configuration of every server. Real endpoints, names and caller grants live only in the deployer's config file;
// secrets live only in files (for example Docker secrets under /run/secrets) and are never part of the config itself.
import { readFileSync } from 'node:fs';
import { z } from 'zod';

const SHA256_HEX = /^[0-9a-f]{64}$/;

export const callerSchema = z.object({
  /** a label for audit lines; never the token */
  name: z.string().regex(/^[A-Za-z0-9_.-]{1,64}$/),
  /** sha256 (hex) of the caller's bearer token; the token itself is never stored in the config */
  tokenSha256: z.string().regex(SHA256_HEX),
  /** tool names this caller may list and call; "*" = every tool of the server */
  tools: z.array(z.string().min(1)).min(1),
  /** data scopes by kind (server specific, e.g. views, targets); a missing kind means no access to that kind */
  scopes: z.record(z.string(), z.array(z.string().min(1))).default({}),
}).strict();

export const commonSchema = z.object({
  listen: z.object({
    host: z.string().default('0.0.0.0'),
    port: z.number().int().min(0).max(65535).default(8080),
  }).strict().default({ host: '0.0.0.0', port: 8080 }),
  /** file holding the HMAC key for page cursors (32+ random bytes, any encoding) */
  cursorKeyFile: z.string().min(1),
  cursorTtlSeconds: z.number().int().min(30).max(3600).default(600),
  /** JSON-lines audit file; "-" = standard error */
  auditFile: z.string().min(1).default('-'),
  maxResponseBytes: z.number().int().min(4096).max(4_000_000).default(200_000),
  /** tools a deployer switched off for everyone (they are not listed at all) */
  disabledTools: z.array(z.string()).default([]),
  callers: z.array(callerSchema).min(1),
}).strict();

/** true for addresses that never leave the host; only these may be reached without TLS */
export function isLoopbackHost(host: string): boolean {
  const h = host.toLowerCase().replace(/^\[|\]$/g, '');
  return h === 'localhost' || h === '::1' || /^127\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(h);
}

export type CallerConfig = z.infer<typeof callerSchema>;
export type CommonConfig = z.infer<typeof commonSchema>;

export function readSecretFile(path: string, what: string): string {
  let text: string;
  try {
    text = readFileSync(path, 'utf8');
  } catch {
    // the path is the deployer's, the content never appears in an error
    throw new Error(`cannot read the ${what} file`);
  }
  const v = text.trim();
  if (!v) throw new Error(`the ${what} file is empty`);
  return v;
}

/** Load and validate the JSON config named by OPS_MCP_CONFIG (or the given path). */
export function loadConfig<T extends z.ZodTypeAny>(schema: T, path = process.env.OPS_MCP_CONFIG): z.infer<T> {
  if (!path) throw new Error('set OPS_MCP_CONFIG to the config file path');
  let raw: unknown;
  try {
    raw = JSON.parse(readFileSync(path, 'utf8'));
  } catch (e) {
    throw new Error(`cannot read the config file: ${(e as Error).message}`);
  }
  const parsed = schema.safeParse(raw);
  if (!parsed.success) {
    // field paths only; values are not echoed
    const issues = parsed.error.issues.map((i) => `${i.path.join('.') || '(root)'}: ${i.message}`).slice(0, 20);
    throw new Error('invalid config:\n  ' + issues.join('\n  '));
  }
  return parsed.data;
}
