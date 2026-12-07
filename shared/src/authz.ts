// Caller authentication and authorization. The service checks the token itself (a reverse proxy in front is only an
// extra layer); a caller sees and may call only the tools it is granted, and only over the data scopes it is granted.
// Anything not granted is refused (default deny).
import { createHash, timingSafeEqual } from 'node:crypto';
import type { CallerConfig } from './config.ts';

export interface Caller {
  name: string;
  allowsTool(tool: string): boolean;
  /** true when the value is inside the caller's scope of this kind ("*" or a matching glob) */
  allowsScope(kind: string, value: string): boolean;
  /** the scope patterns of a kind, or null when the caller has "*" (unrestricted) for it; [] means no access */
  scopePatterns(kind: string): string[] | null;
}

export function sha256Hex(s: string): string {
  return createHash('sha256').update(s, 'utf8').digest('hex');
}

/** Find the caller whose token hash matches; compares every configured hash in constant time. */
export function authenticate(authorization: string | undefined, callers: CallerConfig[]): Caller | null {
  if (typeof authorization !== 'string') return null;
  const m = /^Bearer ([\x21-\x7e]{16,512})$/.exec(authorization.trim());
  if (!m) return null;
  const got = Buffer.from(sha256Hex(m[1] as string), 'hex');
  let found: CallerConfig | null = null;
  for (const c of callers) {
    const want = Buffer.from(c.tokenSha256, 'hex');
    if (want.length === got.length && timingSafeEqual(want, got) && !found) found = c;
  }
  return found ? toCaller(found) : null;
}

export function toCaller(c: CallerConfig): Caller {
  const tools = new Set(c.tools);
  return {
    name: c.name,
    allowsTool: (t) => tools.has('*') || tools.has(t),
    allowsScope: (kind, value) => {
      const p = c.scopes[kind];
      if (!p) return false;
      return p.some((g) => globMatch(g, value));
    },
    scopePatterns: (kind) => {
      const p = c.scopes[kind];
      if (!p) return [];
      return p.includes('*') ? null : [...p];
    },
  };
}

/** Case-insensitive glob with "*" only. */
export function globMatch(glob: string, value: string): boolean {
  const re = new RegExp('^' + glob.split('*').map(escapeRegExp).join('.*') + '$', 'i');
  return re.test(value);
}

function escapeRegExp(s: string): string {
  return s.replace(/[\\^$.*+?()[\]{}|/]/g, '\\$&');
}
