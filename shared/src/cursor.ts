// Page cursors for a stateless service: the cursor carries its own position, signed with HMAC-SHA256 and bound to the
// caller, the tool and the exact query (a hash of the arguments without the cursor), with an expiry.
import { createHash, createHmac, timingSafeEqual } from 'node:crypto';
import { ToolError } from './errors.ts';

interface Payload { c: string; t: string; q: string; o: number; e: number }

export function queryHash(args: Record<string, unknown>): string {
  const { cursor: _ignored, ...rest } = args;
  return createHash('sha256').update(stableJson(rest)).digest('base64url').slice(0, 22);
}

export function stableJson(v: unknown): string {
  if (Array.isArray(v)) return '[' + v.map(stableJson).join(',') + ']';
  if (v && typeof v === 'object') {
    return '{' + Object.keys(v).sort().map((k) => JSON.stringify(k) + ':' + stableJson((v as Record<string, unknown>)[k])).join(',') + '}';
  }
  return JSON.stringify(v) ?? 'null';
}

export class CursorCodec {
  readonly #key: Buffer;
  readonly #ttlMs: number;
  constructor(key: string, ttlSeconds: number) {
    if (Buffer.byteLength(key) < 32) throw new Error('the cursor key must be at least 32 bytes');
    this.#key = Buffer.from(key, 'utf8');
    this.#ttlMs = ttlSeconds * 1000;
  }

  encode(caller: string, tool: string, args: Record<string, unknown>, offset: number, nowMs = Date.now()): string {
    const p: Payload = { c: caller, t: tool, q: queryHash(args), o: offset, e: nowMs + this.#ttlMs };
    const body = Buffer.from(JSON.stringify(p)).toString('base64url');
    return body + '.' + this.#sign(body);
  }

  /** Returns the offset; throws invalid_param cursor_expired / cursor_mismatch / cursor_invalid. */
  decode(cursor: unknown, caller: string, tool: string, args: Record<string, unknown>, nowMs = Date.now()): number {
    if (typeof cursor !== 'string' || cursor.length > 1024) throw new ToolError('invalid_param', 'cursor_invalid', 'cursor is not valid');
    const [body, sig] = cursor.split('.');
    if (!body || !sig) throw new ToolError('invalid_param', 'cursor_invalid', 'cursor is not valid');
    const want = Buffer.from(this.#sign(body));
    const got = Buffer.from(sig);
    if (want.length !== got.length || !timingSafeEqual(want, got)) throw new ToolError('invalid_param', 'cursor_invalid', 'cursor is not valid');
    let p: Payload;
    try {
      p = JSON.parse(Buffer.from(body, 'base64url').toString('utf8')) as Payload;
    } catch {
      throw new ToolError('invalid_param', 'cursor_invalid', 'cursor is not valid');
    }
    if (p.e <= nowMs) throw new ToolError('invalid_param', 'cursor_expired', 'cursor expired; run the query again without a cursor');
    if (p.c !== caller || p.t !== tool || p.q !== queryHash(args)) {
      throw new ToolError('invalid_param', 'cursor_mismatch', 'cursor belongs to another caller, tool or query');
    }
    if (!Number.isSafeInteger(p.o) || p.o < 0) throw new ToolError('invalid_param', 'cursor_invalid', 'cursor is not valid');
    return p.o;
  }

  #sign(body: string): string {
    return createHmac('sha256', this.#key).update(body).digest('base64url');
  }
}
