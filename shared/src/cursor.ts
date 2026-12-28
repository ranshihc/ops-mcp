// Page cursors for a stateless service: the cursor carries its own position, signed with HMAC-SHA256 and bound to the
// caller, the tool and the exact query (a hash of the arguments without the cursor), with an expiry. A tool that reads
// its source in order may add a resume state (field "k"), encrypted the same way as the Python library: a keystream of
// HMAC-SHA256(state key, nonce || counter) with a random 16-byte nonce, the state key derived from the cursor key.
import { createHash, createHmac, randomBytes, timingSafeEqual } from 'node:crypto';
import { ToolError } from './errors.ts';

interface Payload { c: string; t: string; q: string; o: number; e: number; k?: string }
/** longest cursor accepted (a resume state makes cursors longer than a bare offset) */
export const MAX_CURSOR = 4096;
/** the description of every cursor parameter: models invent page numbers or offsets without it (rc.15) */
export const CURSOR_HELP = 'only the exact nextCursor returned for the same query, with the other arguments unchanged; leave it out on the first call; when nextCursor is absent or null, do not invent one, and check status, coverage, truncation and limitations before saying the result is complete';
const invalid = () => new ToolError('invalid_param', 'cursor_invalid', 'cursor is not valid: pass exactly the nextCursor of the previous answer, or leave cursor out to start from the first page');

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
  readonly #stateKey: Buffer;
  constructor(key: string, ttlSeconds: number) {
    if (Buffer.byteLength(key) < 32) throw new Error('the cursor key must be at least 32 bytes');
    this.#key = Buffer.from(key, 'utf8');
    this.#ttlMs = ttlSeconds * 1000;
    this.#stateKey = createHmac('sha256', this.#key).update('ops-mcp cursor state v1').digest();
  }

  encode(caller: string, tool: string, args: Record<string, unknown>, offset: number, nowMs = Date.now(), state?: Record<string, unknown>): string {
    const p: Payload = { c: caller, t: tool, q: queryHash(args), o: offset, e: nowMs + this.#ttlMs };
    if (state !== undefined) p.k = this.#seal(state);
    const body = Buffer.from(JSON.stringify(p)).toString('base64url');
    return body + '.' + this.#sign(body);
  }

  /** Returns the offset; throws invalid_param cursor_expired / cursor_mismatch / cursor_invalid. */
  decode(cursor: unknown, caller: string, tool: string, args: Record<string, unknown>, nowMs = Date.now()): number {
    return this.decodeState(cursor, caller, tool, args, nowMs).offset;
  }

  /** The offset and the resume state (null when the cursor has none). */
  decodeState(cursor: unknown, caller: string, tool: string, args: Record<string, unknown>, nowMs = Date.now()): { offset: number; state: Record<string, unknown> | null } {
    if (typeof cursor !== 'string' || cursor.length > MAX_CURSOR) throw invalid();
    const [body, sig] = cursor.split('.');
    if (!body || !sig) throw invalid();
    const want = Buffer.from(this.#sign(body));
    const got = Buffer.from(sig);
    if (want.length !== got.length || !timingSafeEqual(want, got)) throw invalid();
    let p: Payload;
    try {
      p = JSON.parse(Buffer.from(body, 'base64url').toString('utf8')) as Payload;
    } catch {
      throw invalid();
    }
    if (!p || typeof p !== 'object' || !Number.isSafeInteger(p.e)) throw invalid();
    if (p.e <= nowMs) throw new ToolError('invalid_param', 'cursor_expired', 'cursor expired; run the query again without a cursor');
    if (p.c !== caller || p.t !== tool || p.q !== queryHash(args)) {
      throw new ToolError('invalid_param', 'cursor_mismatch', 'cursor belongs to another caller, tool or query');
    }
    if (!Number.isSafeInteger(p.o) || p.o < 0) throw invalid();
    return { offset: p.o, state: p.k === undefined ? null : this.#open(p.k) };
  }

  #stream(nonce: Buffer, n: number): Buffer {
    const parts: Buffer[] = [];
    for (let i = 0, got = 0; got < n; i++) {
      const ctr = Buffer.alloc(4);
      ctr.writeUInt32BE(i);
      const block = createHmac('sha256', this.#stateKey).update(Buffer.concat([nonce, ctr])).digest();
      parts.push(block);
      got += block.length;
    }
    return Buffer.concat(parts).subarray(0, n);
  }

  #seal(state: Record<string, unknown>): string {
    const raw = Buffer.from(JSON.stringify(state), 'utf8');
    const nonce = randomBytes(16);
    const ks = this.#stream(nonce, raw.length);
    return Buffer.concat([nonce, Buffer.from(raw.map((b, i) => b ^ ks[i]!))]).toString('base64url');
  }

  #open(sealed: unknown): Record<string, unknown> {
    if (typeof sealed !== 'string') throw invalid();
    const b = Buffer.from(sealed, 'base64url');
    if (b.length < 17) throw invalid();
    const nonce = b.subarray(0, 16), ct = b.subarray(16);
    const ks = this.#stream(nonce, ct.length);
    let v: unknown;
    try { v = JSON.parse(Buffer.from(ct.map((x, i) => x ^ ks[i]!)).toString('utf8')); } catch { throw invalid(); }
    if (!v || typeof v !== 'object' || Array.isArray(v)) throw invalid();
    return v as Record<string, unknown>;
  }

  #sign(body: string): string {
    return createHmac('sha256', this.#key).update(body).digest('base64url');
  }
}
