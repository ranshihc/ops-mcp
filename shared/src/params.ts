// Strict parameter checks shared by every server. The model only ever supplies values; queries are built by the program.
import { ToolError } from './errors.ts';

export const IPV4 = /^(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$/;
// RFC 1123 host name or FQDN, labels 1..63, total <= 253; underscores are allowed because real inventories carry them
const HOSTNAME = /^(?=.{1,253}$)[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?(?:\.[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?)*$/;
const CONTROL = /[\u0000-\u001f\u007f]/;

export function isIpv4(v: string): boolean { return IPV4.test(v); }

/** A host name, FQDN or IPv4 address; returns the trimmed value and its kind. */
export function nameOrIp(value: unknown, field = 'name_or_ip'): { value: string; kind: 'ip' | 'name' } {
  const v = plainText(value, field, 253);
  if (IPV4.test(v)) return { value: v, kind: 'ip' };
  if (!HOSTNAME.test(v)) throw new ToolError('invalid_param', 'invalid_name', `${field} must be a host name, FQDN or IPv4 address`);
  return { value: v, kind: 'name' };
}

/** A free-standing name that may contain spaces (asset names in an inventory), no control characters. */
export function plainText(value: unknown, field: string, maxLength = 256): string {
  if (typeof value !== 'string') throw new ToolError('invalid_param', 'invalid_type', `${field} must be a string`);
  const v = value.trim();
  if (!v || v.length > maxLength || CONTROL.test(v)) {
    throw new ToolError('invalid_param', 'invalid_text', `${field} must be 1..${maxLength} characters without control characters`);
  }
  return v;
}

export function oneOf<T extends string>(value: unknown, allowed: readonly T[], field: string): T {
  if (typeof value !== 'string' || !(allowed as readonly string[]).includes(value)) {
    throw new ToolError('invalid_param', 'invalid_enum', `${field} must be one of: ${allowed.join(', ')}`);
  }
  return value as T;
}

export function intInRange(value: unknown, min: number, max: number, field: string): number {
  if (typeof value !== 'number' || !Number.isSafeInteger(value) || value < min || value > max) {
    throw new ToolError('invalid_param', 'out_of_range', `${field} must be an integer from ${min} to ${max}`);
  }
  return value;
}

const ISO_WITH_ZONE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(?::\d{2}(?:\.\d{1,3})?)?(?:Z|[+-]\d{2}:\d{2})$/;
const LAST = /^(\d{1,4})([mhd])$/;
const UNIT_MS: Record<string, number> = { m: 60_000, h: 3_600_000, d: 86_400_000 };

export interface WindowInput { start?: string; end?: string; last?: string }
export interface ParsedWindow {
  requested: { start: string; end: string };
  effective: { start: string; end: string };
  startMs: number;
  endMs: number;
  clipped: boolean;
}

/**
 * A time window: either { last: "24h" | "7d" | "30m" } (ending now) or { start, end } as ISO 8601 with a zone.
 * The window is half-open [start, end). A window longer than maxDays is refused, not silently shortened: the caller
 * should know the question was not answered as asked. A window ending in the future is clipped to now (and says so).
 */
export function timeWindow(input: unknown, maxDays: number, nowMs = Date.now()): ParsedWindow {
  if (!input || typeof input !== 'object') throw new ToolError('invalid_param', 'invalid_window', 'window must be an object');
  const w = input as WindowInput;
  let startMs: number, endMs: number;
  if (w.last !== undefined) {
    if (w.start !== undefined || w.end !== undefined) throw new ToolError('invalid_param', 'invalid_window', 'give either last or start/end');
    const m = typeof w.last === 'string' ? LAST.exec(w.last) : null;
    if (!m) throw new ToolError('invalid_param', 'invalid_window', 'last must look like 30m, 24h or 7d');
    endMs = nowMs;
    startMs = nowMs - Number(m[1]) * (UNIT_MS[m[2] as string] as number);
  } else {
    if (typeof w.start !== 'string' || typeof w.end !== 'string' || !ISO_WITH_ZONE.test(w.start) || !ISO_WITH_ZONE.test(w.end)) {
      throw new ToolError('invalid_param', 'invalid_window', 'start and end must be ISO 8601 date-times with a zone (Z or +hh:mm)');
    }
    startMs = Date.parse(w.start);
    endMs = Date.parse(w.end);
    if (!Number.isFinite(startMs) || !Number.isFinite(endMs)) throw new ToolError('invalid_param', 'invalid_window', 'start or end is not a real time');
  }
  if (endMs <= startMs) throw new ToolError('invalid_param', 'invalid_window', 'end must be after start');
  if (endMs - startMs > maxDays * 86_400_000) {
    throw new ToolError('invalid_param', 'window_too_long', `the window may be at most ${maxDays} days`);
  }
  if (startMs >= nowMs) throw new ToolError('invalid_param', 'invalid_window', 'the window starts in the future');
  const requested = { start: new Date(startMs).toISOString(), end: new Date(endMs).toISOString() };
  const clipped = endMs > nowMs;
  const effEnd = clipped ? nowMs : endMs;
  return { requested, effective: { start: requested.start, end: new Date(effEnd).toISOString() }, startMs, endMs: effEnd, clipped };
}
