// One audit line per tool call: who, which tool, a short argument summary, outcome, row count, duration.
// Never the response content, never a token, never free-text arguments.
import { appendFileSync } from 'node:fs';

export interface AuditEntry {
  requestId: string;
  caller: string;
  tool: string;
  args: Record<string, unknown>;
  status: string;
  reasonCode?: string;
  count?: number | null;
  durationMs: number;
  source: string;
}

/** Keep only short scalar arguments (targets, windows, enums); drop long or nested free text. */
export function summarizeArgs(args: Record<string, unknown>): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(args ?? {})) {
    if (k === 'cursor') { out[k] = v ? 'present' : null; continue; }
    if (typeof v === 'string') out[k] = v.length <= 128 ? v : `[${v.length} chars]`;
    else if (typeof v === 'number' || typeof v === 'boolean' || v === null) out[k] = v;
    else if (Array.isArray(v)) out[k] = `[${v.length} items]`;
    else if (v && typeof v === 'object') {
      const o = v as Record<string, unknown>;
      // time windows are worth keeping
      if ('last' in o || 'start' in o || 'end' in o) out[k] = { last: o.last, start: o.start, end: o.end };
      else out[k] = '[object]';
    }
  }
  return out;
}

export class Audit {
  readonly #file: string;
  constructor(file: string) { this.#file = file; }

  write(e: AuditEntry): void {
    const line = JSON.stringify({ time: new Date().toISOString(), ...e, args: summarizeArgs(e.args) }) + '\n';
    try {
      if (this.#file === '-') process.stderr.write(line);
      else appendFileSync(this.#file, line, { mode: 0o600 });
    } catch {
      // an audit failure must be visible but must not leak the entry into another channel
      process.stderr.write(JSON.stringify({ time: new Date().toISOString(), level: 'error', msg: 'audit write failed', requestId: e.requestId }) + '\n');
    }
  }
}
