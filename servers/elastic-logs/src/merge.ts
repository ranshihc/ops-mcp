// How the facts of several log sources are put into one answer (R20-1). A caller that reads an answer from the top (a
// model shown the first rows of a long answer) used to see the whole first source before any row of the next: a question
// over every source ("which hosts had the most errors") read as if only Windows had any. Now the summaries of every source
// come first, then the rows of the lists (hosts, groups, accounts, addresses) one source after the other, a row at a time,
// then the examples in the same way. Within a source the order is kept. One source: unchanged.
import type { Fact } from './logons.ts';

/** facts that say what a source holds as a whole, read before any list */
const HEAD = new Set(['event_summary', 'event_presence', 'event_retention', 'logon_summary', 'logon_observe']);
/** single records shown as examples, read after the lists */
const TAIL = new Set(['event_example', 'logon_event']);
const band = (f: Fact): number => (HEAD.has(String(f.kind)) ? 0 : TAIL.has(String(f.kind)) ? 2 : 1);

export function mergeFacts(lists: Fact[][]): Fact[] {
  if (lists.length <= 1) return [...(lists[0] ?? [])];
  const out: Fact[] = [];
  for (const b of [0, 1, 2]) {
    const qs = lists.map((l) => l.filter((f) => band(f) === b));
    const n = Math.max(0, ...qs.map((q) => q.length));
    for (let i = 0; i < n; i++) for (const q of qs) if (i < q.length) out.push(q[i] as Fact);
  }
  return out;
}

/** what sourceCounts needs of a part of an answer */
export interface CountedPart {
  source: string;
  status: 'ok' | 'failed';
  count: { value: number | null; precision: string };
  complete: boolean;
  error: { code: string } | null;
}

/**
 * rc.20 (Codex P1-02): the count of every source in one short fact, put first. A caller that keeps only the first rows of a
 * long answer used to lose the summary of the third source (its summary alone can be long); this row names every source
 * asked, with its count and precision, or that it failed or was not read (never a zero for a source not read). One
 * source asked: no such fact, the answer is as before.
 */
export function sourceCounts(parts: CountedPart[], denied: string[], unit: string): Fact | null {
  if (parts.length + denied.length < 2) return null;
  return {
    kind: 'source_counts', unit,
    sources: [
      ...parts.map((p) => (p.status === 'ok'
        ? { source: p.source, count: p.count.value, precision: p.count.precision, ...(p.complete ? {} : { complete: false }) }
        : { source: p.source, status: 'failed', code: p.error?.code ?? null, count: null })),
      ...denied.map((s) => ({ source: s, status: 'not_attempted', code: 'scope_not_granted', count: null })),
    ],
  };
}

/** the same sentence from several sources is said once, in the place it first appears */
export function uniqueLines(lines: string[]): string[] {
  return [...new Set(lines)];
}
