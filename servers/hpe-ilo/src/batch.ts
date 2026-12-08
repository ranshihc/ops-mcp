// Multi-target runs: a bounded number of iLOs at a time, one failure does not stop the others, and targets that cannot
// start before the deadline are reported as not attempted (never as having no events).
import { ToolError } from '../../../shared/src/errors.ts';
import type { Deadline } from './client.ts';

export interface BatchItem<T> {
  target: string;
  state: 'ok' | 'failed' | 'not_attempted';
  value?: T;
  error?: ToolError;
  reason?: string;
}

export async function runBatch<T>(names: string[], concurrency: number, d: Deadline, minStartMs: number, fn: (target: string) => Promise<T>): Promise<BatchItem<T>[]> {
  const out: BatchItem<T>[] = new Array(names.length);
  let next = 0;
  const worker = async () => {
    for (;;) {
      const i = next++;
      if (i >= names.length) return;
      const target = names[i]!;
      if (d.remainingMs() < minStartMs || d.signal.aborted) {
        out[i] = { target, state: 'not_attempted', reason: 'the deadline came before this iLO could be read' };
        continue;
      }
      try {
        out[i] = { target, state: 'ok', value: await fn(target) };
      } catch (e) {
        if (!(e instanceof ToolError)) throw e;
        out[i] = { target, state: 'failed', error: e };
      }
    }
  };
  await Promise.all(Array.from({ length: Math.max(1, Math.min(concurrency, names.length)) }, worker));
  return out;
}
