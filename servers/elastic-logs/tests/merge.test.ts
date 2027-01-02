// R20-1: the order of the facts of several log sources in one answer.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mergeFacts, sourceCounts, uniqueLines } from '../src/merge.ts';

const f = (kind: string, source: string, n = 0) => ({ kind, source, n });

test('one source: the facts are kept as they are', () => {
  const a = [f('event_summary', 'windows'), f('event_example', 'windows'), f('event_host', 'windows', 1)];
  assert.deepEqual(mergeFacts([a]), a);
  assert.deepEqual(mergeFacts([]), []);
});

test('several sources: summaries, then list rows a row at a time, then examples; the order inside a source is kept', () => {
  const w = [f('event_summary', 'windows'), f('event_host', 'windows', 1), f('event_host', 'windows', 2), f('event_group', 'windows', 3), f('event_presence', 'windows'), f('event_example', 'windows', 1)];
  const l = [f('event_summary', 'linux'), f('event_host', 'linux', 1), f('event_example', 'linux', 1), f('event_example', 'linux', 2)];
  const got = mergeFacts([w, l]).map((x) => `${x.kind}:${x.source}:${x.n}`);
  assert.deepEqual(got, [
    'event_summary:windows:0', 'event_summary:linux:0', 'event_presence:windows:0',
    'event_host:windows:1', 'event_host:linux:1', 'event_host:windows:2', 'event_group:windows:3',
    'event_example:windows:1', 'event_example:linux:1', 'event_example:linux:2',
  ]);
  assert.equal(got.length, w.length + l.length, 'nothing lost or added');
});

test('logons: summaries and observations first, rows and addresses next, single records last', () => {
  const w = [f('logon_summary', 'windows'), f('logon_row', 'windows', 1), f('logon_source', 'windows', 1), f('logon_observe', 'windows')];
  const l = [f('logon_summary', 'linux'), f('logon_row', 'linux', 1), f('logon_observe', 'linux'), f('logon_event', 'linux', 1)];
  assert.deepEqual(mergeFacts([w, l]).map((x) => `${x.kind}:${x.source}`), [
    'logon_summary:windows', 'logon_summary:linux', 'logon_observe:windows', 'logon_observe:linux',
    'logon_row:windows', 'logon_row:linux', 'logon_source:windows', 'logon_event:linux',
  ]);
});

test('a sentence said by several sources is kept once, where it first appears', () => {
  assert.deepEqual(uniqueLines(['a', 'b', 'a', 'c', 'b']), ['a', 'b', 'c']);
});

test('Codex P1-02: the counts of every source in one short row; failed and not read are never zero; one source: none', () => {
  const ok = (source: string, value: number, precision = 'exact', complete = true) => ({ source, status: 'ok' as const, count: { value, precision }, complete, error: null });
  const row = sourceCounts([ok('windows', 24152), ok('linux', 720715, 'lower_bound', false), { source: 'esxi', status: 'failed', count: { value: null, precision: 'unknown' }, complete: false, error: { code: 'timeout' } }], ['other'], 'events');
  assert.deepEqual(row, { kind: 'source_counts', unit: 'events', sources: [
    { source: 'windows', count: 24152, precision: 'exact' },
    { source: 'linux', count: 720715, precision: 'lower_bound', complete: false },
    { source: 'esxi', status: 'failed', code: 'timeout', count: null },
    { source: 'other', status: 'not_attempted', code: 'scope_not_granted', count: null },
  ] });
  // short enough to survive a cut that keeps only the first few hundred characters of an answer
  const three = sourceCounts([ok('windows', 24152), ok('linux', 720715), ok('esxi', 53395)], [], 'events');
  assert.ok(JSON.stringify(three).length < 220, JSON.stringify(three));
  assert.equal(sourceCounts([ok('windows', 1)], [], 'events'), null);
  assert.notEqual(sourceCounts([ok('windows', 1)], ['linux'], 'events'), null, 'one read and one not read is two sources');
});
