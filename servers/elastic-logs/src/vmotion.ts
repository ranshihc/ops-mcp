// vMotion moves (vmotion_events): the ESXi syslog lines of a window are read in one search and joined, by migration id, into
// moves (which addresses, which VM folder names, who started it, how it ended). The lines are selected by the component
// field of the configuration (prefixes or exact values); the message formats read here are those of VMware ESXi. A VM is only
// a ".vmx" folder name in these lines (it can be the name before a rename), so a VM is matched by the program, not the query.
import type { EsPage } from './client.ts';
import type { EventsConfig, EventsEsxi } from './config.ts';
import { eventBody, failedEventPart, pickPath, retention, secs, type EventPart } from './events.ts';
import { pageError, range, type Fact, type Query } from './logons.ts';

export interface VmotionAsk {
  window: { start: string; end: string };
  /** a VM folder name (any case); null: every move */
  vm: string | null;
  /** an IPv4 address that is the source or the destination of the move; null: every move */
  host: string | null;
  nowMs: number;
}

export interface Move {
  migId: string;
  time: string;
  end: string;
  src: string | null;
  dst: string | null;
  names: string[];
  user: string | null;
  /** succeeded: both ends said so and nothing failed; failed: a failure line; unknown: the lines do not say (an end is missing) */
  outcome: 'succeeded' | 'failed' | 'unknown';
  lines: number;
  /** success lines that name neither end (they prove nothing about an end) */
  unlabelledSuccessLines: number;
  note?: string;
  /** asked by VM or address: whether this move is the asked one; 'unknown' when the lines do not say which VM or which addresses */
  matchesFilter?: 'yes' | 'unknown';
}

/** one search: the lines of the migrations in the window, oldest first, at most maxLines */
export function vmotionBody(S: EventsEsxi, ask: VmotionAsk, cfg: EventsConfig): Query {
  const V = S.vmotion as NonNullable<EventsEsxi['vmotion']>;
  const sub = S.subField as string;
  const should: Query[] = [...V.subPrefixes.map((p) => ({ prefix: { [sub]: p } })), ...V.subTerms.map((t) => ({ term: { [sub]: t } }))];
  return {
    size: V.maxLines, track_total_hits: true, timeout: secs(cfg), sort: [{ [S.timeField]: { order: 'asc' } }],
    _source: [S.timeField, S.hostField, S.processField, sub, S.messageField],
    query: { bool: { filter: [range(S.timeField, ask.window)], should, minimum_should_match: 1 } },
  };
}

/** the oldest record of the index (a window before it has no data) */
export function vmotionEarliestBody(S: EventsEsxi, cfg: EventsConfig): Query {
  return eventBody('esxi', S, { hosts: null, levels: ['error'], window: { start: '', end: '' }, exactHost: false, nowMs: 0 }, cfg, 'earliest');
}

const MIG = /(?:VMotion(?:Src|Dst)\.|\(|\[)(\d{15,})(?=[)\]\s]|$)/;
const IP = '(?:\\d{1,3}\\.){3}\\d{1,3}';
const PREPARING = new RegExp(`Preparing (?:source|destination) \\(\\d+\\): srcIp (${IP}), dstIp (${IP})`);
const VMX = /\/([^/\s'"]+)\.vmx\b/g;
const USER = /user=vpxuser:([^\]\s]+)/g;

/** the lines -> moves; a line without a migration id or a time is not used (counted apart) */
export function vmotionMoves(hits: Array<{ _source: Record<string, unknown> }>, S: EventsEsxi): { moves: Move[]; noId: number; noTime: number } {
  const by = new Map<string, { migId: string; t0: number; t1: number; pairs: Set<string>; names: Set<string>; users: Set<string>; srcOk: boolean; dstOk: boolean; failed: boolean; lines: number; unlabelled: number }>();
  let noId = 0, noTime = 0;
  for (const h of hits) {
    const s = h._source;
    const sub = String(pickPath(s, S.subField as string) ?? '');
    const msg = String(pickPath(s, S.messageField) ?? '');
    const t = Date.parse(String(pickPath(s, S.timeField) ?? ''));
    const m = MIG.exec(`${sub} ${msg}`);
    if (!m) { noId++; continue; }
    if (!Number.isFinite(t)) { noTime++; continue; }
    const id = m[1] as string;
    const g = by.get(id) ?? { migId: id, t0: t, t1: t, pairs: new Set<string>(), names: new Set<string>(), users: new Set<string>(), srcOk: false, dstOk: false, failed: false, lines: 0, unlabelled: 0 };
    by.set(id, g);
    g.lines++;
    g.t0 = Math.min(g.t0, t);
    g.t1 = Math.max(g.t1, t);
    const p = PREPARING.exec(msg);
    if (p) g.pairs.add(`${p[1]}>${p[2]}`);
    for (const x of msg.matchAll(VMX)) g.names.add(x[1] as string);
    for (const x of msg.matchAll(USER)) g.users.add(x[1] as string);
    // an end is proved only by a line that names it; a success line that names neither end proves nothing about an end
    if (/Vmotion task succeeded/.test(msg)) {
      if (/SrcVMotionResult|VMotionSrc\./.test(`${sub} ${msg}`)) g.srcOk = true;
      else if (/DstVMotionResult|VMotionDst\./.test(`${sub} ${msg}`)) g.dstOk = true;
      else g.unlabelled++;
    }
    if (/Vmotion task failed|VMotion failed|Migration .{0,40}failed/i.test(msg)) g.failed = true;
  }
  const moves = [...by.values()].map((g): Move => {
    const pairs = [...g.pairs];
    const one = pairs.length === 1 ? (pairs[0] as string).split('>') : null;
    return {
      migId: g.migId, time: new Date(g.t0).toISOString(), end: new Date(g.t1).toISOString(),
      src: one ? (one[0] as string) : null, dst: one ? (one[1] as string) : null,
      names: [...g.names].sort(), user: [...g.users][0] ?? null,
      outcome: g.failed ? 'failed' : one && g.srcOk && g.dstOk ? 'succeeded' : 'unknown',
      lines: g.lines, unlabelledSuccessLines: g.unlabelled, ...(pairs.length > 1 ? { note: 'the lines of this migration name more than one source and destination pair' } : {}),
    };
  }).sort((a, b) => Date.parse(a.time) - Date.parse(b.time));
  return { moves, noId, noTime };
}

export function assembleVmotion(S: EventsEsxi, ask: VmotionAsk, cfg: EventsConfig, listShown: number, pages: { main: EsPage; earliest: EsPage | null }): EventPart {
  const main = pages.main;
  if (!main.ok) return failedEventPart('esxi', pageError(main));
  const { moves: all, noId, noTime } = vmotionMoves(main.hits as Array<{ _source: Record<string, unknown> }>, S);
  const vm = ask.vm?.toLowerCase() ?? null;
  // asked by VM or address: a move whose lines name no VM folder or no address pair can be neither confirmed nor excluded
  const verdict = (m: Move): 'yes' | 'no' | 'unknown' => {
    const v = vm === null ? 'yes' : m.names.length === 0 ? 'unknown' : m.names.some((n) => n.toLowerCase() === vm) ? 'yes' : 'no';
    const h = ask.host === null ? 'yes' : m.src === null && m.dst === null ? 'unknown' : m.src === ask.host || m.dst === ask.host ? 'yes' : 'no';
    return v === 'no' || h === 'no' ? 'no' : v === 'unknown' || h === 'unknown' ? 'unknown' : 'yes';
  };
  const moves = all.filter((m) => verdict(m) === 'yes');
  const undetermined = all.filter((m) => verdict(m) === 'unknown').map((m): Move => ({ ...m, matchesFilter: 'unknown' }));
  // the source holds more lines than were read: the oldest maxLines were read, so the later moves of the window are missing
  const cut = main.total !== null && main.total > main.hits.length;
  const limitations: string[] = [
    'ESXi syslog holds the lines of a migration, not a record of the VM: a VM is told by the folder name in the lines (it can be the name before a rename) and an address is the host the lines name',
  ];
  if (cut) limitations.push(`the source holds ${main.total} migration lines for the window and the first ${main.hits.length} were read (the oldest); later moves are not in the answer, so the count is a lower bound`);
  const unused = noId + noTime;
  if (unused) limitations.push(`${unused} selected lines could not be assigned to a move (${noId} without a migration id, ${noTime} without a readable time): a move that has only such lines is not in the answer, so the count of moves is a lower bound`);
  const filtered = vm !== null || ask.host !== null;
  if (filtered) limitations.push('only moves that name the asked VM folder or address are counted');
  if (undetermined.length) limitations.push(`${undetermined.length} moves have lines that do not name a VM folder or an address pair, so it is not known whether they are the asked one: they are listed apart with matchesFilter unknown and are not counted, so the count is a lower bound`);
  if (filtered && unused) limitations.push(`the ${unused} lines that could not be assigned to a move could belong to the asked VM or address and could not be checked`);
  if (all.some((m) => m.unlabelledSuccessLines > 0)) limitations.push('a success line that names neither end (source or destination) proves nothing about an end: a move is succeeded only when lines that name both ends say so, whatever other lines it has');
  limitations.push('a move that began before the window or ends after it is seen only from the lines inside the window: its addresses, VM folder or outcome may be missing');
  const kindsPlanned = true;
  const ret = retention(kindsPlanned, pages.earliest, S.timeField);
  const facts: Fact[] = [{ kind: 'vmotion_summary', movesInWindow: all.length, moves: moves.length, undetermined: undetermined.length, linesRead: main.hits.length, linesNotAssigned: unused, linesInSource: main.total, vm: ask.vm, host: ask.host }];
  const lower = cut || undetermined.length > 0 || unused > 0;
  const shown = moves.slice(0, listShown);
  shown.forEach((m, i) => facts.push({ kind: 'vmotion_move', rank: i + 1, ...m }));
  undetermined.slice(0, Math.max(0, listShown - shown.length)).forEach((m) => facts.push({ kind: 'vmotion_move', rank: null, ...m }));
  if (moves.length > shown.length) limitations.push(`${moves.length} moves found, ${shown.length} listed (listShown); the count covers all of them`);
  facts.push({ kind: 'event_retention', source: 'esxi', status: ret.status, earliest: ret.earliest });
  if (ret.earliest && Date.parse(ask.window.start) < Date.parse(ret.earliest)) limitations.push(`the window starts before the oldest record the source holds (${ret.earliest}); the part before it has no data, which is not the same as no moves`);
  if (ret.status === 'failed' || ret.status === 'not_run') limitations.push('what the oldest record of the source is could not be asked; a window that reaches far back may include time before the source holds data');
  const complete = !lower && moves.length <= shown.length;
  return {
    source: 'esxi', status: 'ok', error: null, facts, complete, limitations,
    count: { value: moves.length, precision: lower ? 'lower_bound' : 'exact' },
    truncated: { byRows: !complete, byTime: false },
    lastAt: moves.length ? (moves[moves.length - 1] as Move).end : null,
  };
}
