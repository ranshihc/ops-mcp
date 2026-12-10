// Fixed projections of what a host script sends: every field of an answer is chosen here, so nothing the host adds is passed
// on. A reply that does not have the expected form is source_shape, never a guess. Text copied from a host (journal
// messages) goes only into sourceText fields, masked and cut, and only when the deployer left sourceText on.
import { ToolError } from '../../../shared/src/errors.ts';
import { redactText } from '../../../shared/src/redact.ts';
import type { Reply } from './client.ts';

const shape = (what: string) => new ToolError('failed', 'source_shape', `the host's ${what} reply was not in the expected form`);
const num = (v: string | undefined): number | null => (v !== undefined && /^-?\d+(?:\.\d+)?$/.test(v) ? Number(v) : null);
const int = (v: string | undefined): number | null => (v !== undefined && /^\d{1,16}$/.test(v) ? Number(v) : null);
const clean = (s: string, max: number): string => s.replace(/[\u0000-\u001f\u007f]/g, ' ').trim().slice(0, max);
const iso = (ms: number): string => new Date(ms).toISOString();
const round = (v: number, d: number): number => Number(v.toFixed(d));

export const PRIORITIES = ['emerg', 'alert', 'crit', 'err', 'warning', 'notice', 'info', 'debug'] as const;

/** uptime: how long the host has been up, its load per CPU, kernel and release, and its clock against ours. */
export function parseUptime(reply: Reply, startedMs: number, endedMs: number): Record<string, unknown> {
  const kv = new Map<string, string>();
  for (const l of reply.lines) {
    const i = l.indexOf(' ');
    if (i > 0) kv.set(l.slice(0, i), l.slice(i + 1));
  }
  const up = num(kv.get('up'));
  const boot = int(kv.get('boot'));
  const now = int(kv.get('now'));
  const load = (kv.get('load') ?? '').split(' ').map(num);
  const cpus = int(kv.get('cpus'));
  if (!reply.complete || up === null || up < 0 || boot === null || now === null || load.length !== 3 || load.some((x) => x === null || x < 0) || cpus === null) throw shape('uptime');
  const [m1, m5, m15] = load as [number, number, number];
  return {
    uptimeSeconds: Math.round(up),
    bootedAt: iso(boot * 1000),
    load: { m1, m5, m15 },
    cpus,
    ...(cpus > 0 ? { load15PerCpu: round(m15 / cpus, 2) } : {}),
    kernel: clean(kv.get('kernel') ?? '', 80),
    os: clean(kv.get('os') ?? '', 100),
    // the host clock minus ours at the middle of the exchange; whole seconds, and as exact as the network delay allows
    clockOffsetSeconds: now - Math.round((startedMs + endedMs) / 2000),
  };
}

const UNIT = /^[A-Za-z0-9@:._\\-]{1,256}\.service$/;

/** services: the counts of every state and the listed units (those of the asked state), with whether each is enabled. */
export function parseServices(reply: Reply, maxRows: number): Record<string, unknown> {
  if (!reply.complete) throw shape('services');
  let total: number | null = null;
  let moreOnHost = 0;
  const states: Record<string, number> = {};
  const files = new Map<string, string>();
  const rows: Array<{ unit: string; load: string; active: string; sub: string }> = [];
  let unreadable = 0;
  for (const l of reply.lines) {
    const f = l.split('\t');
    if (f[0] === 'unit' && f.length === 5) {
      if (UNIT.test(f[1] as string)) rows.push({ unit: f[1] as string, load: clean(f[2] as string, 20), active: clean(f[3] as string, 20), sub: clean(f[4] as string, 20) });
      else unreadable++;
    } else if (f[0] === 'total' && f.length === 2) total = int(f[1]);
    else if (f[0] === 'state' && f.length === 3 && /^[a-z-]{1,20}$/.test(f[1] as string) && int(f[2]) !== null) states[f[1] as string] = int(f[2]) as number;
    else if (f[0] === 'more' && f.length === 2) moreOnHost = int(f[1]) ?? 0;
    else if (f[0] === 'file' && f.length === 3 && /^[a-z-]{1,30}$/.test(f[2] as string)) files.set(f[1] as string, f[2] as string);
    else unreadable++;
  }
  if (total === null) throw shape('services');
  const known = ['active', 'inactive', 'failed'];
  const other = Object.entries(states).filter(([k]) => !known.includes(k)).reduce((s, [, n]) => s + n, 0);
  const shown = rows.slice(0, maxRows);
  return {
    counts: { total, active: states.active ?? 0, inactive: states.inactive ?? 0, failed: states.failed ?? 0, other },
    units: shown.map((r) => ({ ...r, enabled: files.get(r.unit) ?? null })),
    unitsListed: rows.length + moreOnHost,
    unitsOmitted: rows.length - shown.length + moreOnHost,
    ...(unreadable ? { unreadableLines: unreadable } : {}),
  };
}

/** disk_usage: local file systems with size, use and free space, and inode use; fullest first. */
export function parseDisk(reply: Reply, minUsedPercent: number, maxRows: number): Record<string, unknown> {
  if (!reply.complete) throw shape('disk');
  const inodes = new Map<string, { total: number; used: number }>();
  const fs: Array<{ dev: string; type: string; size: number; used: number; avail: number; mount: string }> = [];
  for (const l of reply.lines) {
    const f = l.split('\t');
    if (f[0] === 'fs' && f.length === 7) {
      const [size, used, avail] = [int(f[3]), int(f[4]), int(f[5])];
      if (size === null || used === null || avail === null) throw shape('disk');
      fs.push({ dev: clean(f[1] as string, 120), type: clean(f[2] as string, 20), size, used, avail, mount: clean(f[6] as string, 200) });
    } else if (f[0] === 'inode' && f.length === 6) {
      const [t, u] = [int(f[2]), int(f[3])];
      if (t !== null && u !== null) inodes.set(clean(f[1] as string, 120) + '\u0000' + clean(f[5] as string, 200), { total: t, used: u });
    } else throw shape('disk');
  }
  const all = fs.map((x) => {
    const base = x.used + x.avail;
    const ino = inodes.get(x.dev + '\u0000' + x.mount);
    return {
      mount: x.mount, filesystem: x.dev, fsType: x.type, sizeBytes: x.size, usedBytes: x.used, availBytes: x.avail,
      usedPercent: base > 0 ? round((x.used / base) * 100, 1) : null,
      inodesUsedPercent: ino && ino.total > 0 ? round((ino.used / ino.total) * 100, 1) : null,
    };
  });
  const pick = all.filter((x) => minUsedPercent <= 0 || (x.usedPercent !== null && x.usedPercent >= minUsedPercent));
  pick.sort((a, b) => (b.usedPercent ?? -1) - (a.usedPercent ?? -1) || a.mount.localeCompare(b.mount));
  const shown = pick.slice(0, maxRows);
  return { filesystemsTotal: all.length, filesystemsMatching: pick.length, filesystems: shown, filesystemsOmitted: pick.length - shown.length };
}

/** package_versions: for every asked name, the installed versions (newest install first) or that it is not installed. */
export function parsePackages(reply: Reply, asked: string[]): Record<string, unknown> {
  if (!reply.complete) throw shape('packages');
  const installed = new Map<string, Array<{ version: string; arch: string; installedAt: string | null }>>();
  const missing = new Set<string>();
  for (const l of reply.lines) {
    const f = l.split('\t');
    if (f[0] === 'pkg' && f.length === 5) {
      const t = int(f[4]);
      const evr = clean(f[2] as string, 120).replace(/^0:/, '');
      const list = installed.get(f[1] as string) ?? [];
      list.push({ version: evr, arch: clean(f[3] as string, 20), installedAt: t === null ? null : iso(t * 1000) });
      installed.set(f[1] as string, list);
    } else if (f[0] === 'missing' && f.length === 2) missing.add(f[1] as string);
    else throw shape('packages');
  }
  const packages = asked.map((name) => {
    const list = installed.get(name);
    if (list?.length) {
      list.sort((a, b) => (b.installedAt ?? '').localeCompare(a.installedAt ?? ''));
      return { name, installed: true, versions: list };
    }
    if (missing.has(name)) return { name, installed: false, versions: [] };
    throw shape('packages');
  });
  return { packages };
}

const UNIT_NAME = /^[A-Za-z0-9@:._\\-]{1,100}$/;

export interface JournalEntry { t: number; p: number; unit: string; message: string }

/** The entries of a journal reply (JSON lines); only the fixed fields are read, the rest of each line is dropped. */
export function parseJournal(reply: Reply, startMs: number, endMs: number): { entries: JournalEntry[]; unreadable: number } {
  const entries: JournalEntry[] = [];
  let unreadable = 0;
  const lines = reply.lines;
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i] as string;
    if (!line.startsWith('{')) { unreadable++; continue; }
    let o: Record<string, unknown>;
    try {
      o = JSON.parse(line) as Record<string, unknown>;
    } catch {
      // the last line of a reply cut at the byte cap is half a line: it is not counted as unreadable
      if (!(reply.complete === false && i === lines.length - 1)) unreadable++;
      continue;
    }
    const us = typeof o.__REALTIME_TIMESTAMP === 'string' && /^\d{10,20}$/.test(o.__REALTIME_TIMESTAMP) ? Number(o.__REALTIME_TIMESTAMP) / 1000 : null;
    const p = typeof o.PRIORITY === 'string' && /^[0-7]$/.test(o.PRIORITY) ? Number(o.PRIORITY) : null;
    if (us === null || p === null) { unreadable++; continue; }
    if (us < startMs || us >= endMs) continue;
    const unitRaw = typeof o._SYSTEMD_UNIT === 'string' ? o._SYSTEMD_UNIT : typeof o.SYSLOG_IDENTIFIER === 'string' ? o.SYSLOG_IDENTIFIER : '(unknown)';
    let message = '';
    if (typeof o.MESSAGE === 'string') message = o.MESSAGE;
    else if (Array.isArray(o.MESSAGE) && o.MESSAGE.every((b) => Number.isInteger(b) && (b as number) >= 0 && (b as number) < 256)) message = Buffer.from(o.MESSAGE as number[]).toString('utf8');
    // the unit is shown as a structured field, so it must look like a unit or program name; anything else is "(other)"
    entries.push({ t: Math.floor(us), p, unit: UNIT_NAME.test(unitRaw) ? unitRaw : '(other)', message });
  }
  return { entries, unreadable };
}

/** scanned: the entry lines the host sent (before the window was applied); uncertain: something may have hidden entries (a journal the account cannot fully read, lines that could not be read) */
export interface JournalOptions { linesAsked: number; scanned?: number; uncertain?: boolean; samples: number; text: boolean; maxBytes: number }

/** journal_summary: counts by priority and by unit over the entries read, and a few of the newest messages. */
export function summarizeJournal(entries: JournalEntry[], complete: boolean, o: JournalOptions): Record<string, unknown> {
  const byPriority: Record<string, number> = {};
  const byUnit = new Map<string, number>();
  for (const e of entries) {
    const name = PRIORITIES[e.p] as string;
    byPriority[name] = (byPriority[name] ?? 0) + 1;
    byUnit.set(e.unit, (byUnit.get(e.unit) ?? 0) + 1);
  }
  const sorted = [...entries].sort((a, b) => b.t - a.t);
  const topUnits = [...byUnit.entries()].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0])).slice(0, 10).map(([unit, count]) => ({ unit, count }));
  // the host gave the newest entries first and stopped at the asked number (or at the byte cap): older ones in the window were not read
  const olderUnread = (o.scanned ?? entries.length) >= o.linesAsked || !complete || o.uncertain === true;
  const samples = o.text && o.samples > 0
    ? sorted.slice(0, o.samples).map((e) => {
      const m = redactText(e.message.replace(/\s+/g, ' ').trim(), o.maxBytes);
      return { time: iso(e.t), priority: PRIORITIES[e.p], unit: e.unit, message: m.text };
    })
    : [];
  return {
    entriesRead: entries.length,
    entriesAreLowerBound: olderUnread,
    byPriority,
    topUnits,
    ...(sorted.length ? { newest: iso(sorted[0]!.t), oldestRead: iso(sorted[sorted.length - 1]!.t) } : {}),
    ...(samples.length ? { sourceText: { samples: samples.map((s) => ({ time: s.time, priority: s.priority, unit: s.unit, message: s.message })) } } : {}),
  };
}
