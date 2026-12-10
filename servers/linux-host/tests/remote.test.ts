// The host script (remote/ops-mcp-ro) run as sshd would run it: the request only in SSH_ORIGINAL_COMMAND. The commands it
// calls are replaced by stubs that record their arguments (a copy of the script with only the BIN_ paths changed), so the
// tests can prove two things: a refused request runs no command at all, and an accepted one runs exactly the fixed command
// with the checked values as plain arguments. The same script is also run unchanged against a real sshd (sshd.test.ts).
import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { chmodSync, existsSync, mkdirSync, readFileSync, readdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { tempDir } from '../../../shared/tests/helpers.ts';

const SCRIPT = readFileSync(new URL('../remote/ops-mcp-ro', import.meta.url), 'utf8');
const win = process.platform === 'win32';
const posix = (p: string) => (win ? p.replace(/\\/g, '/').replace(/^([A-Za-z]):/, (_, d: string) => '/' + d.toLowerCase()) : p);

function findBash(): string | null {
  const candidates = [process.env.OPS_MCP_BASH, 'C:/Program Files/Git/bin/bash.exe', 'bash'].filter((x): x is string => !!x);
  for (const c of candidates) {
    const r = spawnSync(c, ['--version'], { encoding: 'utf8' });
    if (r.status === 0 && /GNU bash/.test(r.stdout)) return c;
  }
  return null;
}
const BASH = findBash();
const skip = BASH ? false : 'no GNU bash found';

const dir = tempDir();
const bin = join(dir, 'bin');
const work = join(dir, 'work');
const log = join(dir, 'calls.log');
mkdirSync(bin);
mkdirSync(work);
after(() => undefined);

const JOURNAL_PREFIX = '{"__REALTIME_TIMESTAMP":"1700000000000000","PRIORITY":"3","MESSAGE":"';
const stub = (name: string, body: string) => {
  writeFileSync(join(bin, name), `#!/bin/bash\nprintf '%s' "${name}" >>"${posix(log)}"; for a in "$@"; do printf '\\t%s' "$a" >>"${posix(log)}"; done; printf '\\n' >>"${posix(log)}"\n${body}\n`, { mode: 0o755 });
  chmodSync(join(bin, name), 0o755);
};
stub('systemctl', `case "$1" in
  --version) echo 'systemd 252' ;;
esac
for a in "$@"; do
  if [ "$a" = list-units ]; then
    printf '  sshd.service        loaded active   running OpenSSH server\\n'
    printf '● backup.service     loaded failed   failed  Nightly backup\\n'
    printf '* flaky.service      loaded failed   failed  Flaky (the bullet systemd prints in a non-UTF-8 locale)\\n'
    printf '  crond.service       loaded active   running Cron\\n'
    printf '  rescue.target       loaded inactive dead    Rescue (not a service)\\n'
    printf '  old.service         loaded inactive dead    Old\\n'
    exit "\${TEST_UNITS_RC:-0}"
  fi
  if [ "$a" = list-unit-files ]; then
    printf 'sshd.service enabled enabled\\nbackup.service disabled disabled\\ncrond.service enabled enabled\\n'
    if [ -n "\${TEST_FILES_N:-}" ]; then awk -v n="$TEST_FILES_N" 'BEGIN { for (i = 1; i <= n; i++) printf "u%d.service enabled enabled\\n", i }'; fi
    exit "\${TEST_FILES_RC:-0}"
  fi
done`);
const elog = join(dir, 'env.log');
// TEST_JOURNAL_N lines of exactly JOURNAL_PREFIX + TEST_JOURNAL_PAD x + JOURNAL_SUFFIX instead of the two default entries
stub('journalctl', `printf '%s|%s|%s\\n' "$LC_ALL" "$LANG" "$TZ" >>"${posix(elog)}"
if [ -n "\${TEST_JOURNAL_N:-}" ] || [ -n "\${TEST_JOURNAL_PADS:-}" ]; then
  # TEST_JOURNAL_PADS: lines of different sizes (a list, one pad length for each line); else TEST_JOURNAL_N lines of TEST_JOURNAL_PAD
  awk -v n="$TEST_JOURNAL_N" -v pad="\${TEST_JOURNAL_PAD:-0}" -v pads="\${TEST_JOURNAL_PADS:-}" -v pre='${JOURNAL_PREFIX}' '
    function rep(k,  r, t) { r = ""; t = "x"; while (k > 0) { if (k % 2) r = r t; t = t t; k = int(k / 2) } return r }
    BEGIN {
      if (pads != "") { n = split(pads, a, ","); for (i = 1; i <= n; i++) printf "%s%s\\"}\\n", pre, rep(a[i]); exit }
      for (i = 1; i <= n; i++) printf "%s%s\\"}\\n", pre, rep(pad) }'
  exit "\${TEST_JOURNAL_RC:-0}"
fi
printf '{"__REALTIME_TIMESTAMP":"1700000000000000","PRIORITY":"3","_SYSTEMD_UNIT":"a.service","MESSAGE":"one"}\\n{"__REALTIME_TIMESTAMP":"1699999999000000","PRIORITY":"4","_SYSTEMD_UNIT":"b.service","MESSAGE":"two"}\\n'
exit "\${TEST_JOURNAL_RC:-0}"`);
stub('rpm', `for a in "$@"; do last="$a"; done
if [ "$last" = nope ]; then echo "package nope is not installed"; exit 1; fi
if [ "$last" = broken ]; then exit 2; fi
printf '%s\\t0:1.2-3.el9\\tx86_64\\t1700000000\\n' "$last"`);
stub('df', `case "$*" in
  *-i*)
    printf 'Filesystem Inodes IUsed IFree IUse%% Mounted on\\n/dev/sda1 1000 100 900 10%% /\\n/dev/sdb1 0 0 0 - /data disk\\n'
    if [ -n "\${TEST_INODE_N:-}" ]; then awk -v n="$TEST_INODE_N" 'BEGIN { for (i = 1; i <= n; i++) printf "/dev/x%d 10 1 9 10%% /m%d\\n", i, i }'; fi
    exit "\${TEST_INODE_RC:-0}" ;;
  *)
    printf 'Filesystem Type 1-blocks Used Available Capacity Mounted on\\n/dev/sda1 xfs 1000 100 900 10%% /\\n/dev/sdb1 ext4 2000 1000 1000 50%% /data disk\\n'
    if [ -n "\${TEST_FS_N:-}" ]; then awk -v n="$TEST_FS_N" 'BEGIN { for (i = 1; i <= n; i++) printf "/dev/x%d xfs 10 1 9 10%% /m%d\\n", i, i }'; fi
    exit "\${TEST_FS_RC:-0}" ;;
esac`);
stub('id', `echo "\${TEST_GROUPS:-opsmcp systemd-journal}"`);
// every command is run under timeout: this one records what it was asked to run (apart from calls.log) and then runs it
const tlog = join(dir, 'timeouts.log');
writeFileSync(join(bin, 'timeout'), `#!/bin/bash\nprintf '%s\\n' "$*" >>"${posix(tlog)}"\nshift 3\nexec "$@"\n`, { mode: 0o755 });
chmodSync(join(bin, 'timeout'), 0o755);

// the script copy: only the BIN_ lines of the commands that are stubbed point to the stub directory
const bins = ['SYSTEMCTL', 'JOURNALCTL', 'RPM', 'DF', 'ID', 'TIMEOUT'];
let copy = SCRIPT;
for (const b of bins) {
  const line = `readonly BIN_${b}=/usr/bin/${b.toLowerCase()}`;
  assert.ok(SCRIPT.includes(line + '\n'), `the script has ${line}`);
  copy = copy.replace(line + '\n', `readonly BIN_${b}=${posix(join(bin, b.toLowerCase()))}\n`);
}
const copyFile = join(dir, 'ops-mcp-ro');
writeFileSync(copyFile, copy, { mode: 0o755 });

interface Out { code: number | null; stdout: string; stderr: string; calls: string[]; timeouts: string[]; envs: string[] }
function ask(request: string, env: Record<string, string> = {}): Out {
  writeFileSync(log, '');
  writeFileSync(tlog, '');
  writeFileSync(elog, '');
  const r = spawnSync(BASH as string, [posix(copyFile)], {
    env: { PATH: process.env.PATH ?? '', SSH_ORIGINAL_COMMAND: request, ...env }, cwd: work, encoding: 'utf8', timeout: 30_000, maxBuffer: 32 * 1024 * 1024,
  });
  const rows = (f: string) => readFileSync(f, 'utf8').split('\n').filter(Boolean);
  return { code: r.status, stdout: r.stdout, stderr: r.stderr, calls: rows(log), timeouts: rows(tlog), envs: rows(elog) };
}
const lines = (o: Out) => o.stdout.split('\n').filter((l, i, a) => !(i === a.length - 1 && l === ''));
const names = (n: number) => Array.from({ length: n }, (_, i) => 'pkg' + i).join(' ');

test('the script only differs from the copy under test in the BIN_ paths of the stubbed commands', { skip }, () => {
  const a = SCRIPT.split('\n');
  const b = copy.split('\n');
  assert.equal(a.length, b.length);
  const diff = a.map((l, i) => [l, b[i]] as const).filter(([x, y]) => x !== y);
  assert.equal(diff.length, bins.length);
  for (const [x] of diff) assert.match(x, /^readonly BIN_[A-Z]+=\/usr\/bin\/[a-z]+$/);
  assert.match(SCRIPT, /^#!\/bin\/bash\n/);
  assert.ok(!SCRIPT.includes('\r'), 'LF line ends only');
  assert.ok(!/\beval\b|\bsource\b|\bsudo\b|\bsu\b|`/.test(SCRIPT.replace(/^#.*$/gm, '')), 'no eval, source, sudo or backtick in the code');
});

test('a request that is not one of the fixed forms is refused and no command runs', { skip }, () => {
  const refused: Array<[string, string]> = [
    ['', 'no_command'],
    ['uptime; id', 'bad_request'], ['uptime && id', 'bad_request'], ['uptime || id', 'bad_request'], ['uptime | cat', 'bad_request'], ['uptime > /tmp/x', 'bad_request'],
    ['$(id)', 'bad_request'], ['`id`', 'bad_request'], ['uptime\nid', 'bad_request'], ['uptime\tid', 'bad_request'], ['uptime\rid', 'bad_request'],
    ['cat /etc/shadow', 'bad_request'], ['sh -c id', 'unknown_op'], ['bash', 'unknown_op'], ['id', 'unknown_op'], ['internal-sftp', 'unknown_op'], ['scp -t /tmp', 'bad_request'],
    ['UPTIME', 'unknown_op'], ['uptíme', 'bad_request'], [' uptime', 'bad_request'], ['uptime ', 'bad_request'], ['services  failed -', 'bad_request'], ['x'.repeat(2101), 'bad_request'],
    ['uptime extra', 'bad_args'], ['disk extra', 'bad_args'], ['services', 'bad_args'], ['services failed', 'bad_args'], ['services failed - -', 'bad_args'],
    ['services running -', 'bad_args'], ['services ALL -', 'bad_args'], ['services failed -x', 'bad_args'], ['services failed ..', 'bad_args'], ['services failed .hidden', 'bad_args'],
    ['services failed @x', 'bad_args'], ['services failed ' + 'a'.repeat(101), 'bad_args'],
    ['packages', 'bad_args'], ['packages -a', 'bad_args'], ['packages --help', 'bad_args'], ['packages a*', 'bad_args'], ['packages .x', 'bad_args'], ['packages _x', 'bad_args'],
    ['packages ' + 'a'.repeat(101), 'bad_args'], ['packages ' + names(21), 'bad_args'],
    ['journal', 'bad_args'], ['journal 7 - 2026-01-01T00:00:00 2026-01-02T00:00:00 10', 'bad_args'], ['journal 3 - 2026-01-01T00:00:00 2026-01-02T00:00:00 0', 'bad_args'],
    ['journal 3 - 2026-01-01T00:00:00 2026-01-02T00:00:00 2001', 'bad_args'], ['journal 3 - 2026-01-01T00:00:00 2026-01-02T00:00:00 -5', 'bad_args'],
    ['journal 3 - 2026-01-01 00:00:00 2026-01-02T00:00:00 10', 'bad_args'], ['journal 3 - 2026-01-01T00:00 2026-01-02T00:00:00 10', 'bad_args'],
    ['journal 3 -u 2026-01-01T00:00:00 2026-01-02T00:00:00 10', 'bad_args'], ['journal 3 -x 2026-01-01T00:00:00 2026-01-02T00:00:00 10', 'bad_args'],
    ['journal 3 a;b 2026-01-01T00:00:00 2026-01-02T00:00:00 10', 'bad_request'], ['journal 33 - 2026-01-01T00:00:00 2026-01-02T00:00:00 10', 'bad_args'],
    ['journal 3 - 2026-01-01T00:00:00 2026-01-02T00:00:00 10 extra', 'bad_args'],
  ];
  for (const [req, code] of refused) {
    const o = ask(req);
    assert.deepEqual([o.code, lines(o)], [2, [`OPS-MCP-RO 1 ERROR ${code}`]], JSON.stringify(req).slice(0, 80));
    assert.deepEqual(o.calls, [], `no command ran for ${JSON.stringify(req).slice(0, 80)}`);
  }
});

test('services: the fixed command, the name as one plain argument, counts and units', { skip }, () => {
  writeFileSync(join(work, 'ab.service'), '');
  const o = ask('services failed a*');
  assert.equal(o.code, 0);
  const l = lines(o);
  assert.equal(l[0], 'OPS-MCP-RO 1 services');
  assert.equal(l[l.length - 1], 'END');
  assert.ok(o.calls[0]?.startsWith('systemctl\t'), o.calls[0]);
  const argv = (o.calls[0] as string).split('\t').slice(1);
  assert.deepEqual(argv, ['list-units', '--type=service', '--all', '--no-legend', '--no-pager', '--plain', 'a*'], 'a "*" reached the command as it was written, not as a file name');
  assert.ok(l.includes('unit\tbackup.service\tloaded\tfailed\tfailed') && l.includes('unit\tflaky.service\tloaded\tfailed\tfailed'), 'the bullet of a failed unit is dropped, in either form');
  assert.ok(!l.some((x) => x.startsWith('unit\t') && !x.includes('failed')), 'only the asked state is listed');
  assert.ok(!l.some((x) => /rescue\.target/.test(x)), 'a unit that is not a service is not listed');
  assert.ok(l.includes('total\t5') && l.includes('state\tactive\t2') && l.includes('state\tfailed\t2') && l.includes('state\tinactive\t1'));
  assert.ok(l.includes('file\tbackup.service\tdisabled'));
  const all = ask('services all -');
  assert.equal(lines(all).filter((x) => x.startsWith('unit\t')).length, 5);
  assert.deepEqual((all.calls[0] as string).split('\t').slice(1), ['list-units', '--type=service', '--all', '--no-legend', '--no-pager', '--plain'], 'no name: no pattern argument');
});

test('disk: local file systems only, the mount name with a space kept whole', { skip }, () => {
  const o = ask('disk');
  const l = lines(o);
  assert.equal(o.code, 0);
  assert.deepEqual(l, [
    'OPS-MCP-RO 1 disk', 'fs\t/dev/sda1\txfs\t1000\t100\t900\t/', 'fs\t/dev/sdb1\text4\t2000\t1000\t1000\t/data disk',
    'inode\t/dev/sda1\t1000\t100\t900\t/', 'inode\t/dev/sdb1\t0\t0\t0\t/data disk', 'END',
  ]);
  const first = (o.calls[0] as string).split('\t').slice(1);
  assert.ok(first.includes('-l') && first.includes('-P') && first.includes('-B1'));
  for (const t of ['tmpfs', 'devtmpfs', 'squashfs', 'overlay']) assert.ok(first.includes(t), `skips ${t}`);
});

test('packages: one rpm call for each name after "--"; not installed is told apart from a failure', { skip }, () => {
  const o = ask('packages openssl nope libstdc++');
  assert.equal(o.code, 0);
  assert.deepEqual(lines(o), ['OPS-MCP-RO 1 packages', 'pkg\topenssl\t0:1.2-3.el9\tx86_64\t1700000000', 'missing\tnope', 'pkg\tlibstdc++\t0:1.2-3.el9\tx86_64\t1700000000', 'END']);
  assert.equal(o.calls.length, 3);
  for (const c of o.calls) {
    const a = c.split('\t').slice(1);
    assert.deepEqual([a[0], a[a.length - 2]], ['-q', '--'], 'the name is after "--", so it cannot be an option');
  }
  const bad = ask('packages broken');
  assert.deepEqual([bad.code, lines(bad)], [3, ['OPS-MCP-RO 1 packages', 'FAIL failed']]);
});

test('journal: the fixed command with UTC times, priority, unit and line limit; the group warning', { skip }, () => {
  const o = ask('journal 3 sshd.service 2026-01-01T10:00:00 2026-01-01T11:30:15 200');
  assert.equal(o.code, 0);
  const l = lines(o);
  assert.equal(l[0], 'OPS-MCP-RO 1 journal');
  assert.equal(l[l.length - 1], 'END');
  assert.ok(!l.includes('warn journal_group_missing'));
  assert.equal(l.filter((x) => x.startsWith('{')).length, 2);
  const a = (o.calls.find((c) => c.startsWith('journalctl\t')) as string).split('\t').slice(1);
  assert.deepEqual(a.slice(a.indexOf('--no-pager')), ['--no-pager', '-q', '-o', 'json', '-p', '3', '-u', 'sshd.service', '--since', '2026-01-01 10:00:00', '--until', '2026-01-01 11:30:15', '-n', '200', '-r']);
  const noUnit = ask('journal 0 - 2026-01-01T10:00:00 2026-01-01T11:00:00 5');
  assert.ok(!(noUnit.calls.find((c) => c.startsWith('journalctl\t')) as string).includes('\t-u\t'), 'no unit: no -u');
  const g = ask('journal 3 - 2026-01-01T10:00:00 2026-01-01T11:00:00 5', { TEST_GROUPS: 'opsmcp users' });
  assert.deepEqual(lines(g).slice(0, 2), ['OPS-MCP-RO 1 journal', 'warn journal_group_missing']);
  for (const grp of ['opsmcp adm', 'opsmcp wheel']) {
    assert.ok(!lines(ask('journal 3 - 2026-01-01T10:00:00 2026-01-01T11:00:00 5', { TEST_GROUPS: grp })).includes('warn journal_group_missing'), grp);
  }
});

test('every command runs under timeout with the same limit, and nothing else does', { skip }, () => {
  const cases: Array<[string, RegExp[]]> = [
    ['services all -', [/\/systemctl list-units /, /\/systemctl list-unit-files /]],
    ['disk', [/\/df -P -T /, /\/df -P -i /]],
    ['packages a b', [/\/rpm -q /, /\/rpm -q /]],
    ['journal 3 - 2026-01-01T10:00:00 2026-01-01T11:00:00 5', [/\/journalctl /]],
  ];
  for (const [req, expected] of cases) {
    const o = ask(req);
    assert.equal(o.timeouts.length, expected.length, `${req}: ${o.timeouts.join(' | ')}`);
    expected.forEach((re, i) => assert.match(o.timeouts[i] as string, new RegExp('^-k 2 20 \\S*' + re.source)));
  }
});

test('journal: what the exit status of journalctl means (time limit, failure; a closed pipe is no longer a normal end)', { skip }, () => {
  const q = 'journal 3 - 2026-01-01T10:00:00 2026-01-01T11:00:00 5';
  const ok = ask(q);
  assert.ok(!lines(ok).includes('warn output_cut') && lines(ok).at(-1) === 'END');
  for (const rc of ['124', '137']) assert.deepEqual([ask(q, { TEST_JOURNAL_RC: rc, TEST_JOURNAL_N: '1', TEST_JOURNAL_PAD: '5' }).code, lines(ask(q, { TEST_JOURNAL_RC: rc })).at(-1)], [3, 'FAIL timeout'], rc);
  for (const rc of ['1', '13', '141']) assert.deepEqual([ask(q, { TEST_JOURNAL_RC: rc }).code, lines(ask(q, { TEST_JOURNAL_RC: rc })).at(-1)], [3, 'FAIL failed'], rc);
});

// a journal line of exactly 4000 bytes with its newline
const PAD_4000 = 4000 - 1 - JOURNAL_PREFIX.length - 2;

test('journal: the output is whole lines up to 3 MB; one line more is cut, whatever the exit status of journalctl was', { skip }, () => {
  const q = 'journal 3 - 2026-01-01T10:00:00 2026-01-01T11:00:00 2000';
  // 750 lines of 4000 bytes are exactly 3,000,000 bytes: they all fit and nothing is cut (even a writer that ends normally)
  const fits = ask(q, { TEST_JOURNAL_N: '750', TEST_JOURNAL_PAD: String(PAD_4000) });
  assert.equal(fits.code, 0, fits.stderr);
  assert.ok(!lines(fits).includes('warn output_cut'));
  assert.equal(lines(fits).filter((x) => x.startsWith('{')).length, 750);
  // one more line does not fit: the 751st is left out, the cut is reported, and every line that is passed on is whole
  const cut = ask(q, { TEST_JOURNAL_N: '751', TEST_JOURNAL_PAD: String(PAD_4000) });
  assert.equal(cut.code, 0, cut.stderr);
  const l = lines(cut);
  assert.deepEqual(l.slice(-2), ['warn output_cut', 'END']);
  const entries = l.filter((x) => x.startsWith('{'));
  assert.equal(entries.length, 750);
  for (const e of entries) JSON.parse(e);
  assert.ok(Buffer.byteLength(cut.stdout, 'utf8') <= 3_000_000 + 'OPS-MCP-RO 1 journal\nwarn output_cut\nEND\n'.length);
  // a much larger output (4 MB): the same, and the script does not stop reading
  const big = ask(q, { TEST_JOURNAL_N: '1000', TEST_JOURNAL_PAD: String(PAD_4000) });
  assert.equal(big.code, 0, big.stderr);
  assert.deepEqual(lines(big).slice(-2), ['warn output_cut', 'END']);
  assert.equal(lines(big).filter((x) => x.startsWith('{')).length, 750);
});

test('journal: the byte count includes each newline, and after a line that does not fit no later (smaller) line is passed on', { skip }, () => {
  const q = 'journal 3 - 2026-01-01T10:00:00 2026-01-01T11:00:00 2000';
  // lines of 999 bytes with their newline: 3003 of them are 2,999,997 bytes, the 3004th does not fit (a count without the newlines would take 3006)
  const small = String(999 - 1 - JOURNAL_PREFIX.length - 2);
  const a = ask(q, { TEST_JOURNAL_N: '3004', TEST_JOURNAL_PAD: small });
  assert.equal(lines(a).filter((x) => x.startsWith('{')).length, 3003);
  assert.deepEqual(lines(a).slice(-2), ['warn output_cut', 'END']);
  // a big line, one that does not fit, then a small one that would: the small one is not passed on either (the order is newest first)
  const b = ask(q, { TEST_JOURNAL_PADS: '2000000,2000000,100' });
  assert.equal(b.code, 0, b.stderr);
  assert.equal(lines(b).filter((x) => x.startsWith('{')).length, 1);
  assert.deepEqual(lines(b).slice(-2), ['warn output_cut', 'END']);
});

test('services: the unit file states are a second read; when it fails or is cut the reply says so and keeps the counts', { skip }, () => {
  const ok = lines(ask('services all -'));
  assert.ok(!ok.some((x) => x.startsWith('warn ')));
  const gone = ask('services all -', { TEST_FILES_RC: '1' });
  assert.equal(gone.code, 0);
  assert.deepEqual(lines(gone).slice(-2), ['warn files_unavailable', 'END']);
  assert.ok(lines(gone).includes('total\t5'), 'the counts of the first read are still there');
  const slow = ask('services all -', { TEST_FILES_RC: '124' });
  assert.deepEqual(lines(slow).slice(-2), ['warn files_unavailable', 'END']);
  const cut = lines(ask('services all -', { TEST_FILES_N: '5001' }));
  assert.ok(cut.includes('warn files_cut') && cut.at(-1) === 'END');
  assert.equal(cut.filter((x) => x.startsWith('file\t')).length, 5000);
  // the first read failing is a failure of the whole read
  assert.deepEqual([ask('services all -', { TEST_UNITS_RC: '1' }).code, lines(ask('services all -', { TEST_UNITS_RC: '1' })).at(-1)], [3, 'FAIL failed']);
  assert.deepEqual(lines(ask('services all -', { TEST_UNITS_RC: '124' })).at(-1), 'FAIL timeout');
});

test('disk: the inode use is a second read; when it fails or is cut the reply says so and keeps the sizes', { skip }, () => {
  const gone = ask('disk', { TEST_INODE_RC: '1' });
  assert.equal(gone.code, 0);
  assert.deepEqual(lines(gone).slice(-2), ['warn inode_unavailable', 'END']);
  assert.ok(lines(gone).some((x) => x.startsWith('fs\t/dev/sda1')));
  assert.deepEqual(lines(ask('disk', { TEST_INODE_RC: '124' })).slice(-2), ['warn inode_unavailable', 'END']);
  const cut = lines(ask('disk', { TEST_INODE_N: '5001' }));
  assert.ok(cut.includes('warn inode_cut') && cut.at(-1) === 'END');
  assert.equal(cut.filter((x) => x.startsWith('inode\t')).length, 5000);
  const fsCut = lines(ask('disk', { TEST_FS_N: '5001' }));
  assert.ok(fsCut.includes('warn fs_cut') && fsCut.at(-1) === 'END');
  assert.deepEqual([ask('disk', { TEST_FS_RC: '1' }).code, lines(ask('disk', { TEST_FS_RC: '1' })).at(-1)], [3, 'FAIL failed']);
});

test('packages: 20 names of 100 characters (the longest request the API takes) are accepted', { skip }, () => {
  const long = Array.from({ length: 20 }, (_, i) => String(i % 10).repeat(1) + 'p'.repeat(99));
  const o = ask('packages ' + long.join(' '));
  assert.equal(o.code, 0, lines(o)[0]);
  assert.equal(lines(o).filter((x) => x.startsWith('pkg\t')).length, 20);
});

test('the environment is fixed: C locale and UTC, whatever the caller sets', { skip }, () => {
  const o = ask('journal 3 - 2026-01-01T10:00:00 2026-01-01T11:00:00 5', { LC_ALL: 'de_DE.UTF-8', LANG: 'de_DE.UTF-8', TZ: 'Asia/Taipei' });
  assert.deepEqual(o.envs, ['C|C|UTC']);
});

test('a command that is not on the host is a refusal with its own code', { skip }, () => {
  const missing = SCRIPT.replace('readonly BIN_RPM=/usr/bin/rpm', 'readonly BIN_RPM=/nonexistent/rpm');
  const f = join(dir, 'ops-mcp-ro-missing');
  writeFileSync(f, missing, { mode: 0o755 });
  const r = spawnSync(BASH as string, [posix(f)], { env: { PATH: process.env.PATH ?? '', SSH_ORIGINAL_COMMAND: 'packages openssl' }, encoding: 'utf8' });
  assert.deepEqual([r.status, r.stdout], [2, 'OPS-MCP-RO 1 ERROR not_available\n']);
});

test('the script writes no file and leaves no process behind', { skip }, () => {
  const before = [readdirSync(work).join(','), readdirSync(bin).join(',')];
  for (const q of ['services all -', 'disk', 'packages openssl', 'journal 3 - 2026-01-01T10:00:00 2026-01-01T11:00:00 5']) ask(q);
  assert.deepEqual([readdirSync(work).join(','), readdirSync(bin).join(',')], before);
});

test('uptime: reads /proc and the clock (only where /proc has them)', { skip: skip || (existsSync('/proc/uptime') && existsSync('/proc/loadavg') && existsSync('/proc/stat') ? false : 'no /proc here') }, () => {
  const o = ask('uptime');
  const l = lines(o);
  assert.equal(o.code, 0, o.stderr);
  assert.equal(l[0], 'OPS-MCP-RO 1 uptime');
  assert.equal(l[l.length - 1], 'END');
  const kv = Object.fromEntries(l.slice(1, -1).map((x) => [x.slice(0, x.indexOf(' ')), x.slice(x.indexOf(' ') + 1)]));
  for (const k of ['up', 'boot', 'now', 'load', 'cpus', 'kernel']) assert.ok(kv[k], k);
  assert.ok(Math.abs(Number(kv.now) - Date.now() / 1000) < 5);
  assert.equal(String(kv.load).split(' ').length, 3);
  assert.deepEqual(o.calls, []);
});
