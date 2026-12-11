// linux-host against fake SSH hosts (a real SSH server with the behaviour of sshd and a forced command; fresh keys for each
// run): normal and failing answers, host key and login checks, projection, scopes, batches and cursors, and proof of what the
// client asks for (exec of fixed requests only) and never asks for (shell, pty, forwarding, subsystems).
import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import { z } from 'zod';
import { readFileSync, writeFileSync } from 'node:fs';
import { createServer as tcpServer } from 'node:net';
import { join } from 'node:path';
import { sha256Hex, toCaller } from '../../../shared/src/authz.ts';
import type { CommonConfig } from '../../../shared/src/config.ts';
import type { ToolResult } from '../../../shared/src/result.ts';
import { makeRuntime, runTool, type ToolContext, type ToolDef } from '../../../shared/src/server.ts';
import { assertSchema, commonConfig, tempDir } from '../../../shared/tests/helpers.ts';
import { classifySsh, fingerprintOf, parseReply, sshHosts, type HostApi } from '../src/client.ts';
import { linuxHostConfigSchema, type LinuxHostConfig } from '../src/config.ts';
import { hostTools } from '../src/tools.ts';
import { parseDisk, parseJournal, parseServices, parseUptime } from '../src/project.ts';
import { newKey, reply, startFakeHost, type FakeHost, type FakeHostOptions, type KeyPair } from './fake-host.ts';

const TOKEN_OPS = 'test-token-ops-0123456789abcdef';
const TOKEN_WEB = 'test-token-web-0123456789abcdef';
const SECRETS = ['secret-cmdline-value', 'internal-host-name', 'stderr text of the host', 'hunter2secret', 'abc123secrettoken'];

const dir = tempDir();
const fakes: FakeHost[] = [];
after(async () => { for (const f of fakes) await f.close(); });
const clientKey: KeyPair = newKey();
const keyFile = join(dir, 'id_test');
writeFileSync(keyFile, clientKey.private);

const nowSec = () => Math.floor(Date.now() / 1000);
const UPTIME = (offset = 0) => ['up 987654.32', 'boot 1700000000', `now ${nowSec() + offset}`, 'load 0.50 1.00 2.00', 'cpus 4', 'kernel 5.14.0-427.el9.x86_64', 'os Red Hat Enterprise Linux 9.4 (Plow)'];
const SERVICES = [
  'unit\tbackup.service\tloaded\tfailed\tfailed', `unit\tfoo${'@'}1.service\tloaded\tfailed\tfailed`,
  'total\t120', 'state\tactive\t90', 'state\tinactive\t28', 'state\tfailed\t2', 'file\tbackup.service\tenabled', 'file\tsshd.service\tenabled',
];
const DISK = [
  'fs\t/dev/mapper/rhel-root\txfs\t53687091200\t48318382080\t5368709120\t/', 'fs\t/dev/sda1\txfs\t1073741824\t214748364\t858993460\t/boot',
  'fs\t/dev/mapper/rhel-data\txfs\t107374182400\t10737418240\t96636764160\t/data',
  'inode\t/dev/mapper/rhel-root\t26214400\t131072\t26083328\t/', 'inode\t/dev/sda1\t524288\t327680\t196608\t/boot', 'inode\t/dev/mapper/rhel-data\t0\t0\t0\t/data',
];
const PACKAGES = (names: string[]) => names.map((n) => (n === 'nope' ? 'missing\tnope' : n === 'kernel'
  ? 'pkg\tkernel\t0:5.14.0-362.el9\tx86_64\t1690000000\npkg\tkernel\t0:5.14.0-427.el9\tx86_64\t1700000000'
  : `pkg\t${n}\t1:3.0.7-27.el9\tx86_64\t1700000000`)).join('\n').split('\n');
const jl = (t: number, p: number, unit: string, msg: string) => JSON.stringify({
  __REALTIME_TIMESTAMP: String(t * 1000), PRIORITY: String(p), _SYSTEMD_UNIT: unit, MESSAGE: msg, _CMDLINE: 'secret-cmdline-value', _HOSTNAME: 'internal-host-name',
});

/** the script of a healthy host, for the requests the tools make */
function healthy(opts: { offset?: number; journal?: string[]; journalEnd?: string | null; warn?: boolean } = {}): FakeHostOptions['answer'] {
  return (request) => {
    const [op, ...args] = request.split(' ');
    switch (op) {
      case 'uptime': return reply('uptime', UPTIME(opts.offset ?? 0));
      case 'services': return reply('services', SERVICES);
      case 'disk': return reply('disk', DISK);
      case 'packages': return reply('packages', PACKAGES(args));
      case 'journal': return reply('journal', [...(opts.warn ? ['warn journal_group_missing'] : []), ...(opts.journal ?? [])], opts.journalEnd === undefined ? 'END' : opts.journalEnd);
      default: return `OPS-MCP-RO 1 ERROR unknown_op\n`;
    }
  };
}

interface Env { hosts: Record<string, FakeHost>; cfg: LinuxHostConfig; api: HostApi; tools: ToolDef[]; common: CommonConfig; rt: ReturnType<typeof makeRuntime> }
type Spec = Partial<Omit<FakeHostOptions, 'clientPublic'>> & { fingerprintOverride?: string };

async function setup(spec: Record<string, Spec>, cfgExtra: Record<string, unknown> = {}, ssh: Record<string, unknown> = {}, maxResponseBytes?: number): Promise<Env> {
  const hosts: Record<string, FakeHost> = {};
  const cfgHosts: Record<string, unknown> = {};
  for (const [name, s] of Object.entries(spec)) {
    const { fingerprintOverride, ...rest } = s;
    const f = await startFakeHost({ clientPublic: clientKey.public, answer: healthy(), ...rest });
    fakes.push(f);
    hosts[name] = f;
    cfgHosts[name] = { address: '127.0.0.1', port: f.port, hostKeys: [fingerprintOverride ?? f.fingerprint], description: 'test host' };
  }
  const common = commonConfig(dir, {
    callers: [
      { name: 'ops', tokenSha256: sha256Hex(TOKEN_OPS), tools: ['*'], scopes: { hosts: ['*'] } },
      { name: 'web', tokenSha256: sha256Hex(TOKEN_WEB), tools: ['uptime', 'services', 'disk_usage'], scopes: { hosts: ['web-*'] } },
    ],
    ...(maxResponseBytes ? { maxResponseBytes } : {}),
  });
  const cfg = linuxHostConfigSchema.parse({
    common, ssh: { username: 'opsmcp', keyFile, connectTimeoutMs: 3000, commandTimeoutMs: 5000, ...ssh }, hosts: cfgHosts,
    groups: { web: Object.keys(spec).filter((n) => n.startsWith('web-')), all: Object.keys(spec) }, ...cfgExtra,
  });
  const api = sshHosts(cfg);
  return { hosts, cfg, api, tools: hostTools(cfg, api), common: cfg.common, rt: makeRuntime(cfg.common) };
}

const CALLERS = {
  ops: toCaller({ name: 'ops', tokenSha256: sha256Hex(TOKEN_OPS), tools: ['*'], scopes: { hosts: ['*'] } }),
  web: toCaller({ name: 'web', tokenSha256: sha256Hex(TOKEN_WEB), tools: ['uptime', 'services', 'disk_usage'], scopes: { hosts: ['web-*'] } }),
};

async function run(env: Env, tool: string, args: Record<string, unknown>, who: keyof typeof CALLERS = 'ops'): Promise<ToolResult> {
  const t = env.tools.find((x) => x.name === tool);
  assert.ok(t, `tool ${tool} exists`);
  const r = await runTool(t, args, CALLERS[who], env.common, env.rt);
  assertSchema(r);
  return r;
}
const row = (r: ToolResult, host: string) => {
  const f = r.facts.find((x) => x.host === host);
  assert.ok(f, `a row for ${host}`);
  return f as Record<string, any>;
};
const noSecrets = (r: unknown) => { const s = JSON.stringify(r); for (const x of SECRETS) assert.ok(!s.includes(x), `result must not contain ${x}`); };

const FIXED = [
  /^uptime$/, /^services (failed|active|inactive|all) (-|[A-Za-z0-9*][A-Za-z0-9@:._*-]{0,99})$/, /^disk$/, /^packages( [A-Za-z0-9][A-Za-z0-9._+-]{0,99}){1,20}$/,
  /^journal [0-6] (-|[A-Za-z0-9][A-Za-z0-9@:._-]{0,99}) \d{4}-\d\d-\d\dT\d\d:\d\d:\d\d \d{4}-\d\d-\d\dT\d\d:\d\d:\d\d \d{1,4}$/,
];
const fixedOnly = (env: Env) => {
  for (const h of Object.values(env.hosts)) {
    for (const q of h.requests) assert.ok(FIXED.some((re) => re.test(q)), `request "${q}" is one of the fixed forms`);
    assert.ok(h.attempts.every((a) => a === 'exec'), `only exec was asked: ${h.attempts.join(',')}`);
  }
};

test('config: hosts need a key fingerprint, groups only list registered hosts, strict keys, the example is valid', () => {
  const ok = {
    common: commonConfig(dir), ssh: { username: 'opsmcp', keyFile: '/k' },
    hosts: { a: { address: 'a.example.test', hostKeys: ['SHA256:' + 'A'.repeat(43)] } },
  };
  assert.ok(linuxHostConfigSchema.safeParse(ok).success);
  const bad = (patch: Record<string, unknown>) => assert.ok(!linuxHostConfigSchema.safeParse({ ...ok, ...patch }).success, JSON.stringify(patch));
  bad({ hosts: { a: { address: 'a.example.test', hostKeys: [] } } });
  bad({ hosts: { a: { address: 'a.example.test' } } });
  bad({ hosts: { a: { address: 'a.example.test', hostKeys: ['MD5:aa:bb'] } } });
  bad({ hosts: { a: { address: 'ssh://a.example.test', hostKeys: ['SHA256:' + 'A'.repeat(43)] } } });
  bad({ hosts: { a: { address: 'a.example.test', hostKeys: ['SHA256:' + 'A'.repeat(43)], password: 'x' } } });
  bad({ hosts: {} });
  bad({ groups: { g: ['missing'] } });
  bad({ ssh: { username: 'root user', keyFile: '/k' } });
  bad({ ssh: { username: 'opsmcp', keyFile: '/k', password: 'x' } });
  const example = JSON.parse(readFileSync(new URL('../config.example.json', import.meta.url), 'utf8'));
  assert.ok(linuxHostConfigSchema.safeParse(example).success, 'config.example.json is valid');
});

test('uptime: fields of one host and the clock offset; nothing but the fixed request is sent', async () => {
  const env = await setup({ 'web-1': { answer: healthy({ offset: 7 }) } });
  const r = await run(env, 'uptime', { hosts: ['web-1'] });
  assert.equal(r.status, 'ok');
  const h = row(r, 'web-1');
  assert.deepEqual([h.status, h.uptimeSeconds, h.cpus, h.kernel, h.os], ['ok', 987654, 4, '5.14.0-427.el9.x86_64', 'Red Hat Enterprise Linux 9.4 (Plow)']);
  assert.deepEqual(h.load, { m1: 0.5, m5: 1, m15: 2 });
  assert.equal(h.load15PerCpu, 0.5);
  assert.equal(h.bootedAt, '2023-11-14T22:13:20.000Z');
  assert.ok(Math.abs(h.clockOffsetSeconds - 7) <= 1, `offset ${h.clockOffsetSeconds}`);
  assert.equal(r.count.value, 1);
  assert.equal(r.coverage.source, 'full');
  assert.deepEqual(env.hosts['web-1']!.requests, ['uptime']);
  fixedOnly(env);
  noSecrets(r);
  const s = JSON.stringify(r);
  assert.ok(!s.includes('127.0.0.1') && !s.includes(keyFile) && !s.includes(env.hosts['web-1']!.fingerprint), 'no address, key path or fingerprint in a result');
  assert.ok(env.api.lastSuccessAt());
});

test('a host that is not registered, or not in the caller scope, is the same refusal; the others are read', async () => {
  const env = await setup({ 'web-1': {}, 'db-1': {} });
  const r = await run(env, 'uptime', { hosts: ['web-1', 'nope-9', 'db-1'] }, 'web');
  assert.equal(r.status, 'partial');
  assert.equal(row(r, 'web-1').status, 'ok');
  assert.deepEqual([row(r, 'nope-9').reason.code, row(r, 'db-1').reason.code], ['unknown_target', 'unknown_target']);
  assert.equal(row(r, 'nope-9').reason.message, row(r, 'db-1').reason.message, 'an out-of-scope host is not confirmed to exist');
  assert.equal(env.hosts['db-1']!.requests.length, 0, 'a host outside the scope is never connected to');
  assert.equal(r.coverage.targets?.failed, 2);
  // only unknown names: not found
  const none = await run(env, 'uptime', { hosts: ['db-1'] }, 'web');
  assert.deepEqual([none.status, none.reason?.code], ['not_found', 'unknown_target']);
  // no host in scope at all
  const bare = await run(env, 'uptime', { hosts: ['web-1'] }, 'web');
  assert.equal(bare.status, 'ok');
});

test('hosts or group, exactly one; a group shows only the hosts the caller may read', async () => {
  const env = await setup({ 'web-1': {}, 'web-2': {}, 'db-1': {} });
  assert.equal((await run(env, 'uptime', {})).reason?.code, 'invalid_target');
  assert.equal((await run(env, 'uptime', { hosts: ['web-1'], group: 'web' })).reason?.code, 'invalid_target');
  assert.equal((await run(env, 'uptime', { group: 'nonexistent' })).reason?.code, 'invalid_target');
  const g = await run(env, 'uptime', { group: 'all' }, 'web');
  assert.deepEqual(g.facts.map((f) => f.host).sort(), ['web-1', 'web-2']);
  assert.equal(env.hosts['db-1']!.requests.length, 0);
});

test('a host key that is not registered stops the connection before anything is sent', async () => {
  const other = newKey();
  const env = await setup({ 'web-1': { fingerprintOverride: fingerprintOf(Buffer.from('some other key')) }, 'web-2': {} });
  void other;
  const r = await run(env, 'uptime', { hosts: ['web-1', 'web-2'] });
  assert.equal(r.status, 'partial');
  assert.equal(row(r, 'web-1').reason.code, 'source_identity');
  assert.equal(env.hosts['web-1']!.requests.length, 0, 'no request reached the host with the unknown key');
  assert.equal(env.hosts['web-1']!.logins, 0, 'the login was not even tried');
  const one = await run(env, 'uptime', { hosts: ['web-1'] });
  assert.deepEqual([one.status, one.reason?.code], ['failed', 'source_identity']);
});

test('a host that refuses the key of the account, one that is down, one that stalls: each fails alone with its own code', async () => {
  const env = await setup({ 'web-1': { rejectLogin: true }, 'web-2': {}, 'web-3': { stall: true } }, { toolTimeoutMs: 2500 });
  // a host that is down: a registered port nobody listens on
  const dead = await startFakeHost({ clientPublic: clientKey.public, answer: healthy() });
  const deadPort = dead.port;
  await dead.close();
  (env.cfg.hosts as Record<string, any>)['web-4'] = { address: '127.0.0.1', port: deadPort, hostKeys: [env.hosts['web-2']!.fingerprint] };
  const t0 = Date.now();
  const r = await run(env, 'uptime', { hosts: ['web-1', 'web-2', 'web-3', 'web-4'] });
  assert.ok(Date.now() - t0 < 2500, 'answered within the time allowed');
  assert.equal(r.status, 'partial');
  assert.equal(row(r, 'web-1').reason.code, 'source_auth_rejected');
  assert.equal(row(r, 'web-2').status, 'ok');
  assert.equal(row(r, 'web-3').reason.code, 'timeout');
  assert.equal(row(r, 'web-4').reason.code, 'source_unreachable');
  assert.deepEqual([r.coverage.targets?.asked, r.coverage.targets?.failed, r.coverage.source], [4, 3, 'partial']);
  noSecrets(r);
});

test('every host failing: one code when they agree, source_all_failed when they differ', async () => {
  const env = await setup({ 'web-1': { rejectLogin: true }, 'web-2': { rejectLogin: true } });
  const same = await run(env, 'uptime', { group: 'web' });
  assert.deepEqual([same.status, same.reason?.code], ['failed', 'source_auth_rejected']);
  assert.equal(same.facts.length, 2, 'the rows are kept');
  const env2 = await setup({ 'web-1': { rejectLogin: true }, 'web-2': { fingerprintOverride: 'SHA256:' + 'B'.repeat(43) } });
  const diff = await run(env2, 'uptime', { group: 'web' });
  assert.deepEqual([diff.status, diff.reason?.code], ['failed', 'source_all_failed']);
});

test('what the script says is checked: refusal and failure codes, wrong header, cut reply', async () => {
  const mk = (a: FakeHostOptions['answer']) => setup({ 'web-1': { answer: a } });
  const cases: Array<[string, FakeHostOptions['answer'], string]> = [
    ['script refuses the request', () => 'OPS-MCP-RO 1 ERROR bad_args\n', 'source_schema_mismatch'],
    ['no script installed (a shell answers)', () => 'bash: line 1: uptime: command not found\n', 'source_shape'],
    ['command missing on the host', () => 'OPS-MCP-RO 1 uptime\nFAIL not_available\n', 'source_error'],
    ['the host timed out', () => 'OPS-MCP-RO 1 uptime\nFAIL timeout\n', 'timeout'],
    ['the reply has no end marker', () => reply('uptime', UPTIME(), null), 'source_shape'],
    ['wrong operation in the header', () => reply('disk', UPTIME()), 'source_shape'],
    ['uptime without a number', () => reply('uptime', ['up soon', 'boot 1', 'now 2', 'load 1 1 1', 'cpus 1']), 'source_shape'],
    ['no output at all', () => undefined, 'source_shape'],
  ];
  for (const [what, a, code] of cases) {
    const env = await mk(a);
    const r = await run(env, 'uptime', { hosts: ['web-1'] });
    assert.deepEqual([r.status, r.reason?.code], ['failed', code], what);
  }
  assert.equal(classifySsh(new Error('x'), false).code, 'source_unreachable');
  assert.equal(classifySsh({ level: 'client-authentication' }, false).code, 'source_auth_rejected');
  assert.equal(classifySsh({ level: 'client-timeout' }, false).code, 'timeout');
  assert.equal(classifySsh(new Error('Cannot parse privateKey: x'), false).code, 'source_error');
  assert.equal(parseReply('uptime', 'OPS-MCP-RO 1 uptime\nup 1\nEND\n', true).complete, false, 'a read stopped at the byte cap is not complete');
});

test('a reply longer than maxOutputBytes is cut and is not taken as complete', async () => {
  const big = () => reply('uptime', [...UPTIME(), ...Array.from({ length: 300 }, () => 'pad ' + 'x'.repeat(50))]);
  const small = await setup({ 'web-1': { answer: big } }, {}, { maxOutputBytes: 10_000 });
  const r = await run(small, 'uptime', { hosts: ['web-1'] });
  assert.deepEqual([r.status, r.reason?.code], ['failed', 'source_shape']);
  const wide = await setup({ 'web-1': { answer: big } });
  assert.equal((await run(wide, 'uptime', { hosts: ['web-1'] })).status, 'ok', 'the same reply is complete under the default limit');
});

test('a host that takes the connection and never speaks SSH is given up at the connect timeout', async () => {
  const socks: Array<{ destroy(): void }> = [];
  const silent = tcpServer((s) => { socks.push(s); });
  await new Promise<void>((res) => silent.listen(0, '127.0.0.1', res));
  try {
    const env = await setup({ 'web-1': {} }, {}, { connectTimeoutMs: 1000, commandTimeoutMs: 30_000 });
    (env.cfg.hosts['web-1'] as { port: number }).port = (silent.address() as { port: number }).port;
    const t0 = Date.now();
    const r = await run(env, 'uptime', { hosts: ['web-1'] });
    assert.equal(row(r, 'web-1').reason.code, 'timeout');
    assert.ok(Date.now() - t0 < 6000, `given up after ${Date.now() - t0} ms`);
  } finally {
    for (const s of socks) s.destroy();
    await new Promise<void>((res) => silent.close(() => res()));
  }
});

test('a read that is already stopped does not connect at all', async () => {
  const env = await setup({ 'web-1': {} });
  await assert.rejects(env.api.run('web-1', 'uptime', AbortSignal.abort()), (e: { code?: string }) => e.code === 'timeout');
  assert.equal(env.hosts['web-1']!.logins, 0);
});

const ctxOf = (env: Env, signal: AbortSignal): ToolContext => ({
  requestId: 'test', caller: CALLERS.ops, signal, cursors: env.rt.cursors, remainingMs: () => 10_000, maxResponseBytes: env.common.maxResponseBytes,
});

test('a call that is stopped from outside ends as an error, not as rows that say timeout', async () => {
  const env = await setup({ 'web-1': { delayMs: 3000 } });
  const uptime = env.tools.find((x) => x.name === 'uptime') as ToolDef;
  const ac = new AbortController();
  setTimeout(() => ac.abort(), 300);
  await assert.rejects(uptime.handler({ hosts: ['web-1'] }, ctxOf(env, ac.signal)));
  // and when no host could be started at all
  await assert.rejects(uptime.handler({ hosts: ['web-1'] }, ctxOf(env, AbortSignal.abort())), (e: { code?: string }) => e.code === 'timeout');
});

test('a cursor is not accepted for other hosts, even for the same question', async () => {
  const env = await setup({ 'web-1': {}, 'web-2': {} }, { maxBatchTargets: 1 });
  const first = await run(env, 'uptime', { group: 'web' });
  assert.ok(first.nextCursor);
  const cfg2 = { ...env.cfg, groups: { ...env.cfg.groups, web: ['web-2', 'web-1'] } };
  const env2: Env = { ...env, cfg: cfg2, tools: hostTools(cfg2, env.api) };
  assert.equal((await run(env2, 'uptime', { group: 'web', cursor: first.nextCursor })).reason?.code, 'cursor_mismatch');
  assert.equal((await run(env, 'uptime', { group: 'web', cursor: first.nextCursor })).facts[0]?.host, 'web-2', 'control: the same hosts continue');
});

test('an unknown name given twice is one row', async () => {
  const env = await setup({ 'web-1': {} });
  const r = await run(env, 'uptime', { hosts: ['web-1', 'nope', 'nope', 'NOPE'] });
  assert.equal(r.facts.filter((f) => f.host === 'nope').length, 1);
  assert.equal(r.coverage.targets?.failed, 2);
});

test('journal_summary: a host that cut its output at the byte limit says so before END; counts are a lower bound', async () => {
  const t = Date.now();
  const env = await setup({ 'web-1': { answer: healthy({ journal: [jl(t - 1000, 3, 'a.service', 'x'), '{"__REALTIME_TIMESTAMP":"17', '', 'warn output_cut'] }) } });
  const r = await run(env, 'journal_summary', { hosts: ['web-1'] });
  const f = row(r, 'web-1');
  assert.equal(f.status, 'ok');
  assert.equal(f.entriesRead, 1);
  assert.equal(f.entriesAreLowerBound, true);
  assert.equal(f.unreadableLines, undefined, 'the half line is not counted as unreadable');
  assert.match(String(f.notes), /cut at its size limit/);
  assert.equal(r.status, 'partial');
});

test('projections: the window of the entries, space reserved for root, fullest first, the clock at the middle, unit names', () => {
  const R = (op: string, lines: string[]) => ({ op, lines, complete: true, warnings: [] as string[] });
  const at = (ms: number) => JSON.stringify({ __REALTIME_TIMESTAMP: String(ms * 1000), PRIORITY: '3', _SYSTEMD_UNIT: 'a.service', MESSAGE: 'm' });
  // the window is [start, end): an entry before it or at its end is left out
  const j = parseJournal(R('journal', [at(999_999), at(1_000_000), at(1_999_999), at(2_000_000)]), 1_000_000, 2_000_000);
  assert.deepEqual(j.entries.map((e) => e.t), [1_000_000, 1_999_999]);
  // percent used is used / (used + available), not used / size
  const d = parseDisk(R('disk', ['fs\t/dev/a\txfs\t1000\t100\t800\t/']), 0, 10) as { filesystems: Array<{ usedPercent: number }> };
  assert.equal(d.filesystems[0]?.usedPercent, 11.1);
  const order = parseDisk(R('disk', ['fs\t/dev/a\txfs\t1000\t100\t900\t/a', 'fs\t/dev/b\txfs\t1000\t900\t100\t/b', 'fs\t/dev/c\txfs\t1000\t500\t500\t/c']), 0, 10) as { filesystems: Array<{ mount: string }> };
  assert.deepEqual(order.filesystems.map((x) => x.mount), ['/b', '/c', '/a']);
  // the host clock is compared with ours at the middle of the exchange
  const u = parseUptime(R('uptime', ['up 10', 'boot 1', 'now 2', 'load 0 0 0', 'cpus 1']), 0, 4000) as { clockOffsetSeconds: number };
  assert.equal(u.clockOffsetSeconds, 0);
  // a unit name that does not look like one is not passed on
  const s = parseServices(R('services', ['unit\tbad;name.service\tloaded\tfailed\tfailed', 'total\t1']), 10) as { units: unknown[]; unreadableLines?: number };
  assert.deepEqual([s.units.length, s.unreadableLines], [0, 1]);
});

test('services: counts, listed units with enabled state, filters, row cap', async () => {
  const seen: string[] = [];
  const env = await setup({ 'web-1': { answer: (q) => { seen.push(q); return healthy()(q); } } }, { maxRows: 1 });
  const r = await run(env, 'services', { hosts: ['web-1'] });
  const h = row(r, 'web-1');
  assert.deepEqual(seen, ['services failed -']);
  assert.deepEqual(h.counts, { total: 120, active: 90, inactive: 28, failed: 2, other: 0 });
  assert.deepEqual(h.units, [{ unit: 'backup.service', load: 'loaded', active: 'failed', sub: 'failed', enabled: 'enabled' }]);
  assert.deepEqual([h.unitsListed, h.unitsOmitted, h.stateAsked], [2, 1, 'failed']);
  await run(env, 'services', { hosts: ['web-1'], state: 'all', name: 'nginx*' });
  assert.equal(seen[1], 'services all nginx*');
  const env2 = await setup({ 'web-1': {} });
  const full = row(await run(env2, 'services', { hosts: ['web-1'] }), 'web-1');
  assert.equal(full.units[1].enabled, null, 'a unit without a unit file entry has no enabled state');
  for (const bad of [{ state: 'running' }, { name: 'a b' }, { name: '-x' }, { name: 'a;b' }, { name: '$(id)' }, { name: '../x' }]) {
    const e = await run(env2, 'services', { hosts: ['web-1'], ...bad });
    assert.equal(e.status, 'invalid_param', JSON.stringify(bad));
  }
  assert.equal(env2.hosts['web-1']!.requests.length, 1, 'bad values were refused before any connection');
});

test('disk_usage: fullest first, inode use joined by file system, the minimum filter, the row cap', async () => {
  const env = await setup({ 'web-1': {} });
  const r = await run(env, 'disk_usage', { hosts: ['web-1'] });
  const h = row(r, 'web-1');
  assert.deepEqual(h.filesystems.map((f: any) => f.mount), ['/', '/boot', '/data']);
  assert.deepEqual([h.filesystems[0].usedPercent, h.filesystems[0].inodesUsedPercent, h.filesystems[1].inodesUsedPercent, h.filesystems[2].inodesUsedPercent], [90, 0.5, 62.5, null]);
  assert.deepEqual([h.filesystemsTotal, h.filesystemsMatching, h.filesystemsOmitted], [3, 3, 0]);
  const f = row(await run(env, 'disk_usage', { hosts: ['web-1'], min_used_percent: 50 }), 'web-1');
  assert.deepEqual([f.filesystems.length, f.filesystemsTotal, f.filesystemsMatching], [1, 3, 1]);
  const env2 = await setup({ 'web-1': {} }, { maxRows: 2 });
  const c = row(await run(env2, 'disk_usage', { hosts: ['web-1'] }), 'web-1');
  assert.deepEqual([c.filesystems.length, c.filesystemsOmitted], [2, 1]);
  assert.equal((await run(env, 'disk_usage', { hosts: ['web-1'], min_used_percent: 101 })).status, 'invalid_param');
  assert.ok(r.limitations.some((l) => /local file systems/.test(l)));
});

test('package_versions: installed, several versions, not installed; names are checked before any connection', async () => {
  const env = await setup({ 'web-1': {} });
  const r = await run(env, 'package_versions', { hosts: ['web-1'], packages: ['openssl', 'kernel', 'nope', 'openssl'] });
  const h = row(r, 'web-1');
  assert.deepEqual(h.packages.map((p: any) => [p.name, p.installed]), [['openssl', true], ['kernel', true], ['nope', false]]);
  assert.equal(h.packages[0].versions[0].version, '1:3.0.7-27.el9', 'a real epoch stays');
  assert.deepEqual(h.packages[1].versions.map((v: any) => v.version), ['5.14.0-427.el9', '5.14.0-362.el9'], 'newest install first, "0:" dropped');
  assert.equal(h.packages[1].versions[0].installedAt, '2023-11-14T22:13:20.000Z');
  assert.equal(env.hosts['web-1']!.requests[0], 'packages openssl kernel nope', 'a repeated name is asked once');
  const before = env.hosts['web-1']!.requests.length;
  for (const bad of [['-a'], ['a b'], ['a;id'], ['*'], ['openssl*'], [], Array.from({ length: 21 }, (_, i) => 'p' + i), ['$(id)'], [''], 'openssl']) {
    const e = await run(env, 'package_versions', { hosts: ['web-1'], packages: bad });
    assert.equal(e.status, 'invalid_param', JSON.stringify(bad));
  }
  assert.equal(env.hosts['web-1']!.requests.length, before);
  assert.ok(r.limitations.some((l) => /backported/.test(l)));
});

test('journal_summary: counts, newest messages masked in sourceText, fixed fields only, the window in UTC', async () => {
  const t = Date.now();
  const lines = [
    jl(t - 1000, 3, 'sshd.service', 'error: password=hunter2secret rejected'), jl(t - 2000, 3, 'sshd.service', 'Authorization: Bearer abc123secrettoken'),
    jl(t - 3000, 4, 'crond.service', 'job failed'), jl(t - 4000, 2, 'bad unit; rm -rf /', 'weird'),
  ];
  const seen: string[] = [];
  const env = await setup({ 'web-1': { answer: (q) => { seen.push(q); return healthy({ journal: lines })(q); } } });
  const r = await run(env, 'journal_summary', { hosts: ['web-1'], window: { last: '2h' }, priority: 'warning', unit: 'sshd.service' });
  const h = row(r, 'web-1');
  assert.match(seen[0] as string, FIXED[4] as RegExp);
  assert.ok((seen[0] as string).startsWith('journal 4 sshd.service '));
  assert.deepEqual(h.byPriority, { err: 2, warning: 1, crit: 1 });
  assert.deepEqual(h.topUnits[0], { unit: 'sshd.service', count: 2 });
  assert.ok(h.topUnits.some((u: any) => u.unit === '(other)'), 'a unit that does not look like a unit name is shown as (other)');
  assert.equal(h.entriesRead, 4);
  assert.equal(h.entriesAreLowerBound, false);
  assert.equal(h.sourceText.samples.length, 4);
  assert.match(h.sourceText.samples[0].message, /password=\[REDACTED\]/);
  assert.ok(!JSON.stringify(r).includes('hunter2secret') && !JSON.stringify(r).includes('abc123secrettoken'));
  noSecrets(r);
  assert.equal(r.time.kind, 'window');
  assert.equal(r.time.window?.timezone, 'UTC');
  assert.ok(r.limitations.some((l) => /sourceText/.test(l)));
  // the window sent to the host is in UTC, to the second
  const m = /^journal 4 sshd\.service (\S+) (\S+) 1000$/.exec(seen[0] as string)!;
  assert.ok(Math.abs(Date.parse(m[2] + 'Z') - t) < 5000 && Math.abs(Date.parse(m[1] + 'Z') - (t - 7_200_000)) < 5000);
  fixedOnly(env);
});

test('journal_summary: with sourceText off or no samples there is no message text at all', async () => {
  const lines = [jl(Date.now() - 1000, 3, 'sshd.service', 'password=hunter2secret')];
  for (const extra of [{ sourceText: false }, { journalSamples: 0 }]) {
    const env = await setup({ 'web-1': { answer: healthy({ journal: lines }) } }, extra);
    const r = await run(env, 'journal_summary', { hosts: ['web-1'] });
    assert.equal(row(r, 'web-1').entriesRead, 1);
    assert.ok(!JSON.stringify(r).includes('sourceText') && !JSON.stringify(r).includes('hunter2'), JSON.stringify(extra));
  }
});

test('journal_summary: the line limit makes the counts a lower bound; a missing journal group and a cut reply say so', async () => {
  const t = Date.now();
  const many = Array.from({ length: 10 }, (_, i) => jl(t - 1000 * (i + 1), 3, 'a.service', 'x'));
  const env = await setup({ 'web-1': { answer: healthy({ journal: many }) } }, { journalMaxLines: 10 });
  const r = await run(env, 'journal_summary', { hosts: ['web-1'] });
  assert.equal(row(r, 'web-1').entriesAreLowerBound, true);
  assert.equal(r.coverage.truncated.byRows, true);
  assert.equal(r.status, 'partial');
  const g = await setup({ 'web-1': { answer: healthy({ journal: [], warn: true }) } });
  const rg = await run(g, 'journal_summary', { hosts: ['web-1'] });
  assert.equal(row(rg, 'web-1').journalGroupMissing, true);
  assert.equal(rg.status, 'partial');
  assert.match(String(row(rg, 'web-1').notes), /systemd-journal/);
  assert.equal(row(rg, 'web-1').entriesRead, 0, 'a zero here is not "no errors"');
  const cut = await setup({ 'web-1': { answer: healthy({ journal: [jl(t - 1000, 3, 'a.service', 'x'), '{"__REALTIME_TIMESTAMP":"17'], journalEnd: null }) } });
  const rc = await run(cut, 'journal_summary', { hosts: ['web-1'] });
  assert.equal(row(rc, 'web-1').status, 'ok');
  assert.equal(row(rc, 'web-1').entriesRead, 1);
  assert.equal(row(rc, 'web-1').entriesAreLowerBound, true);
  assert.equal(rc.status, 'partial');
});

test('journal_summary: bad values are refused before any connection', async () => {
  const env = await setup({ 'web-1': {} });
  const bads: Array<Record<string, unknown>> = [
    { priority: 'debug' }, { priority: 'err; id' }, { unit: 'a b' }, { unit: '-x' }, { unit: '$(id)' }, { window: { last: '30d' } }, { window: { last: 'abc' } },
    { window: { start: '2026-01-01T00:00:00Z', end: '2026-01-01T00:00:00Z' } }, { window: { start: '2999-01-01T00:00:00Z', end: '2999-01-02T00:00:00Z' } },
  ];
  for (const b of bads) {
    const r = await run(env, 'journal_summary', { hosts: ['web-1'], ...b });
    assert.equal(r.status, 'invalid_param', JSON.stringify(b));
  }
  assert.equal(env.hosts['web-1']!.requests.length, 0);
});

test('a call reads its hosts at the same time, in batches of maxBatchTargets, and a cursor continues the same question', async () => {
  const names = ['web-1', 'web-2', 'web-3', 'web-4', 'web-5'];
  const env = await setup(Object.fromEntries(names.map((n) => [n, { delayMs: 300 }])), { maxBatchTargets: 2 });
  const seen: string[] = [];
  let cursor: string | null = null;
  const t0 = Date.now();
  let pages = 0;
  do {
    const r: ToolResult = await run(env, 'uptime', { group: 'web', ...(cursor ? { cursor } : {}) });
    seen.push(...r.facts.map((f) => f.host as string));
    assert.equal(r.status, r.nextCursor ? 'partial' : 'ok');
    if (r.nextCursor) assert.match(r.limitations[0] as string, /nextCursor/);
    assert.equal(r.coverage.targets?.notAttempted, names.length - seen.length);
    cursor = r.nextCursor;
    pages++;
  } while (cursor && pages < 10);
  assert.equal(pages, 3);
  assert.deepEqual(seen, names, 'no host lost or repeated');
  assert.ok(Date.now() - t0 < 3 * 300 * 2 + 1500, 'the two hosts of a batch were read together');
  // another question, or other hosts, with a cursor
  const first = await run(env, 'uptime', { group: 'web' });
  const other = await run(env, 'disk_usage', { group: 'web', cursor: first.nextCursor });
  assert.equal(other.reason?.code, 'cursor_mismatch');
  const changed = await run(env, 'uptime', { hosts: ['web-1', 'web-2', 'web-3'], cursor: first.nextCursor });
  assert.equal(changed.reason?.code, 'cursor_mismatch');
});

test('concurrency limits how many hosts are read at once', async () => {
  const names = ['web-1', 'web-2', 'web-3', 'web-4'];
  const spec = (n: string) => [n, { delayMs: 400 }] as const;
  const serial = await setup(Object.fromEntries(names.map(spec)), { concurrency: 1 });
  const t0 = Date.now();
  const r = await run(serial, 'uptime', { group: 'web' });
  assert.equal(r.status, 'ok');
  assert.ok(Date.now() - t0 >= 4 * 400, 'one at a time');
  const wide = await setup(Object.fromEntries(names.map(spec)), { concurrency: 4 });
  const t1 = Date.now();
  await run(wide, 'uptime', { group: 'web' });
  assert.ok(Date.now() - t1 < 4 * 400, 'all at once');
});

test('a slow host costs its own row, not the answer: the time for assembling is kept back', async () => {
  const env = await setup({ 'web-1': {}, 'web-2': { delayMs: 3000 } }, { toolTimeoutMs: 1500 });
  const t0 = Date.now();
  const r = await run(env, 'uptime', { group: 'web' });
  assert.ok(Date.now() - t0 < 1500);
  assert.equal(r.status, 'partial');
  assert.equal(row(r, 'web-1').status, 'ok');
  assert.equal(row(r, 'web-2').reason.code, 'timeout');
});

test('the client only ever asks for exec of fixed requests, even from an account that could do much more', async () => {
  // the fake host would run any command it is sent; every request of every tool must still be one of the fixed forms
  const env = await setup({ 'web-1': {} });
  await run(env, 'uptime', { hosts: ['web-1'] });
  await run(env, 'services', { hosts: ['web-1'], state: 'all', name: 'sshd.service' });
  await run(env, 'disk_usage', { hosts: ['web-1'] });
  await run(env, 'package_versions', { hosts: ['web-1'], packages: ['openssl', 'libstdc++'] });
  await run(env, 'journal_summary', { hosts: ['web-1'], unit: 'sshd.service' });
  assert.equal(env.hosts['web-1']!.requests.length, 5);
  fixedOnly(env);
  assert.equal(env.hosts['web-1']!.logins, 5, 'one connection for each read, closed after it');
});

test('the client module uses nothing of the SSH library but connect and exec, and has no password, agent or shell', () => {
  const src = readFileSync(new URL('../src/client.ts', import.meta.url), 'utf8').replace(/\/\/.*$/gm, '');
  assert.deepEqual([...src.matchAll(/from '(ssh2)'/g)].length, 1);
  assert.match(src, /import ssh2 from 'ssh2'/);
  assert.match(src, /const \{ Client \} = ssh2;/);
  const methods = [...src.matchAll(/\bconn\.(\w+)\(/g)].map((m) => m[1]).sort();
  assert.deepEqual([...new Set(methods)], ['connect', 'destroy', 'end', 'exec', 'on']);
  for (const bad of ['.shell(', '.forwardOut', '.forwardIn', '.sftp', '.subsys', '.openssh_', '.x11', 'agent:', 'password:', 'tryKeyboard: true', 'hostHash', 'pty: true']) {
    assert.ok(!src.includes(bad), `client.ts must not use ${bad}`);
  }
  assert.match(src, /authHandler: \['publickey'\]/);
  assert.match(src, /pty: false/);
  // the tools never build a request from free text: the request strings are made from checked values only
  const tools = readFileSync(new URL('../src/tools.ts', import.meta.url), 'utf8');
  assert.equal([...tools.matchAll(/api\.run\(/g)].length, 1, 'one place sends a request');
});

test('the host script and the tools ask for the same operations', () => {
  const script = readFileSync(new URL('../remote/ops-mcp-ro', import.meta.url), 'utf8');
  const ops = [...script.matchAll(/^  (\w+)\) op_\w+ ;;$/gm)].map((m) => m[1]).sort();
  assert.deepEqual(ops, ['disk', 'journal', 'packages', 'services', 'uptime']);
});

// ---- the six findings of the Codex review of stage 3b (P1-01 to P1-06) ----

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const MANY_FS = (n: number) => Array.from({ length: n }, (_, i) => `fs\t/dev/sd${i}\txfs\t1000000\t${100 + i}\t900000\t/m${i}`);

test('P1-01: the sshd_config example turns off TCP forwarding and forwarding to Unix sockets (two separate switches)', () => {
  const cfg = readFileSync(new URL('../remote/sshd_config.example', import.meta.url), 'utf8').replace(/^#.*$/gm, '');
  const block = cfg.slice(cfg.indexOf('Match User'));
  for (const line of ['AllowTcpForwarding no', 'AllowStreamLocalForwarding no', 'AllowAgentForwarding no', 'X11Forwarding no', 'PermitTunnel no', 'PermitTTY no']) {
    assert.ok(new RegExp(`^\\s+${line}$`, 'm').test(block), line);
  }
});

test('P1-02: a group whose rows do not fit the response limit is delivered in parts with a cursor, no host lost or repeated', async () => {
  const names = Array.from({ length: 12 }, (_, i) => `web-${i + 1}`);
  const answer = (q: string) => (q === 'disk' ? reply('disk', MANY_FS(27)) : healthy()(q));
  const env = await setup(Object.fromEntries(names.map((n) => [n, { answer }])), { maxBatchTargets: 10, maxRows: 100 }, {}, 4096);
  const seen: string[] = [];
  let cursor: string | null = null;
  let pages = 0;
  do {
    const r: ToolResult = await run(env, 'disk_usage', { group: 'web', ...(cursor ? { cursor } : {}) });
    assert.ok(Buffer.byteLength(JSON.stringify(r)) <= 4096, `${Buffer.byteLength(JSON.stringify(r))} bytes`);
    assert.ok(r.facts.length > 0, 'a page always delivers a host');
    seen.push(...r.facts.map((f) => f.host as string));
    assert.equal(r.status, r.nextCursor ? 'partial' : r.status);
    if (r.nextCursor) assert.ok(r.coverage.targets && r.coverage.targets.notAttempted === names.length - seen.length, 'notAttempted counts the hosts still to read');
    if (r.nextCursor && r.facts.length < 10) {
      assert.equal(r.coverage.truncated.byBytes, true, 'hosts read but held back by the size limit are reported');
      assert.ok(r.limitations.some((l) => /because of the response size limit/.test(l)));
    }
    cursor = r.nextCursor;
    pages++;
  } while (cursor && pages < 30);
  assert.deepEqual(seen, names, 'every host once, in order');
  assert.ok(pages > 1);
  // control: with room enough the same group is one answer without a cursor
  const wide = await setup(Object.fromEntries(names.map((n) => [n, { answer }])), { maxBatchTargets: 10, maxRows: 100 });
  const one = await run(wide, 'disk_usage', { group: 'web' });
  assert.equal(one.facts.length, 10);
  assert.ok(one.nextCursor, 'the batch of 10 still has the 2 others after it');
  assert.ok(!one.facts.some((f) => f.detailCut));
});

test('P1-02: a single host row larger than the whole limit is delivered with its lists shortened and says so; the next host still follows', async () => {
  const answer = (q: string) => (q === 'disk' ? reply('disk', MANY_FS(90)) : healthy()(q));
  const env = await setup({ 'web-1': { answer }, 'web-2': { answer }, 'web-3': { answer } }, { maxRows: 100 }, {}, 4096);
  const seen: string[] = [];
  let cursor: string | null = null;
  let pages = 0;
  let cutRows = 0;
  do {
    const r: ToolResult = await run(env, 'disk_usage', { group: 'web', ...(cursor ? { cursor } : {}) });
    assert.ok(Buffer.byteLength(JSON.stringify(r)) <= 4096);
    for (const f of r.facts) {
      seen.push(f.host as string);
      if (f.detailCut) {
        cutRows++;
        assert.equal(f.filesystemsTotal, 90, 'the totals stay as the host reported them');
        assert.equal((f.filesystems as unknown[]).length, 3, 'the first level leaves 3 entries of a list');
      }
    }
    assert.equal(r.status === 'ok', false, 'a shortened row is never a full answer');
    assert.equal(r.coverage.truncated.byRows || r.coverage.truncated.byBytes, true);
    cursor = r.nextCursor;
    pages++;
  } while (cursor && pages < 10);
  assert.deepEqual(seen, ['web-1', 'web-2', 'web-3']);
  assert.equal(cutRows, 3);
});

test('P1-02: many unknown names do not fill the answer: the first 20 have a row, the rest are one row', async () => {
  const env = await setup({ 'web-1': {} });
  const unknown = Array.from({ length: 30 }, (_, i) => `nope-${i}`);
  const r = await run(env, 'uptime', { hosts: ['web-1', ...unknown] });
  assert.equal(r.facts.filter((f) => String(f.host).startsWith('nope-')).length, 20);
  assert.ok(r.facts.some((f) => f.host === '(10 more names)'));
  assert.equal(r.coverage.targets?.failed, 30);
  assert.equal(r.coverage.targets?.asked, 31);
});

test('P1-03: the parts of a journal question read the window of the first part, whatever the clock does between them', async () => {
  const requests: string[] = [];
  const t = Date.now();
  const answer = (q: string) => { requests.push(q); return healthy({ journal: [jl(t - 5000, 3, 'a.service', 'x')] })(q); };
  const env = await setup({ 'web-1': { answer }, 'web-2': { answer } }, { maxBatchTargets: 1 });
  const first = await run(env, 'journal_summary', { group: 'web', window: { last: '1h' } });
  assert.ok(first.nextCursor);
  await sleep(2200);
  const second = await run(env, 'journal_summary', { group: 'web', window: { last: '1h' }, cursor: first.nextCursor });
  assert.equal(second.facts[0]?.host, 'web-2');
  assert.equal(requests.length, 2);
  assert.equal(requests[1], requests[0], 'the same window was sent to the second host');
  assert.deepEqual(second.time.window?.effective, first.time.window?.effective);
  assert.deepEqual(second.time.window?.requested, first.time.window?.requested);
  // control: a new question made now has a later window
  await run(env, 'journal_summary', { group: 'web', window: { last: '1h' } });
  assert.notEqual(requests[2], requests[0]);
  // a cursor whose window was tampered with is not accepted (it is sealed with the cursor)
  assert.equal((await run(env, 'journal_summary', { group: 'web', window: { last: '2h' }, cursor: first.nextCursor })).reason?.code, 'cursor_mismatch');
});

test('P1-03: the host is asked for whole seconds widened outward, and the entries are checked against the exact window', async () => {
  const at = (iso: string) => Date.parse(iso);
  const lines = [
    jl(at('2026-01-01T00:00:00.300Z'), 3, 'a.service', 'before the start'),
    jl(at('2026-01-01T00:00:00.500Z'), 3, 'a.service', 'inside, in the first second'),
    jl(at('2026-01-01T00:00:01.500Z'), 3, 'a.service', 'inside, in the last second'),
    jl(at('2026-01-01T00:00:01.950Z'), 3, 'a.service', 'after the end'),
  ];
  const seen: string[] = [];
  const env = await setup({ 'web-1': { answer: (q) => { seen.push(q); return healthy({ journal: lines })(q); } } });
  const r = await run(env, 'journal_summary', { hosts: ['web-1'], window: { start: '2026-01-01T00:00:00.400Z', end: '2026-01-01T00:00:01.900Z' } });
  assert.equal(seen[0], 'journal 3 - 2026-01-01T00:00:00 2026-01-01T00:00:02 1000', 'start down, end up');
  const f = row(r, 'web-1');
  assert.equal(f.entriesRead, 2, 'the entry of the widened second is dropped here, the two inside are counted');
  assert.equal(f.entriesAreLowerBound, false);
  assert.ok(r.limitations.some((l) => /whole seconds/.test(l)));
});

test('P1-03: the line limit is judged on what the host sent, before the window is applied here', async () => {
  const at = (iso: string) => Date.parse(iso);
  const inside = Array.from({ length: 9 }, (_, i) => jl(at('2026-01-01T00:00:00.500Z') + i * 100, 3, 'a.service', 'x'));
  const outside = jl(at('2026-01-01T00:00:01.950Z'), 3, 'a.service', 'x');
  const window = { start: '2026-01-01T00:00:00.400Z', end: '2026-01-01T00:00:01.900Z' };
  // ten lines asked for and ten sent, one of them outside the window: the host stopped at its limit
  const env = await setup({ 'web-1': { answer: healthy({ journal: [outside, ...inside] }) } }, { journalMaxLines: 10 });
  const r = await run(env, 'journal_summary', { hosts: ['web-1'], window });
  assert.equal(row(r, 'web-1').entriesRead, 9);
  assert.equal(row(r, 'web-1').entriesAreLowerBound, true);
  assert.equal(r.status, 'partial');
  const env2 = await setup({ 'web-1': { answer: healthy({ journal: inside }) } }, { journalMaxLines: 10 });
  assert.equal(row(await run(env2, 'journal_summary', { hosts: ['web-1'], window }), 'web-1').entriesAreLowerBound, false, 'control: nine sent of ten asked');
});

test('P1-04: a journal the account cannot fully read, lines that cannot be read, and a cut at a whole line all make the counts a lower bound', async () => {
  const t = Date.now();
  const one = jl(t - 1000, 3, 'a.service', 'x');
  const bound = async (opts: Parameters<typeof healthy>[0], extra: string[] = []) => {
    const env = await setup({ 'web-1': { answer: healthy({ ...opts, journal: [one, ...extra, ...(opts?.journal ?? [])] }) } });
    const r = await run(env, 'journal_summary', { hosts: ['web-1'] });
    return { f: row(r, 'web-1'), r };
  };
  const normal = await bound({});
  assert.deepEqual([normal.f.entriesAreLowerBound, normal.r.status], [false, 'ok']);
  const noGroup = await bound({ warn: true });
  assert.deepEqual([noGroup.f.entriesAreLowerBound, noGroup.r.status], [true, 'partial']);
  const unreadable = await bound({}, ['not json at all']);
  assert.deepEqual([unreadable.f.entriesAreLowerBound, unreadable.r.status, unreadable.f.unreadableLines], [true, 'partial', 1]);
  // the host passes whole lines only and says output_cut: the cut is at a line boundary and nothing looks wrong in the lines themselves
  const cutWhole = await bound({ journal: ['warn output_cut'] });
  assert.deepEqual([cutWhole.f.entriesAreLowerBound, cutWhole.r.status], [true, 'partial']);
  assert.match(String(cutWhole.f.notes), /cut at its size limit/);
  const empty = await setup({ 'web-1': { answer: healthy({ journal: [] }) } });
  const none = row(await run(empty, 'journal_summary', { hosts: ['web-1'] }), 'web-1');
  assert.deepEqual([none.entriesRead, none.entriesAreLowerBound], [0, false], 'a real zero is exact');
});

test('P1-05: 20 package names of 100 characters, the most the API takes, are one request the host script accepts', async () => {
  const names = Array.from({ length: 20 }, (_, i) => String.fromCharCode(97 + i) + 'p'.repeat(99));
  const env = await setup({ 'web-1': {} });
  const r = await run(env, 'package_versions', { hosts: ['web-1'], packages: names });
  assert.equal(r.status, 'ok');
  assert.equal(row(r, 'web-1').packages.length, 20);
  const request = env.hosts['web-1']!.requests[0] as string;
  assert.equal(request.length, 'packages '.length + 20 * 100 + 19);
  fixedOnly(env);
  // the host script takes a request of that length (remote.test.ts runs it); here the limit and the API are kept equal
  const script = readFileSync(new URL('../remote/ops-mcp-ro', import.meta.url), 'utf8');
  const max = Number(/readonly MAX_REQUEST=(\d+)/.exec(script)?.[1]);
  assert.ok(max >= request.length, `the script takes ${max} characters, the longest request is ${request.length}`);
});

test('P1-06: when the second read of services or disk fails or is cut, the answer says what is missing and is not full', async () => {
  const unitLines = SERVICES.filter((l) => !l.startsWith('file\t'));
  const sv = async (extra: string[], withFiles = false) => {
    const answer = (q: string) => (q.startsWith('services') ? reply('services', [...(withFiles ? SERVICES : unitLines), ...extra]) : healthy()(q));
    const env = await setup({ 'web-1': { answer } });
    const r = await run(env, 'services', { hosts: ['web-1'] });
    return { r, f: row(r, 'web-1') };
  };
  const gone = await sv(['warn files_unavailable'], true);
  assert.equal(gone.r.status, 'partial');
  assert.equal(gone.r.coverage.source, 'partial');
  assert.deepEqual(gone.f.units.map((u: any) => u.enabled), [null, null], 'what arrived of the failed read is not used');
  assert.deepEqual(gone.f.counts, { total: 120, active: 90, inactive: 28, failed: 2, other: 0 }, 'the counts of the first read are kept');
  assert.match(String(gone.f.notes), /unit file states of this host could not be read/);
  const cut = await sv(['warn files_cut'], true);
  assert.equal(cut.r.status, 'partial');
  assert.match(String(cut.f.notes), /cut at the limit/);
  assert.equal(cut.f.units[0].enabled, 'enabled', 'the part that was read is used');
  const fine = await sv([], true);
  assert.deepEqual([fine.r.status, fine.f.notes], ['ok', undefined]);

  const dk = async (extra: string[], withInodes = true) => {
    const lines = withInodes ? DISK : DISK.filter((l) => !l.startsWith('inode\t'));
    const env = await setup({ 'web-1': { answer: (q) => (q === 'disk' ? reply('disk', [...lines, ...extra]) : healthy()(q)) } });
    const r = await run(env, 'disk_usage', { hosts: ['web-1'] });
    return { r, f: row(r, 'web-1') };
  };
  const noInodes = await dk(['warn inode_unavailable']);
  assert.equal(noInodes.r.status, 'partial');
  assert.deepEqual(noInodes.f.filesystems.map((x: any) => x.inodesUsedPercent), [null, null, null]);
  assert.equal(noInodes.f.filesystems[0].usedPercent, 90, 'the sizes are kept');
  assert.match(String(noInodes.f.notes), /inode use of this host could not be read/);
  const inodeCut = await dk(['warn inode_cut']);
  assert.equal(inodeCut.r.status, 'partial');
  assert.equal(inodeCut.f.filesystems[0].inodesUsedPercent, 0.5, 'the part that was read is used');
  const fsCut = await dk(['warn fs_cut']);
  assert.equal(fsCut.r.status, 'partial');
  assert.match(String(fsCut.f.notes), /some file systems are missing/);
  assert.deepEqual([(await dk([])).r.status, (await dk([])).f.notes], ['ok', undefined]);
});

test('P1-02: unknown names are reported once, with the first part; a part in which every host failed still has its cursor', async () => {
  const bad = { fingerprintOverride: 'SHA256:' + 'A'.repeat(43) };
  const env = await setup({ 'web-1': bad, 'web-2': {}, 'web-3': {} }, { maxBatchTargets: 1 });
  const first = await run(env, 'uptime', { hosts: ['web-1', 'web-2', 'web-3', 'nope-1'] });
  assert.equal(first.status, 'failed');
  assert.equal(first.reason?.code, 'source_all_failed', 'a host that failed and an unknown name differ');
  assert.ok(first.nextCursor, 'the others can still be read');
  assert.ok(first.facts.some((f) => f.host === 'nope-1'));
  const second = await run(env, 'uptime', { hosts: ['web-1', 'web-2', 'web-3', 'nope-1'], cursor: first.nextCursor });
  assert.equal(second.facts.some((f) => f.host === 'nope-1'), false, 'the unknown name is not repeated');
  assert.deepEqual(second.facts.map((f) => f.host), ['web-2']);
});

test('P1-02: long unknown names give room to the valid hosts and the cursor, not the other way round', async () => {
  const answer = (q: string) => (q === 'disk' ? reply('disk', MANY_FS(1)) : healthy()(q));
  const env = await setup({ 'web-1': { answer }, 'web-2': { answer } }, { maxBatchTargets: 1 }, {}, 4096);
  const unknown = Array.from({ length: 21 }, (_, i) => String(i).padStart(2, '0') + 'n'.repeat(61));
  const asked = ['web-1', 'web-2', ...unknown];
  const seen: string[] = [];
  let cursor: string | null = null;
  let pages = 0;
  let unknownRows = 0;
  do {
    const r: ToolResult = await run(env, 'disk_usage', { hosts: asked, ...(cursor ? { cursor } : {}) });
    assert.notEqual(r.reason?.code, 'row_too_large', JSON.stringify(r.reason));
    assert.ok(Buffer.byteLength(JSON.stringify(r)) <= 4096);
    for (const f of r.facts) (String(f.host).startsWith('web-') ? seen : { push: () => { unknownRows++; } }).push(f.host as string);
    if (pages === 0) {
      assert.equal(r.coverage.targets?.failed, 21, 'every unknown name is counted');
      assert.ok(r.limitations.some((l) => /unknown names are counted but not listed/.test(l)));
    }
    cursor = r.nextCursor;
    pages++;
  } while (cursor && pages < 5);
  assert.deepEqual(seen, ['web-1', 'web-2'], 'both valid hosts, once each');
  assert.ok(unknownRows > 0 && unknownRows <= 21, 'the unknown names are in the first part only');
  // controls: only unknown names; a normal group; with room enough every unknown name has its row
  const only = await run(env, 'disk_usage', { hosts: unknown });
  assert.equal(only.reason?.code, 'unknown_target');
  const wide = await setup({ 'web-1': { answer } });
  const all = await run(wide, 'disk_usage', { hosts: ['web-1', ...unknown.slice(0, 20)] });
  assert.equal(all.facts.filter((f) => String(f.host).endsWith('n')).length, 20);
});

test('the example questions fit the tool schemas and cover every tool', async () => {
  const e = await setup({ 'web-01': {} });
  const defs = Object.fromEntries(e.tools.map((t) => [t.name, t]));
  const qs = (JSON.parse(readFileSync(new URL('../../../examples/prompts/stage3.json', import.meta.url), 'utf8')).questions as Array<Record<string, unknown>>).filter((q) => q.server === 'linux-host');
  assert.deepEqual([...new Set(qs.map((q) => q.tool as string))].sort(), Object.keys(defs).sort());
  for (const q of qs) {
    const r = z.object(defs[q.tool as string]!.inputSchema).strict().safeParse(q.args);
    assert.ok(r.success, `${q.tool}: ${JSON.stringify(r.error?.issues)}`);
  }
});
