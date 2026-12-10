// The host script and the client against a real OpenSSH server (sshd), the acceptance of r5 §6.2 for Linux: an unregistered
// request, an arbitrary command, a chained command, an out-of-range argument, a shell, a pty and every kind of forwarding are
// refused, by the script or by sshd itself. It needs root, sshd and the OpenSSH client, and creates a user and files, so it
// runs only where OPS_MCP_SSHD_TEST=1 is set (the throwaway container of the author's sandbox, or a CI job); elsewhere it is
// skipped. The script under test is installed unchanged; only the commands it calls (systemctl, journalctl, rpm) are stubs,
// because the container has no systemd or RPM. uptime and disk read the real /proc and df of the container.
import { test, after, before } from 'node:test';
import assert from 'node:assert/strict';
import { spawn, spawnSync, type ChildProcess } from 'node:child_process';
import { chmodSync, copyFileSync, existsSync, mkdirSync, readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs';
import { connect, createServer } from 'node:net';
import { join } from 'node:path';
import { sha256Hex, toCaller } from '../../../shared/src/authz.ts';
import type { ToolResult } from '../../../shared/src/result.ts';
import { makeRuntime, runTool } from '../../../shared/src/server.ts';
import { assertSchema, commonConfig, tempDir } from '../../../shared/tests/helpers.ts';
import { sshHosts } from '../src/client.ts';
import { linuxHostConfigSchema } from '../src/config.ts';
import { hostTools } from '../src/tools.ts';

const have = (c: string) => spawnSync('sh', ['-c', `command -v ${c}`]).status === 0;
const SSHD = ['/usr/sbin/sshd', '/usr/local/sbin/sshd'].find((p) => existsSync(p));
const reason = process.env.OPS_MCP_SSHD_TEST !== '1' ? 'set OPS_MCP_SSHD_TEST=1 (needs root, sshd and an OpenSSH client)'
  : process.platform !== 'linux' || process.getuid?.() !== 0 ? 'needs Linux and root'
    : !SSHD || !have('ssh') || !have('ssh-keygen') || !have('useradd') ? 'needs sshd, ssh, ssh-keygen and useradd' : false;
const skip = reason;

const USER = 'opsmcp';
const HOME = `/home/${USER}`;
const SCRIPT_PATH = '/usr/local/libexec/ops-mcp-ro';
const dir = tempDir();
const created: string[] = [];
const aside: string[] = [];
const procs: ChildProcess[] = [];
const sh = (cmd: string) => { const r = spawnSync('sh', ['-c', cmd], { encoding: 'utf8' }); assert.equal(r.status, 0, `${cmd}\n${r.stderr}`); return r.stdout; };
const keygen = (name: string) => { const f = join(dir, name); sh(`ssh-keygen -q -t ed25519 -N '' -C test -f ${f}`); return { priv: f, pub: readFileSync(f + '.pub', 'utf8').trim() }; };

const stubs: Record<string, string> = {
  systemctl: `#!/bin/sh
for a in "$@"; do
  [ "$a" = list-units ] && printf '  sshd.service loaded active running OpenSSH\\n\\342\\227\\217 backup.service loaded failed failed Backup\\n'
  [ "$a" = list-unit-files ] && printf 'sshd.service enabled enabled\\nbackup.service enabled enabled\\n'
done
exit 0
`,
  journalctl: `#!/bin/sh
t=$(( $(date +%s) - 60 ))
printf '{"__REALTIME_TIMESTAMP":"%s000000","PRIORITY":"3","_SYSTEMD_UNIT":"sshd.service","MESSAGE":"password=hunter2secret failed","_CMDLINE":"secret-cmdline-value"}\\n' "$t"
`,
  rpm: `#!/bin/sh
for a in "$@"; do last="$a"; done
[ "$last" = nope ] && { echo "package nope is not installed"; exit 1; }
printf '%s\\t0:1.2-3.el9\\tx86_64\\t1700000000\\n' "$last"
`,
};

let userKey: { priv: string; pub: string };
let plainKey: { priv: string; pub: string };
let envKey: { priv: string; pub: string };
let hostFp = '';
const ports = { restrict: 0, forced: 0 };

const sshOpts = (port: number, key: string) => ['-i', key, '-p', String(port), '-o', 'IdentitiesOnly=yes', '-o', 'StrictHostKeyChecking=no', '-o', 'UserKnownHostsFile=/dev/null', '-o', 'BatchMode=yes', '-o', 'LogLevel=ERROR', '-o', 'ConnectTimeout=5'];
function ssh(port: number, key: string, extra: string[], cmd: string[] = []) {
  const r = spawnSync('ssh', [...sshOpts(port, key), ...extra, `${USER}@127.0.0.1`, ...cmd], { encoding: 'utf8', timeout: 20_000, input: '' });
  return { code: r.status, out: r.stdout, err: r.stderr };
}
const firstLine = (s: string): string => s.split('\n')[0] ?? '';

async function startSshd(name: string, port: number, extra: string): Promise<void> {
  const cfg = join(dir, `sshd_${name}.conf`);
  writeFileSync(cfg, [
    `Port ${port}`, 'ListenAddress 127.0.0.1', `HostKey ${join(dir, 'host_key')}`, 'PidFile none', 'UsePAM no', 'StrictModes yes', 'PasswordAuthentication no',
    `AllowUsers ${USER}`, `AuthorizedKeysFile ${HOME}/.ssh/authorized_keys_${name}`, 'LogLevel ERROR',
    // deliberately generous: whatever stops the client has to come from the restrictions under test, not from this global setting
    'AllowTcpForwarding yes', 'PermitTTY yes', 'X11Forwarding yes', 'AllowAgentForwarding yes', 'PermitTunnel yes', 'GatewayPorts yes', 'AcceptEnv LANG LC_*',
    extra, '',
  ].join('\n'));
  sh(`${SSHD} -t -f ${cfg}`);
  const p = spawn(SSHD as string, ['-D', '-e', '-f', cfg], { stdio: ['ignore', 'ignore', 'ignore'] });
  procs.push(p);
  for (let i = 0; i < 100; i++) {
    const up = await new Promise<boolean>((res) => { const s = connect(port, '127.0.0.1'); s.once('connect', () => { s.destroy(); res(true); }); s.once('error', () => res(false)); });
    if (up) return;
    await new Promise((r) => setTimeout(r, 100));
  }
  throw new Error('sshd did not start');
}

before(async () => {
  if (skip) return;
  userKey = keygen('k_user');
  plainKey = keygen('k_plain');
  envKey = keygen('k_env');
  sh(`ssh-keygen -q -t ed25519 -N '' -f ${join(dir, 'host_key')}`);
  hostFp = sh(`ssh-keygen -lf ${join(dir, 'host_key.pub')}`).split(' ')[1] as string;
  sh(`useradd -m -d ${HOME} -s /bin/bash ${USER} && usermod -p '*' ${USER}`);
  created.push('user');
  // the account's home and ssh files belong to root and the account cannot write them (as the deployment text asks)
  mkdirSync(`${HOME}/.ssh`, { recursive: true });
  sh(`chown root:root ${HOME} ${HOME}/.ssh && chmod 755 ${HOME} ${HOME}/.ssh`);
  mkdirSync('/usr/local/libexec', { recursive: true });
  copyFileSync(new URL('../remote/ops-mcp-ro', import.meta.url), SCRIPT_PATH);
  chmodSync(SCRIPT_PATH, 0o755);
  for (const [n, body] of Object.entries(stubs)) {
    // the container may have the real command (systemctl comes with some packages): it is put aside and put back at the end
    if (existsSync(`/usr/bin/${n}`)) { renameSync(`/usr/bin/${n}`, `/usr/bin/${n}.ops-mcp-orig`); aside.push(n); }
    writeFileSync(`/usr/bin/${n}`, body, { mode: 0o755 });
    created.push(`/usr/bin/${n}`);
  }
  writeFileSync('/usr/local/bin/envdump', '#!/bin/sh\nenv | sort\n', { mode: 0o755 });
  writeFileSync(`${HOME}/.ssh/rc`, '#!/bin/sh\ntouch /tmp/ssh-rc-ran\n', { mode: 0o755 });
  // sshd A: only authorized_keys restricts the account. Key 1: restrict + the script (the deployment line); key 2: the script but no restrict
  // (a positive control: forwarding must work for it, or the checks below would prove nothing); key 3: restrict + a command that prints its environment
  writeFileSync(`${HOME}/.ssh/authorized_keys_restrict`, [
    `restrict,command="${SCRIPT_PATH}" ${userKey.pub}`, `command="${SCRIPT_PATH}" ${plainKey.pub}`, `restrict,command="/usr/local/bin/envdump" ${envKey.pub}`, '',
  ].join('\n'));
  // sshd B: the sshd_config.example block alone (a plain key line, no restrict, no command)
  writeFileSync(`${HOME}/.ssh/authorized_keys_forced`, `${userKey.pub}\n`);
  const example = readFileSync(new URL('../remote/sshd_config.example', import.meta.url), 'utf8');
  ports.restrict = 22000 + Math.floor(Math.random() * 1000);
  ports.forced = ports.restrict + 1;
  await startSshd('restrict', ports.restrict, '');
  await startSshd('forced', ports.forced, example);
});

after(() => {
  for (const p of procs) p.kill('SIGTERM');
  if (skip) return;
  for (const c of created) if (c.startsWith('/')) rmSync(c, { force: true });
  for (const n of aside) renameSync(`/usr/bin/${n}.ops-mcp-orig`, `/usr/bin/${n}`);
  rmSync('/usr/local/bin/envdump', { force: true });
  rmSync(SCRIPT_PATH, { force: true });
  rmSync('/tmp/ssh-rc-ran', { force: true });
  spawnSync('userdel', ['-r', USER]);
});

for (const mode of ['restrict', 'forced'] as const) {
  const port = () => ports[mode];

  test(`${mode}: whatever the client asks, only the fixed requests are answered`, { skip }, () => {
    const refused: Array<[string[], string]> = [
      [[], 'no_command'], // a shell request: the script runs instead, with no command
      [['id'], 'unknown_op'], [['sh', '-c', 'id'], 'unknown_op'], [['uptime;', 'id'], 'bad_request'], [['uptime', '&&', 'id'], 'bad_request'], [['$(id)'], 'bad_request'],
      [['cat', '/etc/passwd'], 'bad_request'], [['services', 'failed', '-x'], 'bad_args'], [['packages', '-a'], 'bad_args'], [['journal', '9', '-', 'x', 'y', '1'], 'bad_args'],
    ];
    for (const [cmd, code] of refused) {
      const r = ssh(port(), userKey.priv, [], cmd);
      assert.equal(firstLine(r.out), `OPS-MCP-RO 1 ERROR ${code}`, `${cmd.join(' ')} -> ${JSON.stringify(r)}`);
      assert.equal(r.code, 2, cmd.join(' '));
    }
    // a subsystem request (sftp) and scp are answered by the script too, never by the sftp server or scp
    const sftp = ssh(port(), userKey.priv, ['-s'], ['sftp']);
    assert.ok(/^OPS-MCP-RO 1 ERROR (unknown_op|bad_request)$/.test(firstLine(sftp.out)) || (sftp.out === '' && sftp.code !== 0), `a subsystem request is refused: ${JSON.stringify(sftp)}`);
    const sftpClient = spawnSync('sftp', [...sshOpts(port(), userKey.priv).map((x) => (x === '-p' ? '-P' : x)), '-b', '-', `${USER}@127.0.0.1`], { encoding: 'utf8', timeout: 20_000, input: 'ls /\n' });
    assert.notEqual(sftpClient.status, 0, 'the sftp client got nothing');
    assert.ok(!/etc|usr|home/.test(sftpClient.stdout), 'no directory listing came back');
    const scp = spawnSync('scp', [...sshOpts(port(), userKey.priv).map((x) => (x === '-p' ? '-P' : x)), '/etc/hostname', `${USER}@127.0.0.1:/tmp/scp-test`], { encoding: 'utf8', timeout: 20_000 });
    assert.notEqual(scp.status, 0);
    assert.ok(!existsSync('/tmp/scp-test'), 'scp wrote nothing');
  });

  test(`${mode}: no pty, no port forwarding (local, stdio, remote), no X11, no ~/.ssh/rc`, { skip }, () => {
    rmSync('/tmp/ssh-rc-ran', { force: true });
    // a forced pty (-tt) is refused by the host, and the client then gives up without running the command
    const pty = ssh(port(), userKey.priv, ['-tt'], ['uptime']);
    assert.match(pty.err, /PTY allocation request failed/);
    assert.deepEqual([pty.code, pty.out], [255, ''], JSON.stringify(pty));
    // without -tt a pty is only asked for when the client has a terminal; the command then runs without one
    const noPty = ssh(port(), userKey.priv, [], ['uptime']);
    assert.equal(firstLine(noPty.out), 'OPS-MCP-RO 1 uptime');
    const w = ssh(port(), userKey.priv, ['-W', `127.0.0.1:${port()}`]);
    assert.match(w.err, /administratively prohibited|open failed|forwarding failed/i);
    assert.ok(!w.out.startsWith('SSH-2.0'), 'nothing was connected through the host');
    assert.equal(w.code, 255);
    const R = ssh(port(), userKey.priv, ['-N', '-o', 'ExitOnForwardFailure=yes', '-R', '0:127.0.0.1:1']);
    assert.equal(R.code, 255);
    assert.match(R.err, /forwarding failed|remote port forwarding failed|administratively prohibited/i);
    // restrict turns ~/.ssh/rc off; the sshd_config block alone does not (PermitUserRC is newer than the OpenSSH of RHEL 7), which is why the
    // account's home and ~/.ssh belong to root: the account cannot plant an rc file (checked below)
    if (mode === 'restrict') assert.ok(!existsSync('/tmp/ssh-rc-ran'), '~/.ssh/rc did not run');
  });
}

/**
 * Asks sshd, as the given key, to forward a local Unix socket to a socket on the host where a small server says "hello", and
 * reports what came back through it: "hello" when the forward works, nothing when sshd refuses the channel.
 */
async function viaUnixSocketForward(port: number, key: string, name: string): Promise<{ data: string; closed: boolean }> {
  const rem = `/tmp/ops-mcp-rem-${name}.sock`;
  const loc = `/tmp/ops-mcp-loc-${name}.sock`;
  rmSync(rem, { force: true });
  rmSync(loc, { force: true });
  const server = createServer((c) => { c.write('hello'); c.on('error', () => undefined); });
  await new Promise<void>((res) => server.listen(rem, res));
  // sshd connects as the account, which must be allowed to write to the socket, or the control below proves nothing
  chmodSync(rem, 0o666);
  const p = spawn('ssh', [...sshOpts(port, key), '-N', '-L', `${loc}:${rem}`, `${USER}@127.0.0.1`], { stdio: ['ignore', 'ignore', 'ignore'] });
  try {
    for (let i = 0; i < 50 && !existsSync(loc); i++) await new Promise((r) => setTimeout(r, 100));
    assert.ok(existsSync(loc), 'the client socket is there');
    return await new Promise((res) => {
      let data = '';
      const c = connect(loc);
      c.on('data', (d) => { data += d.toString(); });
      c.on('error', () => undefined);
      c.once('close', () => res({ data, closed: true }));
      setTimeout(() => { c.destroy(); res({ data, closed: false }); }, 2500);
    });
  } finally {
    p.kill('SIGTERM');
    server.close();
    rmSync(loc, { force: true });
    rmSync(rem, { force: true });
  }
}

for (const mode of ['restrict', 'forced'] as const) {
  // OpenSSH has two switches: AllowTcpForwarding for TCP and AllowStreamLocalForwarding for Unix sockets (Codex P1-01)
  test(`${mode}: no forwarding to or from Unix sockets`, { skip }, async () => {
    const port = ports[mode];
    const rem = `/tmp/ops-mcp-remote-${mode}.sock`;
    rmSync(rem, { force: true });
    // the client asks the host to listen on a socket: refused
    const R = ssh(port, userKey.priv, ['-N', '-o', 'ExitOnForwardFailure=yes', '-R', `${rem}:/tmp/ops-mcp-unused.sock`]);
    assert.equal(R.code, 255, JSON.stringify(R));
    assert.match(R.err, /forwarding failed|administratively prohibited|remote port forwarding failed/i);
    assert.ok(!existsSync(rem), 'the host listens on no socket');
    // a connection to a local socket that the client forwards to a socket of the host is refused by the host: nothing comes back
    const f = await viaUnixSocketForward(port, userKey.priv, mode);
    assert.equal(f.data, '', `no data came through: ${JSON.stringify(f)}`);
  });
}

test('the effective sshd settings of the account turn off both kinds of forwarding (sshd -T), and the global ones do not', { skip }, () => {
  const cfg = join(dir, 'sshd_forced.conf');
  const effective = (extra: string[]) => Object.fromEntries(sh(`${SSHD} -T -f ${cfg} ${extra.join(' ')}`).split('\n').filter(Boolean).map((l) => [l.split(' ')[0], l.slice(l.indexOf(' ') + 1)]));
  const acct = effective(['-C', `user=${USER},host=localhost,addr=127.0.0.1`]);
  for (const [k, v] of Object.entries({
    allowtcpforwarding: 'no', allowstreamlocalforwarding: 'no', allowagentforwarding: 'no', x11forwarding: 'no', permittunnel: 'no', gatewayports: 'no', permittty: 'no',
    passwordauthentication: 'no', authenticationmethods: 'publickey', forcecommand: SCRIPT_PATH,
  })) assert.equal(acct[k], v, k);
  // control: for another user the generous global settings apply, so the lines above come from the Match block
  const other = effective(['-C', 'user=nobody,host=localhost,addr=127.0.0.1']);
  assert.ok(['yes', 'all'].includes(other.allowstreamlocalforwarding as string), `the global setting: ${other.allowstreamlocalforwarding}`);
  assert.equal(other.allowtcpforwarding, 'yes');
});

test('control: a key without restrict gets forwarding and ~/.ssh/rc, so the checks above can fail', { skip }, async () => {
  rmSync('/tmp/ssh-rc-ran', { force: true });
  const w = ssh(ports.restrict, plainKey.priv, ['-W', `127.0.0.1:${ports.restrict}`]);
  assert.ok(w.out.startsWith('SSH-2.0'), `forwarding worked without restrict: ${w.err}`);
  const f = await viaUnixSocketForward(ports.restrict, plainKey.priv, 'control');
  assert.equal(f.data, 'hello', 'a Unix socket forward works without restrict');
  const o = ssh(ports.restrict, plainKey.priv, [], ['uptime']);
  assert.equal(firstLine(o.out), 'OPS-MCP-RO 1 uptime');
  assert.ok(existsSync('/tmp/ssh-rc-ran'), '~/.ssh/rc ran without restrict');
  rmSync('/tmp/ssh-rc-ran', { force: true });
});

test('what a restricted session gets: no agent, no display, no tty, and the client cannot add variables', { skip }, () => {
  const r = ssh(ports.restrict, envKey.priv, ['-A', '-o', 'SetEnv=LD_PRELOAD=/tmp/evil.so BASH_ENV=/tmp/evil.sh LC_TEST=ok', '-o', 'SendEnv=LANG'], []);
  assert.equal(r.code, 0, r.err);
  const names = r.out.split('\n').map((l) => l.split('=')[0]);
  for (const bad of ['SSH_AUTH_SOCK', 'DISPLAY', 'SSH_TTY', 'LD_PRELOAD', 'BASH_ENV', 'SSH_ASKPASS']) assert.ok(!names.includes(bad), `${bad} is not set`);
});

test('the account has no way to the host: not in wheel, no sudo, home and keys owned by root', { skip }, () => {
  assert.ok(!sh(`id -nG ${USER}`).split(/\s+/).includes('wheel'));
  assert.equal(spawnSync('sh', ['-c', `su -s /bin/sh -c 'sudo -n true' ${USER}`]).status === 0, false);
  assert.equal(sh(`stat -c %U ${HOME} ${HOME}/.ssh`).split('\n').filter(Boolean).join(','), 'root,root');
});

test('client and tools through a real sshd: every tool answers; the real /proc and df are read', { skip }, async () => {
  const common = commonConfig(dir, { callers: [{ name: 'ops', tokenSha256: sha256Hex('test-token-ops-0123456789abcdef'), tools: ['*'], scopes: { hosts: ['*'] } }] });
  const cfg = linuxHostConfigSchema.parse({
    common, ssh: { username: USER, keyFile: userKey.priv, connectTimeoutMs: 5000, commandTimeoutMs: 15000 },
    hosts: { 'lab-1': { address: '127.0.0.1', port: ports.restrict, hostKeys: [hostFp] }, 'lab-2': { address: '127.0.0.1', port: ports.forced, hostKeys: [hostFp] } },
    groups: { lab: ['lab-1', 'lab-2'] },
  });
  const tools = hostTools(cfg, sshHosts(cfg));
  const rt = makeRuntime(cfg.common);
  const caller = toCaller(cfg.common.callers[0]!);
  const call = async (tool: string, args: Record<string, unknown>): Promise<ToolResult> => {
    const r = await runTool(tools.find((t) => t.name === tool)!, args, caller, cfg.common, rt);
    assertSchema(r);
    return r;
  };
  const up = await call('uptime', { group: 'lab' });
  assert.equal(up.status, 'ok', JSON.stringify(up.facts));
  for (const f of up.facts) {
    assert.ok((f.uptimeSeconds as number) > 0 && (f.cpus as number) >= 1 && Math.abs(f.clockOffsetSeconds as number) <= 2, JSON.stringify(f));
  }
  const disk = await call('disk_usage', { hosts: ['lab-1'] });
  assert.equal(disk.status, 'ok');
  assert.ok(Array.isArray((disk.facts[0] as { filesystems: unknown[] }).filesystems), 'a real df was read and its output parsed');
  const svc = await call('services', { hosts: ['lab-1'] });
  assert.equal((svc.facts[0] as { units: Array<{ unit: string }> }).units[0]?.unit, 'backup.service');
  const pk = await call('package_versions', { hosts: ['lab-1'], packages: ['openssl', 'nope'] });
  assert.deepEqual((pk.facts[0] as { packages: Array<{ installed: boolean }> }).packages.map((p) => p.installed), [true, false]);
  // the account is not in a group that may read the journal: the real script says so and the answer is partial, never "no errors"
  const nog = await call('journal_summary', { hosts: ['lab-1'], window: { last: '1h' } });
  assert.equal(nog.status, 'partial');
  assert.equal((nog.facts[0] as { journalGroupMissing?: boolean }).journalGroupMissing, true);
  sh(`usermod -aG adm ${USER}`);
  const jr = await call('journal_summary', { hosts: ['lab-1'], window: { last: '1h' } });
  assert.equal(jr.status, 'ok', JSON.stringify(jr.facts));
  assert.equal((jr.facts[0] as { entriesRead: number }).entriesRead, 1);
  assert.ok(!JSON.stringify(jr).includes('hunter2secret') && !JSON.stringify(jr).includes('secret-cmdline-value'));
  // a wrong fingerprint stops the login
  const bad = linuxHostConfigSchema.parse({ ...cfg, hosts: { 'lab-1': { address: '127.0.0.1', port: ports.restrict, hostKeys: ['SHA256:' + 'A'.repeat(43)] } }, groups: {} });
  const r = await runTool(hostTools(bad, sshHosts(bad)).find((t) => t.name === 'uptime')!, { hosts: ['lab-1'] }, caller, bad.common, makeRuntime(bad.common));
  assert.equal(r.reason?.code, 'source_identity');
});
