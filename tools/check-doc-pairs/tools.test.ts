// Tests of the publishing checks (synthetic text only).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { basename, dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { comparePair } from './check-doc-pairs.ts';
import { GENERIC_RULES, listRules, scanText } from '../scan-internal-names/scan.ts';

test('doc pairs: anchors, unanchored headings, code spans and blocks', () => {
  const en = '# T\n\n<a id="a"></a>\n## A\n\nuse `maxRows` here\n\n```sh\nrun x\n```\n';
  assert.deepEqual(comparePair(en, '# T\n\n<a id="a"></a>\n## 甲\n\n在這裡用 `maxRows`\n\n```sh\nrun x\n```\n'), []);
  assert.match(comparePair(en, '# T\n\n<a id="b"></a>\n## 甲\n\n`maxRows`\n\n```sh\nrun x\n```\n').join(), /anchors differ/);
  assert.match(comparePair(en, '# T\n\n## 甲\n\n`maxRows`\n\n```sh\nrun x\n```\n').join(), /without an anchor/);
  assert.match(comparePair(en, '# T\n\n<a id="a"></a>\n## 甲\n\n`maxRow`\n\n```sh\nrun x\n```\n').join(), /code only in en: "maxRows"/);
  assert.match(comparePair(en, '# T\n\n<a id="a"></a>\n## 甲\n\n`maxRows`\n\n```sh\nrun y\n```\n').join(), /code only/);
});

test('scan: generic rules find private addresses, addresses, credentials; documentation values pass', () => {
  const rules = (path: string, text: string) => scanText(path, text, GENERIC_RULES).map((f) => f.rule);
  assert.deepEqual(rules('a.ts', 'host 10.20.' + '30.40 and 172.20.' + '1.1 and 192.168.' + '0.1'), ['private-ipv4']);
  assert.deepEqual(rules('a.ts', 'docs 192.0.2.1 198.51.100.2 203.0.113.3 127.0.0.1 172.32.0.1'), []);
  assert.deepEqual(rules('a.ts', 'mail someone@corp' + '.example.com.tw'), ['email']);
  assert.deepEqual(rules('a.ts', '158132849+someone@users.noreply.github.com'), []);
  // OData annotations (Redfish) are not addresses; an address at a domain named like one still is
  assert.deepEqual(rules('a.ts', "body['Members@odata.count'] and Members@odata.nextLink"), []);
  assert.deepEqual(rules('a.ts', 'mail ops.team@odata' + '.example.com.tw'), ['email']);
  // only the two OData annotations the servers read are allowed, not any other name in that form
  assert.deepEqual(rules('a.ts', 'ops@odata' + '.team'), ['email']);
  assert.deepEqual(rules('a.ts', 'AKIA' + 'ABCDEFGHIJKLMNOP'), ['aws-key']);
  assert.deepEqual(rules('a.ts', 'https://user:' + 'pw@h.example.local'), ['url-credentials']);
  assert.deepEqual(rules('examples/config/x.json', '"url": "https://prom.corp-internal.net"'), ['example-host']);
  assert.deepEqual(rules('examples/config/x.json', '"url": "https://prometheus.example.local:9090"'), []);
  assert.deepEqual(rules('src/x.ts', '"url": "https://prom.corp-internal.net"'), []);
  const fromList = scanText('a.md', 'line one\nthe CORPNAME cluster', listRules('# comment\ncorpname\n'));
  assert.deepEqual(fromList, [{ path: 'a.md', line: 2, rule: 'list#1' }]);
});

test('public gate: added lines of a diff keep their file and line; the candidate digest is order independent', async () => {
  const { addedLines, candidateDigest } = await import('../public-gate/public-gate.ts');
  const patch = 'diff --git a/x.md b/x.md\n--- a/x.md\n+++ b/x.md\n@@ -3,0 +4,2 @@\n+first\n+second\n@@ -10 +12 @@\n-old\n+new\n';
  assert.deepEqual(addedLines(patch), [
    { path: 'x.md', line: 4, text: 'first' }, { path: 'x.md', line: 5, text: 'second' }, { path: 'x.md', line: 12, text: 'new' },
  ]);
  const read = (f: string) => Buffer.from('content of ' + f);
  assert.equal(candidateDigest(['a', 'b'], read).digest, candidateDigest(['a', 'b'], read).digest);
  assert.notEqual(candidateDigest(['a', 'b'], read).digest, candidateDigest(['a', 'c'], read).digest);
});

test('public gate: commit identity; the GitHub web-merge committer only on a merge commit by the expected author', async () => {
  const { identityOk } = await import('../public-gate/public-gate.ts');
  const me = { an: 'owner', ae: '1+owner@users.noreply.github.com' };
  const ok = (c: Partial<{ an: string; ae: string; cn: string; ce: string; parents: string }>) =>
    identityOk({ ...me, cn: me.an, ce: me.ae, parents: 'p1', ...c }, me.an, me.ae);
  assert.equal(ok({}), true);
  assert.equal(ok({ cn: 'GitHub', ce: 'noreply@github.com', parents: 'p1 p2' }), true);
  assert.equal(ok({ cn: 'GitHub', ce: 'noreply@github.com', parents: 'p1' }), false);
  assert.equal(ok({ cn: 'GitHub', ce: 'noreply@github.com', parents: 'p1 p2', an: 'someone' }), false);
  assert.equal(ok({ cn: 'GitHub', ce: 'other@example.com', parents: 'p1 p2' }), false);
  assert.equal(ok({ ae: 'other@example.com' }), false);
});

test('public gate: a Dependabot commit only with the exact bot identity and one parent; only its sign-off line is not scanned', async () => {
  const { DEPENDABOT, DEPENDABOT_SIGNOFF, dependabotIdentity, identityOk, messageToScan } = await import('../public-gate/public-gate.ts');
  const bot = { an: DEPENDABOT.name, ae: DEPENDABOT.email, cn: 'GitHub', ce: 'noreply@github.com', parents: 'p1' };
  assert.equal(dependabotIdentity(bot), true);
  assert.equal(dependabotIdentity({ ...bot, parents: 'p1 p2' }), false);
  assert.equal(dependabotIdentity({ ...bot, parents: '' }), false);
  assert.equal(dependabotIdentity({ ...bot, ae: 'dependabot@example.com' }), false);
  assert.equal(dependabotIdentity({ ...bot, an: 'dependabot' }), false);
  assert.equal(dependabotIdentity({ ...bot, cn: DEPENDABOT.name, ce: DEPENDABOT.email }), false);
  assert.equal(dependabotIdentity({ ...bot, ce: 'other@example.com' }), false);
  // the bot identity is not the owner's: without this branch the identity check still refuses it
  assert.equal(identityOk(bot, 'owner', '1+owner@users.noreply.github.com'), false);

  const rules = (text: string) => scanText('m', text, GENERIC_RULES).map((f) => f.rule);
  const msg = `build(deps): bump x\n\n---\nupdated-dependencies:\n- dependency-name: x\n...\n\n${DEPENDABOT_SIGNOFF}\n`;
  assert.deepEqual(rules(msg), ['email']);
  assert.deepEqual(rules(messageToScan(msg, true)), []);
  assert.deepEqual(rules(messageToScan(msg, false)), ['email']);
  // any other address in the message is still found, also on the same line as text other than the exact sign-off
  assert.deepEqual(rules(messageToScan(msg + 'cc someone@corp' + '.example.com.tw\n', true)), ['email']);
  assert.deepEqual(rules(messageToScan(`${DEPENDABOT_SIGNOFF} and someone@corp` + '.example.com.tw\n', true)), ['email']);
  assert.deepEqual(rules(messageToScan('Signed-off-by: someone <someone@corp' + '.example.com.tw>\n', true)), ['email']);
});

test('public gate: a Dependabot commit may only modify existing dependency files of the ecosystems its parent configures', async () => {
  const { dependabotConfig, dependencyFile, notDependencyChanges, rawChanges } = await import('../public-gate/public-gate.ts');
  // this repository's own configuration
  const real = dependabotConfig(readFileSync(fileURLToPath(new URL('../../.github/dependabot.yml', import.meta.url)), 'utf8'));
  assert.deepEqual([...real.ecosystems].sort(), ['github-actions', 'npm', 'uv']);
  assert.equal(real.dockerDirs.size, 11);
  assert.ok(real.dockerDirs.has('servers/windows-ad') && real.dockerDirs.has('servers/vmware-vcenter'));
  // other forms count as not configured: a directory other than /, a docker directory outside servers/, no file
  const odd = dependabotConfig('updates:\n  - package-ecosystem: npm\n    directory: /web\n  - package-ecosystem: docker\n    directories: [/servers/a, "/servers/b", /tools/x]\n');
  assert.deepEqual([...odd.ecosystems], []);
  assert.deepEqual([...odd.dockerDirs].sort(), ['servers/a', 'servers/b']);
  assert.deepEqual([...dependabotConfig('').ecosystems], []);

  for (const p of ['package.json', 'package-lock.json', 'pyproject.toml', 'uv.lock', 'shared-py/pyproject.toml',
    'servers/vmware-vcenter/pyproject.toml', 'servers/windows-ad/Dockerfile', '.github/workflows/ci.yml', '.github/workflows/release.yaml']) {
    assert.equal(dependencyFile(p, real), true, p);
  }
  for (const p of ['servers/windows-ad/src/index.ts', 'README.md', 'servers/a/b/Dockerfile', 'tools/Dockerfile', 'servers/x/package.json',
    '.github/dependabot.yml', '.github/workflows/sub/x.yml', 'package.json.bak', 'servers/not-configured/Dockerfile']) {
    assert.equal(dependencyFile(p, real), false, p);
  }
  const npmOnly = dependabotConfig('updates:\n  - package-ecosystem: npm\n    directory: /\n');
  assert.equal(dependencyFile('package.json', npmOnly), true);
  assert.equal(dependencyFile('uv.lock', npmOnly), false);
  assert.equal(dependencyFile('.github/workflows/ci.yml', npmOnly), false);
  assert.equal(dependencyFile('servers/windows-ad/Dockerfile', npmOnly), false);
  const uvOnly = dependabotConfig('updates:\n  - package-ecosystem: uv\n    directory: /\n');
  assert.equal(dependencyFile('uv.lock', uvOnly), true);
  assert.equal(dependencyFile('package.json', uvOnly), false);
  assert.equal(dependencyFile('package-lock.json', uvOnly), false);

  const z = (...e: string[]) => e.join('\0') + '\0';
  const ch = rawChanges(z(':100644 100644 aaa bbb M', 'package.json', ':000000 100644 000 ccc A', '.github/workflows/extra.yml',
    ':100644 000000 aaa 000 D', 'uv.lock', ':100644 100755 aaa bbb M', 'servers/windows-ad/Dockerfile',
    ':100644 100644 aaa bbb M', 'servers/not-configured/Dockerfile', ':120000 120000 aaa bbb M', '.github/workflows/ci.yml', 'not a raw line', 'x'));
  assert.deepEqual(ch.map((c) => c.status), ['M', 'A', 'D', 'M', 'M', 'M', '?']);
  assert.deepEqual(notDependencyChanges(ch, real).map((c) => c.path),
    ['.github/workflows/extra.yml', 'uv.lock', 'servers/windows-ad/Dockerfile', 'servers/not-configured/Dockerfile', '.github/workflows/ci.yml', 'x']);
  assert.deepEqual(notDependencyChanges(rawChanges(z(':100644 100644 aaa bbb M', 'package.json', ':100644 100644 aaa bbb M', 'servers/windows-ad/Dockerfile')), real), []);
  // only a modification counts, and only of an ordinary file that stays one
  assert.equal(notDependencyChanges(rawChanges(z(':100644 100644 aaa bbb A', 'package.json')), real).length, 1);
  assert.equal(notDependencyChanges(rawChanges(z(':100644 100644 aaa bbb T', 'package.json')), real).length, 1);
  assert.equal(notDependencyChanges(rawChanges(z(':100755 100644 aaa bbb M', 'package.json')), real).length, 1);
});

test('public gate: file names are scanned and reported by position only', async () => {
  const { fileNameFindings } = await import('../public-gate/public-gate.ts');
  const rules = [...GENERIC_RULES, ...listRules('corpname\n')];
  const found = fileNameFindings('abc:', ['docs/a.md', '.github/workflows/CorpName-deploy.yml', 'host-10.1.' + '2.3.txt'], rules);
  assert.deepEqual(found, [
    { path: 'abc:(file name 2 of 3)', line: 1, rule: 'list#1' },
    { path: 'abc:(file name 3 of 3)', line: 1, rule: 'private-ipv4' },
  ]);
  assert.ok(!JSON.stringify(found).toLowerCase().includes('corpname'));
  assert.deepEqual(fileNameFindings('', ['package.json', 'servers/windows-ad/Dockerfile'], rules), []);

  // a matching name is shown by its position everywhere; other names as they are
  const { pathLabels, addedLines } = await import('../public-gate/public-gate.ts');
  const labels = pathLabels('abc:', ['docs/a.md', 'docs/CorpName.md'], rules);
  assert.equal(labels.get('docs/a.md'), 'abc:docs/a.md');
  assert.equal(labels.get('docs/CorpName.md'), 'abc:(file name 2 of 2)');
  // a quoted name or /dev/null is not attributed to the file before it; the tab after a name with a space is not part of it
  const patch = '+++ b/one.md\n@@ -0,0 +1 @@\n+a\n+++ "b/t\\twith tab.md"\n@@ -0,0 +1 @@\n+b\n+++ /dev/null\n+++ b/two words.md\t\n@@ -0,0 +1 @@\n+c\n';
  assert.deepEqual(addedLines(patch).map((a) => a.path), ['one.md', '', 'two words.md']);
});

// Both modes on a real, throw-away repository: they need git and gitleaks (the CI test job has no gitleaks, so there
// it is skipped; the author and reviewers run it where gitleaks is installed).
const hasGitleaks = !spawnSync('gitleaks', ['version'], { encoding: 'utf8' }).error;
test('public gate: range and work-tree modes on a real repository (Dependabot changes, file names)', { skip: !hasGitleaks && 'gitleaks is not installed' }, async () => {
  const { DEPENDABOT, DEPENDABOT_SIGNOFF } = await import('../public-gate/public-gate.ts');
  const gate = fileURLToPath(new URL('../public-gate/public-gate.ts', import.meta.url));
  const dir = mkdtempSync(join(tmpdir(), 'gate-'));
  try {
    const owner = { name: 'owner', email: '1+owner@users.noreply.github.com' };
    const run = (args: string[], env: Record<string, string> = {}) =>
      execFileSync('git', args, { cwd: dir, encoding: 'utf8', env: { ...process.env, ...env } }).trim();
    const put = (file: string, body: string) => { mkdirSync(dirname(join(dir, file)), { recursive: true }); writeFileSync(join(dir, file), body); run(['add', file]); };
    const commit = (who: 'owner' | 'bot', message: string) => {
      const a = who === 'bot' ? { name: DEPENDABOT.name, email: DEPENDABOT.email } : owner;
      const c = who === 'bot' ? { name: 'GitHub', email: 'noreply@github.com' } : owner;
      run(['-c', 'commit.gpgsign=false', 'commit', '-q', '--allow-empty', '-m', message], {
        GIT_AUTHOR_NAME: a.name, GIT_AUTHOR_EMAIL: a.email, GIT_COMMITTER_NAME: c.name, GIT_COMMITTER_EMAIL: c.email,
      });
    };
    const bump = `build(deps): bump x\n\n${DEPENDABOT_SIGNOFF}\n`;
    run(['init', '-q', '-b', 'main']);
    run(['config', 'core.autocrlf', 'false']);
    put('.github/dependabot.yml', 'version: 2\nupdates:\n  - package-ecosystem: npm\n    directory: /\n  - package-ecosystem: uv\n    directory: /\n'
      + '  - package-ecosystem: github-actions\n    directory: /\n  - package-ecosystem: docker\n    directories: [/servers/a]\n');
    put('package.json', '{"version":"1"}\n');
    put('uv.lock', 'version = 1\n');
    put('.github/workflows/ci.yml', 'on: push\n');
    put('servers/a/Dockerfile', 'FROM node:1\n');
    put('servers/b/Dockerfile', 'FROM node:1\n');
    put('src/y.ts', 'export const y = 2;\n');
    commit('owner', 'start');
    const base = run(['rev-parse', 'HEAD']);
    writeFileSync(join(dir, '..', `${basename(dir)}-list.txt`), 'corpname\n');
    const list = join(dir, '..', `${basename(dir)}-list.txt`);
    const gateArgs = ['--list', list, '--author', owner.name, '--email', owner.email];
    const scenario = (name: string, make: () => void) => {
      run(['checkout', '-q', '-B', name, base]);
      make();
      return spawnSync(process.execPath, [gate, '--range', `${base}..HEAD`, ...gateArgs], { cwd: dir, encoding: 'utf8' });
    };
    const notDep = /a Dependabot commit makes 1 change\(s\) that are not a modification of a configured dependency file/;
    const expect = (r: ReturnType<typeof scenario>, status: number, re?: RegExp) => {
      assert.equal(r.status, status, r.stdout + r.stderr);
      if (re) assert.match(r.stdout, re);
      assert.ok(!r.stdout.toLowerCase().includes('corpname'), 'a matched term is never printed');
    };

    // accepted: modifications of existing files of configured ecosystems
    expect(scenario('npm', () => { put('package.json', '{"version":"2"}\n'); commit('bot', bump); }), 0, /public gate: pass/);
    expect(scenario('docker', () => { put('servers/a/Dockerfile', 'FROM node:2\n'); commit('bot', bump); }), 0);
    expect(scenario('actions', () => { put('.github/workflows/ci.yml', 'on: [push]\n'); commit('bot', bump); }), 0);
    // refused: a new workflow, a new or unconfigured Dockerfile, code, a move, a deletion, a mode change, the configuration itself
    expect(scenario('new-workflow', () => { put('.github/workflows/extra.yml', 'on: push\n'); commit('bot', bump); }), 1, notDep);
    expect(scenario('new-docker', () => { put('servers/c/Dockerfile', 'FROM node:1\n'); commit('bot', bump); }), 1, notDep);
    expect(scenario('unconfigured-docker', () => { put('servers/b/Dockerfile', 'FROM node:2\n'); commit('bot', bump); }), 1, notDep);
    expect(scenario('code', () => { put('src/code.ts', 'export const c = 1;\n'); commit('bot', bump); }), 1, notDep);
    expect(scenario('moved', () => { run(['mv', 'src/y.ts', 'pyproject.toml']); commit('bot', bump); }), 1,
      /a Dependabot commit makes 2 change\(s\) that are not a modification of a configured dependency file/);
    expect(scenario('deleted', () => { run(['rm', '-q', 'uv.lock']); commit('bot', bump); }), 1, notDep);
    expect(scenario('mode', () => { put('package.json', '{"version":"3"}\n'); run(['update-index', '--chmod=+x', 'package.json']); commit('bot', bump); }), 1, notDep);
    expect(scenario('config', () => { put('package.json', '{"version":"4"}\n'); put('.github/dependabot.yml', 'version: 2\n'); commit('bot', bump); }), 1, notDep);
    // the content of an accepted file is still scanned
    expect(scenario('content', () => { put('package.json', '{"name":"corpname"}\n'); commit('bot', bump); }), 1, /package\.json:1: list#1/);
    // file names of every commit are scanned, a Dependabot one or not, and never printed
    expect(scenario('name-owner', () => { put('docs/CorpName-notes.md', 'plain\n'); commit('owner', 'notes'); }), 1, /:\(file name 1 of 1\):1: list#1$/m);
    expect(scenario('name-bot', () => { put('.github/workflows/corpname.yml', 'on: push\n'); commit('bot', bump); }), 1, /:\(file name 1 of 1\):1: list#1$/m);
    // an owner commit is judged as before
    expect(scenario('owner-code', () => { put('src/code.ts', 'export const c = 1;\n'); commit('owner', 'code'); }), 0, /public gate: pass/);

    // a name that matches hides the file's name in every finding: of its content by the same or another rule, too
    const hidden = (r: ReturnType<typeof scenario>) => {
      assert.equal(r.status, 1, r.stdout + r.stderr);
      assert.ok(!(r.stdout + r.stderr).toLowerCase().includes('corpname'), r.stdout + r.stderr);
      assert.match(r.stdout, /:\(file name 1 of 1\):1: list#1$/m);
    };
    hidden(scenario('both-owner', () => { put('docs/corpname.md', 'about corpname\n'); commit('owner', 'notes'); }));
    hidden(scenario('both-bot', () => { put('.github/workflows/corpname.yml', 'name: corpname\n'); commit('bot', bump); }));
    const ip = scenario('name-and-ip', () => { put('docs/corpname.md', 'host 10.1.' + '2.3\n'); commit('owner', 'notes'); });
    hidden(ip);
    assert.match(ip.stdout, /:\(file name 1 of 1\):1: private-ipv4$/m);
    // a name that does not match is still shown, so a finding can be found
    const plain = scenario('plain', () => { put('docs/plain.md', 'about corpname\n'); commit('owner', 'notes'); });
    assert.equal(plain.status, 1);
    assert.match(plain.stdout, /:docs\/plain\.md:1: list#1$/m);

    // work tree: a candidate file name with a listed term fails, and the name is not printed
    run(['checkout', '-q', '-B', 'tree', base]);
    writeFileSync(join(dir, 'corpname.txt'), 'plain\n');
    const tree = spawnSync(process.execPath, [gate, '--worktree', '--list', list], { cwd: dir, encoding: 'utf8' });
    assert.equal(tree.status, 1, tree.stdout + tree.stderr);
    assert.match(tree.stdout, /^\(file name \d+ of \d+\):1: list#1$/m);
    assert.ok(!tree.stdout.toLowerCase().includes('corpname'));
    rmSync(join(dir, 'corpname.txt'));
    // the same in the work tree: name and content, name and another rule; a plain name is shown
    const treeRun = () => spawnSync(process.execPath, [gate, '--worktree', '--list', list], { cwd: dir, encoding: 'utf8' });
    for (const body of ['about corpname\n', 'host 10.1.' + '2.3\n']) {
      writeFileSync(join(dir, 'corpname.md'), body);
      const t = treeRun();
      assert.equal(t.status, 1, t.stdout + t.stderr);
      assert.ok(!(t.stdout + t.stderr).toLowerCase().includes('corpname'), t.stdout + t.stderr);
      rmSync(join(dir, 'corpname.md'));
    }
    writeFileSync(join(dir, 'plain.md'), 'about corpname\n');
    assert.match(treeRun().stdout, /^plain\.md:1: list#1$/m);
    rmSync(join(dir, 'plain.md'));
    // a tracked candidate that cannot be read: error 2, reported by its position, the name not printed
    run(['checkout', '-q', '-B', 'unreadable', base]);
    put('docs/corpname-gone.md', 'plain\n');
    commit('owner', 'add');
    rmSync(join(dir, 'docs', 'corpname-gone.md'));
    const gone = treeRun();
    assert.equal(gone.status, 2, gone.stdout + gone.stderr);
    assert.match(gone.stdout, /^\(file name \d+ of \d+\): cannot be read$/m);
    assert.match(gone.stdout, /public gate: error \(1 candidate file\(s\) could not be read\)/);
    assert.ok(!(gone.stdout + gone.stderr).toLowerCase().includes('corpname'), gone.stdout + gone.stderr);
    run(['checkout', '-q', '-f', 'tree']);
    const clean = spawnSync(process.execPath, [gate, '--worktree', '--list', list], { cwd: dir, encoding: 'utf8' });
    assert.equal(clean.status, 0, clean.stdout + clean.stderr);
  } finally {
    rmSync(dir, { recursive: true, force: true });
    rmSync(join(dir, '..', `${basename(dir)}-list.txt`), { force: true });
  }
});
