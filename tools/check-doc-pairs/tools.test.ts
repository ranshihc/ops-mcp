// Tests of the publishing checks (synthetic text only).
import { test } from 'node:test';
import assert from 'node:assert/strict';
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
