// elastic-logs against a fake Elasticsearch (synthetic hosts, accounts and log lines only).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { z } from 'zod';
import { readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { sha256Hex, toCaller } from '../../../shared/src/authz.ts';
import type { CommonConfig } from '../../../shared/src/config.ts';
import { makeRuntime, runTool, type ToolDef } from '../../../shared/src/server.ts';
import type { ToolResult } from '../../../shared/src/result.ts';
import { assertSchema, commonConfig, tempDir } from '../../../shared/tests/helpers.ts';
import type { Fetch } from '../../../shared/src/http.ts';
import { checkPage, elasticClient } from '../src/client.ts';
import { elasticConfigSchema, type ElasticConfig } from '../src/config.ts';
import { parseAccount } from '../src/logons.ts';
import { logonTools } from '../src/tools.ts';
import { eventTools } from '../src/eventTools.ts';
import { sshDoc, startFakeEs, winDoc, type Doc, type FakeEs } from './fake-es.ts';

const TOKENS = { ops: 'test-token-ops-0123456789abcdef', winonly: 'test-token-win-0123456789abcdef', web: 'test-token-web-0123456789abcdef', nn: 'test-token-nn-0123456789abcdef', ip: 'test-token-ip-0123456789abcdef' };
const ES_USER = 'reader-test';
const ES_PASS = 'test-es-password-not-real';
const AUTH = 'Basic ' + Buffer.from(`${ES_USER}:${ES_PASS}`).toString('base64');
const JAN = { start: '2026-01-01T00:00:00Z', end: '2026-01-04T00:00:00Z' };
const T = (h: number, m = 0) => `2026-01-02T${String(h).padStart(2, '0')}:${String(m).padStart(2, '0')}:00Z`;

const rep = (n: number, f: (i: number) => Doc): Doc[] => Array.from({ length: n }, (_, i) => f(i));

/** Windows records of the tests: see the expectations below */
function windowsDocs(): Doc[] {
  return [
    ...rep(3, (i) => winDoc({ time: T(10, i), host: 'WEB01', account: 'jdoe', type: '10' })),
    winDoc({ time: T(11), host: 'WEB01', account: 'jdoe', type: '2' }),
    ...rep(2, (i) => winDoc({ time: T(12, i), host: 'WEB01', account: 'jdoe', type: '3' })),
    winDoc({ time: T(13), host: 'APP01', account: 'jdoe', type: '11' }),
    ...rep(2, (i) => winDoc({ time: T(14, i), host: 'DB01', account: 'jdoe', domain: 'OTHER', type: '10' })),
    ...rep(2, (i) => winDoc({ time: T(15, i), host: 'WEB01', account: 'asmith', type: '10' })),
    winDoc({ time: T(16), host: 'WEB01', account: 'SYSTEM', type: '2' }),
    winDoc({ time: T(16, 1), host: 'WEB01', account: 'WEB01$', type: '3' }),
    winDoc({ time: T(16, 2), host: 'WEB01', account: 'DWM-1', type: '2' }),
    winDoc({ time: T(16, 3), host: 'WEB01', account: 'jdoe', type: '10', event: '4625' }),
  ];
}

/** Linux records: 25 accepted for jdoe on web-01, 3 for asmith, 1 for jdoe2, 4 for jdoe on db-01, 2 failed lines */
function linuxDocs(): Doc[] {
  return [
    ...rep(25, (i) => sshDoc({ time: T(9, i), host: 'web-01', account: 'jdoe' })),
    ...rep(3, (i) => sshDoc({ time: T(10, i), host: 'web-01', account: 'asmith', method: 'password' })),
    sshDoc({ time: T(10, 30), host: 'web-01', account: 'jdoe2' }),
    ...rep(4, (i) => sshDoc({ time: T(11, i), host: 'db-01', account: 'jdoe' })),
    ...rep(2, (i) => sshDoc({ time: T(12, i), host: 'web-01', account: 'jdoe', message: `Dec  1 12:00:00 web-01 sshd[100]: Failed password for jdoe from 192.0.2.99 port 5000 ssh2` })),
  ];
}

interface Env {
  fake: FakeEs;
  cfg: ElasticConfig;
  common: CommonConfig;
  dir: string;
  call(name: string, args: Record<string, unknown>, who?: keyof typeof TOKENS): Promise<ToolResult>;
  close(): Promise<void>;
}

async function setup(docs: Doc[], over: { linux?: Record<string, unknown>; windows?: Record<string, unknown>; top?: Record<string, unknown>; noLinux?: boolean; noWindows?: boolean; fetchWrap?: (f: Fetch) => Fetch; elastic?: Record<string, unknown> } = {}): Promise<Env> {
  const fake = await startFakeEs(docs, AUTH);
  const dir = tempDir();
  writeFileSync(join(dir, 'user'), ES_USER);
  writeFileSync(join(dir, 'pass'), ES_PASS);
  const common = commonConfig(dir, {
    callers: [
      { name: 'ops', tokenSha256: sha256Hex(TOKENS.ops), tools: ['*'], scopes: { logsources: ['*'], hosts: ['*'] } },
      { name: 'winonly', tokenSha256: sha256Hex(TOKENS.winonly), tools: ['*'], scopes: { logsources: ['windows'], hosts: ['*'] } },
      { name: 'web', tokenSha256: sha256Hex(TOKENS.web), tools: ['*'], scopes: { logsources: ['*'], hosts: ['web-*'] } },
      // a pattern that also matches an address: such a caller must still ask by name (the scope is of names)
      { name: 'ip', tokenSha256: sha256Hex(TOKENS.ip), tools: ['*'], scopes: { logsources: ['*'], hosts: ['192.0.2.*', 'web-*'] } },
      // a pattern that would also match the text "null": asking by account must be refused for it too
      { name: 'nn', tokenSha256: sha256Hex(TOKENS.nn), tools: ['*'], scopes: { logsources: ['*'], hosts: ['nu*'] } },
    ],
  });
  const cfg = elasticConfigSchema.parse({
    common,
    elastic: { url: fake.url, usernameFile: join(dir, 'user'), passwordFile: join(dir, 'pass'), requestTimeoutMs: 3000, ...(over.elastic ?? {}) },
    logon: {
      ...(over.noWindows ? {} : { windows: { index: 'winlogbeat-*', ...(over.windows ?? {}) } }),
      ...(over.noLinux ? {} : { linux: { index: 'filebeat-*', pageSize: 10, maxRecords: 100, ...(over.linux ?? {}) } }),
    },
    toolTimeoutMs: 8000,
    ...(over.top ?? {}),
  });
  const tools = logonTools(cfg, elasticClient(cfg, over.fetchWrap ? over.fetchWrap(fetch) : fetch));
  const rt = makeRuntime(common);
  const byName = new Map<string, ToolDef>(tools.map((t) => [t.name, t]));
  const callers = new Map(common.callers.map((c) => [c.name, toCaller(c)]));
  return {
    fake, cfg, common, dir,
    async call(name, args, who = 'ops') {
      const r = await runTool(byName.get(name) as ToolDef, args, callers.get(who) as ReturnType<typeof toCaller>, common, rt);
      assertSchema(r);
      return r;
    },
    close: () => fake.close(),
  };
}

const facts = (r: ToolResult) => r.facts as any[];
const summary = (r: ToolResult, source: string) => facts(r).find((f) => f.kind === 'logon_summary' && f.source === source);
const rows = (r: ToolResult, source: string) => facts(r).filter((f) => f.kind === 'logon_row' && f.source === source);
const byAccount = (account: string, extra: Record<string, unknown> = {}) => ({ account, window: JAN, ...extra });
const byHost = (host: string, extra: Record<string, unknown> = {}) => ({ host, window: JAN, ...extra });

// ------------------------------------------------------------------ Windows

test('windows by account: person logons and network logons apart, per host, system accounts left out', async () => {
  const env = await setup(windowsDocs(), { noLinux: true });
  try {
    const r = await env.call('logons_by_account', byAccount('jdoe'));
    assert.equal(r.status, 'ok');
    assert.deepEqual(r.count, { value: 7, precision: 'exact', unit: 'successful logons', population: r.count.population });
    const s = summary(r, 'windows');
    assert.equal(s.humanLogons, 7);
    assert.equal(s.networkLogons, 2);
    assert.deepEqual(s.byLogonType.map((t: any) => `${t.type}:${t.count}`).sort(), ['10:5', '11:1', '2:1']);
    assert.deepEqual(rows(r, 'windows').map((x) => [x.host, x.humanLogons, x.networkLogons]), [['WEB01', 4, 2], ['DB01', 2, 0], ['APP01', 1, 0]]);
    // no domain asked: the domains are listed apart so the caller can see two accounts of that name
    assert.deepEqual(s.domains.map((d: any) => [d.domain, d.humanLogons]).sort(), [['EXAMPLE', 5], ['OTHER', 2]]);
    assert.equal(r.coverage.targets?.queried, 1);
    assert.equal(r.time.kind, 'window');
  } finally { await env.close(); }
});

test('windows by account with a domain counts that domain only', async () => {
  const env = await setup(windowsDocs(), { noLinux: true });
  try {
    const r = await env.call('logons_by_account', byAccount('EXAMPLE\\jdoe'));
    assert.equal(r.count.value, 5);
    const r2 = await env.call('logons_by_account', byAccount('other\\jdoe'));
    assert.equal(r2.count.value, 2, 'the domain is matched in any case');
    const r3 = await env.call('logons_by_account', byAccount('nobody'));
    assert.equal(r3.count.value, 0);
    assert.equal(r3.count.precision, 'exact');
    assert.ok(r3.limitations.some((l) => /no logs shows no logons/.test(l)), 'an exact 0 is not proof that nobody logged on');
  } finally { await env.close(); }
});

test('windows by account asked as a user principal name is not told apart by domain, and says so', async () => {
  const env = await setup(windowsDocs(), { noLinux: true });
  try {
    const r = await env.call('logons_by_account', byAccount('jdoe@example.local'));
    // every domain's jdoe is the same NAME only: the logons are listed, none is confirmed as that identity
    const s = summary(r, 'windows');
    assert.deepEqual([s.humanLogons, s.identityConfirmed, s.sameNameLogons], [7, false, 7]);
    assert.deepEqual([r.count.value, r.count.precision], [0, 'lower_bound']);
    assert.ok(rows(r, 'windows').every((x) => x.sameNameOnly === true));
    assert.ok(r.limitations.some((l) => /cannot be confirmed as that identity/.test(l)));
    // a plain name keeps its meaning: every domain's account of that name, exact
    const plain = await env.call('logons_by_account', byAccount('jdoe'));
    assert.deepEqual([plain.count.value, plain.count.precision, summary(plain, 'windows').identityConfirmed], [7, 'exact', true]);
  } finally { await env.close(); }
});

test('windows by host: accounts of people only; the observation counts every record of the host', async () => {
  const env = await setup(windowsDocs(), { noLinux: true });
  try {
    const r = await env.call('logons_by_host', byHost('WEB01'));
    assert.equal(r.count.value, 6);
    assert.deepEqual(rows(r, 'windows').map((x) => [x.account, x.humanLogons, x.networkLogons]), [['jdoe', 4, 2], ['asmith', 2, 0]]);
    assert.equal(summary(r, 'windows').recordsMatched, 8);
    const o = facts(r).find((f) => f.kind === 'logon_observe');
    assert.deepEqual([o.status, o.records], ['ok', 12]);
    // an asked host name matches the host in any case, and the first label of a longer recorded name
    const docs = windowsDocs().map((d) => (d['host.name'] === 'WEB01' ? { ...d, 'host.name': 'web01.example.local' } : d));
    const env2 = await setup(docs, { noLinux: true });
    try {
      assert.equal((await env2.call('logons_by_host', byHost('WEB01'))).count.value, 6);
      assert.equal((await env2.call('logons_by_host', byHost('web01'))).count.value, 6);
    } finally { await env2.close(); }
  } finally { await env.close(); }
});

test('windows by account: the observation says from how many hosts there are records', async () => {
  const env = await setup(windowsDocs(), { noLinux: true });
  try {
    const r = await env.call('logons_by_account', byAccount('jdoe'));
    const o = facts(r).find((f) => f.kind === 'logon_observe');
    assert.deepEqual([o.scope, o.status, o.hostsEstimate], ['all_hosts', 'ok', 3]);
  } finally { await env.close(); }
});

test('windows: a cut or approximate list is partial, the total stays exact', async () => {
  const env = await setup(windowsDocs(), { noLinux: true });
  try {
    env.fake.opts.otherCount = 4;
    const r = await env.call('logons_by_account', byAccount('jdoe'));
    assert.equal(r.status, 'partial');
    assert.equal(r.count.precision, 'exact');
    assert.equal(r.count.value, 7);
    assert.ok(r.coverage.truncated.byRows);
    assert.ok(r.limitations.some((l) => /more hosts than the aggregation limit/.test(l)));
    env.fake.opts.otherCount = 0;
    env.fake.opts.errorBound = 2;
    const r2 = await env.call('logons_by_account', byAccount('jdoe'));
    assert.equal(r2.status, 'partial');
    assert.ok(r2.limitations.some((l) => /approximations/.test(l)));
  } finally { await env.close(); }
});

test('windows: a page that is not exact is a failure, with a fixed reason', async () => {
  const env = await setup(windowsDocs(), { noLinux: true });
  try {
    for (const [opt, code] of [[{ timedOut: true }, 'source_page_unreliable'], [{ shardsFailed: 1 }, 'source_page_unreliable'], [{ totalGte: true }, 'source_page_unreliable'], [{ status: 500 }, 'source_error'], [{ status: 401 }, 'source_permission_denied']] as const) {
      env.fake.opts = { ...opt };
      const r = await env.call('logons_by_account', byAccount('jdoe'));
      assert.equal(r.status, 'failed', JSON.stringify(opt));
      assert.equal(r.reason?.code, code, JSON.stringify(opt));
      assert.equal(r.count.value, null);
    }
  } finally { await env.close(); }
});

// ------------------------------------------------------------------ Linux

test('linux by host: read through a point in time, every record parsed, exact when read whole, view closed', async () => {
  const env = await setup(linuxDocs(), { noWindows: true });
  try {
    const r = await env.call('logons_by_host', byHost('web-01'));
    assert.equal(r.status, 'ok');
    assert.deepEqual([r.count.value, r.count.precision], [29, 'exact']);
    const s = summary(r, 'linux');
    assert.deepEqual([s.candidates, s.retrieved, s.consistentView, s.complete, s.unparsed], [29, 29, true, true, 0]);
    assert.deepEqual(rows(r, 'linux').map((x) => [x.account, x.logons]), [['jdoe', 25], ['asmith', 3], ['jdoe2', 1]]);
    assert.deepEqual(rows(r, 'linux')[1].methods, [{ method: 'password', count: 3 }]);
    assert.equal(env.fake.opened, 1);
    assert.equal(env.fake.open.size, 0, 'the point in time is closed');
    assert.equal(env.fake.log.filter((l) => l.body?.pit).length, 3, '29 records in pages of 10');
    const o = facts(r).find((f) => f.kind === 'logon_observe');
    assert.deepEqual([o.status, o.records], ['ok', 31]);
  } finally { await env.close(); }
});

test('linux: the read view is consistent -- a record that arrives between pages is not counted', async () => {
  const env = await setup(linuxDocs(), { noWindows: true });
  try {
    let done = false;
    env.fake.opts.statusFor = (body) => {
      if (body?.search_after && !done) { done = true; env.fake.docs.push(sshDoc({ time: T(9, 59), host: 'web-01', account: 'jdoe' })); }
      return null;
    };
    const r = await env.call('logons_by_host', byHost('web-01'));
    assert.deepEqual([r.count.value, r.count.precision], [29, 'exact']);
    assert.equal(env.fake.open.size, 0);
  } finally { await env.close(); }
});

test('linux: a point in time id that changes between pages is followed', async () => {
  const env = await setup(linuxDocs(), { noWindows: true });
  try {
    env.fake.opts.rotatePit = true;
    const r = await env.call('logons_by_host', byHost('web-01'));
    assert.deepEqual([r.count.value, r.count.precision], [29, 'exact']);
    assert.equal(env.fake.open.size, 0, 'the last id is the one that is closed');
  } finally { await env.close(); }
});

test('linux by account: a plain account narrows the read and the answer says what that leaves out', async () => {
  const env = await setup(linuxDocs(), { noWindows: true });
  try {
    const r = await env.call('logons_by_account', byAccount('jdoe'));
    assert.deepEqual([r.count.value, r.count.precision], [29, 'exact']);
    assert.deepEqual(rows(r, 'linux').map((x) => [x.host, x.logons]), [['web-01', 25], ['db-01', 4]]);
    const first = env.fake.log.find((l) => l.body?.pit);
    assert.ok(JSON.stringify(first?.body.query).includes('for jdoe from'));
    assert.equal(summary(r, 'linux').narrowedBySource, true);
    assert.ok(r.limitations.some((l) => /writes it with a domain or realm/.test(l)));
  } finally { await env.close(); }
});

test('linux by account: an account with other characters is matched by the program over every accepted line', async () => {
  const docs = [...linuxDocs(), ...rep(2, (i) => sshDoc({ time: T(13, i), host: 'web-01', account: 'j.doe' }))];
  const env = await setup(docs, { noWindows: true });
  try {
    const r = await env.call('logons_by_account', byAccount('j.doe'));
    assert.deepEqual([r.count.value, r.count.precision], [2, 'exact']);
    const s = summary(r, 'linux');
    assert.equal(s.narrowedBySource, false);
    assert.equal(s.otherRecords, 33, 'every other accepted line was read and left out');
    assert.ok(!JSON.stringify(env.fake.log.find((l) => l.body?.pit)?.body.query).includes('for j.doe from'));
  } finally { await env.close(); }
});

test('linux by account with a domain: records without a domain are the same name only, never confirmed', async () => {
  const docs = [
    sshDoc({ time: T(9), host: 'web-01', account: 'jdoe' }),
    sshDoc({ time: T(9, 1), host: 'web-01', account: 'EXAMPLE\\jdoe' }),
    sshDoc({ time: T(9, 2), host: 'web-01', account: 'OTHER\\jdoe' }),
    sshDoc({ time: T(9, 3), host: 'web-01', account: 'jdoe@example.local' }),
    sshDoc({ time: T(9, 4), host: 'web-01', account: 'asmith' }),
  ];
  const env = await setup(docs, { noWindows: true });
  try {
    const r = await env.call('logons_by_account', byAccount('EXAMPLE\\jdoe'));
    // confirmed: EXAMPLE\jdoe only. jdoe and jdoe@example.local (another notation) are the same name; OTHER\jdoe is another account
    assert.deepEqual([r.count.value, r.count.precision], [1, 'lower_bound']);
    const s = summary(r, 'linux');
    assert.deepEqual([s.sameNameOnly, s.complete, s.identity], [2, false, 'EXAMPLE\\jdoe']);
    assert.ok(r.limitations.some((l) => /same NAME/.test(l)));
    assert.equal(s.narrowedBySource, false, 'a domain account is not narrowed by the phrase');
    // asked as a realm: the same notation is confirmed
    const r2 = await env.call('logons_by_account', byAccount('jdoe@example.local'));
    assert.equal(r2.count.value, 1);
  } finally { await env.close(); }
});

/** linuxDocs plus lines that write the account with a domain: 3 + 2 of the configured domain (in two cases), and lines of another
 * domain, a realm and another account of the configured domain */
function domainDocs(): Doc[] {
  return [
    ...linuxDocs(),
    ...rep(3, (i) => sshDoc({ time: T(13, i), host: 'web-01', account: 'EXAMPLE\\jdoe' })),
    ...rep(2, (i) => sshDoc({ time: T(14, i), host: 'db-01', account: 'example\\jdoe' })),
    sshDoc({ time: T(15), host: 'web-01', account: 'OTHER\\jdoe' }),
    sshDoc({ time: T(15, 1), host: 'web-01', account: 'jdoe@example.local' }),
    sshDoc({ time: T(15, 2), host: 'web-01', account: 'EXAMPLE\\jdoe2' }),
  ];
}
const pitQuery = (env: Env) => JSON.stringify(env.fake.log.find((l) => l.body?.pit)?.body.query);

test('linux by account: a plain name also reads and counts the lines of a configured line domain, nothing else', async () => {
  const env = await setup(domainDocs(), { noWindows: true, linux: { accountDomains: ['EXAMPLE', 'example'] } });
  try {
    const r = await env.call('logons_by_account', byAccount('jdoe'));
    assert.deepEqual([r.count.value, r.count.precision], [34, 'exact']);
    assert.deepEqual(rows(r, 'linux').map((x) => [x.host, x.logons]), [['web-01', 28], ['db-01', 6]]);
    const s = summary(r, 'linux');
    assert.deepEqual([s.narrowedBySource, s.domainsRead, s.retrieved, s.otherRecords], [true, ['EXAMPLE'], 34, 0], 'one phrase per domain, each domain once');
    assert.ok(pitQuery(env).includes('for jdoe from') && pitQuery(env).includes('for EXAMPLE\\\\jdoe from'));
    assert.ok(r.limitations.some((l) => /with the domain EXAMPLE .*another domain or a realm/.test(l)));
    assert.ok(!r.limitations.some((l) => /same NAME/.test(l)), 'a plain name is not an identity: every line of the name counts');
  } finally { await env.close(); }
});

test('linux by account: without line domains a plain name reads one phrase, as before', async () => {
  const env = await setup(domainDocs(), { noWindows: true });
  try {
    const r = await env.call('logons_by_account', byAccount('jdoe'));
    assert.deepEqual([r.count.value, r.count.precision], [29, 'exact']);
    const q = JSON.parse(pitQuery(env));
    assert.deepEqual(q.bool.filter[3], { match_phrase: { message: 'for jdoe from' } });
    assert.equal(summary(r, 'linux').domainsRead, undefined);
  } finally { await env.close(); }
});

test('linux by account: an account asked with a configured line domain reads only its own lines and the same name', async () => {
  const env = await setup(domainDocs(), { noWindows: true, linux: { accountDomains: ['EXAMPLE'] } });
  try {
    const r = await env.call('logons_by_account', byAccount('example\\jdoe'));
    // confirmed: the 5 EXAMPLE lines; the 29 lines without a domain are the same name only; another domain or a realm is not read
    assert.deepEqual([r.count.value, r.count.precision], [5, 'lower_bound']);
    const s = summary(r, 'linux');
    assert.deepEqual([s.narrowedBySource, s.domainsRead, s.sameNameOnly, s.retrieved, s.otherRecords], [true, ['EXAMPLE'], 29, 34, 0]);
    assert.ok(r.limitations.some((l) => /same NAME/.test(l)));
    assert.ok(!r.limitations.some((l) => /only lines that name the account/.test(l)), 'the note of a plain name is not given');
    assert.equal(s.otherNotationsRead, false);
    assert.ok(r.limitations.some((l) => /another notation .*not read.*lower bound/.test(l)));
    // a domain that is not configured reads every accepted line, as before
    const r2 = await env.call('logons_by_account', byAccount('OTHER\\jdoe'));
    assert.equal(r2.count.value, 1);
    assert.equal(summary(r2, 'linux').narrowedBySource, false);
    // a realm is never narrowed
    assert.equal(summary(await env.call('logons_by_account', byAccount('jdoe@example.local')), 'linux').narrowedBySource, false);
  } finally { await env.close(); }
});

test('linux by account: a configured domain account never claims exact while other notations are unread (P1-01)', async () => {
  const three = [
    sshDoc({ time: T(9), host: 'web-01', account: 'EXAMPLE\\jdoe' }),
    sshDoc({ time: T(9, 1), host: 'web-01', account: 'jdoe@example.local' }),
    sshDoc({ time: T(9, 2), host: 'web-01', account: 'example.local\\jdoe' }),
  ];
  for (const [docs, confirmed] of [[three, 1], [three.slice(1), 0]] as const) {
    const env = await setup([...docs], { noWindows: true, linux: { accountDomains: ['EXAMPLE'] } });
    try {
      const r = await env.call('logons_by_account', byAccount('EXAMPLE\\jdoe'));
      assert.deepEqual([r.count.value, r.count.precision, r.status], [confirmed, 'lower_bound', 'partial'], `${confirmed}`);
      const s = summary(r, 'linux');
      assert.deepEqual([s.complete, s.otherNotationsRead, s.domainsRead, s.retrieved], [false, false, ['EXAMPLE'], confirmed]);
      assert.equal(r.coverage.source, 'partial');
      assert.ok(r.limitations.some((l) => /another notation .*not read.*lower bound/.test(l)));
      const q = JSON.parse(pitQuery(env));
      assert.deepEqual(q.bool.filter[3].bool.should.map((x: any) => x.match_phrase.message), ['for jdoe from', 'for EXAMPLE\\jdoe from'], 'still two phrases only');
    } finally { await env.close(); }
  }
  // the same records without configured domains: every accepted line read, the other notations are same-name records
  const env = await setup([...three], { noWindows: true });
  try {
    const r = await env.call('logons_by_account', byAccount('EXAMPLE\\jdoe'));
    assert.deepEqual([r.count.value, r.count.precision, summary(r, 'linux').sameNameOnly], [1, 'lower_bound', 2]);
  } finally { await env.close(); }
  // a read cut by the record limit stays a lower bound and says why
  const many = rep(15, (i) => sshDoc({ time: T(10, i), host: 'web-01', account: 'EXAMPLE\\jdoe' }));
  const env2 = await setup(many, { noWindows: true, linux: { accountDomains: ['EXAMPLE'], maxRecords: 10 } });
  try {
    const r = await env2.call('logons_by_account', byAccount('EXAMPLE\\jdoe'));
    assert.deepEqual([r.count.value, r.count.precision, summary(r, 'linux').capped], [10, 'lower_bound', true]);
    assert.ok(r.limitations.some((l) => /read limit/.test(l)));
  } finally { await env2.close(); }
});

test('linux by account: a plain name counts only the name itself or <configured domain>\\name as the line writes it (P1-02)', async () => {
  const line = (acct: string, ctx: string) => `Dec  1 10:00:00 web-01 sshd[123]: Accepted publickey for ${acct} from 192.0.2.1 port 22 ssh2, context ${ctx} cached info`;
  const docs = [
    sshDoc({ time: T(9), host: 'web-01', account: 'EXAMPLE\\jdoe' }),
    sshDoc({ time: T(9, 1), host: 'web-01', account: 'x', message: line('OTHER\\jdoe', 'for EXAMPLE\\jdoe from') }),
    sshDoc({ time: T(9, 2), host: 'web-01', account: 'x', message: line('EXAMPLE2\\jdoe', 'for EXAMPLE\\jdoe from') }),
    sshDoc({ time: T(9, 3), host: 'web-01', account: 'x', message: line('jdoe@example.local', 'for jdoe from') }),
    sshDoc({ time: T(9, 4), host: 'web-01', account: 'x', message: line('Example\\JDOE', 'none') }),
  ];
  const env = await setup(docs, { noWindows: true, linux: { accountDomains: ['EXAMPLE'] } });
  try {
    const r = await env.call('logons_by_account', byAccount('jdoe'));
    assert.deepEqual([r.count.value, r.count.precision], [2, 'exact'], 'EXAMPLE\\jdoe and Example\\JDOE (any case)');
    const s = summary(r, 'linux');
    assert.deepEqual([s.retrieved, s.matched, s.otherRecords], [5, 2, 3]);
    const accts = facts(r).filter((f) => f.kind === 'logon_event').map((f) => f.account);
    assert.deepEqual(accts.sort(), ['EXAMPLE\\jdoe', 'Example\\JDOE']);
  } finally { await env.close(); }
});

test('linux: sshd writes a backslash of the account twice (OpenSSH escapes its log); the program reads DOMAIN\\\\jdoe as DOMAIN\\jdoe', async () => {
  const line = (acct: string) => `Dec  1 10:00:00 web-01 sshd[123]: Accepted password for ${acct} from 192.0.2.1 port 22 ssh2`;
  const docs = [
    sshDoc({ time: T(9), host: 'web-01', account: 'x', message: line('EXAMPLE\\\\jdoe') }),
    sshDoc({ time: T(9, 1), host: 'web-01', account: 'x', message: line('example\\\\JDOE') }),
    sshDoc({ time: T(9, 2), host: 'web-01', account: 'x', message: line('jdoe') }),
    sshDoc({ time: T(9, 3), host: 'web-01', account: 'x', message: line('OTHER\\\\jdoe') }),
    sshDoc({ time: T(9, 4), host: 'web-01', account: 'x', message: line('EXAMPLE\\\\j\\040doe') }),
  ];
  const env = await setup(docs, { noWindows: true, linux: { accountDomains: ['EXAMPLE'] } });
  try {
    // a plain name: the name itself and the escaped EXAMPLE\jdoe of the configured domain, every line read and parsed
    const r = await env.call('logons_by_account', byAccount('jdoe'));
    assert.deepEqual([r.count.value, r.count.precision], [3, 'exact']);
    const s = summary(r, 'linux');
    assert.deepEqual([s.retrieved, s.matched, s.otherRecords], [3, 3, 0], 'OTHER\\jdoe and the octal escape are not candidates at the source');
    const accts = facts(r).filter((f) => f.kind === 'logon_event').map((f) => f.account);
    assert.deepEqual(accts.sort(), ['EXAMPLE\\jdoe', 'example\\JDOE', 'jdoe'], 'the account as sshd named it, one backslash');
    // the account with its domain: the two escaped lines are confirmed, the plain line is the same name only
    const d = await env.call('logons_by_account', byAccount('EXAMPLE\\jdoe'));
    assert.deepEqual([d.count.value, d.count.precision, summary(d, 'linux').sameNameOnly], [2, 'lower_bound', 1]);
    // another domain is another account: its own escaped line confirmed, the plain line the same name only
    const o = await env.call('logons_by_account', byAccount('OTHER\\jdoe'));
    assert.deepEqual([o.count.value, summary(o, 'linux').matched, summary(o, 'linux').sameNameOnly], [1, 2, 1]);
  } finally { await env.close(); }
  // a host's accounts are listed as sshd named them, with one backslash
  const env2 = await setup(docs, { noWindows: true, linux: { accountDomains: ['EXAMPLE'] } });
  try {
    const h = await env2.call('logons_by_host', byHost('web-01'));
    const accts = facts(h).filter((f) => f.kind === 'logon_event').map((f) => f.account);
    assert.ok(accts.includes('EXAMPLE\\jdoe') && accts.includes('OTHER\\jdoe') && !accts.some((a) => a.includes('\\\\')), accts.join(' '));
    // any other escape is left as written (an octal \040 is not undone), so it never passes for the name
    assert.ok(accts.includes('EXAMPLE\\j\\040doe'), accts.join(' '));
  } finally { await env2.close(); }
});

test('linux config: a line domain is a NetBIOS name', () => {
  const base = { common: commonConfig(tempDir()), elastic: { url: 'https://es.example.local:9200', apiKeyFile: '/run/secrets/k' } };
  for (const bad of ['example.local', 'EX\\AMPLE', '', 'A234567890123456', '-EX']) {
    assert.throws(() => elasticConfigSchema.parse({ ...base, logon: { linux: { index: 'filebeat-*', accountDomains: [bad] } } }), z.ZodError, bad);
  }
  const ok = elasticConfigSchema.parse({ ...base, logon: { linux: { index: 'filebeat-*', accountDomains: ['EXAMPLE', 'EX_2-B'] } } });
  assert.deepEqual(ok.logon?.linux?.accountDomains, ['EXAMPLE', 'EX_2-B']);
  assert.deepEqual(elasticConfigSchema.parse({ ...base, logon: { linux: { index: 'filebeat-*' } } }).logon?.linux?.accountDomains, []);
});

test('linux: more records than the read limit is a lower bound, cut by rows', async () => {
  const env = await setup(linuxDocs(), { noWindows: true, linux: { maxRecords: 20 } });
  try {
    const r = await env.call('logons_by_host', byHost('web-01'));
    assert.equal(r.status, 'partial');
    assert.deepEqual([r.count.value, r.count.precision], [20, 'lower_bound']);
    assert.ok(r.coverage.truncated.byRows);
    assert.equal(summary(r, 'linux').capped, true);
    assert.equal(env.fake.open.size, 0);
  } finally { await env.close(); }
});

test('linux: without a point in time the read is a scan and the count is a lower bound', async () => {
  const env = await setup(linuxDocs(), { noWindows: true });
  try {
    env.fake.opts.noPit = true;
    const r = await env.call('logons_by_host', byHost('web-01'));
    assert.equal(r.status, 'partial');
    assert.equal(r.count.precision, 'lower_bound');
    assert.equal(r.count.value, 29);
    assert.equal(summary(r, 'linux').consistentView, false);
    assert.ok(r.limitations.some((l) => /no consistent read view/.test(l)));
  } finally { await env.close(); }
});

test('linux: a page that fails after the first leaves a lower bound, and the view is still closed', async () => {
  const env = await setup(linuxDocs(), { noWindows: true });
  try {
    env.fake.opts.statusFor = (body) => (body?.search_after ? 500 : null);
    const r = await env.call('logons_by_host', byHost('web-01'));
    assert.equal(r.status, 'partial');
    assert.deepEqual([r.count.value, r.count.precision], [10, 'lower_bound']);
    assert.ok(summary(r, 'linux').reasons.some((x: string) => /some pages could not be read/.test(x)));
    assert.equal(env.fake.open.size, 0);
  } finally { await env.close(); }
});

test('linux: a line that does not parse is counted as unparsed and keeps the count from being exact', async () => {
  const docs = [...linuxDocs(), sshDoc({ time: T(13), host: 'web-01', account: 'x', message: 'sshd: Accepted something odd' })];
  const env = await setup(docs, { noWindows: true });
  try {
    const r = await env.call('logons_by_host', byHost('web-01'));
    const s = summary(r, 'linux');
    assert.deepEqual([s.unparsed, s.complete], [1, false]);
    assert.equal(r.count.precision, 'lower_bound');
    assert.equal(r.count.value, 29);
  } finally { await env.close(); }
});

test('windows: every list limit is noticed on its own (hosts, accounts, domains of an account, domains of the asked name)', async () => {
  const env = await setup(windowsDocs(), { noLinux: true });
  try {
    const cases: Array<[string, 'by_account' | 'by_host', string[], 'otherCount' | 'errorBound', RegExp]> = [
      ['hosts cut', 'by_account', ['by'], 'otherCount', /more hosts than the aggregation limit/],
      ['hosts approximate', 'by_account', ['by'], 'errorBound', /per-host counts are approximations/],
      ['domain split cut', 'by_account', ['doms'], 'otherCount', /split of this account name by domain has more domains/],
      ['domain split approximate', 'by_account', ['doms'], 'errorBound', /split of this account name by domain is approximate/],
      ['accounts cut', 'by_host', ['by'], 'otherCount', /more accounts than the aggregation limit/],
      ['accounts approximate', 'by_host', ['by'], 'errorBound', /per-account counts are approximations/],
      ['inner domains cut', 'by_host', ['dom'], 'otherCount', /some accounts have more domains/],
      ['inner domains approximate', 'by_host', ['dom'], 'errorBound', /per-account counts are approximations/],
    ];
    for (const [name, dir, aggs, kind, re] of cases) {
      env.fake.opts = { onlyAggs: aggs, [kind]: 3 };
      const r = dir === 'by_account' ? await env.call('logons_by_account', byAccount('jdoe')) : await env.call('logons_by_host', byHost('WEB01'));
      assert.equal(r.status, 'partial', name);
      assert.ok(r.limitations.some((l) => re.test(l)), `${name}: ${JSON.stringify(r.limitations)}`);
      assert.equal(r.count.precision, 'exact', name);
    }
  } finally { await env.close(); }
});

test('windows: a failed observation is shown as failed, not as an answer', async () => {
  const env = await setup(windowsDocs(), { noLinux: true });
  try {
    // the observation is the search that has no logon-event filter
    env.fake.opts.statusFor = (body) => (JSON.stringify(body.query).includes('event.code') ? null : 500);
    const a = await env.call('logons_by_account', byAccount('jdoe'));
    const h = await env.call('logons_by_host', byHost('WEB01'));
    for (const r of [a, h]) {
      assert.equal(r.status, 'ok');
      const o = facts(r).find((f) => f.kind === 'logon_observe');
      assert.equal(o.status, 'failed');
      assert.equal(o.records ?? o.hostsEstimate ?? null, null);
    }
  } finally { await env.close(); }
});

test('linux: pages that overlap do not count a record twice', async () => {
  const env = await setup(linuxDocs(), { noWindows: true });
  try {
    env.fake.opts.repeatHit = true;
    const r = await env.call('logons_by_host', byHost('web-01'));
    assert.deepEqual([r.count.value, r.count.precision], [29, 'exact']);
    const s = summary(r, 'linux');
    assert.ok(s.duplicates >= 2, 'the repeats were seen and dropped');
    assert.equal(s.retrieved, 29);
  } finally { await env.close(); }
});

test('linux: fewer records than the source counted is not an exact count', async () => {
  const env = await setup(linuxDocs(), { noWindows: true });
  try {
    env.fake.opts.capHits = 5;
    const r = await env.call('logons_by_host', byHost('web-01'));
    assert.equal(r.status, 'partial');
    assert.deepEqual([r.count.value, r.count.precision], [5, 'lower_bound']);
    assert.ok(summary(r, 'linux').reasons.some((x: string) => /fewer records were read than the source counted/.test(x)));
    assert.equal(env.fake.open.size, 0);
  } finally { await env.close(); }
});

test('linux: when the time runs short the read stops, says so, and still closes the view', async () => {
  const env = await setup(linuxDocs(), { noWindows: true, top: { toolTimeoutMs: 4200 } });
  try {
    env.fake.opts.delayMs = 300;
    const r = await env.call('logons_by_host', byHost('web-01'));
    assert.equal(r.status, 'partial');
    assert.equal(r.count.precision, 'lower_bound');
    assert.ok(r.coverage.truncated.byTime);
    const s = summary(r, 'linux');
    assert.deepEqual([s.stopped, s.complete], [true, false]);
    assert.ok(r.limitations.some((l) => /the time ran out/.test(l)));
    assert.equal(env.fake.open.size, 0);
  } finally { await env.close(); }
});

test('linux: a full page without sort values cannot be continued, and the answer says so', async () => {
  const env = await setup(linuxDocs(), { noWindows: true });
  try {
    env.fake.opts.noSort = true;
    const r = await env.call('logons_by_host', byHost('web-01'));
    assert.equal(r.status, 'partial');
    assert.deepEqual([r.count.value, r.count.precision], [10, 'lower_bound']);
    assert.ok(summary(r, 'linux').reasons.some((x: string) => /no sort value to continue/.test(x)));
    assert.equal(env.fake.open.size, 0);
  } finally { await env.close(); }
});

// ------------------------------------------------------------------ a refusal of the credentials stops the client (4c stage B review P1-01)

/** every call after the first refusal: denied, and not one more request reaches the cluster */
async function assertStopped(env: Env, sentBefore: number): Promise<void> {
  for (const [tool, args] of [['logons_by_host', byHost('web-01')], ['logons_by_account', byAccount('jdoe')]] as const) {
    const r = await env.call(tool, args);
    assert.equal(r.status, 'failed');
    assert.equal(r.reason?.code, 'source_permission_denied');
    assert.match(r.reason?.message ?? '', /until the service is restarted/);
  }
  assert.equal(env.fake.log.length, sentBefore, 'no request after the refusal');
}

test('refusal: a point in time the role may not open (403) stops the client: no scan, no other request', async () => {
  const env = await setup(linuxDocs(), { noWindows: true });
  try {
    env.fake.opts.pitOpenStatus = 403;
    const r = await env.call('logons_by_host', byHost('web-01'));
    assert.equal(r.status, 'failed');
    assert.equal(r.reason?.code, 'source_permission_denied');
    assert.deepEqual(env.fake.log.map((l) => `${l.method} ${l.path.replace(/\?.*/, '')}`), ['POST /filebeat-*/_pit'], 'the refused open is the only request');
    env.fake.opts.pitOpenStatus = undefined;
    await assertStopped(env, 1);
  } finally { await env.close(); }
});

test('refusal: a page refused after the point in time opened stops the client: the view is not closed, nothing else is sent', async () => {
  const env = await setup(linuxDocs(), { noWindows: true });
  try {
    env.fake.opts.pitStatus = 403;
    const r = await env.call('logons_by_host', byHost('web-01'));
    assert.equal(r.reason?.code, 'source_permission_denied');
    assert.deepEqual(env.fake.log.map((l) => `${l.method} ${l.path.replace(/\?.*/, '')}`), ['POST /filebeat-*/_pit', 'POST /_search']);
    assert.equal(env.fake.open.size, 1, 'the read view is left to expire on the cluster');
    env.fake.opts.pitStatus = undefined;
    await assertStopped(env, 2);
  } finally { await env.close(); }
});

test('refusal: a later Linux page refused (401) is the answer, not a lower bound of the pages read', async () => {
  const env = await setup(linuxDocs(), { noWindows: true });
  try {
    env.fake.opts.statusFor = (body) => (body?.search_after ? 401 : null);
    const r = await env.call('logons_by_host', byHost('web-01'));
    assert.equal(r.status, 'failed');
    assert.equal(r.reason?.code, 'source_permission_denied');
    const sent = env.fake.log.length;
    assert.equal(env.fake.log[sent - 1]?.body?.search_after !== undefined, true, 'the refused page is the last request');
    env.fake.opts.statusFor = undefined;
    await assertStopped(env, sent);
  } finally { await env.close(); }
});

test('refusal: a Windows check after a good count (403) is the answer, not an ok count', async () => {
  const env = await setup(windowsDocs(), { noLinux: true });
  try {
    let n = 0;
    env.fake.opts.statusFor = () => (++n === 2 ? 403 : null);
    const r = await env.call('logons_by_host', byHost('WEB01'));
    assert.equal(r.status, 'failed');
    assert.equal(r.reason?.code, 'source_permission_denied');
    assert.equal(r.count.value, null);
    assert.equal(env.fake.log.length, 2);
    env.fake.opts.statusFor = undefined;
    await assertStopped(env, 2);
  } finally { await env.close(); }
});

// a refusal whose body cannot be read (too large, cut off, never finished): the status line is enough
const badBodies: Array<[string, () => BodyInit]> = [
  ['too large', () => 'x'.repeat(50_000)],
  ['cut off', () => new ReadableStream({ start(c) { c.enqueue(new TextEncoder().encode('{"error":')); c.error(new Error('connection reset')); } })],
  ['never finished', () => new ReadableStream({ start(c) { c.enqueue(new TextEncoder().encode('{"error":')); } })],
];
for (const [what, body] of badBodies) {
  for (const status of [401, 403]) {
    test(`refusal: a refused point in time (${status}) whose body is ${what} stops the client`, async () => {
      const sent: string[] = [];
      const env = await setup(linuxDocs(), {
        noWindows: true, elastic: { maxResponseBytes: 10_000 },
        fetchWrap: (f) => async (url, init) => {
          const path = new URL(String(url)).pathname;
          sent.push(`${init?.method} ${path}`);
          if (path.endsWith('/_pit') && init?.method === 'POST') return new Response(body(), { status, headers: { 'content-type': 'application/json', 'content-length': '50000' } });
          return f(url, init);
        },
      });
      try {
        const t0 = Date.now();
        const r = await env.call('logons_by_host', byHost('web-01'));
        assert.equal(r.status, 'failed');
        assert.equal(r.reason?.code, 'source_permission_denied');
        assert.ok(Date.now() - t0 < 2500, 'the body was not waited for');
        assert.deepEqual(sent, ['POST /filebeat-*/_pit'], 'no scan and no other request after the refusal');
        const again = await env.call('logons_by_account', byAccount('jdoe'));
        assert.equal(again.reason?.code, 'source_permission_denied');
        assert.equal(sent.length, 1);
      } finally { await env.close(); }
    });
  }
}

test('refusal: the client says when it was refused; other failures do not stop it', async () => {
  const env = await setup(windowsDocs(), { noLinux: true });
  try {
    const client = elasticClient(env.cfg);
    assert.equal(client.refused(), null);
    env.fake.opts.status = 500;
    const r = await env.call('logons_by_host', byHost('WEB01'));
    assert.equal(r.reason?.code, 'source_error');
    env.fake.opts.status = undefined;
    const r2 = await env.call('logons_by_host', byHost('WEB01'));
    assert.equal(r2.status, 'ok', 'a server error is not a refusal');
    const d = { signal: AbortSignal.timeout(3000), remainingMs: () => 3000 };
    env.fake.opts.status = 401;
    await assert.rejects(client.search('winlogbeat-*', { size: 0, query: { match_all: {} } }, d), /refused the credentials \(HTTP 401\)/);
    assert.equal(client.refused()?.status, 401);
    const sent = env.fake.log.length;
    env.fake.opts.status = undefined;
    await assert.rejects(client.search('winlogbeat-*', { size: 0, query: { match_all: {} } }, d), /until the service is restarted/);
    await assert.rejects(client.closePit('pit-1-xxxxxxxxxxxx', d), /until the service is restarted/);
    assert.equal(env.fake.log.length, sent, 'a stopped client sends nothing');
  } finally { await env.close(); }
});

// ------------------------------------------------------------------ review 2026-12-09 (P1-01 .. P1-06)

test('a caller limited to some hosts reaches that host only, not longer names, not by address, in both sources', async () => {
  const docs = [
    ...windowsDocs().map((d) => (d['host.name'] === 'WEB01' ? { ...d, 'host.name': 'web-01' } : d)),
    winDoc({ time: T(9), host: 'web-01.other.example', account: 'intruder', type: '10' }),
    winDoc({ time: T(9, 1), host: 'web-01', account: 'jdoe', type: '10' }),
    ...linuxDocs(),
    sshDoc({ time: T(9, 40), host: 'web-01.other.example', account: 'intruder' }),
  ];
  const env = await setup(docs);
  try {
    const limited = await env.call('logons_by_host', byHost('web-01'), 'web');
    const accounts = (r: ToolResult, src: string) => rows(r, src).map((x) => x.account);
    assert.ok(!accounts(limited, 'windows').includes('intruder') && !accounts(limited, 'linux').includes('intruder'));
    // the same question from a caller of all hosts reaches the longer name as well
    const open = await env.call('logons_by_host', byHost('web-01'));
    assert.ok(accounts(open, 'windows').includes('intruder') && accounts(open, 'linux').includes('intruder'));
    // the requests of the limited caller (the first ones in the log) carry no prefix condition at all
    const firstOpen = env.fake.log.findIndex((l) => JSON.stringify(l.body ?? '').includes('"prefix":{"host.name":{"value":"web-01."'));
    const limitedRequests = env.fake.log.slice(0, firstOpen < 0 ? env.fake.log.length : firstOpen);
    assert.ok(limitedRequests.length >= 4, 'main, observation and linux requests of the limited caller come first');
    assert.ok(!JSON.stringify(limitedRequests.map((l) => l.body ?? '')).includes('web-01.'));
    const addr = await env.call('logons_by_host', byHost('192.0.2.10'), 'web');
    assert.deepEqual([addr.status, addr.reason?.code], ['denied', 'scope_not_granted']);
    const addr2 = await env.call('logons_by_host', byHost('192.0.2.10'), 'ip');
    assert.deepEqual([addr2.status, addr2.reason?.code], ['denied', 'scope_not_granted']);
    assert.ok(addr2.reason?.message.includes('by host name'));
  } finally { await env.close(); }
});

test('windows: an answer without its counts or groups is a failed source, a missing number is not a zero', async () => {
  const env = await setup(windowsDocs(), { noLinux: true });
  try {
    env.fake.opts.tamper = (a, req) => { if (req.aggs?.human) delete a.aggregations.human.doc_count; };
    const noCount = await env.call('logons_by_host', byHost('WEB01'));
    assert.equal(noCount.status, 'failed');
    env.fake.opts.tamper = (a, req) => { if (req.aggs?.by) a.aggregations.by.buckets = []; };
    const noGroups = await env.call('logons_by_account', byAccount('jdoe'));
    assert.equal(noGroups.status, 'partial');
    assert.deepEqual([noGroups.count.value, noGroups.count.precision], [7, 'exact']);
    assert.ok(noGroups.limitations.some((x) => /have no host value in the source/.test(x)));
    assert.equal(summary(noGroups, 'windows').unattributedLogons, 7);
    env.fake.opts.tamper = (a, req) => { if (req.aggs?.by) delete a.aggregations.by; };
    assert.equal((await env.call('logons_by_account', byAccount('jdoe'))).status, 'failed');
    // a whole answer with zero records stays a whole answer
    env.fake.opts.tamper = undefined;
    const none = await env.call('logons_by_account', byAccount('nobody'));
    assert.deepEqual([none.status, none.count.value, none.count.precision], ['ok', 0, 'exact']);
  } finally { await env.close(); }
});

test('both sources: a user principal name never adds same-name Windows logons to an exact total', async () => {
  const env = await setup([...windowsDocs(), ...linuxDocs()]);
  try {
    const r = await env.call('logons_by_account', byAccount('jdoe@example.local'));
    assert.notEqual(r.count.precision, 'exact');
    assert.equal(r.status, 'partial');
    assert.equal(summary(r, 'windows').identityConfirmed, false);
  } finally { await env.close(); }
});

test('linux: pages that disagree on the source total are a lower bound, not exact', async () => {
  const env = await setup(linuxDocs(), { noWindows: true });
  try {
    env.fake.opts.tamper = (a, req) => { if (req.search_after && a.hits) a.hits.total.value -= 1; };
    const r = await env.call('logons_by_host', byHost('web-01'));
    assert.equal(r.status, 'partial');
    assert.equal(r.count.precision, 'lower_bound');
    assert.ok(summary(r, 'linux').reasons.some((x: string) => /total differed between pages/.test(x)));
    assert.equal(env.fake.open.size, 0);
  } finally { await env.close(); }
});

test('linux: the last page asks for what is left of the read limit; a limit equal to the candidates is a whole read', async () => {
  const env = await setup(linuxDocs(), { noWindows: true, linux: { pageSize: 10, maxRecords: 11 } });
  try {
    const r = await env.call('logons_by_host', byHost('web-01'));
    assert.equal(summary(r, 'linux').retrieved, 11);
    const sizes = env.fake.log.filter((l) => l.body?.pit && l.body?.size).map((l) => l.body.size);
    assert.deepEqual(sizes, [10, 1]);
    assert.equal(r.count.precision, 'lower_bound');
  } finally { await env.close(); }
  const env2 = await setup(linuxDocs().slice(0, 10), { noWindows: true, linux: { pageSize: 10, maxRecords: 10 } });
  try {
    const r = await env2.call('logons_by_host', byHost('web-01'));
    assert.deepEqual([r.count.value, r.count.precision], [10, 'exact']);
    assert.equal(summary(r, 'linux').capped, false);
  } finally { await env2.close(); }
});

test('linux: events not listed one by one because of listShown are said, the counts stay whole', async () => {
  const env = await setup(linuxDocs(), { noWindows: true, top: { listShown: 2 } });
  try {
    const r = await env.call('logons_by_account', byAccount('jdoe', { source: 'linux' }));
    assert.deepEqual([r.count.value, r.count.precision], [29, 'exact']);
    assert.equal(facts(r).filter((f) => f.kind === 'logon_event').length, 2);
    assert.ok(r.limitations.some((x) => /listed one by one/.test(x)));
    assert.equal(r.coverage?.truncated?.byRows, true);
  } finally { await env.close(); }
});

test('time: a slow opening or closing of the read view does not lose the Windows answer, and an unconfirmed close is said', async () => {
  const env = await setup([...windowsDocs(), ...linuxDocs()], { top: { toolTimeoutMs: 4000 } });
  try {
    env.fake.opts.pitOpenDelayMs = 2700;
    env.fake.opts.pitCloseDelayMs = 1600;
    const r = await env.call('logons_by_host', byHost('WEB01'));
    assert.notEqual(r.status, 'failed');
    assert.ok(summary(r, 'windows'), 'the Windows part is delivered');
    assert.equal(r.count.precision, 'lower_bound', 'the Linux part is missing, so the total is a lower bound');
    assert.ok(env.cfg.toolTimeoutMs === 4000);
  } finally { await env.close(); }
  const env2 = await setup(linuxDocs(), { noWindows: true });
  try {
    env2.fake.opts.closeBody = {};
    const r = await env2.call('logons_by_host', byHost('web-01'));
    assert.ok(r.limitations.some((x) => /read view was not closed/.test(x)), 'a 200 without succeeded true is not a confirmed close');
  } finally { await env2.close(); }
});

test('host names are matched in any mix of cases, for a caller of all hosts and for one limited to some hosts', async () => {
  const docs = [
    winDoc({ time: T(9), host: 'WeB-01.example.test', account: 'jdoe', type: '10' }),
    sshDoc({ time: T(9, 5), host: 'WeB-01.example.test', account: 'jdoe' }),
  ];
  const env = await setup(docs);
  try {
    for (const who of ['ops', 'web'] as const) {
      const r = await env.call('logons_by_host', byHost('web-01.example.test'), who);
      assert.deepEqual([r.status, r.count.value, r.count.precision], ['ok', 2, 'exact'], who);
      const obs = facts(r).filter((f) => f.kind === 'logon_observe').map((f) => f.records);
      assert.deepEqual(obs, [1, 1], who);
    }
    // an account and a domain too
    const d = await env.call('logons_by_account', byAccount('JDOE'));
    assert.equal(d.count.value, 2);
  } finally { await env.close(); }
});

test('windows: network logons or a domain split that the groups do not hold are said, the totals stay whole', async () => {
  const docs = [
    winDoc({ time: T(9), host: 'WEB01', account: 'jdoe', type: '10' }),
    { ...winDoc({ time: T(9, 1), host: 'WEB01', account: 'jdoe', type: '3' }), 'host.name': undefined },
  ];
  const env = await setup(docs, { noLinux: true });
  try {
    const r = await env.call('logons_by_account', byAccount('jdoe'));
    assert.deepEqual([r.status, r.count.value, r.count.precision], ['partial', 1, 'exact']);
    assert.equal(summary(r, 'windows').unattributedNetworkLogons, 1);
    assert.ok(r.limitations.some((x) => /network logons have no host value/.test(x)));
  } finally { await env.close(); }
  const env2 = await setup(windowsDocs(), { noLinux: true });
  try {
    env2.fake.opts.tamper = (a, req) => { if (req.aggs?.doms) a.aggregations.doms.buckets = []; };
    const r = await env2.call('logons_by_account', byAccount('jdoe'));
    assert.equal(r.status, 'partial');
    assert.deepEqual([r.count.value, r.count.precision], [7, 'exact']);
    assert.ok(r.limitations.some((x) => /split of this account name by domain does not add up/.test(x)));
    // the whole answer stays ok
    env2.fake.opts.tamper = undefined;
    assert.equal((await env2.call('logons_by_account', byAccount('jdoe'))).status, 'ok');
  } finally { await env2.close(); }
});

test('windows: an account with letters beyond ASCII is found in any of its forms (the source folds ASCII case only)', async () => {
  const docs = [
    winDoc({ time: T(9), host: 'WEB01', account: 'ÉLODIE', type: '10' }),
    winDoc({ time: T(9, 1), host: 'WEB01', account: 'Jdoe', domain: 'Example', type: '10' }),
  ];
  const env = await setup(docs, { noLinux: true });
  try {
    const a = await env.call('logons_by_account', byAccount('élodie'));
    assert.deepEqual([a.status, a.count.value, a.count.precision], ['ok', 1, 'exact']);
    const b = await env.call('logons_by_account', byAccount('EXAMPLE\\jdoe'));
    assert.deepEqual([b.count.value, b.count.precision], [1, 'exact']);
  } finally { await env.close(); }
});

// ------------------------------------------------------------------ both sources, scopes, failures

test('both sources: counts add up, and one source failing makes the whole a lower bound with the reason', async () => {
  const env = await setup([...windowsDocs(), ...linuxDocs()]);
  try {
    const r = await env.call('logons_by_account', byAccount('jdoe'));
    assert.equal(r.status, 'ok');
    assert.deepEqual([r.count.value, r.count.precision], [7 + 29, 'exact']);
    assert.equal(r.coverage.targets?.queried, 2);
    // Windows searches fail, Linux works
    env.fake.opts.statusFor = (_b, path) => (path.startsWith('/winlogbeat-') ? 500 : null);
    const r2 = await env.call('logons_by_account', byAccount('jdoe'));
    assert.equal(r2.status, 'partial');
    assert.deepEqual([r2.count.value, r2.count.precision], [29, 'lower_bound']);
    assert.deepEqual([r2.coverage.targets?.failed, r2.coverage.targets?.queried], [1, 1]);
    assert.ok(r2.limitations.some((l) => /^windows: not read \(source_error\)/.test(l)));
    // both fail
    env.fake.opts.statusFor = null as never;
    env.fake.opts.status = 500;
    const r3 = await env.call('logons_by_account', byAccount('jdoe'));
    assert.equal(r3.status, 'failed');
    assert.equal(r3.reason?.code, 'source_all_failed');
  } finally { await env.close(); }
});

test('a source can be chosen, and only a configured one', async () => {
  const env = await setup([...windowsDocs(), ...linuxDocs()]);
  try {
    assert.equal((await env.call('logons_by_account', byAccount('jdoe', { source: 'windows' }))).count.value, 7);
    assert.equal((await env.call('logons_by_account', byAccount('jdoe', { source: 'linux' }))).count.value, 29);
    const bad = await env.call('logons_by_account', byAccount('jdoe', { source: 'mainframe' }));
    assert.equal(bad.reason?.code, 'invalid_enum');
  } finally { await env.close(); }
});

test('scopes: log sources and hosts', async () => {
  const env = await setup([...windowsDocs(), ...linuxDocs()]);
  try {
    // a caller with the windows source only: the default reads what it may and says what it did not
    const r = await env.call('logons_by_account', byAccount('jdoe'), 'winonly');
    assert.equal(r.status, 'partial');
    assert.deepEqual([r.count.value, r.count.precision], [7, 'lower_bound']);
    assert.deepEqual([r.coverage.targets?.asked, r.coverage.targets?.notAttempted], [2, 1]);
    const d = await env.call('logons_by_account', byAccount('jdoe', { source: 'linux' }), 'winonly');
    assert.deepEqual([d.status, d.reason?.code], ['denied', 'scope_not_granted']);
    // a caller limited to some hosts may not ask by account, and may ask about those hosts only
    const a = await env.call('logons_by_account', byAccount('jdoe'), 'web');
    assert.deepEqual([a.status, a.reason?.code], ['denied', 'scope_not_granted']);
    const h = await env.call('logons_by_host', byHost('web-01', { source: 'linux' }), 'web');
    assert.equal(h.count.value, 29);
    const x = await env.call('logons_by_host', byHost('db-01', { source: 'linux' }), 'web');
    assert.deepEqual([x.status, x.reason?.code], ['denied', 'scope_not_granted']);
    const n = await env.call('logons_by_account', byAccount('jdoe'), 'nn');
    assert.deepEqual([n.status, n.reason?.code], ['denied', 'scope_not_granted']);
    assert.ok(n.reason?.message.includes('by account'), 'refused for the right reason');
  } finally { await env.close(); }
});

test('values are checked before anything is asked', async () => {
  const env = await setup(windowsDocs(), { noLinux: true });
  try {
    for (const a of ['', 'a b', 'a"b', 'a*', 'x\\y\\z', 'a@b@c', '@realm', 'jdoe@', '..\\x', 'a\u0000b']) {
      const r = await env.call('logons_by_account', byAccount(a));
      assert.equal(r.status, 'invalid_param', JSON.stringify(a));
    }
    for (const h of ['', 'web*', 'a b', 'web-01/../x', 'web"01', 'web-01?x=1']) {
      const r = await env.call('logons_by_host', byHost(h));
      assert.equal(r.status, 'invalid_param', JSON.stringify(h));
    }
    assert.equal((await env.call('logons_by_account', { account: 'jdoe', window: { last: '400d' } })).reason?.code, 'window_too_long');
    assert.equal((await env.call('logons_by_account', { account: 'jdoe', window: { last: '1d', start: JAN.start } })).reason?.code, 'invalid_window');
    assert.equal(env.fake.log.length, 0, 'nothing was sent to the source');
    assert.deepEqual(parseAccount('EXAMPLE\\jdoe'), { name: 'jdoe', domain: 'EXAMPLE', upn: null });
    assert.deepEqual(parseAccount('jdoe@example.local'), { name: 'jdoe', domain: null, upn: 'example.local' });
  } finally { await env.close(); }
});

test('read only: only search and point-in-time requests are sent, with fixed shapes, and every view is closed', async () => {
  const env = await setup([...windowsDocs(), ...linuxDocs()]);
  try {
    await env.call('logons_by_account', byAccount('jdoe'));
    await env.call('logons_by_host', byHost('web-01'));
    await env.call('logons_by_account', byAccount('EXAMPLE\\jdoe'));
    assert.ok(env.fake.log.length > 8);
    for (const l of env.fake.log) {
      const ok = (l.method === 'POST' && /^\/[A-Za-z0-9_.*,-]+\/_search$/.test(l.path))
        || (l.method === 'POST' && /^\/[A-Za-z0-9_.*,-]+\/_pit\?keep_alive=1m$/.test(l.path))
        || (l.method === 'POST' && l.path === '/_search' && typeof l.body?.pit?.id === 'string')
        || (l.method === 'DELETE' && l.path === '/_pit' && Object.keys(l.body).join() === 'id');
      assert.ok(ok, `${l.method} ${l.path}`);
      const text = JSON.stringify(l.body ?? {});
      assert.ok(!/script|_update|_delete|_bulk|_reindex/.test(text), text.slice(0, 200));
      if (l.body?.pit) assert.equal(l.body.pit.keep_alive, '1m');
    }
    assert.equal(env.fake.open.size, 0);
    assert.equal(env.fake.opened, 3 + 0, 'one point in time per Linux read');
  } finally { await env.close(); }
});

test('the source password never appears in an answer, an error or the audit log', async () => {
  const env = await setup(windowsDocs(), { noLinux: true });
  try {
    const ok = await env.call('logons_by_host', byHost('WEB01'));
    env.fake.opts.status = 401;
    const denied = await env.call('logons_by_host', byHost('WEB01'));
    for (const r of [ok, denied]) assert.ok(!JSON.stringify(r).includes(ES_PASS));
    assert.ok(!readFileSync(env.common.auditFile, 'utf8').includes(ES_PASS));
    assert.equal(denied.reason?.code, 'source_permission_denied');
  } finally { await env.close(); }
});

// ------------------------------------------------------------------ client and config

test('checkPage: every precondition of an exact page is checked', () => {
  const good = { timed_out: false, _shards: { total: 3, successful: 3, failed: 0 }, hits: { total: { value: 2, relation: 'eq' }, hits: [] } };
  assert.equal(checkPage(200, good).ok, true);
  const bad: Array<[string, unknown, number]> = [
    ['status', good, 503],
    ['timed out', { ...good, timed_out: true }, 200],
    ['shards failed', { ...good, _shards: { total: 3, successful: 2, failed: 1 } }, 200],
    ['no index', { ...good, _shards: { total: 0, successful: 0, failed: 0 } }, 200],
    ['relation', { ...good, hits: { total: { value: 2, relation: 'gte' }, hits: [] } }, 200],
    ['no total', { ...good, hits: { hits: [] } }, 200],
    ['terminated', { ...good, terminated_early: true }, 200],
    ['error body', { ...good, error: { type: 'x' } }, 200],
    ['not json', 'text', 200],
    ['array', [], 200],
  ];
  for (const [name, body, status] of bad) assert.equal(checkPage(status, body).ok, false, name);
  assert.equal(checkPage(200, { ...good, pit_id: 'x y' }).pitId, null, 'an id with odd characters is not used');
});

test('config: indices, keep-alive, the log line pattern and the credentials are checked', () => {
  const base = { common: commonConfig(tempDir()), elastic: { url: 'https://elastic.example.local:9200', apiKeyFile: '/run/secrets/key' }, logon: { windows: { index: 'winlogbeat-*' } } };
  assert.doesNotThrow(() => elasticConfigSchema.parse(base));
  const bad = (patch: Record<string, unknown>) => assert.throws(() => elasticConfigSchema.parse({ ...base, ...patch }));
  bad({ logon: { windows: { index: '../x' } } });
  bad({ logon: { windows: { index: 'a/b' } } });
  bad({ logon: { windows: { index: 'a?x=1' } } });
  bad({ logon: { windows: { index: 'a,,b' } } });
  bad({ logon: {} });
  bad({ logon: { linux: { index: 'f-*', pitKeepAlive: '10m' } } });
  bad({ logon: { linux: { index: 'f-*', pitKeepAlive: '1h' } } });
  bad({ logon: { linux: { index: 'f-*', regex: 'Accepted (\\S+) for (\\S+)' } } });
  bad({ logon: { linux: { index: 'f-*', regex: '(' } } });
  bad({ logon: { linux: { index: 'f-*', pageSize: 500, maxRecords: 100 } } });
  bad({ logon: { windows: { index: 'w-*', accountField: 'a b' } } });
  bad({ elastic: { url: 'http://elastic.example.local:9200', apiKeyFile: '/k' } });
  bad({ elastic: { url: 'https://elastic.example.local:9200' } });
  bad({ elastic: { url: 'https://elastic.example.local:9200', apiKeyFile: '/k', usernameFile: '/u', passwordFile: '/p' } });
  bad({ elastic: { url: ['https://user', 'pw'].join(':') + '@elastic.example.local:9200', apiKeyFile: '/k' } });
  assert.doesNotThrow(() => elasticConfigSchema.parse({ ...base, elastic: { url: 'https://elastic.example.local:9200', usernameFile: '/u', passwordFile: '/p' } }));
});

test('the example configuration loads', () => {
  const raw = JSON.parse(readFileSync(new URL('../config.example.json', import.meta.url), 'utf8'));
  const cfg = elasticConfigSchema.parse(raw);
  assert.equal(cfg.logon?.windows?.event, '4624');
  assert.equal(cfg.logon?.linux?.pitKeepAlive, '1m');
  assert.deepEqual(cfg.domainControllers, ['dc01', 'dc02']);
});

test('the example questions fit the tool schemas and cover every tool', () => {
  const cfg = elasticConfigSchema.parse(JSON.parse(readFileSync(new URL('../config.example.json', import.meta.url), 'utf8')));
  const defs = Object.fromEntries([...logonTools(cfg, {} as never), ...eventTools(cfg, {} as never)].map((t) => [t.name, t]));
  const qs = (JSON.parse(readFileSync(new URL('../../../examples/prompts/stage2.json', import.meta.url), 'utf8')).questions as Array<Record<string, unknown>>).filter((q) => q.server === 'elastic-logs');
  assert.deepEqual([...new Set(qs.map((q) => q.tool as string))].sort(), Object.keys(defs).sort());
  for (const q of qs) {
    const r = z.object(defs[q.tool as string]!.inputSchema).strict().safeParse(q.args);
    assert.ok(r.success, `${q.tool}: ${JSON.stringify(r.error?.issues)}`);
  }
});
