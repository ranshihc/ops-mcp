// windows-ad against fake directory servers (synthetic domains, accounts and groups only; TLS with a certificate made per run).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { once } from 'node:events';
import type { AddressInfo } from 'node:net';
import { z } from 'zod';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import { sha256Hex, toCaller } from '../../../shared/src/authz.ts';
import type { CommonConfig } from '../../../shared/src/config.ts';
import type { ToolResult } from '../../../shared/src/result.ts';
import { makeRuntime, runTool, startServer, type ToolDef } from '../../../shared/src/server.ts';
import { assertSchema, commonConfig, tempDir } from '../../../shared/tests/helpers.ts';
import { accountRow, agree, fileTime, flag, generalizedTime, latest } from '../src/ad.ts';
import { adClient, classify, type AdClient } from '../src/client.ts';
import { dnKey, isBelow, parseDn } from '../src/dn.ts';
import { adConfigSchema, controllerUrlOk, plainWarning, type AdConfig } from '../src/config.ts';
import { adTools } from '../src/tools.ts';
import { makeCert, startFakeLdap, type FakeEntry, type FakeLdap, type FilterTree } from './fake-ldap.ts';

const TOKEN_OPS = 'test-token-ops-0123456789abcdef';
const TOKEN_STAFF = 'test-token-staff-0123456789abcdef';
const TOKEN_STAFF_GROUPS = 'test-token-sg-0123456789abcdef';
const TOKEN_NONE = 'test-token-none-0123456789abcdef';
const BIND_DN = 'CN=svc-reader,OU=Service Accounts,DC=corp,DC=example,DC=local';
const BIND_PASS = 'test-ad-password-not-real';
const BASE = 'DC=corp,DC=example,DC=local';
const STAFF = `OU=Staff,${BASE}`;
const SVC = `OU=Service Accounts,${BASE}`;
const GROUPS = `OU=Groups,${BASE}`;
const HELPDESK = `CN=Helpdesk,${GROUPS}`;
const NTDS = (dc: string) => `CN=NTDS Settings,CN=${dc},CN=Servers,CN=Default-First-Site-Name,CN=Sites,CN=Configuration,${BASE}`;
const CERT = makeCert();

const ft = (iso: string) => String((BigInt(Date.parse(iso)) + 11_644_473_600_000n) * 10_000n);
const gen = (d: Date) => d.toISOString().replace(/[-:T]/g, '').slice(0, 14) + '.0Z';

function user(sam: string, ou: string, extra: Record<string, string[]> = {}): FakeEntry {
  return {
    dn: `CN=${sam},${ou}`,
    attrs: {
      objectClass: ['top', 'person', 'organizationalPerson', 'user'], objectCategory: ['person'],
      sAMAccountName: [sam], userPrincipalName: [`${sam}@corp.example.local`], displayName: [`${sam[0]!.toUpperCase()}${sam.slice(1)} Test`], cn: [sam],
      userAccountControl: ['512'], 'msDS-User-Account-Control-Computed': ['0'], badPwdCount: ['0'],
      lastLogon: [ft('2026-12-08T01:00:00Z')], lastLogonTimestamp: [ft('2026-12-01T01:00:00Z')], pwdLastSet: [ft('2026-10-01T00:00:00Z')],
      accountExpires: ['9223372036854775807'], 'msDS-UserPasswordExpiryTimeComputed': [ft('2027-01-01T00:00:00Z')],
      whenCreated: ['20240101000000.0Z'], whenChanged: ['20261201000000.0Z'], ...extra,
    },
  };
}
function group(cn: string, ou: string, members: string[], extra: Record<string, string[]> = {}): FakeEntry {
  return { dn: `CN=${cn},${ou}`, attrs: { objectClass: ['top', 'group'], objectCategory: ['group'], sAMAccountName: [cn], cn: [cn], member: members, ...extra } };
}

/** the same synthetic directory on every controller (a test changes one controller's copy) */
function directory(): FakeEntry[] {
  return [
    { dn: BASE, attrs: { objectClass: ['top', 'domain'], fSMORoleOwner: [NTDS('dc01')] } },
    user('alice', STAFF, { memberOf: [HELPDESK] }),
    user('bob', STAFF, { memberOf: [HELPDESK] }),
    user('carol', SVC, { userAccountControl: ['66048'], memberOf: [HELPDESK] }),
    user('dave', STAFF, { userAccountControl: ['514'] }),
    user('dup', STAFF), user('dup', SVC),
    user('erin', STAFF, { userPrincipalName: ['erin@corp.example.local'], displayName: ['password=hunter2 Erin'] }),
    group('Helpdesk', GROUPS, [`CN=alice,${STAFF}`, `CN=bob,${STAFF}`, `CN=carol,${SVC}`, `CN=Helpdesk-Tier2,${GROUPS}`, 'CN=ws-01,OU=Computers,' + BASE]),
    group('Helpdesk-Tier2', GROUPS, [], { memberOf: [HELPDESK] }),
    group('Twin', GROUPS, []), group('Twin', STAFF, []),
  ];
}

interface Env {
  fakes: Record<string, FakeLdap>;
  cfg: AdConfig;
  common: CommonConfig;
  setNow(ms: number): void;
  call(name: string, args: Record<string, unknown>, who?: number): Promise<ToolResult>;
  tools: Record<string, ToolDef>;
  client: AdClient;
  ops(): Array<{ dc: string; secure?: boolean; op: string; base?: string; filter?: FilterTree; attrs?: string[]; sizeLimit?: number; paged?: { size: number; cookie: string } }>;
  close(): Promise<void>;
}

async function setup(over: {
  mode?: 'ldaps' | 'starttls' | 'plain'; cfg?: Partial<AdConfig>; ldap?: Partial<AdConfig['ldap']>; down?: string[]; tweak?: (dc: string, entries: FakeEntry[]) => void;
  fake?: (dc: string) => Partial<Parameters<typeof startFakeLdap>[0]>; trust?: boolean; many?: boolean; dcs?: string[];
} = {}): Promise<Env> {
  const mode = over.mode ?? 'ldaps';
  const fakes: Record<string, FakeLdap> = {};
  const names = over.dcs ?? ['dc01', 'dc02'];
  for (const dc of names) {
    const entries = directory();
    over.tweak?.(dc, entries);
    fakes[dc] = await startFakeLdap({
      mode, entries, tls: CERT, bindDn: BIND_DN, bindPassword: BIND_PASS,
      rootDse: {
        dnsHostName: [`${dc}.corp.example.local`], dsServiceName: [NTDS(dc)], currentTime: [gen(new Date(Date.now() + (dc === 'dc02' ? 90_000 : 0)))],
        isSynchronized: ['TRUE'], domainControllerFunctionality: ['7'],
      },
      ...(over.fake?.(dc) ?? {}),
    });
  }
  const dir = tempDir();
  writeFileSync(join(dir, 'user'), BIND_DN);
  writeFileSync(join(dir, 'pass'), BIND_PASS);
  const common: CommonConfig = commonConfig(dir, {
    callers: [
      { name: 'ops', tokenSha256: sha256Hex(TOKEN_OPS), tools: ['*'], scopes: { ous: ['*'] } },
      { name: 'staff-team', tokenSha256: sha256Hex(TOKEN_STAFF), tools: ['account_status', 'account_search', 'group_members'], scopes: { ous: ['staff'] } },
      { name: 'staff-groups', tokenSha256: sha256Hex(TOKEN_STAFF_GROUPS), tools: ['group_members', 'account_status'], scopes: { ous: ['staff', 'groups'] } },
      { name: 'no-scope', tokenSha256: sha256Hex(TOKEN_NONE), tools: ['*'], scopes: {} },
    ],
  });
  const security = mode;
  const cfg = adConfigSchema.parse({
    common,
    ldap: {
      usernameFile: join(dir, 'user'), passwordFile: join(dir, 'pass'), security, requestTimeoutMs: 3000, connectTimeoutMs: 2000,
      ...(mode === 'plain' ? { plainLdapHosts: ['127.0.0.1'] } : {}), ...(over.ldap ?? {}),
    },
    domains: {
      corp: { baseDn: BASE, controllers: Object.fromEntries(names.map((dc) => [dc, { url: over.down?.includes(dc) ? fakes[dc]!.url.replace(/:\d+$/, ':1') : fakes[dc]!.url }])) },
      ...(over.many ? { other: { baseDn: 'DC=other,DC=example,DC=local', controllers: { dc09: { url: fakes.dc01!.url } } } } : {}),
    },
    ous: { staff: { domain: 'corp', dn: STAFF }, 'service-accounts': { domain: 'corp', dn: SVC }, groups: { domain: 'corp', dn: GROUPS } },
    ...(over.cfg ?? {}),
  });
  let now = Date.now();
  const client = adClient(cfg, { tlsOptions: over.trust === false ? {} : { ca: CERT.cert }, now: () => now });
  const rt = makeRuntime(common);
  const tools = Object.fromEntries(adTools(cfg, client).map((t) => [t.name, t])) as Record<string, ToolDef>;
  const call = async (name: string, args: Record<string, unknown>, who = 0): Promise<ToolResult> => {
    const r = await runTool(tools[name]!, args, toCaller(common.callers[who]!), common, rt);
    assertSchema(r);
    const text = JSON.stringify(r);
    assert.ok(!text.includes(BIND_PASS) && !text.includes('svc-reader') && !text.includes('hunter2'), 'credentials and masked text never appear');
    return r;
  };
  return {
    fakes, cfg, common, tools, client, call, setNow: (ms) => { now = ms; },
    ops: () => Object.entries(fakes).flatMap(([dc, f]) => f.ops.map((o) => ({ dc, ...o }))),
    close: async () => { for (const f of Object.values(fakes)) await f.close(); },
  };
}

/** a filter with attribute names in lower case, for comparing (the directory does not care about their case) */
const norm = (f: FilterTree): unknown => {
  switch (f[0]) {
    case 'and': case 'or': return [f[0], f[1].map(norm)];
    case 'not': return ['not', norm(f[1])];
    case 'eq': return ['eq', f[1].toLowerCase(), f[2]];
    case 'sub': return ['sub', f[1].toLowerCase(), f[2], f[3], f[4]];
    case 'pres': return ['pres', f[1].toLowerCase()];
    case 'ge': return ['ge', f[1].toLowerCase(), f[2]];
    case 'ext': return ['ext', f[1], f[2].toLowerCase(), f[3]];
  }
};
const CLASS = [['eq', 'objectcategory', 'person'], ['eq', 'objectclass', 'user']];

const fact = (r: ToolResult, i = 0) => r.facts[i] as Record<string, unknown>;
const controllers = (r: ToolResult) => fact(r).controllers as Array<Record<string, unknown>>;

test('values: FILETIME, GeneralizedTime, flags, agreement', () => {
  assert.equal(fileTime(ft('2026-12-08T01:00:00Z')), '2026-12-08T01:00:00.000Z');
  for (const v of ['0', '9223372036854775807', null, 'x', '-5', '99999999999999999999']) assert.equal(fileTime(v), null, String(v));
  assert.equal(generalizedTime('20261209120000.0Z'), '2026-12-09T12:00:00.000Z');
  for (const v of ['20261309120000.0Z', '20260230120000.0Z', 'yesterday', null, '20261209250000.0Z']) assert.equal(generalizedTime(v), null, String(v));
  assert.equal(flag('2', 2), 'yes');
  assert.equal(flag('512', 2), 'no');
  assert.equal(flag(null, 2), 'unknown');
  assert.equal(flag('abc', 2), 'unknown');
  assert.equal(agree(['yes', 'yes']), 'yes');
  assert.equal(agree(['yes', 'no']), 'differs');
  assert.equal(latest([null, '2026-01-01T00:00:00.000Z', '2026-03-01T00:00:00.000Z']), '2026-03-01T00:00:00.000Z');
  assert.equal(latest([null]), null);
});

test('accountRow: a value that was not returned is unknown, never a default that sounds like an answer', () => {
  const bare = accountRow({ dn: 'CN=x', attrs: { sAMAccountName: ['x'] } });
  assert.equal(bare.enabled, 'unknown');
  assert.equal(bare.locked, 'unknown');
  assert.equal(bare.passwordExpired, 'unknown');
  assert.equal(bare.mustChangePassword, 'unknown');
  assert.equal(bare.lastLogon, null);
  const r = accountRow({ dn: 'CN=y', attrs: { userAccountControl: ['514'], 'msDS-User-Account-Control-Computed': [String(0x10 | 0x800000)], pwdLastSet: ['0'], lockoutTime: [ft('2026-12-01T00:00:00Z')] } });
  assert.equal(r.enabled, 'no');
  assert.equal(r.locked, 'yes');
  assert.equal(r.passwordExpired, 'yes');
  assert.equal(r.mustChangePassword, 'yes');
  assert.equal(r.passwordLastSet, null);
});

test('configuration: urls must match the TLS mode, OUs must be below their domain, the example is valid', () => {
  assert.equal(controllerUrlOk('ldaps://dc01.example.local', 'ldaps'), true);
  assert.equal(controllerUrlOk('ldaps://dc01.example.local:636', 'ldaps'), true);
  assert.equal(controllerUrlOk('ldap://dc01.example.local', 'ldaps'), false, 'no plain LDAP in ldaps mode');
  assert.equal(controllerUrlOk('ldaps://dc01.example.local', 'starttls'), false);
  assert.equal(controllerUrlOk('ldap://dc01.example.local:389', 'starttls'), true);
  for (const bad of [['ldaps://user', ':pw@dc01'].join(''), 'ldaps://dc01/path', 'ldaps://dc01:99999', 'https://dc01', 'ldaps://']) assert.equal(controllerUrlOk(bad, 'ldaps'), false, bad);
  const ex = JSON.parse(readFileSync(new URL('../config.example.json', import.meta.url), 'utf8'));
  assert.ok(adConfigSchema.safeParse(ex).success, 'example config');
  const plain = structuredClone(ex);
  plain.domains.corp.controllers.dc01.url = 'ldap://dc01.corp.example.local';
  assert.equal(adConfigSchema.safeParse(plain).success, false, 'ldap:// with ldaps security');
  const outside = structuredClone(ex);
  outside.ous.staff.dn = 'OU=Staff,DC=elsewhere,DC=local';
  assert.equal(adConfigSchema.safeParse(outside).success, false, 'OU outside its domain');
  const unknown = structuredClone(ex);
  unknown.ous.staff.domain = 'nope';
  assert.equal(adConfigSchema.safeParse(unknown).success, false, 'OU of an unknown domain');
  const extra = structuredClone(ex);
  extra.ldap.allowInsecure = true;
  assert.equal(adConfigSchema.safeParse(extra).success, false, 'no switch for insecure LDAP exists');
});

test('configuration: plain LDAP only with security plain and every controller host named in plainLdapHosts', () => {
  const ex = JSON.parse(readFileSync(new URL('../config.example.json', import.meta.url), 'utf8'));
  const plain = (hosts: string[] | undefined, urls: [string, string] = ['ldap://dc01.corp.example.local', 'ldap://dc02.corp.example.local:389']) => {
    const c = structuredClone(ex);
    c.ldap.security = 'plain';
    if (hosts !== undefined) c.ldap.plainLdapHosts = hosts;
    c.domains.corp.controllers.dc01.url = urls[0];
    c.domains.corp.controllers.dc02.url = urls[1];
    return adConfigSchema.safeParse(c);
  };
  const okc = plain(['dc01.corp.example.local', 'DC02.corp.example.local']);
  assert.ok(okc.success, 'both controller hosts named (case ignored)');
  assert.match(plainWarning(okc.data!) ?? '', /plain LDAP.*unencrypted/);
  assert.equal(plainWarning(adConfigSchema.parse(ex)), null, 'no warning with TLS');
  assert.equal(plain(undefined).success, false, 'security plain without plainLdapHosts');
  assert.equal(plain(['dc01.corp.example.local']).success, false, 'a controller host that is not named');
  assert.equal(plain(['dc01.corp.example.local', 'dc02.corp.example.local', 'dc03.corp.example.local']).success, false, 'a named host that is no controller');
  assert.equal(plain(['dc01.corp.example.local', 'dc02.corp.example.local'], ['ldaps://dc01.corp.example.local', 'ldap://dc02.corp.example.local']).success, false, 'an ldaps:// url with security plain');
  assert.equal(plain(['dc01.corp.example', 'dc02.corp.example.local']).success, false, 'a host name that is only a prefix');
  assert.equal(plain([]).success, false, 'an empty list');
  const tlsWithList = structuredClone(ex);
  tlsWithList.ldap.plainLdapHosts = ['dc01.corp.example.local'];
  assert.equal(adConfigSchema.safeParse(tlsWithList).success, false, 'plainLdapHosts with ldaps');
  const st = structuredClone(ex);
  st.ldap.security = 'starttls';
  st.ldap.plainLdapHosts = ['dc01.corp.example.local', 'dc02.corp.example.local'];
  st.domains.corp.controllers.dc01.url = 'ldap://dc01.corp.example.local';
  st.domains.corp.controllers.dc02.url = 'ldap://dc02.corp.example.local';
  assert.equal(adConfigSchema.safeParse(st).success, false, 'plainLdapHosts with starttls');
  assert.equal(controllerUrlOk('ldap://dc01.example.local', 'plain'), true);
  assert.equal(controllerUrlOk('ldaps://dc01.example.local', 'plain'), false);
});

test('plain LDAP (security plain): no TLS, only bind, search and unbind arrive, and the answers are the same', async () => {
  const e = await setup({ mode: 'plain' });
  try {
    const r = await e.call('account_status', { account: 'alice' });
    assert.equal(r.status, 'ok');
    const s = await e.call('account_search', { query: 'ali' });
    assert.equal(s.status, 'ok');
    for (const dc of ['dc01', 'dc02']) {
      const ops = e.fakes[dc]!.ops;
      assert.ok(ops.length > 0);
      assert.ok(ops.every((o) => ['bind', 'search', 'unbind'].includes(o.op)), `${dc}: ${ops.map((o) => o.op).join(',')}`);
      assert.ok(ops.every((o) => o.secure !== true), `${dc}: nothing went over TLS`);
    }
  } finally { await e.close(); }
});

test('account_status: every controller is asked; the state comes with each controller\'s own values', async () => {
  const e = await setup();
  try {
    const r = await e.call('account_status', { account: 'alice' });
    assert.equal(r.status, 'ok');
    assert.equal(r.count.value, 1);
    assert.equal(r.count.precision, 'exact');
    assert.equal(r.coverage.source, 'full');
    assert.deepEqual([r.coverage.targets?.asked, r.coverage.targets?.queried, r.coverage.targets?.failed], [2, 2, 0]);
    const a = fact(r);
    assert.equal(a.sAMAccountName, 'alice');
    assert.equal(a.userPrincipalName, 'alice@corp.example.local');
    assert.equal(a.enabled, 'yes');
    assert.equal(a.locked, 'no');
    assert.equal(a.passwordExpired, 'no');
    assert.equal(a.passwordNeverExpires, 'no');
    assert.equal(a.lastLogon, '2026-12-08T01:00:00.000Z');
    assert.equal(a.passwordExpiresAt, '2027-01-01T00:00:00.000Z');
    assert.equal(a.controllersAgree, true);
    assert.equal(controllers(r).length, 2);
    assert.equal(e.fakes.dc01!.binds, 1);
    assert.equal(e.fakes.dc02!.binds, 1);
    assert.equal(r.time.kind, 'snapshot');
    assert.ok(r.limitations.some((l) => l.includes('lastLogonTimestamp')));
  } finally { await e.close(); }
});

test('account_status: a lock or logon time that differs between controllers is reported, not averaged away', async () => {
  const e = await setup({
    tweak: (dc, ents) => {
      const b = ents.find((x) => x.dn === `CN=bob,${STAFF}`)!;
      if (dc === 'dc01') { b.attrs['msDS-User-Account-Control-Computed'] = ['16']; b.attrs.badPwdCount = ['5']; }
      if (dc === 'dc02') b.attrs.lastLogon = [ft('2026-12-08T20:00:00Z')];
    },
  });
  try {
    const r = await e.call('account_status', { account: 'bob' });
    assert.equal(r.status, 'ok');
    const a = fact(r);
    assert.equal(a.locked, 'differs');
    assert.equal(a.controllersAgree, false);
    assert.equal(a.lastLogon, '2026-12-08T20:00:00.000Z', 'the latest logon of the controllers');
    const by = Object.fromEntries(controllers(r).map((c) => [c.controller as string, c]));
    assert.equal(by.dc01!.locked, 'yes');
    assert.equal(by.dc01!.badPwdCount, 5);
    assert.equal(by.dc02!.locked, 'no');
    assert.ok(r.limitations.some((l) => l.includes('disagree')));
  } finally { await e.close(); }
});

test('account_status: disabled, never-expiring, and a missing computed attribute is unknown (not "not locked")', async () => {
  const e = await setup({
    tweak: (_dc, ents) => { delete ents.find((x) => x.dn === `CN=dave,${STAFF}`)!.attrs['msDS-User-Account-Control-Computed']; },
  });
  try {
    const d = fact(await e.call('account_status', { account: 'dave' }));
    assert.equal(d.enabled, 'no');
    assert.equal(d.locked, 'unknown');
    assert.equal(d.passwordExpired, 'unknown');
    const c = fact(await e.call('account_status', { account: 'carol' }));
    assert.equal(c.passwordNeverExpires, 'yes');
  } finally { await e.close(); }
});

test('account_status: user principal name, and not found on every controller is a complete "no such account"', async () => {
  const e = await setup();
  try {
    assert.equal(fact(await e.call('account_status', { account: 'alice@corp.example.local' })).sAMAccountName, 'alice');
    const r = await e.call('account_status', { account: 'nobody' });
    assert.equal(r.status, 'not_found');
    assert.equal(r.count.value, 0);
    assert.equal(r.count.precision, 'exact');
    assert.equal(r.reason?.code, 'account_not_found');
    assert.equal(r.coverage.source, 'full');
    assert.match(r.reason!.message, /not proof/);
  } finally { await e.close(); }
});

test('account_status: found on one controller only is said so; a controller that is down makes "not found" a lower bound', async () => {
  const e = await setup({ tweak: (dc, ents) => { if (dc === 'dc02') ents.splice(ents.findIndex((x) => x.dn === `CN=alice,${STAFF}`), 1); } });
  try {
    const r = await e.call('account_status', { account: 'alice' });
    assert.equal(r.status, 'ok');
    assert.equal(fact(r).foundOnControllers, 1);
    assert.equal(fact(r).controllersAgree, false);
    assert.ok(r.limitations.some((l) => l.includes('1 of the 2 controllers')));
  } finally { await e.close(); }
  const d = await setup({ down: ['dc02'] });
  try {
    const r = await d.call('account_status', { account: 'nobody' });
    assert.equal(r.status, 'partial');
    assert.equal(r.count.value, 0);
    assert.equal(r.count.precision, 'lower_bound');
    assert.equal(r.coverage.source, 'partial');
    assert.equal(r.coverage.targets?.failed, 1);
    const ok = await d.call('account_status', { account: 'alice' });
    assert.equal(ok.status, 'partial');
    assert.equal(fact(ok).controllersAnswered, 1);
    assert.deepEqual(controllers(ok).find((c) => c.controller === 'dc02'), { controller: 'dc02', queried: false, error: 'source_unreachable' });
  } finally { await d.close(); }
});

test('account_status: no controller answering is a failure with the reason, never "not found"', async () => {
  const e = await setup({ down: ['dc01', 'dc02'] });
  try {
    const r = await e.call('account_status', { account: 'alice' });
    assert.equal(r.status, 'failed');
    assert.equal(r.reason?.code, 'source_unreachable');
    assert.equal(r.facts.length, 2);
  } finally { await e.close(); }
});

test('account_status: two accounts for one name is ambiguous, with the candidates', async () => {
  const e = await setup();
  try {
    const r = await e.call('account_status', { account: 'dup' });
    assert.equal(r.status, 'ambiguous');
    assert.equal(r.facts.length, 2);
  } finally { await e.close(); }
});

test('input: wildcards and filter syntax are refused or escaped; the filter is a fixed template', async () => {
  const e = await setup();
  try {
    for (const bad of ['*', 'a*', 'a)(objectClass=*', 'a=b', 'CORP\\alice', 'a,b', '', ' ', 'x'.repeat(300)]) {
      const r = await e.call('account_status', { account: bad });
      assert.equal(r.status, 'invalid_param', JSON.stringify(bad));
    }
    assert.equal(e.ops().length, 0, 'a refused value never reaches the directory');
    // characters that are allowed but special in a filter are escaped
    const r = await e.call('account_status', { account: 'a)(b' });
    assert.equal(r.status, 'not_found');
    assert.deepEqual(norm(e.ops().find((o) => o.op === 'search')!.filter!), ['and', [...CLASS, ['eq', 'samaccountname', 'a)(b']]], 'the value is one literal in the template');
    const s = await e.call('account_search', { query: 'a)(|(cn=*' });
    assert.equal(s.status, 'ok');
    assert.equal(s.facts.length, 0);
    const q = 'a)(|(cn=*';
    assert.deepEqual(norm(e.fakes.dc01!.ops.filter((o) => o.op === 'search').at(-1)!.filter!), ['and', [...CLASS, ['or', ['samaccountname', 'userprincipalname', 'displayname', 'cn'].map((a) => ['sub', a, q, [], null])]]], 'a star or bracket typed by the caller stays inside the value');
  } finally { await e.close(); }
});

test('caller scope: the search base is the permitted OU; an account outside it is not found; no scope is denied', async () => {
  const e = await setup();
  try {
    assert.equal((await e.call('account_status', { account: 'carol' }, 0)).status, 'ok');
    const out = await e.call('account_status', { account: 'carol' }, 1);
    assert.equal(out.status, 'not_found');
    assert.ok(out.limitations.some((l) => l.includes('OUs this caller may read')));
    const bases = e.ops().filter((o) => o.op === 'search').map((o) => o.base);
    assert.ok(bases.includes(BASE) && bases.includes(STAFF), [...new Set(bases)].join(' | '));
    assert.equal((await e.call('account_status', { account: 'alice' }, 1)).status, 'ok');
    const none = await e.call('account_status', { account: 'alice' }, 3);
    assert.equal(none.status, 'denied');
    assert.equal(none.reason?.code, 'scope_not_granted');
    const before = e.ops().length;
    assert.equal((await e.call('domain_controllers', {}, 1)).reason?.code, 'tool_not_granted');
    assert.equal(e.ops().length, before, 'a refused call never reaches the directory');
  } finally { await e.close(); }
});

test('account_search: by the start of a name, with a limit; more than the limit is a lower bound', async () => {
  const e = await setup();
  try {
    const r = await e.call('account_search', { query: 'ali' });
    assert.equal(r.status, 'ok');
    assert.equal(r.facts.length, 1);
    assert.equal(fact(r).sAMAccountName, 'alice');
    assert.equal(fact(r).enabled, 'yes');
    assert.equal(r.count.precision, 'exact');
    assert.equal(e.fakes.dc02!.binds, 0, 'one controller answers');
    assert.equal((await e.call('account_search', { query: 'Dav' })).facts.length, 1, 'display name, any case');
    assert.equal(fact(await e.call('account_search', { query: 'dave@corp' })).sAMAccountName, 'dave');
    const many = await e.call('account_search', { query: 'a', limit: 1 });
    assert.equal(many.status, 'invalid_param', 'at least two characters');
    const lim = await e.call('account_search', { query: 'er', limit: 1 });
    assert.equal(lim.facts.length, 1);
    const wide = await e.call('account_search', { query: 'dup', limit: 1 });
    assert.equal(wide.status, 'partial');
    assert.equal(wide.count.precision, 'lower_bound');
    assert.equal(wide.coverage.truncated.byRows, true);
    assert.equal((await e.call('account_search', { query: 'dup', limit: 5 })).facts.length, 2);
    assert.equal((await e.call('account_search', { query: 'ali', limit: 0 })).status, 'invalid_param');
    assert.equal((await e.call('account_search', { query: 'ali', limit: 101 })).status, 'invalid_param');
    // a staff-only caller does not see a service account
    assert.equal((await e.call('account_search', { query: 'car' }, 1)).facts.length, 0);
    assert.equal((await e.call('account_search', { query: 'car' }, 0)).facts.length, 1);
  } finally { await e.close(); }
});

test('account_search: the next controller is used only when the first fails, and the answer says so', async () => {
  const e = await setup({ down: ['dc01'] });
  try {
    const r = await e.call('account_search', { query: 'ali' });
    assert.equal(r.status, 'ok');
    assert.equal(r.facts.length, 1);
    assert.ok(r.limitations.some((l) => l.includes('dc01') && l.includes('did not answer')));
    assert.ok(r.limitations.some((l) => l.includes('controller dc02')));
  } finally { await e.close(); }
});

test('a rejected bind is not repeated: no controller is bound again for a while (the account is one account for all of them)', async () => {
  const e = await setup({ ldap: { bindFailureCooldownSec: 600 } });
  try {
    e.fakes.dc01!.options.bindPassword = 'changed-on-the-server';
    const r = await e.call('account_search', { query: 'ali' });
    assert.equal(r.status, 'failed');
    assert.equal(r.reason?.code, 'source_auth_rejected');
    assert.equal(e.fakes.dc01!.binds, 1);
    assert.equal(e.fakes.dc02!.binds, 0, 'the same account is not tried on the next controller');
    const again = await e.call('account_search', { query: 'ali' });
    assert.equal(again.reason?.code, 'source_auth_paused');
    const st = await e.call('account_status', { account: 'alice' });
    assert.equal(st.status, 'failed');
    assert.equal(st.reason?.code, 'source_auth_paused');
    assert.equal(e.fakes.dc01!.binds, 1, 'no second bind during the cooldown');
    assert.equal(e.fakes.dc02!.binds, 0, 'and none on another controller');
    e.setNow(Date.now() + 601_000);
    e.fakes.dc01!.options.bindPassword = BIND_PASS;
    assert.equal((await e.call('account_search', { query: 'ali' })).status, 'ok', 'after the cooldown the controller is bound again');
    assert.equal(e.fakes.dc01!.binds, 2);
  } finally { await e.close(); }
});

test('group_members: direct users, nested groups listed but not expanded, other member objects not counted as users', async () => {
  const e = await setup();
  try {
    const r = await e.call('group_members', { group: 'Helpdesk' });
    assert.equal(r.status, 'ok');
    assert.equal(r.count.value, 3);
    assert.equal(r.count.precision, 'exact');
    assert.equal(r.count.population, 'direct user members');
    assert.deepEqual(r.facts.filter((x) => (x as { kind: string }).kind === 'member').map((x) => (x as { sAMAccountName: string }).sAMAccountName), ['alice', 'bob', 'carol']);
    assert.deepEqual(r.facts.filter((x) => (x as { kind: string }).kind === 'nested_group').map((x) => (x as { name: string }).name), ['Helpdesk-Tier2']);
    assert.equal(fact(r).kind, 'group');
    assert.ok(r.limitations.some((l) => l.includes('primary group')));
    assert.equal((await e.call('group_members', { group: 'Helpdesk-Tier2' })).count.value, 0);
    const none = await e.call('group_members', { group: 'Nope' });
    assert.equal(none.status, 'not_found');
    assert.equal((await e.call('group_members', { group: 'Twin' })).status, 'ambiguous');
    const lim = await e.call('group_members', { group: 'Helpdesk', limit: 2 });
    assert.equal(lim.status, 'partial');
    assert.equal(lim.count.value, 2);
    assert.equal(lim.count.precision, 'lower_bound');
    assert.equal(lim.coverage.truncated.byRows, true);
  } finally { await e.close(); }
});

test('group_members: a caller limited to some OUs gets only what it may read, and the count says it can be lower', async () => {
  const e = await setup();
  try {
    assert.equal((await e.call('group_members', { group: 'Helpdesk' }, 1)).reason?.code, 'group_not_found', 'the group itself is outside the staff OU');
    const r = await e.call('group_members', { group: 'Helpdesk' }, 2);
    assert.equal(r.status, 'ok');
    assert.deepEqual(r.facts.filter((x) => (x as { kind: string }).kind === 'member').map((x) => (x as { sAMAccountName: string }).sAMAccountName), ['alice', 'bob']);
    assert.ok(r.limitations.some((l) => l.includes('lower than the real membership')));
  } finally { await e.close(); }
});

test('domain_controllers: reachability, host name, PDC emulator, clock difference; a controller down is a partial answer', async () => {
  const e = await setup();
  try {
    const r = await e.call('domain_controllers', {});
    assert.equal(r.status, 'ok');
    assert.equal(r.count.value, 2);
    const by = Object.fromEntries(r.facts.map((x) => [(x as { controller: string }).controller, x as Record<string, unknown>]));
    assert.equal(by.dc01!.holdsPdcEmulator, 'yes');
    assert.equal(by.dc02!.holdsPdcEmulator, 'no');
    assert.equal(by.dc01!.dnsHostName, 'dc01.corp.example.local');
    assert.ok(Math.abs(by.dc01!.clockSkewSeconds as number) <= 3, String(by.dc01!.clockSkewSeconds));
    assert.ok(Math.abs((by.dc02!.clockSkewSeconds as number) - 90) <= 3, String(by.dc02!.clockSkewSeconds));
    assert.equal(by.dc01!.isSynchronized, 'TRUE');
  } finally { await e.close(); }
  const d = await setup({ down: ['dc02'] });
  try {
    const r = await d.call('domain_controllers', {});
    assert.equal(r.status, 'partial');
    assert.equal(r.count.value, 1);
    assert.equal(r.coverage.targets?.failed, 1);
    assert.deepEqual(r.facts.find((x) => (x as { controller: string }).controller === 'dc02'), { kind: 'controller', controller: 'dc02', reachable: false, error: 'source_unreachable' });
  } finally { await d.close(); }
});

// rc.17 domain_controllers: the controllers the directory registers (SERVER_TRUST_ACCOUNT) compared with the configured ones
const DC_OU = `OU=Domain Controllers,${BASE}`;
const computer = (cn: string, uac: string, dns: string | null = `${cn.toLowerCase()}.corp.example.local`): FakeEntry => ({
  dn: `CN=${cn},${DC_OU}`,
  attrs: { objectClass: ['top', 'person', 'organizationalPerson', 'user', 'computer'], objectCategory: ['computer'], cn: [cn], userAccountControl: [uac], ...(dns ? { dNSHostName: [dns] } : {}) },
});
/** dc01 and dc02 registered (532480 = SERVER_TRUST_ACCOUNT + TRUSTED_FOR_DELEGATION), a workstation (4096) and a read-only controller
 *  (WORKSTATION_TRUST_ACCOUNT + PARTIAL_SECRETS_ACCOUNT), which are not domain controllers in the sense of the filter */
const registeredDcs = (extra: FakeEntry[] = []) => (_dc: string, entries: FakeEntry[]) => {
  entries.push(computer('DC01', '532480'), computer('DC02', '532480'), computer('WS-01', '4096'), computer('RODC01', '83890176'), ...extra);
};
const isDcSearch = (o: { op: string; filter?: FilterTree }) => o.op === 'search' && JSON.stringify(o.filter ?? '').includes('1.2.840.113556.1.4.803');
const OLD_DC_SENTENCE = 'only the configured controllers are listed; others of the domain are not discovered';
/** the answer without the values that change from run to run (times) */
const stable = (r: ToolResult) => ({
  status: r.status, count: r.count, coverage: r.coverage,
  facts: r.facts.map((f) => { const { answeredInMs, serverTime, clockSkewSeconds, ...rest } = f as Record<string, unknown>; void answeredInMs; void serverTime; void clockSkewSeconds; return rest; }),
});

test('rc.17 domain_controllers: every registered controller is configured: no limitation sentence about others; one search, no extra bind', async () => {
  const e = await setup({ tweak: registeredDcs() });
  try {
    const r = await e.call('domain_controllers', {});
    assert.equal(r.status, 'ok');
    assert.equal(r.count.value, 2);
    assert.ok(!r.limitations.includes(OLD_DC_SENTENCE), r.limitations.join(' | '));
    assert.ok(!r.limitations.some((l) => l.startsWith('the directory lists')), r.limitations.join(' | '));
    const dcSearches = e.ops().filter(isDcSearch);
    assert.ok(dcSearches.length >= 1 && dcSearches.length <= 2, String(dcSearches.length));
    for (const o of dcSearches) {
      assert.deepEqual(norm(o.filter!), ['and', [['eq', 'objectcategory', 'computer'], ['ext', '1.2.840.113556.1.4.803', 'useraccountcontrol', '8192']]]);
      assert.deepEqual(o.attrs, ['dNSHostName', 'cn']);
      assert.equal(o.base, BASE);
      assert.equal(o.sizeLimit, 51);
    }
    assert.equal(e.fakes.dc01!.binds + e.fakes.dc02!.binds, 2, 'one bind per controller, as before');
  } finally { await e.close(); }
  // one controller at a time: the second session does not read the list again
  const one = await setup({ tweak: registeredDcs(), ldap: { concurrency: 1 } });
  try {
    await one.call('domain_controllers', {});
    assert.equal(one.ops().filter(isDcSearch).length, 1);
  } finally { await one.close(); }
});

test('rc.17 domain_controllers: a registered controller that is not configured is named; the other fields do not change', async () => {
  const base = await setup({ tweak: registeredDcs() });
  const e = await setup({ tweak: registeredDcs([computer('DC03', '532480', 'DC03.corp.example.local'), computer('DC04', '8192', null)]) });
  try {
    const before = await base.call('domain_controllers', {});
    const r = await e.call('domain_controllers', {});
    assert.ok(!r.limitations.includes(OLD_DC_SENTENCE));
    assert.ok(r.limitations.includes('the directory lists 4 domain controllers; 2 of them are configured here; not configured, so not asked: DC03.corp.example.local, DC04'), r.limitations.join(' | '));
    assert.deepEqual(stable(r), stable(before));
  } finally { await base.close(); await e.close(); }
  // a configured controller known only by an IP address that did not answer: whether it is one of the registered is unsure
  const down = await setup({ down: ['dc02'], tweak: registeredDcs([computer('DC03', '532480')]) });
  try {
    const r = await down.call('domain_controllers', {});
    assert.equal(r.status, 'partial');
    assert.ok(r.limitations.includes(OLD_DC_SENTENCE), r.limitations.join(' | '));
  } finally { await down.close(); }
});

test('rc.17 domain_controllers: the registered list refused, not allowed or empty keeps today\'s sentence and today\'s answer', async () => {
  const base = await setup();
  try {
    const before = await base.call('domain_controllers', {});
    assert.ok(before.limitations.includes(OLD_DC_SENTENCE), 'no registered controller in the directory: the old sentence');
    for (const code of [1, 50, 53]) {
      const e = await setup({ tweak: registeredDcs([computer('DC03', '532480')]), fake: () => ({ refuseSearch: (o) => (isDcSearch(o) ? code : null) }) });
      try {
        const r = await e.call('domain_controllers', {});
        assert.deepEqual(stable(r), stable(before), `result code ${code}`);
        assert.deepEqual(r.limitations, before.limitations, `result code ${code}`);
        assert.ok(e.ops().some(isDcSearch));
      } finally { await e.close(); }
    }
    // the connection lost on the list read (after the controller's own two searches): the controller's answer stands
    const lost = await setup({ tweak: registeredDcs([computer('DC03', '532480')]), fake: () => ({ refuseSearch: (o) => (isDcSearch(o) ? -1 : null) }) });
    try {
      const r = await lost.call('domain_controllers', {});
      assert.equal(r.status, 'ok');
      assert.equal(r.count.value, 2);
      assert.ok(r.limitations.includes(OLD_DC_SENTENCE), r.limitations.join(' | '));
    } finally { await lost.close(); }
    // more registered controllers than are read (the search stops at its size limit): a cut list is not compared
    const many = Array.from({ length: 50 }, (_, i) => computer(`DCX${String(i).padStart(2, '0')}`, '532480'));
    const cut = await setup({ tweak: registeredDcs(many) });
    try {
      const r = await cut.call('domain_controllers', {});
      assert.deepEqual(stable(r), stable(before));
      assert.deepEqual(r.limitations, before.limitations, r.limitations.join(' | '));
    } finally { await cut.close(); }
  } finally { await base.close(); }
});

// rc.17 r2 (Codex P1-03): the registered-controller read never holds back a configured controller's own reads or its clock
const skew = (r: ToolResult, dc: string) => (r.facts.find((f) => (f as Record<string, unknown>).controller === dc) as Record<string, unknown>).clockSkewSeconds as number;

test('rc.17 r2 domain_controllers: a slow controller and one at a time: both are asked, as without the list read', async () => {
  for (const delay of [405, 435]) {
    const over = { ldap: { concurrency: 1, requestTimeoutMs: 3000 }, cfg: { toolTimeoutMs: 1800 }, fake: (dc: string) => (dc === 'dc01' ? { delayMs: delay } : {}) };
    const base = await setup(over);
    const e = await setup({ ...over, tweak: registeredDcs([computer('DC03', '532480')]) });
    try {
      const before = await base.call('domain_controllers', {});
      const r = await e.call('domain_controllers', {});
      assert.deepEqual([before.status, before.count.value], ['ok', 2], String(delay));
      assert.deepEqual(stable(r), stable(before), String(delay));
      // too little time was left after the last controller's own reads: the list is not read, today's sentence
      assert.equal(e.ops().filter(isDcSearch).length, 0);
      assert.deepEqual(r.limitations, before.limitations);
    } finally { await base.close(); await e.close(); }
  }
  // with time left, the last controller (dc02, fast) reads the list once its own reads are done
  const over = { ldap: { concurrency: 1, requestTimeoutMs: 3000 }, cfg: { toolTimeoutMs: 3000 }, fake: (dc: string) => (dc === 'dc01' ? { delayMs: 435 } : {}) };
  const base = await setup(over);
  const e = await setup({ ...over, tweak: registeredDcs([computer('DC03', '532480')]) });
  try {
    const before = await base.call('domain_controllers', {});
    const r = await e.call('domain_controllers', {});
    assert.deepEqual(stable(r), stable(before));
    assert.equal(e.fakes.dc01!.ops.filter(isDcSearch).length, 0);
    assert.equal(e.fakes.dc02!.ops.filter(isDcSearch).length, 1);
    assert.ok(r.limitations.some((l) => l.startsWith('the directory lists 3 domain controllers')), r.limitations.join(' | '));
  } finally { await base.close(); await e.close(); }
});

test('rc.17 r2 domain_controllers: only the list read is slow: every controller answers, the clock is not shifted, today\'s sentence', async () => {
  const listSlow = () => ({ searchDelayMs: (o: Parameters<typeof isDcSearch>[0]) => (isDcSearch(o) ? 4500 : 0) });
  const over = { ldap: { concurrency: 1, requestTimeoutMs: 5000 }, cfg: { toolTimeoutMs: 3000 } };
  const base = await setup(over);
  const e = await setup({ ...over, tweak: registeredDcs([computer('DC03', '532480')]), fake: listSlow });
  try {
    const before = await base.call('domain_controllers', {});
    const t0 = Date.now();
    const r = await e.call('domain_controllers', {});
    assert.ok(Date.now() - t0 < 3000, 'within the tool time');
    assert.deepEqual(stable(r), stable(before));
    assert.deepEqual(r.limitations, before.limitations, 'the list read ran out of time: today\'s sentence');
    assert.ok(Math.abs(skew(r, 'dc01')) <= 1, String(skew(r, 'dc01')));
    assert.ok(Math.abs(skew(r, 'dc02') - 90) <= 1, String(skew(r, 'dc02')));
    assert.equal(e.ops().filter(isDcSearch).length, 1, 'read once, by the last controller');
  } finally { await base.close(); await e.close(); }
  // five controllers, four at a time: the fifth is asked too, and the list is read once
  const dcs = ['dc01', 'dc02', 'dc03', 'dc04', 'dc05'];
  const over5 = { dcs, ldap: { concurrency: 4, requestTimeoutMs: 5000 }, cfg: { toolTimeoutMs: 3000 } };
  const base5 = await setup(over5);
  const e5 = await setup({ ...over5, tweak: registeredDcs(), fake: listSlow });
  try {
    const before = await base5.call('domain_controllers', {});
    const r = await e5.call('domain_controllers', {});
    assert.deepEqual([before.status, before.count.value], ['ok', 5]);
    assert.deepEqual(stable(r), stable(before));
    assert.equal(e5.ops().filter(isDcSearch).length, 1);
  } finally { await base5.close(); await e5.close(); }
});

test('several domains: the domain must be named; an unknown one is refused', async () => {
  const e = await setup({ many: true });
  try {
    assert.equal((await e.call('account_status', { account: 'alice' })).reason?.code, 'domain_required');
    assert.equal((await e.call('account_status', { account: 'alice', domain: 'nope' })).reason?.code, 'invalid_enum');
    assert.equal((await e.call('account_status', { account: 'alice', domain: 'corp' })).status, 'ok');
  } finally { await e.close(); }
});

test('read-only evidence: only bind, search and unbind ever reach the directory, and every search is bounded', async () => {
  const e = await setup();
  try {
    await e.call('account_status', { account: 'alice' });
    await e.call('account_status', { account: 'nobody' });
    await e.call('account_search', { query: 'ali' });
    await e.call('group_members', { group: 'Helpdesk' });
    await e.call('domain_controllers', {});
    await e.call('account_status', { account: 'carol' }, 1);
    const ops = e.ops();
    assert.ok(ops.length > 10);
    assert.deepEqual([...new Set(ops.map((o) => o.op))].sort(), ['bind', 'search', 'unbind']);
    for (const o of ops.filter((x) => x.op === 'search')) {
      assert.ok((o.sizeLimit ?? 0) > 0, 'every search has a size limit');
      assert.ok(o.attrs && o.attrs.length > 0 && !o.attrs.includes('*') && !o.attrs.includes('+'), 'a fixed attribute list, never all attributes');
      assert.ok(o.base === '' || o.base!.toLowerCase().endsWith(BASE.toLowerCase()), 'only the configured domain');
    }
    // every connection that bound also unbound (the last unbind may still be on its way to the fake)
    for (const dc of ['dc01', 'dc02']) {
      const count = (op: string) => e.fakes[dc]!.ops.filter((o) => o.op === op).length;
      for (let i = 0; i < 100 && count('unbind') < count('bind'); i++) await new Promise((r) => setTimeout(r, 20));
      assert.equal(count('bind'), count('unbind'), dc);
    }
  } finally { await e.close(); }
});

test('TLS: the certificate is checked; StartTLS comes before the bind', async () => {
  const bad = await setup({ trust: false });
  try {
    const r = await bad.call('account_search', { query: 'ali' });
    assert.equal(r.status, 'failed');
    assert.equal(r.reason?.code, 'source_tls_failed');
    assert.equal(bad.fakes.dc01!.binds, 0, 'no credentials are sent over a connection that is not trusted');
  } finally { await bad.close(); }
  const st = await setup({ mode: 'starttls' });
  try {
    const r = await st.call('account_status', { account: 'alice' });
    assert.equal(r.status, 'ok');
    const mine = st.fakes.dc01!.ops.map((o) => o.op);
    assert.deepEqual(mine.slice(0, 2), ['startTLS', 'bind']);
  } finally { await st.close(); }
  const noCa = await setup({ mode: 'starttls', trust: false });
  try {
    assert.equal((await noCa.call('account_search', { query: 'ali' })).reason?.code, 'source_tls_failed');
    assert.equal(noCa.fakes.dc01!.binds, 0);
  } finally { await noCa.close(); }
});

test('failures: a slow controller, a dropped connection, a refused read — each has its own code and no source text', async () => {
  const slow = await setup({ ldap: { requestTimeoutMs: 500 }, fake: () => ({ delayMs: 1500 }) });
  try {
    const r = await slow.call('account_search', { query: 'ali' });
    assert.equal(r.status, 'failed');
    assert.ok(['timeout', 'source_unreachable'].includes(r.reason!.code), r.reason!.code);
  } finally { await slow.close(); }
  const drop = await setup({ fake: () => ({ dropOnSearch: true }) });
  try {
    const r = await drop.call('account_search', { query: 'ali' });
    assert.equal(r.status, 'failed');
  } finally { await drop.close(); }
  const deny = await setup({ fake: () => ({ denyBases: [STAFF] }) });
  try {
    const r = await deny.call('account_search', { query: 'ali' }, 1);
    assert.equal(r.status, 'failed');
    assert.equal(r.reason?.code, 'source_permission_denied');
  } finally { await deny.close(); }
});

test('free text from the directory: masked, cut, in its own field; switched off with sourceText=false', async () => {
  const e = await setup();
  try {
    const r = await e.call('account_status', { account: 'erin' });
    const st = fact(r).sourceText as { displayName: { text: string } };
    assert.ok(st.displayName.text.includes('[REDACTED]'), st.displayName.text);
    assert.ok(r.limitations.some((l) => l.includes('sourceText')));
  } finally { await e.close(); }
  const off = await setup({ cfg: { sourceText: false } });
  try {
    const r = await off.call('account_status', { account: 'alice' });
    assert.equal(fact(r).sourceText, undefined);
    assert.ok(!JSON.stringify(r).includes('Alice Test'));
  } finally { await off.close(); }
  const cut = await setup({ cfg: { messageBytes: 20 }, tweak: (_d, ents) => { ents.find((x) => x.dn === `CN=alice,${STAFF}`)!.attrs.displayName = ['A'.repeat(100)]; } });
  try {
    const t = (fact(await cut.call('account_status', { account: 'alice' })).sourceText as { displayName: { text: string } }).displayName.text;
    assert.ok(t.length <= 20, t);
  } finally { await cut.close(); }
});

test('errors are classified by kind and carry no source text', () => {
  const codeErr = (code: string) => Object.assign(new Error('secret host dc01.internal said hunter2'), { code });
  assert.equal(classify(codeErr('ECONNREFUSED')).code, 'source_unreachable');
  assert.equal(classify(codeErr('DEPTH_ZERO_SELF_SIGNED_CERT')).code, 'source_tls_failed');
  assert.equal(classify(codeErr('ERR_TLS_CERT_ALTNAME_INVALID')).code, 'source_tls_failed');
  assert.equal(classify(new Error('something odd hunter2')).code, 'source_error');
  assert.ok(!classify(codeErr('ECONNRESET')).message.includes('hunter2'));
});

test('HTTP: a caller lists only its tools and calls one', async () => {
  const e = await setup();
  const http = startServer({ name: 'ops-mcp-windows-ad', version: '0.0.0', common: e.common, tools: Object.values(e.tools) });
  await once(http, 'listening');
  const base = `http://127.0.0.1:${(http.address() as AddressInfo).port}`;
  try {
    const c = new Client({ name: 'test', version: '0' });
    await c.connect(new StreamableHTTPClientTransport(new URL(base + '/mcp'), { requestInit: { headers: { authorization: 'Bearer ' + TOKEN_STAFF } } }));
    assert.deepEqual((await c.listTools()).tools.map((x) => x.name).sort(), ['account_search', 'account_status', 'group_members']);
    const out = await c.callTool({ name: 'account_status', arguments: { account: 'alice' } });
    assertSchema(out.structuredContent);
    assert.equal((out.structuredContent as ToolResult).status, 'ok');
    assert.equal((await c.callTool({ name: 'domain_controllers', arguments: {} })).isError, true, 'a tool the caller is not granted is refused');
    await c.close();
  } finally {
    http.closeAllConnections();
    http.close();
    await e.close();
  }
});

test('the example questions fit the tool schemas and cover every tool', () => {
  const cfg = adConfigSchema.parse(JSON.parse(readFileSync(new URL('../config.example.json', import.meta.url), 'utf8')));
  const defs = Object.fromEntries(adTools(cfg, { withSession: async () => { throw new Error('offline'); }, lastSuccessAt: () => null }).map((t) => [t.name, t]));
  const qs = (JSON.parse(readFileSync(new URL('../../../examples/prompts/stage2.json', import.meta.url), 'utf8')).questions as Array<Record<string, unknown>>).filter((q) => q.server === 'windows-ad');
  assert.deepEqual([...new Set(qs.map((q) => q.tool as string))].sort(), Object.keys(defs).sort());
  for (const q of qs) {
    const r = z.object(defs[q.tool as string]!.inputSchema).strict().safeParse(q.args);
    assert.ok(r.success, `${q.tool}: ${JSON.stringify(r.error?.issues)}`);
  }
});

// ---- Codex review 2c-1 (P1-01 .. P1-06) ----

test('a rejected bind: binds that are about to be sent wait for its answer, so one wrong password is sent, not one per controller', async () => {
  const e = await setup({ fake: () => ({ bindDelayMs: 150 }), ldap: { bindFailureCooldownSec: 600 } });
  try {
    for (const f of Object.values(e.fakes)) f.options.bindPassword = 'changed-on-the-server';
    const r = await e.call('account_status', { account: 'alice' });
    assert.equal(r.status, 'failed');
    assert.equal(r.reason?.code, 'source_auth_rejected');
    assert.equal(e.fakes.dc01!.binds + e.fakes.dc02!.binds, 1, 'both controllers were asked at once, one bind was sent');
    // several calls at once do the same
    const all = await Promise.all([e.call('account_search', { query: 'ali' }), e.call('account_status', { account: 'bob' }), e.call('domain_controllers', {})]);
    for (const x of all) assert.equal(x.reason?.code, 'source_auth_paused');
    assert.equal(e.fakes.dc01!.binds + e.fakes.dc02!.binds, 1, 'and no more during the cooldown');
    // after the cooldown, concurrent calls again send a single bind
    e.setNow(Date.now() + 601_000);
    await Promise.all([e.call('account_status', { account: 'alice' }), e.call('account_search', { query: 'ali' })]);
    assert.equal(e.fakes.dc01!.binds + e.fakes.dc02!.binds, 2, 'one more wrong bind, not one per caller');
  } finally { await e.close(); }
});

test('binds are made one at a time, and a good password does not make a call wait for the others longer than a bind takes', async () => {
  const e = await setup({ fake: () => ({ bindDelayMs: 100 }) });
  try {
    const t0 = Date.now();
    const r = await e.call('account_status', { account: 'alice' });
    assert.equal(r.status, 'ok');
    assert.ok(Date.now() - t0 < 1500);
    assert.equal(r.facts[0] && (r.facts[0] as { controllersAnswered: number }).controllersAnswered, 2);
  } finally { await e.close(); }
});

test('a connection lost between two searches ends the session: nothing is sent on a reconnect that is not upgraded or bound', async () => {
  for (const mode of ['ldaps', 'starttls', 'plain'] as const) {
    const e = await setup({ mode, fake: (dc) => (dc === 'dc01' ? { dropAfterSearches: 1 } : {}) });
    try {
      const d = { signal: new AbortController().signal, remainingMs: () => 5000 };
      const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
      await assert.rejects(
        e.client.withSession('corp', 'dc01', d, async (s) => {
          assert.equal((await s.search(STAFF, 'sub', '(sAMAccountName=alice)', ['sAMAccountName'], 3)).entries.length, 1);
          await sleep(150);
          await s.search(STAFF, 'sub', '(sAMAccountName=bob)', ['sAMAccountName'], 3);
        }),
        (err: unknown) => (err as { code?: string }).code === 'source_unreachable',
        mode,
      );
      const ops = e.fakes.dc01!.ops;
      assert.equal(ops.filter((o) => o.op === 'search').length, 1, `${mode}: no second search was sent`);
      assert.equal(ops.filter((o) => o.op === 'bind').length, 1, `${mode}: no second bind`);
      if (mode !== 'plain') assert.ok(ops.every((o) => o.secure !== false), `${mode}: nothing arrived on a connection that was not TLS`);
    } finally { await e.close(); }
  }
});

test('DN places: whole RDNs, escapes and case are understood; the base itself and a text suffix are not "below"', () => {
  assert.equal(isBelow(`OU=Staff,${BASE}`, BASE), true);
  assert.equal(isBelow(`ou=staff, dc=CORP ,DC=example,dc=local`, BASE), true, 'case and spaces');
  assert.equal(isBelow(`OU=Sales\\, East,OU=Staff,${BASE}`, BASE), true, 'an escaped comma inside a value');
  assert.equal(isBelow(`OU=Sales\\2C East,${BASE}`, BASE), true, 'a hex escape');
  assert.equal(isBelow(BASE, BASE), false, 'the base is not below itself');
  assert.equal(isBelow('OU=a\\,DC=corp,DC=example,DC=local', BASE), false, 'a value that only looks like the base text');
  assert.equal(isBelow('OU=x,DC=other,DC=example,DC=local', BASE), false);
  assert.equal(isBelow(`OU=x,DC=notcorp,DC=example,DC=local`, BASE), false);
  assert.equal(isBelow('DC=example,DC=local', BASE), false, 'a parent is not below');
  assert.equal(isBelow('OU=x,DC=corp,DC=example', BASE), false);
  assert.equal(dnKey('CN=A+OU=B, DC=x'), dnKey('ou=b+cn=a,dc=X'), 'multi-valued RDNs in any order');
  for (const bad of ['', 'x', 'OU=', 'OU=a,', ',OU=a', 'OU=a,,DC=b', 'OU="a",DC=b', '=a', 'O U=a', 'OU=a\\']) assert.equal(parseDn(bad), null, JSON.stringify(bad));
  const ex = JSON.parse(readFileSync(new URL('../config.example.json', import.meta.url), 'utf8'));
  const same = structuredClone(ex);
  same.ous.staff.dn = same.domains.corp.baseDn;
  assert.equal(adConfigSchema.safeParse(same).success, false, 'an OU equal to the domain root would widen the scope to everything');
  const lookalike = structuredClone(ex);
  lookalike.ous.staff.dn = 'OU=a\\,' + same.domains.corp.baseDn;
  assert.equal(adConfigSchema.safeParse(lookalike).success, false, 'text suffix only');
  const escaped = structuredClone(ex);
  escaped.ous.staff.dn = 'OU=Sales\\, East,' + same.domains.corp.baseDn;
  assert.ok(adConfigSchema.safeParse(escaped).success, 'a legal DN with an escaped comma');
});

test('time runs out on one controller: the others\' answers are kept, and the slow one is shown as a gap', async () => {
  const e = await setup({ cfg: { toolTimeoutMs: 1200 }, ldap: { requestTimeoutMs: 3000 }, fake: (dc) => (dc === 'dc02' ? { delayMs: 500 } : {}) });
  try {
    const t0 = Date.now();
    const r = await e.call('account_status', { account: 'alice' }, 2);
    assert.ok(Date.now() - t0 < 1250, 'the answer comes before the tool deadline');
    assert.equal(r.status, 'partial');
    assert.equal(r.facts.length, 1, 'the account found on the fast controller is kept');
    const f = r.facts[0] as { controllersAnswered: number; controllers: Array<{ controller: string; queried: boolean; error?: string }> };
    assert.equal(f.controllersAnswered, 1);
    assert.deepEqual(f.controllers.find((c) => c.controller === 'dc02'), { controller: 'dc02', queried: false, error: 'timeout' });
    assert.equal(r.coverage.targets?.queried, 1);
    assert.equal(r.coverage.targets?.failed, 1);
    assert.equal(r.coverage.source, 'partial');
  } finally { await e.close(); }
});

test('time runs out before a controller is asked: it is "not attempted", not a failure and not silence', async () => {
  const e = await setup({ cfg: { toolTimeoutMs: 1500 }, ldap: { requestTimeoutMs: 3000, concurrency: 1 }, fake: (dc) => (dc === 'dc01' ? { delayMs: 900 } : {}) });
  try {
    const r = await e.call('account_status', { account: 'alice' });
    assert.equal(r.status, 'partial');
    assert.equal(r.coverage.targets?.notAttempted, 1);
    assert.equal(r.coverage.targets?.queried, 1);
    assert.ok(r.limitations.some((l) => l.includes('not asked')));
    assert.equal(e.fakes.dc02!.binds, 0, 'the second controller was never bound');
  } finally { await e.close(); }
});

test('account_status: password values that differ between controllers are not folded into "agree"', async () => {
  const e = await setup({
    tweak: (dc, entries) => {
      const a = entries.find((x) => x.dn === `CN=alice,${STAFF}`)!;
      if (dc === 'dc01') a.attrs.pwdLastSet = ['0'];
      else a.attrs['msDS-UserPasswordExpiryTimeComputed'] = [ft('2027-03-01T00:00:00Z')];
    },
  });
  try {
    const r = await e.call('account_status', { account: 'alice' });
    const f = r.facts[0] as Record<string, unknown> & { controllers: Array<Record<string, unknown>> };
    assert.equal(f.mustChangePassword, 'differs');
    assert.equal(f.controllersAgree, false, 'a difference in a password value is a difference between controllers');
    const one = f.controllers.find((c) => c.controller === 'dc01')!;
    const two = f.controllers.find((c) => c.controller === 'dc02')!;
    assert.equal(one.mustChangePassword, 'yes');
    assert.equal(two.mustChangePassword, 'no');
    assert.equal(one.passwordLastSet, null);
    assert.ok(two.passwordLastSet);
    assert.equal(f.passwordLastSet, two.passwordLastSet, 'the summary shows the latest value and says so');
    assert.equal(f.passwordExpiresAt, '2027-03-01T00:00:00.000Z');
    assert.equal(two.passwordExpiresAt, '2027-03-01T00:00:00.000Z');
    assert.equal(one.passwordExpiresAt, '2027-01-01T00:00:00.000Z');
    assert.ok(r.limitations.some((l) => l.includes('password or expiry time')));
  } finally { await e.close(); }
  // two controllers with the same password values but different expiry time only
  const same = await setup({ tweak: (dc, entries) => { if (dc === 'dc02') entries.find((x) => x.dn === `CN=alice,${STAFF}`)!.attrs['msDS-UserPasswordExpiryTimeComputed'] = [ft('2027-05-01T00:00:00Z')]; } });
  try {
    const r = await same.call('account_status', { account: 'alice' });
    assert.equal((r.facts[0] as { controllersAgree: boolean }).controllersAgree, false);
  } finally { await same.close(); }
  // the password-never-expires flag alone differs
  const flagOnly = await setup({ tweak: (dc, entries) => { if (dc === 'dc02') entries.find((x) => x.dn === `CN=alice,${STAFF}`)!.attrs.userAccountControl = ['66048']; } });
  try {
    const r = await flagOnly.call('account_status', { account: 'alice' });
    const f = r.facts[0] as { passwordNeverExpires: string; controllersAgree: boolean };
    assert.equal(f.passwordNeverExpires, 'differs');
    assert.equal(f.controllersAgree, false);
  } finally { await flagOnly.close(); }
  const bad = accountRow({ dn: 'CN=z', attrs: { pwdLastSet: ['not-a-number'] } });
  assert.equal(bad.mustChangePassword, 'unknown', 'a value that cannot be read is not "no"');
  assert.equal(accountRow({ dn: 'CN=z', attrs: { pwdLastSet: ['9223372036854775807'] } }).mustChangePassword, 'unknown');
  assert.equal(accountRow({ dn: 'CN=z', attrs: { pwdLastSet: [ft('2026-10-01T00:00:00Z')] } }).mustChangePassword, 'no');
});

test('group_members: more than 50 nested groups is a partial answer (byRows), exactly 50 is complete', async () => {
  const nested = (n: number) => (dc: string, entries: FakeEntry[]) => {
    void dc;
    entries.push(group('Big', GROUPS, []));
    for (let i = 1; i <= n; i++) entries.push(group(`Sub${String(i).padStart(2, '0')}`, GROUPS, [], { memberOf: [`CN=Big,${GROUPS}`] }));
  };
  const over = await setup({ tweak: nested(51) });
  try {
    const r = await over.call('group_members', { group: 'Big' });
    assert.equal(r.status, 'partial');
    assert.equal(r.coverage.truncated.byRows, true);
    assert.equal(r.count.value, 0);
    assert.equal(r.count.precision, 'exact', 'the direct user members are counted completely: there are none');
    assert.equal(r.facts.filter((f) => (f as { kind: string }).kind === 'nested_group').length, 50);
    assert.ok(r.limitations.some((l) => l.includes('nested groups is incomplete')));
  } finally { await over.close(); }
  const exact = await setup({ tweak: nested(50) });
  try {
    const r = await exact.call('group_members', { group: 'Big' });
    assert.equal(r.status, 'ok');
    assert.equal(r.coverage.truncated.byRows, false);
    assert.equal(r.facts.filter((f) => (f as { kind: string }).kind === 'nested_group').length, 50);
  } finally { await exact.close(); }
});

// ---- Codex differential review 2c-1 ----

test('a bind that was sent and got no answer pauses binding for a while; a controller that could not be connected to does not', async () => {
  // the directory takes the bind and never answers it: the bind is given up after connectTimeoutMs, and its result stays unknown
  const e = await setup({ ldap: { connectTimeoutMs: 500, requestTimeoutMs: 3000 }, fake: (dc) => (dc === 'dc01' ? { bindDelayMs: 5000 } : {}) });
  try {
    const t0 = Date.now();
    const r = await e.call('account_status', { account: 'alice' });
    assert.ok(Date.now() - t0 < 2500, 'a silent bind does not hold the others for the whole request time');
    assert.equal(r.status, 'failed');
    assert.equal(e.fakes.dc01!.binds, 1, 'the bind was sent');
    assert.equal(e.fakes.dc02!.binds, 0, 'and the next controller is not bound while the result of that one is unknown');
    const again = await e.call('account_search', { query: 'ali' });
    assert.equal(again.status, 'failed');
    assert.equal(again.reason?.code, 'source_auth_paused', 'no new bind right after a bind whose result is unknown');
    await e.call('account_status', { account: 'bob' });
    assert.equal(e.fakes.dc01!.binds + e.fakes.dc02!.binds, 1, 'still paused');
    // the pause is short (60 s), not the rejection cooldown
    e.setNow(Date.now() + 61_000);
    e.fakes.dc01!.options.bindDelayMs = 0;
    assert.equal((await e.call('account_search', { query: 'ali' })).status, 'ok');
  } finally { await e.close(); }
  // a controller that cannot be reached at all: nothing was sent, no pause
  const down = await setup({ down: ['dc01'] });
  try {
    assert.equal((await down.call('account_search', { query: 'ali' })).status, 'ok');
    assert.equal((await down.call('account_search', { query: 'bob' })).status, 'ok', 'a refused connection pauses nothing');
  } finally { await down.close(); }
  // a clear answer to a good bind: no pause
  const ok = await setup();
  try {
    for (let i = 0; i < 3; i++) assert.equal((await ok.call('account_search', { query: 'ali' })).status, 'ok');
  } finally { await ok.close(); }
});

test('plain LDAP: a bind that was sent and got no answer pauses binding too (the TCP connection was up)', async () => {
  const e = await setup({ mode: 'plain', ldap: { connectTimeoutMs: 500, requestTimeoutMs: 3000 }, fake: (dc) => (dc === 'dc01' ? { bindDelayMs: 5000 } : {}) });
  try {
    const r = await e.call('account_status', { account: 'alice' });
    assert.equal(r.status, 'failed');
    assert.equal(e.fakes.dc01!.binds, 1, 'the bind was sent');
    assert.equal(e.fakes.dc02!.binds, 0);
    const again = await e.call('account_search', { query: 'ali' });
    assert.equal(again.reason?.code, 'source_auth_paused', 'no new bind right after a bind whose result is unknown');
    assert.equal(e.fakes.dc01!.binds + e.fakes.dc02!.binds, 1, 'still paused');
    e.setNow(Date.now() + 61_000);
    e.fakes.dc01!.options.bindDelayMs = 0;
    assert.equal((await e.call('account_search', { query: 'ali' })).status, 'ok');
  } finally { await e.close(); }
  const down = await setup({ mode: 'plain', down: ['dc01'] });
  try {
    assert.equal((await down.call('account_search', { query: 'ali' })).status, 'ok');
    assert.equal((await down.call('account_search', { query: 'bob' })).status, 'ok', 'a refused connection pauses nothing');
  } finally { await down.close(); }
  const bad = await setup({ mode: 'plain', fake: () => ({ bindPassword: 'other' }) });
  try {
    assert.equal((await bad.call('account_search', { query: 'ali' })).reason?.code, 'source_auth_rejected');
    assert.equal((await bad.call('account_search', { query: 'ali' })).reason?.code, 'source_auth_paused', 'a rejected bind starts the cooldown in plain mode too');
    assert.equal(bad.fakes.dc01!.binds + bad.fakes.dc02!.binds, 1);
  } finally { await bad.close(); }
});

test('DN values are compared by character (code point), not by UTF-16 unit: two different emoji are two different names', () => {
  const a = parseDn('CN=review-\u{1F600},OU=x,DC=a');
  const b = parseDn('CN=review-\u{1F601},OU=x,DC=a');
  assert.ok(a && b);
  assert.notEqual(dnKey('CN=review-\u{1F600},DC=a'), dnKey('CN=review-\u{1F601},DC=a'));
  assert.equal(dnKey('CN=r-\u{1F600},DC=a'), dnKey('CN=r-\\F0\\9F\\98\\80,DC=a'), 'the same character written directly and escaped');
  assert.equal(dnKey('CN=caf\u00e9,DC=a'), dnKey('CN=CAF\\C3\\A9,DC=a'));
  assert.equal(parseDn('CN=r-\\FF,DC=a'), null, 'escaped bytes that are not UTF-8');
  assert.equal(parseDn('CN=r-\\F0\\9F,DC=a'), null, 'a cut character');
  assert.equal(parseDn('CN=r-\ud83d,DC=a'), null, 'a lone surrogate');
  assert.equal(parseDn('CN=r-\\\ud83d,DC=a'), null, 'an escaped lone surrogate');
  assert.equal(isBelow('OU=a-\u{1F600},DC=corp,DC=example,DC=local', 'DC=corp,DC=example,DC=local'), true);
  assert.equal(isBelow('OU=a-\u{1F600},DC=corp,DC=example,DC=local', 'OU=a-\u{1F601},DC=corp,DC=example,DC=local'), false);
});

test('account_status: two controllers naming different accounts (by emoji) for one sign-in name are two candidates, not one', async () => {
  const e = await setup({
    tweak: (dc, entries) => {
      const a = entries.find((x) => x.dn === `CN=alice,${STAFF}`)!;
      a.dn = `CN=alice-${dc === 'dc01' ? '\u{1F600}' : '\u{1F601}'},${STAFF}`;
    },
  });
  try {
    const r = await e.call('account_status', { account: 'alice' });
    assert.equal(r.status, 'ambiguous');
    assert.equal(r.reason?.code, 'multiple_accounts');
    assert.equal(r.facts.length, 2);
  } finally { await e.close(); }
});

test('a controller that waits for its turn to bind while the bind before it ends without an answer was never asked: not attempted, not failed', async () => {
  const e = await setup({
    dcs: ['dc01', 'dc02', 'dc03'], cfg: { toolTimeoutMs: 1200 }, ldap: { requestTimeoutMs: 3000, concurrency: 3 },
    fake: (dc) => (dc === 'dc02' ? { bindDelayMs: 5000 } : {}),
  });
  try {
    const r = await e.call('account_status', { account: 'alice' });
    assert.equal(r.status, 'partial');
    assert.deepEqual([e.fakes.dc01!.binds, e.fakes.dc02!.binds, e.fakes.dc03!.binds], [1, 1, 0], 'the third was never bound');
    assert.equal(r.coverage.targets?.queried, 1);
    assert.equal(r.coverage.targets?.failed, 1);
    assert.equal(r.coverage.targets?.notAttempted, 1);
    assert.equal(r.coverage.truncated.byTime, true, 'the time limit cut the answer');
    const f = r.facts[0] as { controllers: Array<{ controller: string; queried: boolean; error?: string }> };
    assert.equal(f.controllers.find((c) => c.controller === 'dc03')?.error, 'source_auth_paused', 'nothing was sent to it: the bind before it had no answer');
    assert.equal(f.controllers.find((c) => c.controller === 'dc02')?.error, 'timeout');
    assert.equal(f.controllers.find((c) => c.controller === 'dc01')?.queried, true, 'the answer that came in is kept');
  } finally { await e.close(); }
});

// ---- rc.14 locked_accounts --------------------------------------------------------------------------------------------

/** bob and erin locked (erin only on dc01 so far), alice's lockout time is still set but her lockout has passed */
const lockouts = (dc: string, entries: FakeEntry[]) => {
  const set = (sam: string, at: string, computed: string | null) => {
    const e = entries.find((x) => x.dn === `CN=${sam},${STAFF}`)!;
    e.attrs.lockoutTime = [ft(at)];
    if (computed === null) delete e.attrs['msDS-User-Account-Control-Computed']; else e.attrs['msDS-User-Account-Control-Computed'] = [computed];
  };
  set('bob', '2026-12-27T01:00:00Z', '16');
  set('alice', '2026-12-26T01:00:00Z', '0');
  set('erin', '2026-12-27T02:00:00Z', dc === 'dc01' ? '16' : '0');
};

test('rc.14 locked_accounts: the PDC emulator is the reference; only the computed attribute says locked; latest lockout first', async () => {
  const env = await setup({ tweak: lockouts });
  try {
    const r = await env.call('locked_accounts', {});
    assert.equal(r.status, 'ok');
    assert.deepEqual([r.count.value, r.count.precision], [2, 'exact']);
    const s = fact(r);
    assert.deepEqual([s.kind, s.reference, s.locked], ['locked_accounts_summary', 'dc01', 2]);
    assert.deepEqual((s.controllers as any[]).map((c) => [c.controller, c.holdsPdcEmulator, c.lockoutTimeSet, c.lockedNow]), [['dc01', 'yes', 3, 2], ['dc02', 'no', 3, 1]]);
    const rows = r.facts.slice(1) as any[];
    assert.deepEqual(rows.map((x) => [x.sAMAccountName, x.lockoutTime, 'lockedOn' in x]), [['erin', '2026-12-27T02:00:00.000Z', false], ['bob', '2026-12-27T01:00:00.000Z', false]]);
    assert.ok(r.limitations.some((x) => /read from the PDC emulator dc01/.test(x)));
    // a fixed filter: no caller value is placed in it
    const q = env.ops().find((o) => o.op === 'search' && o.filter && JSON.stringify(o.filter).includes('lockoutTime'))!;
    assert.deepEqual(norm(q.filter!), ['and', [...CLASS, ['ge', 'lockouttime', '1']]]);
    const one = await env.call('locked_accounts', { limit: 1 });
    assert.deepEqual([(one.facts as any[]).length, one.count.value], [2, 2]);
    assert.ok(one.limitations.some((x) => /2 accounts are locked; the 1 locked most recently are listed/.test(x)));
  } finally { await env.close(); }
});

test('rc.14 locked_accounts: with the PDC emulator answering, an account another controller still shows locked is not listed', async () => {
  // dup was unlocked on the PDC; dc02 has not caught up yet
  const env = await setup({ tweak: (dc, entries) => { lockouts(dc, entries); const e = entries.find((x) => x.dn === `CN=dup,${STAFF}`); if (!e) throw new Error('no dup'); e.attrs.lockoutTime = [ft('2026-12-27T04:00:00Z')]; e.attrs['msDS-User-Account-Control-Computed'] = [dc === 'dc01' ? '0' : '16']; } });
  try {
    const r = await env.call('locked_accounts', {});
    assert.deepEqual([r.status, r.count.value, r.count.precision], ['ok', 2, 'exact']);
    assert.deepEqual((r.facts.slice(1) as any[]).map((x) => x.sAMAccountName), ['erin', 'bob']);
  } finally { await env.close(); }
});

test('rc.14 locked_accounts: without the PDC emulator every answer is used and the count is a lower bound; an unknown state is not listed', async () => {
  const env = await setup({ tweak: lockouts, down: ['dc01'] });
  try {
    const r = await env.call('locked_accounts', {});
    assert.equal(r.status, 'partial');
    assert.deepEqual([r.count.value, r.count.precision, fact(r).reference], [1, 'lower_bound', null]);
    assert.deepEqual((r.facts.slice(1) as any[]).map((x) => [x.sAMAccountName, x.lockedOn]), [['bob', ['dc02']]]);
    assert.ok(r.limitations.some((x) => /PDC emulator role did not answer or could not be identified/.test(x)));
  } finally { await env.close(); }
  const env2 = await setup({ tweak: (dc, entries) => { lockouts(dc, entries); const d = entries.find((x) => x.dn === `CN=dave,${STAFF}`)!; d.attrs.lockoutTime = [ft('2026-12-27T03:00:00Z')]; delete d.attrs['msDS-User-Account-Control-Computed']; } });
  try {
    const r = await env2.call('locked_accounts', {});
    assert.deepEqual([r.count.value, r.count.precision], [2, 'lower_bound']);
    assert.ok(!(r.facts as any[]).some((x) => x.sAMAccountName === 'dave'));
    assert.ok(r.limitations.some((x) => /1 account\(s\) with a lockout time did not return the computed attribute/.test(x)));
    assert.equal((await env2.call('locked_accounts', {}, 3)).status, 'denied');
  } finally { await env2.close(); }
});

/** `k` accounts whose lockout passed long ago, then zed, locked, as the very last entry the controller returns */
const oldThenZed = (k: number) => (dc: string, entries: FakeEntry[]) => {
  lockouts(dc, entries);
  const user = (sam: string, at: string, computed: string): FakeEntry => ({ dn: `CN=${sam},${STAFF}`, attrs: { objectClass: ['top', 'person', 'organizationalPerson', 'user'], objectCategory: ['person'], sAMAccountName: [sam], lockoutTime: [ft(at)], userAccountControl: ['512'], 'msDS-User-Account-Control-Computed': [computed] } });
  for (let i = 0; i < k; i++) entries.push(user(`old${i}`, '2026-01-01T00:00:00Z', '0'));
  entries.push(user('zed', '2026-12-27T05:00:00Z', '16'));
};

test('rc.14 locked_accounts (Codex P1-01): read page by page to the last page, whatever the controller limit; a cut is never exact', async () => {
  // 3 + k + 1 accounts with a lockout time: 501 against a limit of 500, 1000 against 999, 1000 against 1000
  for (const [k, cap] of [[497, 500], [996, 999], [996, 1000]] as const) {
    const env = await setup({ tweak: oldThenZed(k), fake: () => ({ serverCap: cap }) });
    try {
      const r = await env.call('locked_accounts', {});
      const tag = `${k + 4} accounts, limit ${cap}`;
      assert.deepEqual([r.status, r.count.value, r.count.precision, r.coverage.source, r.coverage.truncated.byRows], ['ok', 3, 'exact', 'full', false], tag);
      assert.deepEqual((r.facts.slice(1) as any[]).map((x) => x.sAMAccountName), ['zed', 'erin', 'bob'], tag);
      const q = env.ops().filter((o) => o.op === 'search' && JSON.stringify(o.filter ?? '').includes('lockoutTime'));
      assert.ok(q.length >= 2 && q.every((o) => o.sizeLimit === 0 && o.paged?.size === 500), tag + ' ' + JSON.stringify(q.map((o) => [o.sizeLimit, o.paged])));
    } finally { await env.close(); }
  }
  // a controller that does not page and stops at its limit: its answer is an error, not a front part counted as the whole
  const nopage = await setup({ tweak: oldThenZed(497), fake: (dc) => (dc === 'dc01' ? { serverCap: 500, paging: false } : {}) });
  try {
    const r = await nopage.call('locked_accounts', {});
    assert.deepEqual([r.status, r.count.value, r.count.precision, fact(r).reference], ['partial', 2, 'lower_bound', null]);
    assert.deepEqual((r.facts.slice(1) as any[]).map((x) => [x.sAMAccountName, x.lockedOn]), [['zed', ['dc02']], ['bob', ['dc02']]]);
    assert.equal((fact(r).controllers as any[]).find((c) => c.controller === 'dc01').queried, false);
  } finally { await nopage.close(); }
  const nopageAll = await setup({ tweak: oldThenZed(497), fake: () => ({ serverCap: 500, paging: false }) });
  try {
    const r = await nopageAll.call('locked_accounts', {});
    assert.equal(r.status, 'failed');
    assert.ok(!(r.facts as any[]).some((x) => x.kind === 'locked_account'));
  } finally { await nopageAll.close(); }
  // more accounts with a lockout time than are read: a lower bound, and the result says so
  const over = await setup({ tweak: oldThenZed(2000) });
  try {
    const r = await over.call('locked_accounts', {});
    assert.equal(r.status, 'partial');
    assert.deepEqual([r.count.precision, r.coverage.source, r.coverage.truncated.byRows], ['lower_bound', 'partial', true]);
    assert.ok(!(r.facts as any[]).some((x) => x.sAMAccountName === 'zed'), 'zed is past the read budget');
    assert.ok(r.limitations.some((x) => /more than 2000 accounts have a lockout time set in one OU that was read/.test(x)), r.limitations.join(' | '));
  } finally { await over.close(); }
});
