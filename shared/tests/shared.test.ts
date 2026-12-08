import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { z } from 'zod';
import {
  baseResult, errorResult, exactCount, lowerBoundCount, unknownCount, notApplicableCount, fitToBytes, settleStatus, stripControl,
  fitBuilt,
} from '../src/result.ts';
import { nameOrIp, timeWindow, intInRange, oneOf } from '../src/params.ts';
import { ToolError } from '../src/errors.ts';
import { authenticate, globMatch, toCaller } from '../src/authz.ts';
import { CursorCodec } from '../src/cursor.ts';
import { redactText } from '../src/redact.ts';
import { makeRuntime, runTool, type ToolDef } from '../src/server.ts';
import { assertSchema, commonConfig, tempDir, TOKEN_ALL, TOKEN_LIMITED } from './helpers.ts';

const init = { requestId: 'r1', system: 'test' };

test('result contract: every builder output matches the JSON schema', () => {
  const ok = baseResult(init);
  ok.count = exactCount(0, 'rows', 'all rows of the asked view');
  ok.coverage.source = 'full';
  ok.time = { kind: 'snapshot', observedAt: new Date().toISOString() };
  assertSchema(ok);
  const lb = baseResult(init); lb.count = lowerBoundCount(5, 'events'); assertSchema(lb);
  const un = baseResult(init); un.count = unknownCount('lines'); assertSchema(un);
  const na = baseResult(init); na.count = notApplicableCount(); assertSchema(na);
  for (const s of ['failed', 'denied', 'unsupported', 'invalid_param', 'not_found', 'ambiguous'] as const) {
    assertSchema(errorResult(init, s, 'some_code', 'message'));
  }
  const win = baseResult(init);
  win.time = { kind: 'window', window: { requested: { start: 'a', end: 'b' }, effective: { start: 'a', end: 'b' }, timezone: 'UTC' } };
  win.coverage.targets = { asked: 3, queried: 2, failed: 1, notAttempted: 0 };
  assertSchema(win);
});

test('result contract: schema rejects an unknown count with a value, and an error without reason', () => {
  const bad = baseResult(init) as unknown as Record<string, unknown>;
  (bad.count as Record<string, unknown>) = { value: 3, precision: 'unknown' };
  assert.throws(() => assertSchema(bad));
  const noReason = baseResult(init); noReason.status = 'denied';
  assert.throws(() => assertSchema(noReason));
  assert.throws(() => exactCount(-1));
  assert.throws(() => exactCount(1.5));
});

test('three kinds of "nothing" stay apart', () => {
  const complete = settleStatus(Object.assign(baseResult(init), { count: exactCount(0), coverage: { source: 'full' as const, truncated: { byRows: false, byBytes: false, byTime: false, byPages: false } } }));
  assert.equal(complete.status, 'ok');
  const unfinished = baseResult(init);
  unfinished.coverage.truncated.byTime = true;
  assert.equal(settleStatus(unfinished).status, 'partial');
  const missingTargets = baseResult(init);
  missingTargets.coverage.targets = { asked: 4, queried: 3, failed: 0, notAttempted: 1 };
  assert.equal(settleStatus(missingTargets).status, 'partial');
});

test('byte budget cuts facts, marks byBytes, and never stays ok', () => {
  const r = baseResult(init);
  r.facts = Array.from({ length: 200 }, (_, i) => ({ i, text: 'x'.repeat(100) }));
  r.count = exactCount(200);
  const cut = fitToBytes(r, 8000);
  assert.ok(Buffer.byteLength(JSON.stringify(cut)) <= 8000);
  assert.ok(cut.facts.length < 200 && cut.facts.length > 0);
  assert.equal(cut.coverage.truncated.byBytes, true);
  assert.equal(cut.status, 'partial');
  assertSchema(cut);
  // a cursor made for the uncut page would skip the dropped rows: it is withdrawn, and the result says so
  const paged = fitToBytes({ ...r, nextCursor: 'cursor-for-row-200' }, 8000);
  assert.equal(paged.nextCursor, null);
  assert.ok(paged.limitations.some((l) => l.includes('cursor was withdrawn')));
  assert.ok(Buffer.byteLength(JSON.stringify(paged)) <= 8000);
});

test('NUL and control characters are removed', () => {
  assert.deepEqual(stripControl({ a: 'x\u0000y', b: ['\u0007z\n'] }), { a: 'xy', b: ['z\n'] });
});

test('params: names, IPs, enums, ranges', () => {
  assert.deepEqual(nameOrIp(' 192.0.2.3 '), { value: '192.0.2.3', kind: 'ip' });
  assert.deepEqual(nameOrIp('web-01.example.local'), { value: 'web-01.example.local', kind: 'name' });
  for (const bad of ['', 'a b', 'x;rm -rf /', '$(id)', 'a/b', 'a'.repeat(300), 'tab\there', 5]) {
    assert.throws(() => nameOrIp(bad), (e: unknown) => e instanceof ToolError && e.status === 'invalid_param');
  }
  assert.equal(oneOf('cpu', ['cpu', 'memory'], 'metric'), 'cpu');
  assert.throws(() => oneOf('disk', ['cpu', 'memory'], 'metric'));
  assert.throws(() => intInRange(0, 1, 10, 'n'));
});

test('time window: last, start/end, too long, future, zone required', () => {
  const now = Date.parse('2026-01-10T00:00:00Z');
  const w = timeWindow({ last: '24h' }, 30, now);
  assert.equal(w.effective.start, '2026-01-09T00:00:00.000Z');
  assert.equal(w.clipped, false);
  const f = timeWindow({ start: '2026-01-09T00:00:00+08:00', end: '2026-01-11T00:00:00Z' }, 30, now);
  assert.equal(f.clipped, true);
  assert.equal(f.effective.end, '2026-01-10T00:00:00.000Z');
  assert.throws(() => timeWindow({ last: '40d' }, 30, now), (e: unknown) => e instanceof ToolError && e.code === 'window_too_long');
  assert.throws(() => timeWindow({ start: '2026-01-09T00:00:00', end: '2026-01-10T00:00:00Z' }, 30, now));
  assert.throws(() => timeWindow({ start: '2026-02-01T00:00:00Z', end: '2026-02-02T00:00:00Z' }, 30, now));
  assert.throws(() => timeWindow({ last: '1h', start: '2026-01-01T00:00:00Z' }, 30, now));
});

test('authentication: no token, wrong token, malformed header are refused', () => {
  const dir = tempDir();
  const cfg = commonConfig(dir);
  assert.equal(authenticate(undefined, cfg.callers), null);
  assert.equal(authenticate('Bearer wrong-token-0123456789', cfg.callers), null);
  assert.equal(authenticate('Basic ' + TOKEN_ALL, cfg.callers), null);
  assert.equal(authenticate('Bearer ' + TOKEN_ALL, cfg.callers)?.name, 'all');
  assert.equal(authenticate('Bearer ' + TOKEN_LIMITED, cfg.callers)?.name, 'limited');
});

test('authorization: tools and scopes are default deny', () => {
  const dir = tempDir();
  const cfg = commonConfig(dir);
  const limited = toCaller(cfg.callers[1]!);
  assert.equal(limited.allowsTool('echo'), true);
  assert.equal(limited.allowsTool('list_assets'), false);
  assert.equal(limited.allowsScope('views', 'vms'), true);
  assert.equal(limited.allowsScope('views', 'hosts'), false);
  assert.equal(limited.allowsScope('targets', 'WEB-01'), true);
  assert.equal(limited.allowsScope('targets', 'db-01'), false);
  assert.equal(limited.allowsScope('namespaces', 'x'), false);
  assert.deepEqual(limited.scopePatterns('namespaces'), []);
  assert.equal(toCaller(cfg.callers[0]!).scopePatterns('views'), null);
  assert.equal(globMatch('a.b*', 'a.bc'), true);
  assert.equal(globMatch('a.b*', 'axbc'), false);
});

test('cursor: round trip, expiry, other caller / tool / query, tampering', () => {
  const c = new CursorCodec('k'.repeat(40), 600);
  const args = { view: 'vms', limit: 10 };
  const cur = c.encode('all', 'list_assets', args, 20, 1000);
  assert.equal(c.decode(cur, 'all', 'list_assets', { ...args, cursor: cur }, 2000), 20);
  const code = (fn: () => unknown) => { try { fn(); return 'none'; } catch (e) { return (e as ToolError).code; } };
  assert.equal(code(() => c.decode(cur, 'all', 'list_assets', args, 1000 + 601_000)), 'cursor_expired');
  assert.equal(code(() => c.decode(cur, 'limited', 'list_assets', args, 2000)), 'cursor_mismatch');
  assert.equal(code(() => c.decode(cur, 'all', 'count_assets', args, 2000)), 'cursor_mismatch');
  assert.equal(code(() => c.decode(cur, 'all', 'list_assets', { view: 'hosts', limit: 10 }, 2000)), 'cursor_mismatch');
  const [body, sig] = cur.split('.');
  const forged = Buffer.from(JSON.stringify({ ...JSON.parse(Buffer.from(body!, 'base64url').toString()), o: 9999 })).toString('base64url') + '.' + sig;
  assert.equal(code(() => c.decode(forged, 'all', 'list_assets', args, 2000)), 'cursor_invalid');
  assert.equal(code(() => c.decode('garbage', 'all', 'list_assets', args, 2000)), 'cursor_invalid');
  assert.throws(() => new CursorCodec('short', 600));
});

test('redaction masks credential-looking text and caps bytes', () => {
  const r = redactText('login ok password=Hunter2 token: abcdef123 Authorization: Bearer abc.def.ghi user=x', 1000);
  assert.ok(!/Hunter2|abcdef123|abc\.def\.ghi/.test(r.text), r.text);
  assert.equal(r.masked, true);
  const key = redactText('-----BEGIN ' + 'RSA PRIVATE KEY-----\nMIIEow\n-----END ' + 'RSA PRIVATE KEY----- tail', 1000);
  assert.ok(!key.text.includes('MIIEow'));
  const url = redactText('connect https://svc:' + 's3cret' + '@db.example.local/x', 1000);
  assert.ok(!url.text.includes('s3cret'));
  const long = redactText('é'.repeat(500), 100);
  assert.equal(long.cut, true);
  assert.ok(Buffer.byteLength(long.text) <= 100);
  assert.ok(!long.text.includes('�'));
});

function tools(): ToolDef[] {
  const base = { inputSchema: { x: z.string().optional() }, system: 'test', title: 't', description: 'd' };
  return [
    { ...base, name: 'echo', timeoutMs: 1000, handler: async (_a, ctx) => Object.assign(baseResult({ requestId: ctx.requestId, system: 'test' }), { count: exactCount(1), coverage: { source: 'full' as const, truncated: { byRows: false, byBytes: false, byTime: false, byPages: false } } }) },
    { ...base, name: 'slow', timeoutMs: 50, handler: () => new Promise((r) => setTimeout(() => r(baseResult(init)), 1000)) },
    { ...base, name: 'boom', timeoutMs: 1000, handler: async () => { throw new Error('secret source text that must not leak'); } },
    { ...base, name: 'refuse', timeoutMs: 1000, handler: async () => { throw new ToolError('unsupported', 'source_version', 'not supported by this source version'); } },
  ];
}

test('runTool: denied, timeout, unexpected error, tool error, audit line', async () => {
  const dir = tempDir();
  const cfg = commonConfig(dir);
  const rt = makeRuntime(cfg);
  const [echo, slow, boom, refuse] = tools() as [ToolDef, ToolDef, ToolDef, ToolDef];
  const all = toCaller(cfg.callers[0]!), limited = toCaller(cfg.callers[1]!);
  const ok = await runTool(echo, {}, limited, cfg, rt);
  assert.equal(ok.status, 'ok'); assertSchema(ok);
  const denied = await runTool(slow, {}, limited, cfg, rt);
  assert.equal(denied.status, 'denied'); assert.equal(denied.reason?.code, 'tool_not_granted'); assertSchema(denied);
  const late = await runTool(slow, {}, all, cfg, rt);
  assert.equal(late.status, 'failed'); assert.equal(late.reason?.code, 'timeout'); assertSchema(late);
  const crashed = await runTool(boom, {}, all, cfg, rt);
  assert.equal(crashed.reason?.code, 'internal_error');
  assert.ok(!JSON.stringify(crashed).includes('secret source text'));
  const unsup = await runTool(refuse, {}, all, cfg, rt);
  assert.equal(unsup.status, 'unsupported'); assertSchema(unsup);
  const disabledCfg = { ...cfg, disabledTools: ['echo'] };
  assert.equal((await runTool(echo, {}, all, disabledCfg, rt)).status, 'denied');
  const lines = readFileSync(cfg.auditFile, 'utf8').trim().split('\n').map((l) => JSON.parse(l));
  assert.equal(lines.length, 6);
  assert.ok(lines.every((l) => l.requestId && l.caller && l.tool && l.status && typeof l.durationMs === 'number'));
  assert.ok(!readFileSync(cfg.auditFile, 'utf8').includes(TOKEN_ALL));
});

test('cursor: an encrypted resume state round-trips, is bound like the offset, and its plain text never shows', () => {
  const c = new CursorCodec('k'.repeat(40), 600);
  const args = { window: { last: '24h' } };
  const state = { v: 1, p: { h: 40, nl: null }, names: 'out-of-scope-name' };
  const cur = c.encode('ops', 'iml_events', args, 0, 1000, state);
  assert.deepEqual(c.decodeState(cur, 'ops', 'iml_events', { ...args, cursor: cur }, 2000), { offset: 0, state });
  const payload = JSON.parse(Buffer.from(cur.split('.')[0]!, 'base64url').toString('utf8'));
  assert.equal(typeof payload.k, 'string');
  assert.ok(!cur.includes('out-of-scope') && !Buffer.from(payload.k, 'base64url').toString('latin1').includes('out-of-scope'));
  // a new nonce every time
  assert.notEqual(c.encode('ops', 'iml_events', args, 0, 1000, state), cur);
  const code = (fn: () => unknown) => { try { fn(); return 'none'; } catch (e) { return (e as ToolError).code; } };
  assert.equal(code(() => c.decodeState(cur, 'other', 'iml_events', args, 2000)), 'cursor_mismatch');
  assert.equal(code(() => new CursorCodec('j'.repeat(40), 600).decodeState(cur, 'ops', 'iml_events', args, 2000)), 'cursor_invalid');
  const tampered = { ...payload, k: payload.k.slice(0, -2) + (payload.k.endsWith('A') ? 'BB' : 'AA') };
  const body = Buffer.from(JSON.stringify(tampered)).toString('base64url');
  assert.equal(code(() => c.decodeState(body + '.' + cur.split('.')[1], 'ops', 'iml_events', args, 2000)), 'cursor_invalid');
  assert.equal(code(() => c.decodeState(Buffer.from('null').toString('base64url') + '.x', 'ops', 'iml_events', args, 2000)), 'cursor_invalid');
  assert.equal(c.decodeState(c.encode('ops', 'list_assets', args, 5, 1000), 'ops', 'list_assets', args, 2000).state, null);
});

test('fitBuilt: the most rows that fit, with the cursor built for exactly those rows; one row too large fails', () => {
  const build = (k: number) => {
    const r = baseResult({ requestId: 'r', system: 's' });
    r.facts = Array.from({ length: k }, (_, i) => ({ i, pad: 'x'.repeat(500) }));
    r.nextCursor = k < 20 ? `after-${k}` : null;
    r.count = exactCount(k);
    return r;
  };
  const r = fitBuilt(20, 4096, build);
  assert.ok(JSON.stringify(r).length <= 4096);
  assert.ok(r.facts.length > 0 && r.facts.length < 20);
  assert.equal(r.nextCursor, `after-${r.facts.length}`);
  assert.equal(r.count.value, r.facts.length);
  assert.equal(fitBuilt(2, 200_000, build).facts.length, 2);
  const huge = fitBuilt(1, 4096, () => { const x = build(0); x.facts = [{ pad: 'y'.repeat(5000) }]; return x; });
  assert.deepEqual([huge.status, huge.reason?.code], ['failed', 'row_too_large']);
  assertSchema(r);
  assertSchema(huge);
});
