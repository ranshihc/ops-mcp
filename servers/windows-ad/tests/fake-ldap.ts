// A small LDAP server for tests (synthetic entries only): LDAPS, StartTLS or plain LDAP, simple bind, search with the usual filters,
// and a record of every operation it received, so a test can prove that only bind, search and unbind ever arrive.
// The certificate is made fresh for each run (no key or certificate is stored in the repository).
import { createServer as netServer, type AddressInfo, type Server, type Socket } from 'node:net';
import { createServer as tlsServer, TLSSocket } from 'node:tls';
import { once } from 'node:events';
import { BerWriter } from 'ldapts';

export { makeCert } from '../../../shared/tests/cert.ts';

// ---- the directory ----
// Requests are read with a small BER reader of this file (not with the client library), so what the client really put on
// the wire is what the tests see.
export interface FakeEntry { dn: string; attrs: Record<string, string[]> }
export type FilterTree =
  | ['and', FilterTree[]] | ['or', FilterTree[]] | ['not', FilterTree]
  | ['eq', string, string] | ['ge', string, string] | ['sub', string, string | null, string[], string | null] | ['pres', string]
  // rc.17: an extensible match (matching rule, attribute, value); the fake knows the bitwise AND rule of Active Directory
  | ['ext', string, string, string];
/** `secure`: the connection was TLS when the operation arrived (always for ldaps; after StartTLS for starttls) */
export interface Op { op: string; base?: string; scope?: string; filter?: FilterTree; attrs?: string[]; sizeLimit?: number; dn?: string; secure?: boolean; paged?: { size: number; cookie: string } }

export interface FakeLdapOptions {
  /** plain: no TLS at all (a StartTLS request is answered as an unknown operation) */
  mode?: 'ldaps' | 'starttls' | 'plain';
  entries: FakeEntry[];
  rootDse?: Record<string, string[]>;
  bindDn?: string;
  bindPassword?: string;
  /** the server's own limit: more matches than this stop at the limit with "size limit exceeded"; in a paged search it caps
   *  each page instead (like MaxPageSize of a domain controller) */
  serverCap?: number;
  /** false: the paged results control is ignored (a server that does not page) */
  paging?: boolean;
  /** answer a search after this many milliseconds */
  delayMs?: number;
  /** rc.17 r2: answer a search after the milliseconds this returns (instead of delayMs), e.g. only the registered-controller search */
  searchDelayMs?: (op: Op) => number;
  /** a search below one of these bases is refused with "insufficient access" */
  denyBases?: string[];
  /** rc.17: answer a search with this LDAP result code (no entries) when the function returns one, e.g. 50 insufficient access;
   *  -1 closes the connection instead of answering */
  refuseSearch?: (op: Op) => number | null;
  /** close the connection when a search arrives */
  dropOnSearch?: boolean;
  /** close the connection right after answering this many searches (counted over the server's life) */
  dropAfterSearches?: number;
  /** answer a bind after this many milliseconds */
  bindDelayMs?: number;
  tls: { key: string; cert: string };
}

export interface FakeLdap {
  url: string;
  port: number;
  ops: Op[];
  binds: number;
  searches: number;
  entries: FakeEntry[];
  options: FakeLdapOptions;
  close(): Promise<void>;
}

const lc = (s: string) => s.toLowerCase();
const attrOf = (e: FakeEntry, name: string): string[] => {
  const k = Object.keys(e.attrs).find((x) => lc(x) === lc(name));
  return k === undefined ? [] : (e.attrs[k] as string[]);
};

export function evalFilter(f: FilterTree, e: FakeEntry): boolean {
  switch (f[0]) {
    case 'and': return f[1].every((x) => evalFilter(x, e));
    case 'or': return f[1].some((x) => evalFilter(x, e));
    case 'not': return !evalFilter(f[1], e);
    case 'pres': return attrOf(e, f[1]).length > 0;
    // rc.17: LDAP_MATCHING_RULE_BIT_AND (1.2.840.113556.1.4.803): every bit of the value is set in the attribute
    case 'ext': {
      if (f[1] !== '1.2.840.113556.1.4.803') return false;
      const want = BigInt(f[3]);
      return attrOf(e, f[2]).some((v) => /^-?\d+$/.test(v) && (BigInt(v) & want) === want);
    }
    case 'eq': return attrOf(e, f[1]).some((v) => lc(v) === lc(f[2]));
    // integers (lockoutTime and other FILETIME values) compare as numbers, anything else as text
    case 'ge': return attrOf(e, f[1]).some((v) => (/^-?\d+$/.test(v) && /^-?\d+$/.test(f[2]) ? BigInt(v) >= BigInt(f[2]) : v >= f[2]));
    case 'sub': {
      const [, attr, initial, any, final] = f;
      return attrOf(e, attr).some((raw) => {
        let v = lc(raw);
        if (initial) { if (!v.startsWith(lc(initial))) return false; v = v.slice(initial.length); }
        for (const a of any) { const i = v.indexOf(lc(a)); if (i < 0) return false; v = v.slice(i + a.length); }
        return !final || v.endsWith(lc(final));
      });
    }
  }
}

// ---- BER reading ----
interface Tlv { tag: number; value: Buffer; end: number }
function tlv(buf: Buffer, at: number): Tlv {
  const tag = buf[at] as number;
  let n = buf[at + 1] as number;
  let p = at + 2;
  if (n & 0x80) {
    const k = n & 0x7f;
    n = 0;
    for (let i = 0; i < k; i++) n = n * 256 + (buf[p + i] as number);
    p += k;
  }
  if (p + n > buf.length) throw new Error('truncated');
  return { tag, value: buf.subarray(p, p + n), end: p + n };
}
function children(v: Buffer): Tlv[] {
  const out: Tlv[] = [];
  for (let at = 0; at < v.length;) { const t = tlv(v, at); out.push(t); at = t.end; }
  return out;
}
const num = (v: Buffer): number => v.reduce((a, b) => a * 256 + b, 0);
const str = (t: Tlv): string => t.value.toString('utf8');

function parseFilter(t: Tlv): FilterTree {
  switch (t.tag) {
    case 0xa0: return ['and', children(t.value).map(parseFilter)];
    case 0xa1: return ['or', children(t.value).map(parseFilter)];
    case 0xa2: return ['not', parseFilter(tlv(t.value, 0))];
    case 0xa3: { const [a, v] = children(t.value) as [Tlv, Tlv]; return ['eq', str(a), str(v)]; }
    case 0xa5: { const [a, v] = children(t.value) as [Tlv, Tlv]; return ['ge', str(a), str(v)]; }
    case 0x87: return ['pres', str(t)];
    case 0xa9: {
      // rc.17: MatchingRuleAssertion: [1] matchingRule, [2] type, [3] matchValue, [4] dnAttributes
      let rule = '', type = '', value = '';
      for (const part of children(t.value)) {
        if (part.tag === 0x81) rule = str(part); else if (part.tag === 0x82) type = str(part); else if (part.tag === 0x83) value = str(part);
      }
      return ['ext', rule, type, value];
    }
    case 0xa4: {
      const [a, seq] = children(t.value) as [Tlv, Tlv];
      let initial: string | null = null, final: string | null = null;
      const any: string[] = [];
      for (const part of children(seq.value)) {
        if (part.tag === 0x80) initial = str(part); else if (part.tag === 0x81) any.push(str(part)); else if (part.tag === 0x82) final = str(part);
      }
      return ['sub', str(a), initial, any, final];
    }
    default: throw new Error('filter type the fake does not know: 0x' + t.tag.toString(16));
  }
}

function result(tag: number, id: number, status: number, message = ''): Buffer {
  const w = new BerWriter();
  w.startSequence();
  w.writeInt(id);
  w.startSequence(tag);
  w.writeEnumeration(status);
  w.writeString('');
  w.writeString(message);
  w.endSequence();
  w.endSequence();
  return w.buffer;
}

const PAGED_OID = '1.2.840.113556.1.4.319';

/** the paged results control of a request (size and cookie), or null */
function pagedOf(ctrlT: Tlv | undefined): { size: number; cookie: string } | null {
  if (!ctrlT || ctrlT.tag !== 0xa0) return null;
  for (const c of children(ctrlT.value)) {
    const parts = children(c.value);
    if (str(parts[0] as Tlv) !== PAGED_OID) continue;
    const val = parts.find((x, i) => i > 0 && x.tag === 0x04);
    if (!val) return { size: 0, cookie: '' };
    const [sizeT, cookieT] = children(tlv(val.value, 0).value) as [Tlv, Tlv];
    return { size: num(sizeT.value), cookie: str(cookieT) };
  }
  return null;
}

/** "search done" with the paged results control carrying `cookie` (empty on the last page) */
function pagedDone(id: number, cookie: string): Buffer {
  const v = new BerWriter();
  v.startSequence();
  v.writeInt(0);
  v.writeString(cookie);
  v.endSequence();
  const w = new BerWriter();
  w.startSequence();
  w.writeInt(id);
  w.startSequence(0x65);
  w.writeEnumeration(0);
  w.writeString('');
  w.writeString('');
  w.endSequence();
  w.startSequence(0xa0);
  w.startSequence();
  w.writeString(PAGED_OID);
  w.writeBuffer(v.buffer, 0x04);
  w.endSequence();
  w.endSequence();
  w.endSequence();
  return w.buffer;
}

function entryMsg(id: number, e: FakeEntry, want: string[]): Buffer {
  const w = new BerWriter();
  w.startSequence();
  w.writeInt(id);
  w.startSequence(0x64);
  w.writeString(e.dn);
  w.startSequence();
  const wantAll = want.length === 0 || want.includes('*');
  for (const [k, vals] of Object.entries(e.attrs)) {
    if (!wantAll && !want.some((x) => lc(x) === lc(k))) continue;
    w.startSequence();
    w.writeString(k);
    w.startSequence(0x31);
    for (const v of vals) w.writeString(v);
    w.endSequence();
    w.endSequence();
  }
  w.endSequence();
  w.endSequence();
  w.endSequence();
  return w.buffer;
}

/** the length of the first complete BER message in buf, or 0 when it is not complete yet */
function frameLength(buf: Buffer): number {
  if (buf.length < 2) return 0;
  const b = buf[1] as number;
  let len: number, head: number;
  if (b < 128) { len = b; head = 2; } else {
    const n = b & 127;
    if (buf.length < 2 + n) return 0;
    len = 0;
    for (let i = 0; i < n; i++) len = len * 256 + (buf[2 + i] as number);
    head = 2 + n;
  }
  return buf.length >= head + len ? head + len : 0;
}

export async function startFakeLdap(options: FakeLdapOptions): Promise<FakeLdap> {
  const mode = options.mode ?? 'ldaps';
  const fake: FakeLdap = { url: '', port: 0, ops: [], binds: 0, searches: 0, entries: options.entries, options, close: async () => undefined };
  const sockets = new Set<Socket>();

  const serve = (initial: Socket) => {
    let sock: Socket = initial;
    // after StartTLS the TLS socket wraps the plain one: both go
    const kill = () => { initial.destroy(); sock.destroy(); };
    const isSecure = () => mode === 'ldaps' || sock instanceof TLSSocket;
    let buf = Buffer.alloc(0);
    const handle = (msg: Buffer) => {
      const [idT, opT, ctrlT] = children(tlv(msg, 0).value) as [Tlv, Tlv, Tlv | undefined];
      const id = num(idT.value);
      const parts = children(opT.value);
      if (opT.tag === 0x60) {
        const dn = str(parts[1] as Tlv);
        const password = str(parts[2] as Tlv);
        fake.ops.push({ op: 'bind', dn, secure: isSecure() });
        fake.binds++;
        const good = dn === (options.bindDn ?? 'reader') && password === (options.bindPassword ?? 'secret');
        const reply = result(0x61, id, good ? 0 : 49, good ? '' : 'invalid credentials');
        const target = sock;
        if (options.bindDelayMs) setTimeout(() => { if (!target.destroyed) target.write(reply); }, options.bindDelayMs); else sock.write(reply);
      } else if (opT.tag === 0x42) {
        fake.ops.push({ op: 'unbind' });
        sock.end();
      } else if (opT.tag === 0x77 && mode === 'starttls') {
        fake.ops.push({ op: 'startTLS' });
        sock.write(result(0x78, id, 0));
        const plain = sock;
        plain.removeAllListeners('data');
        const secure = new TLSSocket(plain, { isServer: true, key: options.tls.key, cert: options.tls.cert });
        sockets.add(secure);
        sock = secure;
        buf = Buffer.alloc(0);
        secure.on('data', onData);
        secure.on('error', () => undefined);
      } else if (opT.tag === 0x63) {
        const [base, scopeT, , sizeT, , , filterT, attrsT] = parts as [Tlv, Tlv, Tlv, Tlv, Tlv, Tlv, Tlv, Tlv];
        const baseDN = str(base);
        const scope = (['base', 'one', 'sub'] as const)[num(scopeT.value)] ?? 'sub';
        const sizeLimit = num(sizeT.value);
        const filter = parseFilter(filterT);
        const want = children(attrsT.value).map(str);
        const paged = options.paging === false ? null : pagedOf(ctrlT);
        const searchOp: Op = { op: 'search', base: baseDN, scope, filter, attrs: want, sizeLimit, secure: isSecure(), ...(paged ? { paged } : {}) };
        fake.ops.push(searchOp);
        fake.searches++;
        if (options.dropOnSearch) { kill(); return; }
        const answer = () => {
          if (sock.destroyed) return;
          const refused = options.refuseSearch?.(searchOp) ?? null;
          if (refused === -1) { kill(); return; }
          if (refused !== null) { sock.write(result(0x65, id, refused, 'refused by the test')); return; }
          if ((options.denyBases ?? []).some((b) => lc(baseDN) === lc(b))) { sock.write(result(0x65, id, 50, 'insufficient access')); return; }
          const pool: FakeEntry[] = baseDN === '' && scope === 'base'
            ? [{ dn: '', attrs: options.rootDse ?? {} }]
            : fake.entries.filter((e) => scope === 'base' ? lc(e.dn) === lc(baseDN) : lc(e.dn).endsWith(lc(baseDN)));
          // the root entry answers (objectClass=*) although it lists no objectClass
          const hits = baseDN === '' && scope === 'base' ? pool : pool.filter((e) => evalFilter(filter, e));
          if (paged) {
            // a page of at most the asked size and the server's cap; the cookie is the offset of the next page
            const from = paged.cookie ? Number(paged.cookie) : 0;
            const size = Math.min(paged.size > 0 ? paged.size : Infinity, options.serverCap ?? Infinity);
            const page = hits.slice(from, from + size);
            for (const e of page) sock.write(entryMsg(id, e, want));
            sock.write(pagedDone(id, from + page.length < hits.length ? String(from + page.length) : ''));
            if (options.dropAfterSearches !== undefined && fake.searches >= options.dropAfterSearches) setTimeout(kill, 5);
            return;
          }
          const cap = Math.min(sizeLimit > 0 ? sizeLimit : Infinity, options.serverCap ?? Infinity);
          for (const e of hits.slice(0, cap)) sock.write(entryMsg(id, e, want));
          sock.write(result(0x65, id, hits.length > cap ? 4 : 0));
          if (options.dropAfterSearches !== undefined && fake.searches >= options.dropAfterSearches) setTimeout(kill, 5);
        };
        const wait = options.searchDelayMs?.(searchOp) ?? options.delayMs ?? 0;
        if (wait) setTimeout(answer, wait); else answer();
      } else {
        fake.ops.push({ op: 'other:0x' + opT.tag.toString(16) });
        sock.write(result(0x65, id, 2, 'protocol error'));
      }
    };
    const onData = (d: Buffer) => {
      buf = Buffer.concat([buf, d]);
      for (let n = frameLength(buf); n > 0; n = frameLength(buf)) {
        const msg = buf.subarray(0, n);
        buf = buf.subarray(n);
        try { handle(msg); } catch { sock.destroy(); return; }
      }
    };
    sock.on('data', onData);
    sock.on('error', () => undefined);
  };

  const server: Server = mode === 'ldaps'
    ? tlsServer({ key: options.tls.key, cert: options.tls.cert }, (s) => { sockets.add(s); serve(s); })
    : netServer((s) => { sockets.add(s); serve(s); });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  fake.port = (server.address() as AddressInfo).port;
  fake.url = `${mode === 'ldaps' ? 'ldaps' : 'ldap'}://127.0.0.1:${fake.port}`;
  fake.close = async () => {
    for (const s of sockets) s.destroy();
    await new Promise<void>((res) => server.close(() => res()));
  };
  return fake;
}
