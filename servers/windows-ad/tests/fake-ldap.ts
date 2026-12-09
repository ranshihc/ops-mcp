// A small LDAP server for tests (synthetic entries only): LDAPS or StartTLS, simple bind, search with the usual filters,
// and a record of every operation it received, so a test can prove that only bind, search and unbind ever arrive.
// The certificate is made fresh for each run (no key or certificate is stored in the repository).
import { generateKeyPairSync, sign } from 'node:crypto';
import { createServer as netServer, type AddressInfo, type Server, type Socket } from 'node:net';
import { createServer as tlsServer, TLSSocket } from 'node:tls';
import { once } from 'node:events';
import { BerWriter } from 'ldapts';

// ---- a self-signed certificate (EC P-256) for 127.0.0.1, made with plain DER encoding ----
const der = (tag: number, ...parts: Buffer[]): Buffer => {
  const body = Buffer.concat(parts);
  const n = body.length;
  const len = n < 128 ? Buffer.from([n]) : n < 256 ? Buffer.from([0x81, n]) : Buffer.from([0x82, n >> 8, n & 255]);
  return Buffer.concat([Buffer.from([tag]), len, body]);
};
const oid = (s: string): Buffer => {
  const a = s.split('.').map(Number) as number[];
  const out: number[] = [(a[0] as number) * 40 + (a[1] as number)];
  for (const x of a.slice(2)) {
    const stack = [x & 127];
    for (let v = x >> 7; v > 0; v >>= 7) stack.unshift((v & 127) | 128);
    out.push(...stack);
  }
  return der(0x06, Buffer.from(out));
};
const utf8 = (s: string) => der(0x0c, Buffer.from(s));
const utc = (d: Date) => der(0x17, Buffer.from(d.toISOString().replace(/[-:T]/g, '').slice(2, 14) + 'Z'));

export function makeCert(): { key: string; cert: string } {
  const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const spki = publicKey.export({ type: 'spki', format: 'der' }) as Buffer;
  const algo = der(0x30, oid('1.2.840.10045.4.3.2'));
  const name = der(0x30, der(0x31, der(0x30, oid('2.5.4.3'), utf8('ops-mcp test'))));
  const now = Date.now();
  const san = der(0x30, oid('2.5.29.17'), der(0x04, der(0x30, der(0x82, Buffer.from('localhost')), der(0x87, Buffer.from([127, 0, 0, 1])))));
  const bc = der(0x30, oid('2.5.29.19'), der(0x01, Buffer.from([0xff])), der(0x04, der(0x30, der(0x01, Buffer.from([0xff])))));
  const tbs = der(0x30,
    der(0xa0, der(0x02, Buffer.from([2]))), der(0x02, Buffer.from([1])), algo, name,
    der(0x30, utc(new Date(now - 3_600_000)), utc(new Date(now + 86_400_000))), name, spki,
    der(0xa3, der(0x30, bc, san)));
  const sig = sign('sha256', tbs, privateKey);
  const certDer = der(0x30, tbs, algo, der(0x03, Buffer.concat([Buffer.from([0]), sig])));
  const b64 = (certDer.toString('base64').match(/.{1,64}/g) ?? []).join('\n');
  return {
    key: privateKey.export({ type: 'pkcs8', format: 'pem' }) as string,
    cert: `-----BEGIN CERTIFICATE-----\n${b64}\n-----END CERTIFICATE-----\n`,
  };
}

// ---- the directory ----
// Requests are read with a small BER reader of this file (not with the client library), so what the client really put on
// the wire is what the tests see.
export interface FakeEntry { dn: string; attrs: Record<string, string[]> }
export type FilterTree =
  | ['and', FilterTree[]] | ['or', FilterTree[]] | ['not', FilterTree]
  | ['eq', string, string] | ['sub', string, string | null, string[], string | null] | ['pres', string];
/** `secure`: the connection was TLS when the operation arrived (always for ldaps; after StartTLS for starttls) */
export interface Op { op: string; base?: string; scope?: string; filter?: FilterTree; attrs?: string[]; sizeLimit?: number; dn?: string; secure?: boolean }

export interface FakeLdapOptions {
  mode?: 'ldaps' | 'starttls';
  entries: FakeEntry[];
  rootDse?: Record<string, string[]>;
  bindDn?: string;
  bindPassword?: string;
  /** the server's own limit: more matches than this stop at the limit with "size limit exceeded" */
  serverCap?: number;
  /** answer a search after this many milliseconds */
  delayMs?: number;
  /** a search below one of these bases is refused with "insufficient access" */
  denyBases?: string[];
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
    case 'eq': return attrOf(e, f[1]).some((v) => lc(v) === lc(f[2]));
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
    case 0x87: return ['pres', str(t)];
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
      const [idT, opT] = children(tlv(msg, 0).value) as [Tlv, Tlv];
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
        fake.ops.push({ op: 'search', base: baseDN, scope, filter, attrs: want, sizeLimit, secure: isSecure() });
        fake.searches++;
        if (options.dropOnSearch) { kill(); return; }
        const answer = () => {
          if (sock.destroyed) return;
          if ((options.denyBases ?? []).some((b) => lc(baseDN) === lc(b))) { sock.write(result(0x65, id, 50, 'insufficient access')); return; }
          const pool: FakeEntry[] = baseDN === '' && scope === 'base'
            ? [{ dn: '', attrs: options.rootDse ?? {} }]
            : fake.entries.filter((e) => scope === 'base' ? lc(e.dn) === lc(baseDN) : lc(e.dn).endsWith(lc(baseDN)));
          // the root entry answers (objectClass=*) although it lists no objectClass
          const hits = baseDN === '' && scope === 'base' ? pool : pool.filter((e) => evalFilter(filter, e));
          const cap = Math.min(sizeLimit > 0 ? sizeLimit : Infinity, options.serverCap ?? Infinity);
          for (const e of hits.slice(0, cap)) sock.write(entryMsg(id, e, want));
          sock.write(result(0x65, id, hits.length > cap ? 4 : 0));
          if (options.dropAfterSearches !== undefined && fake.searches >= options.dropAfterSearches) setTimeout(kill, 5);
        };
        if (options.delayMs) setTimeout(answer, options.delayMs); else answer();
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
