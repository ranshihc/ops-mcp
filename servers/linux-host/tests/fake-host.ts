// A fake SSH host for the linux-host tests: a real SSH server (the ssh2 library's server side) that behaves like sshd with a
// forced command: public key login only, exec requests answered by a function the test gives (standing for the host script),
// and shell, pty, subsystem, port forwarding and X11 requests refused. It records every request it gets, so a test can prove
// what the client asked for and what it never asked for. Keys are made fresh for each run; nothing is stored in the repository.
import { timingSafeEqual } from 'node:crypto';
import type { AddressInfo } from 'node:net';
import ssh2 from 'ssh2';
import { fingerprintOf } from '../src/client.ts';

const { Server, utils } = ssh2;

export interface KeyPair { public: string; private: string }
/** A fresh ed25519 key pair; one that the library itself cannot read back (it happens now and then) is made again. */
export function newKey(): KeyPair {
  for (let i = 0; i < 20; i++) {
    const k = utils.generateKeyPairSync('ed25519') as unknown as KeyPair;
    if (!(utils.parseKey(k.private) instanceof Error) && !(utils.parseKey(k.public) instanceof Error)) return k;
  }
  throw new Error('could not make a readable key pair');
}

/** the text a host script sends for an operation: header, data lines, end marker */
export const reply = (op: string, lines: string[], end: string | null = 'END'): string => `OPS-MCP-RO 1 ${op}\n${lines.map((l) => l + '\n').join('')}${end === null ? '' : end + '\n'}`;

export interface FakeHostOptions {
  /** the host key (default: a new one) */
  hostKey?: KeyPair;
  /** the client key that is accepted */
  clientPublic: string;
  /** the script's answer to a request; a thrown value or undefined closes the channel without any output */
  answer: (request: string) => string | { text: string; exit?: number } | undefined;
  /** wait before answering, in ms (the first one is for the connection to be used, not for the handshake) */
  delayMs?: number;
  /** accept the login but never answer a request */
  stall?: boolean;
  /** refuse every login */
  rejectLogin?: boolean;
}

export interface FakeHost {
  port: number;
  fingerprint: string;
  /** every exec request text, in order */
  requests: string[];
  /** every kind of request the client made: exec, shell, pty, subsystem, tcpip, forward, x11, env, agent */
  attempts: string[];
  /** logins that were accepted */
  logins: number;
  close(): Promise<void>;
}

export async function startFakeHost(o: FakeHostOptions): Promise<FakeHost> {
  const hostKey = o.hostKey ?? newKey();
  const accepted = utils.parseKey(o.clientPublic);
  if (accepted instanceof Error) throw accepted;
  const requests: string[] = [];
  const attempts: string[] = [];
  const state = { logins: 0 };
  const conns = new Set<{ end(): void; destroy(): void }>();
  const server = new Server({ hostKeys: [hostKey.private] }, (client) => {
    conns.add(client as unknown as { end(): void; destroy(): void });
    client.on('error', () => undefined);
    client.on('close', () => conns.delete(client as unknown as { end(): void; destroy(): void }));
    client.on('authentication', (ctx) => {
      if (o.rejectLogin || ctx.method !== 'publickey') return ctx.reject(['publickey']);
      const want = (accepted as { getPublicSSH(): Buffer; type: string }).getPublicSSH();
      if (ctx.key.algo !== (accepted as { type: string }).type || ctx.key.data.length !== want.length || !timingSafeEqual(ctx.key.data, want)) return ctx.reject(['publickey']);
      if (ctx.signature) {
        const ok = (accepted as { verify(d: Buffer, s: Buffer, a?: string): boolean | Error }).verify(ctx.blob as Buffer, ctx.signature, ctx.hashAlgo);
        if (ok !== true) return ctx.reject(['publickey']);
      }
      return ctx.accept();
    });
    client.on('ready', () => {
      state.logins++;
      client.on('session', (accept) => {
        const session = accept();
        session.on('pty', (_a, reject) => { attempts.push('pty'); reject(); });
        session.on('shell', (_a, reject) => { attempts.push('shell'); reject(); });
        session.on('subsystem', (_a, reject) => { attempts.push('subsystem'); reject(); });
        session.on('x11', (_a, reject) => { attempts.push('x11'); reject(); });
        session.on('auth-agent', (_a, reject) => { attempts.push('agent'); reject(); });
        session.on('env', (a) => { attempts.push('env'); a?.(); });
        session.on('exec', (accept2, _reject, info) => {
          attempts.push('exec');
          requests.push(info.command);
          const stream = accept2();
          if (o.stall) return;
          const go = () => {
            let a: ReturnType<FakeHostOptions['answer']>;
            try { a = o.answer(info.command); } catch { a = undefined; }
            if (a === undefined) { stream.exit(1); stream.end(); return; }
            const text = typeof a === 'string' ? a : a.text;
            stream.write(text);
            stream.stderr.write('stderr text of the host that must never reach a result\n');
            stream.exit(typeof a === 'string' ? 0 : (a.exit ?? 0));
            stream.end();
          };
          if (o.delayMs) setTimeout(go, o.delayMs); else go();
        });
      });
      client.on('tcpip', (_a, reject) => { attempts.push('tcpip'); reject(); });
      client.on('request', (_a, reject, name) => { attempts.push(name === 'tcpip-forward' ? 'forward' : name); reject?.(); });
    });
  });
  await new Promise<void>((res) => server.listen(0, '127.0.0.1', res));
  const port = (server.address() as AddressInfo).port;
  const pub = utils.parseKey(hostKey.public);
  if (pub instanceof Error) throw pub;
  return {
    port,
    fingerprint: fingerprintOf((pub as unknown as { getPublicSSH(): Buffer }).getPublicSSH()),
    requests,
    attempts,
    get logins() { return state.logins; },
    close: () => new Promise<void>((res) => { for (const c of conns) { try { c.destroy(); } catch { /* closed */ } } server.close(() => res()); }),
  };
}
