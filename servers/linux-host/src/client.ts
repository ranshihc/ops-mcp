// The only module that talks to a host. It opens an SSH connection to a registered host, checks the host key against the
// fingerprints in the configuration (no trust on first use, no other key accepted), authenticates with the key of the
// dedicated account (public key only) and calls exec once with the request text. That is all it uses of the SSH library:
// no shell, no pty, no port or agent forwarding, no sftp (tests/linux-host.test.ts checks this file's source). On the host,
// sshd runs only the fixed script (remote/ops-mcp-ro), which checks the request again. Messages of the host and of the
// library never reach a result; errors become result codes.
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import ssh2 from 'ssh2';
import { readSecretFile } from '../../../shared/src/config.ts';
import { ToolError } from '../../../shared/src/errors.ts';
import type { LinuxHostConfig } from './config.ts';

/** What a host sent for one request: the lines between the header and the end marker. */
export interface Reply {
  op: string;
  lines: string[];
  /** false when the end marker did not arrive (output cut at the byte cap or the connection ended early) */
  complete: boolean;
  /** "warn <word>" lines of the script */
  warnings: string[];
}

export interface HostApi {
  /** Run one request (an operation id and its checked arguments, e.g. "services failed -") on a registered host. */
  run(host: string, request: string, signal: AbortSignal): Promise<Reply>;
  lastSuccessAt(): string | null;
}

// ssh2 is a CommonJS module: its named exports are taken from the default export
const { Client } = ssh2;

export const PROTOCOL = 'OPS-MCP-RO 1';

/** The OpenSSH style fingerprint of a host key: SHA256: and the base64 of the hash, without padding. */
export function fingerprintOf(key: Buffer): string {
  return 'SHA256:' + createHash('sha256').update(key).digest('base64').replace(/=+$/, '');
}

/** The reply text of the host script as a Reply, or the error it stands for. */
export function parseReply(request: string, text: string, cut: boolean): Reply {
  const op = request.split(' ')[0] as string;
  const all = text.split('\n');
  if (all.length && all[all.length - 1] === '') all.pop();
  const first = all[0] ?? '';
  const err = new RegExp(`^${PROTOCOL} ERROR ([a-z_]{1,40})$`).exec(first);
  if (err) throw remoteError(err[1] as string);
  if (first !== `${PROTOCOL} ${op}`) throw new ToolError('failed', 'source_shape', 'the host did not answer in the expected form (is the script on the host installed?)');
  const body = all.slice(1);
  let complete = false;
  const last = body[body.length - 1];
  if (!cut && last === 'END') {
    complete = true;
    body.pop();
  } else if (last !== undefined) {
    const fail = /^FAIL ([a-z_]{1,40})$/.exec(last);
    if (fail) throw remoteError(fail[1] as string);
  }
  const warnings: string[] = [];
  const lines: string[] = [];
  for (const l of body) {
    // a blank line is what ends a line the host cut in the middle; it carries nothing
    if (l === '') continue;
    const w = /^warn ([a-z_]{1,40})$/.exec(l);
    if (w) warnings.push(w[1] as string);
    else lines.push(l);
  }
  return { op, lines, complete, warnings };
}

function remoteError(code: string): ToolError {
  switch (code) {
    case 'timeout': return new ToolError('failed', 'timeout', 'the host did not finish the read in time');
    case 'not_available': return new ToolError('failed', 'source_error', 'the host lacks a command this read needs');
    case 'failed': return new ToolError('failed', 'source_error', 'the host could not do the read');
    default: return new ToolError('failed', 'source_schema_mismatch', 'the script on the host does not accept this request (a different version?)');
  }
}

interface SshError { level?: string; code?: unknown; message?: unknown }

/** The result code of a failed connection or channel. Only the error class and level are used, never the text. */
export function classifySsh(e: unknown, identityRefused: boolean): ToolError {
  if (e instanceof ToolError) return e;
  if (identityRefused) return new ToolError('failed', 'source_identity', 'the host key is not one of the registered fingerprints; nothing was sent');
  const err = (e ?? {}) as SshError;
  const msg = typeof err.message === 'string' ? err.message : '';
  if (err.level === 'client-authentication' || /authentication methods failed/i.test(msg)) {
    return new ToolError('failed', 'source_auth_rejected', 'the host did not accept the key of the account');
  }
  if (/cannot parse privatekey|bad passphrase|passphrase/i.test(msg)) {
    return new ToolError('failed', 'source_error', 'the SSH key file could not be used (check the key and its pass phrase)');
  }
  if (err.level === 'client-timeout' || /timed out/i.test(msg)) return new ToolError('failed', 'timeout', 'the host did not answer in time');
  if (/administratively prohibited|open failed|channel open failure/i.test(msg)) {
    return new ToolError('failed', 'source_permission_denied', 'the host refused the request channel');
  }
  return new ToolError('failed', 'source_unreachable', 'the host is not reachable');
}

export function sshHosts(cfg: LinuxHostConfig): HostApi {
  let last: string | null = null;

  function run(host: string, request: string, signal: AbortSignal): Promise<Reply> {
    const h = cfg.hosts[host];
    if (!h) return Promise.reject(new ToolError('not_found', 'unknown_target', 'no such registered host'));
    let key: Buffer;
    let passphrase: string | undefined;
    try {
      key = readFileSync(cfg.ssh.keyFile);
      passphrase = cfg.ssh.passphraseFile ? readSecretFile(cfg.ssh.passphraseFile, 'SSH key pass phrase') : undefined;
    } catch {
      return Promise.reject(new ToolError('failed', 'source_error', 'the SSH key file could not be read'));
    }
    const accepted = new Set(h.hostKeys);
    return new Promise<Reply>((resolve, reject) => {
      const conn = new Client();
      let identityRefused = false;
      let settled = false;
      const chunks: Buffer[] = [];
      let size = 0;
      let capped = false;
      const done = (fn: () => void) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        signal.removeEventListener('abort', onAbort);
        try { conn.end(); } catch { /* already closed */ }
        setImmediate(() => { try { conn.destroy(); } catch { /* already closed */ } });
        fn();
      };
      const fail = (e: unknown) => done(() => reject(classifySsh(e, identityRefused)));
      const timer = setTimeout(() => fail(new ToolError('failed', 'timeout', 'the host did not finish the read in time')), cfg.ssh.commandTimeoutMs + cfg.ssh.connectTimeoutMs);
      const onAbort = () => fail(new ToolError('failed', 'timeout', 'the read was stopped at the end of the time allowed'));
      if (signal.aborted) { onAbort(); return; }
      signal.addEventListener('abort', onAbort, { once: true });
      conn.on('error', fail);
      conn.on('ready', () => {
        // the one use of the channel: exec of the request text, without a pty
        conn.exec(request, { pty: false }, (err, stream) => {
          if (err) { fail(err); return; }
          stream.on('data', (c: Buffer) => {
            if (capped) return;
            size += c.length;
            if (size > cfg.ssh.maxOutputBytes) {
              capped = true;
              chunks.push(c.subarray(0, c.length - (size - cfg.ssh.maxOutputBytes)));
              stream.close();
              return;
            }
            chunks.push(c);
          });
          // what the host writes to stderr is read and dropped (it may carry text of the host)
          stream.stderr.on('data', () => undefined);
          stream.on('close', () => {
            done(() => {
              try {
                resolve(parseReply(request, Buffer.concat(chunks).toString('utf8'), capped));
                last = new Date().toISOString();
              } catch (e) {
                reject(classifySsh(e, false));
              }
            });
          });
          stream.on('error', fail);
        });
      });
      try {
        conn.connect({
          host: h.address,
          port: h.port,
          username: cfg.ssh.username,
          privateKey: key,
          ...(passphrase ? { passphrase } : {}),
          // public key only: no password, no keyboard prompt, no agent
          authHandler: ['publickey'],
          tryKeyboard: false,
          readyTimeout: cfg.ssh.connectTimeoutMs,
          hostVerifier: (k: Buffer | string) => {
            const ok = Buffer.isBuffer(k) && accepted.has(fingerprintOf(k));
            if (!ok) identityRefused = true;
            return ok;
          },
        });
      } catch (e) {
        fail(e);
      }
    });
  }

  return { run, lastSuccessAt: () => last };
}
