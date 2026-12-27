// LDAP client for Active Directory: bind, search, unbind. Nothing else is ever sent (no add, modify, delete, extended
// operation): this module has no code path for them. TLS (LDAPS, or StartTLS before the bind) with the certificate checked,
// unless the configuration opted into plain LDAP for named hosts (security "plain", see config.ts). One connection per use;
// it is closed when the work is done.
//
// When a controller rejects the bind, no controller is bound for a cooldown: the read-only account is one account for
// all of them, a loop of wrong-password binds is how it gets locked, and a lock would stop every caller. The bind
// itself is done one at a time (all controllers, all calls): the cooldown only helps when the first answer is known
// before the next bind is sent. Once bound, a session works on that one connection only; if the connection is lost
// the session ends (the library would reconnect without TLS upgrade or bind, and that is never used). A bind that was
// sent but got no answer (timeout, abort, connection lost) may still have been counted by the directory as a wrong
// password, so it also pauses binding, for a shorter time than a rejection.
import { Client, InvalidCredentialsError, ResultCodeError, SizeLimitExceededError, TimeLimitExceededError, InsufficientAccessError, type SearchOptions } from 'ldapts';
import { connect as tlsConnect, type ConnectionOptions } from 'node:tls';
import { connect as netConnect } from 'node:net';
import { ToolError } from '../../../shared/src/errors.ts';
import { readSecretFile } from '../../../shared/src/config.ts';
import type { AdConfig } from './config.ts';

/** The session ended before anything was sent to the controller (time ran out while waiting, or before starting). */
export class NotAttempted extends ToolError {
  constructor() { super('failed', 'timeout', 'the time ran out before this controller was asked'); }
}

export interface Deadline {
  signal: AbortSignal;
  remainingMs(): number;
}

/** One directory entry: its DN and every returned attribute as a list of strings (binary values as hex). */
export interface AdEntry {
  dn: string;
  attrs: Record<string, string[]>;
}

export interface SearchOut {
  entries: AdEntry[];
  /** true when more entries than `limit` exist (the extra one was read to know) */
  more: boolean;
}

export interface AdSession {
  /** one search; at most `limit` entries are returned, `more` says whether the source held more */
  search(base: string, scope: 'base' | 'sub', filter: string, attributes: string[], limit: number): Promise<SearchOut>;
  /** a search read page by page (paged results control) until the controller's last page, which carries no cookie; reading stops
   *  after more than `budget` entries (`more` true). No size limit is sent, so a controller that ends the search early with "size
   *  limit exceeded" (one that does not page) makes this throw instead of returning a front part as the whole */
  searchPaged(base: string, scope: 'base' | 'sub', filter: string, attributes: string[], budget: number): Promise<SearchOut>;
}

/** entries asked per page by searchPaged: below 1000, the default MaxPageSize of a domain controller */
export const PAGE_SIZE = 500;

export interface AdClient {
  /** open a session to one controller of a domain, run `fn`, close it; throws a ToolError with a fixed message on failure */
  withSession<T>(domain: string, controller: string, d: Deadline, fn: (s: AdSession) => Promise<T>): Promise<T>;
  lastSuccessAt(): string | null;
}

/** how long no bind is sent after one that got no answer (a rejection pauses for ldap.bindFailureCooldownSec) */
const UNCERTAIN_BIND_PAUSE_MS = 60_000;
const TLS_CODES = /^(CERT_|ERR_TLS|ERR_SSL|DEPTH_ZERO|UNABLE_TO_|SELF_SIGNED|HOSTNAME_MISMATCH|ERR_CERT)/;
const NET_CODES = new Set(['ECONNREFUSED', 'ECONNRESET', 'EHOSTUNREACH', 'ENETUNREACH', 'ENOTFOUND', 'EAI_AGAIN', 'ETIMEDOUT', 'EPIPE']);

function toEntry(e: { dn: string; [k: string]: unknown }): AdEntry {
  const attrs: Record<string, string[]> = {};
  for (const [k, v] of Object.entries(e)) if (k !== 'dn') attrs[k] = valuesOf(v);
  return { dn: String(e.dn), attrs };
}

/** A failure of the controller connection or the bind, as a ToolError with a fixed, safe message. */
export function classify(e: unknown): ToolError {
  if (e instanceof ToolError) return e;
  if (e instanceof InvalidCredentialsError) return new ToolError('failed', 'source_auth_rejected', 'the directory rejected the read-only account (wrong or expired credentials); check the account before more calls are made');
  if (e instanceof InsufficientAccessError) return new ToolError('failed', 'source_permission_denied', 'the read-only account may not read this part of the directory');
  if (e instanceof TimeLimitExceededError) return new ToolError('failed', 'timeout', 'the directory did not answer in time');
  if (e instanceof SizeLimitExceededError) return new ToolError('failed', 'source_response_too_large', 'the directory stopped the answer at its own size limit');
  if (e instanceof ResultCodeError) return new ToolError('failed', 'source_error', 'the directory refused the request');
  const code = typeof (e as { code?: unknown })?.code === 'string' ? (e as { code: string }).code : '';
  const name = (e as { name?: unknown })?.name;
  if (TLS_CODES.test(code)) return new ToolError('failed', 'source_tls_failed', 'the TLS connection to the controller failed (certificate not trusted or name mismatch)');
  if (NET_CODES.has(code) || name === 'AbortError') return new ToolError('failed', 'source_unreachable', 'the controller could not be reached');
  if (/timed? ?out/i.test(String((e as { message?: unknown })?.message ?? ''))) return new ToolError('failed', 'timeout', 'the controller did not answer in time');
  return new ToolError('failed', 'source_error', 'the directory connection failed');
}

function valuesOf(v: unknown): string[] {
  const one = (x: unknown): string => (Buffer.isBuffer(x) ? x.toString('utf8') : String(x));
  if (Array.isArray(v)) return v.map(one);
  if (v === undefined || v === null) return [];
  return [one(v)];
}

export interface AdClientDeps {
  /** extra TLS options (tests give their own CA); a deployer uses NODE_EXTRA_CA_CERTS instead */
  tlsOptions?: ConnectionOptions;
  now?: () => number;
}

export function adClient(cfg: AdConfig, deps: AdClientDeps = {}): AdClient {
  const bindName = readSecretFile(cfg.ldap.usernameFile, 'bind name');
  const bindPassword = readSecretFile(cfg.ldap.passwordFile, 'bind password');
  const now = deps.now ?? Date.now;
  /** no bind is sent before this time (ms since epoch): after a rejection, or a bind that got no answer */
  let pausedUntil = 0;
  let last: string | null = null;
  const tls: ConnectionOptions = { minVersion: 'TLSv1.2', ...(deps.tlsOptions ?? {}) };
  const pause = (ms: number) => { pausedUntil = Math.max(pausedUntil, now() + ms); };
  // the bind (and StartTLS before it) of every session goes through this queue, one at a time
  let queue: Promise<void> = Promise.resolve();

  /** wait for `prev` but not past the deadline or an abort */
  function waitFor(prev: Promise<void>, d: Deadline): Promise<void> {
    return new Promise<void>((resolve, reject) => {
      const stop = () => reject(new NotAttempted());
      if (d.signal.aborted) return stop();
      const timer = setTimeout(stop, Math.max(0, d.remainingMs()));
      const done = () => { clearTimeout(timer); d.signal.removeEventListener('abort', onAbort); };
      const onAbort = () => { done(); stop(); };
      d.signal.addEventListener('abort', onAbort, { once: true });
      void prev.then(() => { done(); resolve(); });
    });
  }

  /** the pause after a rejected bind or a bind without an answer, as an error (null when none is running) */
  function paused(): ToolError | null {
    const left = pausedUntil - now();
    if (left <= 0) return null;
    return new ToolError('failed', 'source_auth_paused', `a controller rejected the read-only account, or did not answer a bind, recently; no controller is bound for another ${Math.ceil(left / 1000)}s so the account is not locked; check the account and its password file`);
  }

  return {
    lastSuccessAt: () => last,
    async withSession(domain, controller, d, fn) {
      const dom = cfg.domains[domain];
      const ctl = dom?.controllers[controller];
      if (!dom || !ctl) throw new Error('unregistered controller');
      const early = paused();
      if (early) throw early;
      const budget = d.remainingMs() - 200;
      if (budget <= 0) throw new NotAttempted();
      const timeout = Math.min(cfg.ldap.requestTimeoutMs, budget);
      // the library does not notice the loss of a connection it upgraded with StartTLS (isBound stays true): the TLS socket is watched here
      let lost = false;
      // true once the connection the bind goes over is up (TLS done; in plain mode, TCP connected): a bind sent after that
      // may have reached the directory
      let connected = false;
      const watchedConnect = ((...args: unknown[]) => {
        const sock = (tlsConnect as (...a: unknown[]) => ReturnType<typeof tlsConnect>)(...args);
        sock.once('secureConnect', () => { connected = true; });
        sock.once('close', () => { lost = true; });
        return sock;
      }) as typeof tlsConnect;
      // plain mode only: the same watch on the TCP connection, which is then the one the bind goes over
      const watchedPlainConnect = ((...args: unknown[]) => {
        const sock = (netConnect as (...a: unknown[]) => ReturnType<typeof netConnect>)(...args);
        sock.once('connect', () => { connected = true; });
        sock.once('close', () => { lost = true; });
        return sock;
      }) as typeof netConnect;
      let binding = false;
      const client = new Client({
        url: ctl.url,
        createSecureConnection: watchedConnect,
        ...(cfg.ldap.security === 'plain' ? { createConnection: watchedPlainConnect } : {}),
        timeout,
        connectTimeout: Math.min(cfg.ldap.connectTimeoutMs, budget),
        // with tlsOptions the library opens TLS from the first byte; in StartTLS mode the options go to startTLS() instead
        ...(cfg.ldap.security === 'ldaps' ? { tlsOptions: tls } : {}),
        strictDN: false,
      });
      const onAbort = () => { void client.unbind().catch(() => undefined); };
      d.signal.addEventListener('abort', onAbort, { once: true });
      try {
        if (d.signal.aborted) throw new NotAttempted();
        const prev = queue;
        let release!: () => void;
        queue = new Promise<void>((r) => { release = r; });
        try {
          await waitFor(prev, d);
        } catch (e) {
          // not our turn before the deadline: the next one waits for the one ahead of us, not for us
          void prev.then(release);
          throw e;
        }
        try {
          // the answer of the bind ahead of us may have started the cooldown
          const now1 = paused();
          if (now1) throw now1;
          if (cfg.ldap.security === 'starttls') await client.startTLS(tls);
          binding = true;
          // a directory that takes the bind and does not answer must not hold every other controller's turn for the whole request time
          const bindCall = client.bind(bindName, bindPassword);
          bindCall.catch(() => undefined);
          let timer: NodeJS.Timeout | undefined;
          try {
            await Promise.race([
              bindCall,
              new Promise<never>((_, reject) => { timer = setTimeout(() => reject(new Error('bind timed out')), Math.min(cfg.ldap.connectTimeoutMs, budget)); }),
            ]);
          } finally { clearTimeout(timer); }
          binding = false;
        } finally {
          release();
        }
        const session: AdSession = {
          async search(base, scope, filter, attributes, limit) {
            // a lost connection is never re-opened by the library for this session (it would not be upgraded or bound)
            if (lost || !client.isBound) throw new ToolError('failed', 'source_unreachable', 'the connection to the controller was lost during the query');
            const opts: SearchOptions = {
              scope, filter, attributes, derefAliases: 'never', sizeLimit: limit + 1,
              timeLimit: Math.max(1, Math.ceil(Math.min(cfg.ldap.requestTimeoutMs, d.remainingMs()) / 1000)),
            };
            const res = await client.search(base, opts);
            const all = res.searchEntries.map(toEntry);
            return { entries: all.slice(0, limit), more: all.length > limit };
          },
          async searchPaged(base, scope, filter, attributes, budget) {
            if (lost || !client.isBound) throw new ToolError('failed', 'source_unreachable', 'the connection to the controller was lost during the query');
            const opts: SearchOptions = {
              scope, filter, attributes, derefAliases: 'never', sizeLimit: 0, paged: { pageSize: PAGE_SIZE },
              timeLimit: Math.max(1, Math.ceil(Math.min(cfg.ldap.requestTimeoutMs, d.remainingMs()) / 1000)),
            };
            const all: AdEntry[] = [];
            // the generator ends after the page without a cookie: only then is the search known to be read to its end
            for await (const page of client.searchPaginated(base, opts)) {
              for (const e of page.searchEntries) all.push(toEntry(e));
              if (all.length > budget) return { entries: all.slice(0, budget), more: true };
              if (lost || !client.isBound) throw new ToolError('failed', 'source_unreachable', 'the connection to the controller was lost during the query');
            }
            return { entries: all, more: false };
          },
        };
        const out = await fn(session);
        last = new Date(now()).toISOString();
        return out;
      } catch (e) {
        if (e instanceof InvalidCredentialsError) pause(cfg.ldap.bindFailureCooldownSec * 1000);
        else {
          // a bind that was sent (the connection was up) and ended without a result from the directory: it may have counted
          if (binding && connected && !(e instanceof ResultCodeError) && !(e instanceof ToolError)) pause(UNCERTAIN_BIND_PAUSE_MS);
          if (d.signal.aborted && !(e instanceof ToolError)) throw new ToolError('failed', 'timeout', 'the tool deadline passed');
        }
        throw classify(e);
      } finally {
        d.signal.removeEventListener('abort', onAbort);
        await client.unbind().catch(() => undefined);
      }
    },
  };
}
