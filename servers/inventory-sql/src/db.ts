// Database access: every tool call runs in ONE transaction that is READ ONLY (PostgreSQL refuses any write inside it,
// even if the account could write) and REPEATABLE READ (all statements see the same snapshot), with a statement timeout.
import { readFileSync } from 'node:fs';
import pg from 'pg';
import { ToolError } from '../../../shared/src/errors.ts';
import { readSecretFile } from '../../../shared/src/config.ts';
import type { InventoryConfig } from './config.ts';
import type { Statement } from './sql.ts';

export type Row = Record<string, unknown>;
export type RunStatement = (s: Statement) => Promise<Row[]>;

export interface Db {
  readOnly<T>(timeoutMs: number, fn: (run: RunStatement) => Promise<T>): Promise<T>;
  lastSuccessAt(): string | null;
}

/** Map driver errors to result codes without echoing source text. */
export function mapDbError(e: unknown): ToolError {
  if (e instanceof ToolError) return e;
  const code = (e as { code?: string })?.code ?? '';
  if (code === '57014') return new ToolError('failed', 'timeout', 'the database statement timed out');
  if (code === '42501') return new ToolError('failed', 'source_permission_denied', 'the database account may not read this object');
  if (code === '42P01' || code === '42703') return new ToolError('failed', 'source_schema_mismatch', 'a configured table, view or column does not exist');
  if (code === '25006') return new ToolError('failed', 'write_refused', 'a write was refused by the read-only transaction');
  if (/^28/.test(code)) return new ToolError('failed', 'source_permission_denied', 'the database refused the login');
  const NET = /ECONNREFUSED|ENOTFOUND|EAI_AGAIN|ETIMEDOUT|ECONNRESET|EHOSTUNREACH|ENETUNREACH|EPIPE|connection timeout|Connection terminated/i;
  if (/^08|^53|^57P/.test(code) || NET.test(code) || NET.test(String((e as Error)?.message))) {
    return new ToolError('failed', 'source_unreachable', 'the database is not reachable');
  }
  return new ToolError('failed', 'source_error', 'the database returned an error');
}

export function pgDb(cfg: InventoryConfig): Db {
  const d = cfg.database;
  // certificate checks are never switched off; "disable" is allowed by the config only for a loopback host
  const ssl = d.ssl.mode === 'disable' ? false
    : { rejectUnauthorized: true, ...(d.ssl.caFile ? { ca: readFileSync(d.ssl.caFile, 'utf8') } : {}) };
  const pool = new pg.Pool({
    host: d.host, port: d.port, database: d.database, user: d.user,
    password: readSecretFile(d.passwordFile, 'database password'),
    ssl, max: d.poolSize, application_name: 'ops-mcp-inventory-sql', connectionTimeoutMillis: 5000,
  });
  pool.on('error', () => { /* idle client errors are reported by the next query */ });
  let last: string | null = null;
  return {
    lastSuccessAt: () => last,
    async readOnly(timeoutMs, fn) {
      let client: pg.PoolClient;
      try {
        client = await pool.connect();
      } catch (e) {
        throw mapDbError(e);
      }
      try {
        await client.query('BEGIN TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY');
        await client.query(`SET LOCAL statement_timeout = ${Math.max(100, Math.floor(timeoutMs))}`);
        await client.query('SET LOCAL default_transaction_read_only = on');
        const out = await fn(async (s) => (await client.query(s.text, s.values)).rows as Row[]);
        await client.query('COMMIT');
        last = new Date().toISOString();
        return out;
      } catch (e) {
        await client.query('ROLLBACK').catch(() => undefined);
        throw mapDbError(e);
      } finally {
        client.release();
      }
    },
  };
}
