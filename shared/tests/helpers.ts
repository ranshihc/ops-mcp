// Test helpers (synthetic values only).
import { readFileSync, mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Ajv2020 } from 'ajv/dist/2020.js';
import type { CommonConfig } from '../src/config.ts';
import { sha256Hex } from '../src/authz.ts';

const schema = JSON.parse(readFileSync(new URL('../../schema/result.schema.json', import.meta.url), 'utf8'));
const ajv = new Ajv2020({ allErrors: true, strict: false });
const validateFn = ajv.compile(schema);

export function assertSchema(r: unknown): void {
  if (!validateFn(r)) {
    throw new Error('result does not match schema: ' + JSON.stringify(validateFn.errors, null, 1) + '\n' + JSON.stringify(r).slice(0, 2000));
  }
}

export const TOKEN_ALL = 'test-token-all-0123456789abcdef';
export const TOKEN_LIMITED = 'test-token-limited-0123456789abcdef';

export function tempDir(): string { return mkdtempSync(join(tmpdir(), 'ops-mcp-test-')); }

export function commonConfig(dir: string, extra?: Partial<CommonConfig>): CommonConfig {
  const keyFile = join(dir, 'cursor.key');
  writeFileSync(keyFile, 'k'.repeat(48));
  return {
    listen: { host: '127.0.0.1', port: 0 },
    cursorKeyFile: keyFile,
    cursorTtlSeconds: 600,
    auditFile: join(dir, 'audit.jsonl'),
    maxResponseBytes: 200_000,
    disabledTools: [],
    callers: [
      { name: 'all', tokenSha256: sha256Hex(TOKEN_ALL), tools: ['*'], scopes: { views: ['*'], targets: ['*'] } },
      { name: 'limited', tokenSha256: sha256Hex(TOKEN_LIMITED), tools: ['echo'], scopes: { views: ['vms'], targets: ['web-*'] } },
    ],
    ...(extra ?? {}),
  };
}
