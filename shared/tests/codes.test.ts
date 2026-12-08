// The reason-code list (schema/reason-codes.json) and the cursor schema stay in step with the sources.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, readFileSync, readdirSync } from 'node:fs';
import { sep } from 'node:path';
import { Ajv2020 } from 'ajv/dist/2020.js';
import { CursorCodec } from '../src/cursor.ts';

const root = new URL('../../', import.meta.url);
const codes = JSON.parse(readFileSync(new URL('schema/reason-codes.json', root), 'utf8')) as Record<string, string[] | string>;
// every TypeScript server (a server whose src holds .ts files) is scanned
const tsDirs = ['shared/src/', ...readdirSync(new URL('servers/', root)).map((s) => `servers/${s}/src/`)]
  .filter((d) => existsSync(new URL(d, root)) && readdirSync(new URL(d, root)).some((f) => f.endsWith('.ts')));
const sources = tsDirs
  .flatMap((d) => readdirSync(new URL(d, root)).filter((f) => f.endsWith('.ts')).map((f) => readFileSync(new URL(d + f, root), 'utf8')))
  .join('\n');
// Python sources count as users of a listed code (shared-py/tests/test_codes.py checks that their codes are listed)
const pySources = ['shared-py/src/ops_mcp_shared/', ...readdirSync(new URL('servers/', root)).map((s) => `servers/${s}/src/`)]
  .filter((d) => existsSync(new URL(d, root)))
  .flatMap((d) => readdirSync(new URL(d, root), { recursive: true, encoding: 'utf8' })
    .filter((f) => f.endsWith('.py')).map((f) => readFileSync(new URL(d + f.split(sep).join('/'), root), 'utf8')))
  .join('\n');

test('every reason code in the sources is listed under its status, and every listed code is used', () => {
  const used: Array<[string, string]> = [];
  for (const m of sources.matchAll(/ToolError\('([a-z_]+)', '([a-z_]+)'/g)) used.push([m[1]!, m[2]!]);
  for (const m of sources.matchAll(/errorResult\([^,]+, '([a-z_]+)', '([a-z_]+)'/g)) used.push([m[1]!, m[2]!]);
  for (const m of sources.matchAll(/status = '([a-z_]+)';\s*r\.reason = \{ code: '([a-z_]+)'/g)) used.push([m[1]!, m[2]!]);
  assert.ok(used.length > 30);
  for (const [status, code] of used) assert.ok((codes[status] as string[] | undefined)?.includes(code), `${status}/${code} is not in schema/reason-codes.json`);
  for (const [status, list] of Object.entries(codes)) {
    if (status.startsWith('$')) continue;
    for (const c of list as string[]) assert.ok(sources.includes(`'${c}'`) || pySources.includes(`'${c}'`), `${status}/${c} is listed but not used`);
  }
});

test('cursor payload matches schema/cursor.schema.json', () => {
  const ajv = new Ajv2020({ strict: false });
  const validate = ajv.compile(JSON.parse(readFileSync(new URL('schema/cursor.schema.json', root), 'utf8')));
  const codec = new CursorCodec('k'.repeat(40), 600);
  for (const cur of [codec.encode('caller-a', 'list_assets', { view: 'vms', limit: 5 }, 10), codec.encode('caller-a', 'iml_events', { target: 'x' }, 0, Date.now(), { v: 1, i: 3 })]) {
    const payload = JSON.parse(Buffer.from(cur.split('.')[0]!, 'base64url').toString('utf8'));
    assert.ok(validate(payload), JSON.stringify(validate.errors));
  }
});
