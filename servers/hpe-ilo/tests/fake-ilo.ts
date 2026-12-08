// A fake HPE iLO Redfish service for tests (synthetic servers and log entries only). It pages the IML with $top/$skip and
// answers in three shapes: expanded Members (iLO 5 and later), expanded Items (older iLO 4), or bare references that must
// be read one by one. Every request is recorded; hooks let a test break a page or slow the iLO down.
import { createServer, type Server } from 'node:http';
import { once } from 'node:events';
import type { AddressInfo } from 'node:net';

export type Row = Record<string, unknown>;
export const IML = '/redfish/v1/Systems/1/LogServices/IML/Entries';

export interface Req { method: string; path: string; query: Record<string, string>; auth: string | undefined }

export interface FakeIlo {
  url: string;
  requests: Req[];
  entries: Row[];
  system: Row;
  chassis: Row | null;
  shape: 'members' | 'items' | 'refs';
  /** answer with this status (or hang / redirect) instead of the data */
  fail: (path: string, query: Record<string, string>) => number | 'hang' | 'redirect' | undefined;
  /** milliseconds to wait before each answer */
  delayMs: number;
  /** override the Members@odata.count of the IML collection */
  countOverride: number | null;
  /** leave Members@odata.count out */
  omitCount: boolean;
  /** the most IML entries one page holds, whatever $top asks */
  pageCap: number | null;
  /** answer with Members@odata.nextLink (?page=N, pages of pageCap) instead of honouring $skip alone */
  nextLinks: boolean;
  /** change the next link before it is sent */
  linkOf: (next: string) => string;
  /** with nextLinks: a $skiptoken link holding an opaque token (characters a form encoder would change) instead of ?page=N */
  skipTokens: boolean;
  /** any $skiptoken is accepted and left to imlEdit (tokens of any length and form) */
  freeTokens: boolean;
  /** change an IML page before it is sent */
  imlEdit: (query: Record<string, string>, body: Row) => Row;
  /** change the reference of entry i (e.g. to another host) */
  refOf: (i: number, self: string) => string;
  close(): Promise<void>;
}

export function entry(i: number, created: string, severity: string | undefined, extra: Row = {}): Row {
  return {
    '@odata.id': `${IML}/${i}/`, Id: String(i), Created: created, ...(severity === undefined ? {} : { Severity: severity }),
    Message: `Synthetic event ${i}`, EntryType: 'Oem',
    Oem: { Hpe: { Class: 2, ClassDescription: 'System Revision', Code: 100 + i, Repaired: false, Updated: created } },
    ...extra,
  };
}

export function system(extra: Row = {}): Row {
  return {
    '@odata.id': '/redfish/v1/Systems/1/', Id: '1', Manufacturer: 'HPE', Model: 'ProLiant DL380 Gen10', SKU: 'SKU-TEST', SerialNumber: 'SN-TEST-0001',
    BiosVersion: 'U30 v2.80', HostName: 'web-01', PowerState: 'On', Status: { Health: 'Warning', HealthRollup: 'Warning', State: 'Enabled' },
    ProcessorSummary: { Count: 2, Model: 'Synthetic CPU' }, MemorySummary: { TotalSystemMemoryGiB: 256 },
    Oem: { Hpe: { AggregateHealthStatus: {
      BiosOrHardwareHealth: { Status: { Health: 'OK' } }, Fans: { Status: { Health: 'OK' } }, FanRedundancy: 'Redundant',
      Memory: { Status: { Health: 'OK' } }, PowerSupplies: { Status: { Health: 'Warning' } }, PowerSupplyRedundancy: 'NonRedundant',
      Processors: { Status: { Health: 'OK' } }, Storage: { Status: { Health: 'OK' } }, Temperatures: { Status: { Health: 'OK' } },
    } } },
    ...extra,
  };
}

export async function startFakeIlo(entries: Row[], shape: FakeIlo['shape'] = 'members'): Promise<FakeIlo> {
  const fake: FakeIlo = {
    url: '', requests: [], entries, system: system(), chassis: { Model: 'DL380 Gen10', SerialNumber: 'CH-TEST-1', PartNumber: 'P-1', ChassisType: 'RackMount' },
    shape, fail: () => undefined, delayMs: 0, countOverride: null, omitCount: false, pageCap: null, nextLinks: false, linkOf: (n) => n, skipTokens: false, freeTokens: false, imlEdit: (_q, b) => b,
    refOf: (_i, self) => self, close: async () => {},
  };
  const server: Server = createServer(async (req, res) => {
    const u = new URL(req.url ?? '/', 'http://x');
    const query = Object.fromEntries(u.searchParams.entries());
    const path = u.pathname.replace(/\/$/, '');
    fake.requests.push({ method: req.method ?? '', path, query, auth: req.headers.authorization });
    if (fake.delayMs) await new Promise((r) => setTimeout(r, fake.delayMs));
    const json = (code: number, b: unknown) => { res.writeHead(code, { 'content-type': 'application/json' }); res.end(JSON.stringify(b)); };
    const f = fake.fail(path, query);
    if (f === 'hang') return;
    if (f === 'redirect') { res.writeHead(307, { location: 'https://203.0.113.9/redfish/v1/' }); return res.end(); }
    if (typeof f === 'number') return json(f, { error: { message: 'synthetic failure; Authorization: Basic c2VjcmV0 must not be echoed' } });
    if (req.method !== 'GET') return json(405, { error: 'read only' });
    if (path === '/redfish/v1/Systems/1') return json(200, fake.system);
    if (path === '/redfish/v1/Chassis/1') return fake.chassis ? json(200, fake.chassis) : json(404, {});
    if (path === IML) {
      const cap = fake.pageCap ?? Number.MAX_SAFE_INTEGER;
      const top = Math.min(cap, Number(query['$top'] ?? 50));
      const token = query['$skiptoken'] === undefined ? null : /^t~(\d+)\+\/=$/.exec(query['$skiptoken']);
      if (query['$skiptoken'] !== undefined && !token && !fake.freeTokens) return json(400, { error: 'bad token' });
      const skip = token ? Number(token[1]) : query.page !== undefined ? (Number(query.page) - 1) * cap : Number(query['$skip'] ?? 0);
      const page = fake.entries.slice(skip, skip + top);
      const body: Row = { '@odata.id': IML + '/' };
      if (!fake.omitCount) body['Members@odata.count'] = fake.countOverride ?? fake.entries.length;
      if (fake.nextLinks && skip + page.length < fake.entries.length) {
        body['Members@odata.nextLink'] = fake.linkOf(fake.skipTokens
          ? `${IML}/?$skiptoken=t~${skip + page.length}%2B%2F%3D`
          : `${IML}/?page=${Math.floor((skip + page.length) / Math.max(1, Math.min(cap, top))) + 1}`);
      }
      if (fake.shape === 'members') body.Members = page;
      else if (fake.shape === 'items') { body.Items = page; body.Members = page.map((e) => ({ '@odata.id': e['@odata.id'] })); }
      else body.Members = page.map((e, k) => ({ '@odata.id': fake.refOf(skip + k, String(e['@odata.id'])) }));
      return json(200, fake.imlEdit(query, body));
    }
    const m = new RegExp('^' + IML + '/(\\d+)$').exec(path);
    if (m) {
      const e = fake.entries.find((x) => x.Id === m[1]);
      return e ? json(200, e) : json(404, {});
    }
    return json(404, { error: 'no such resource' });
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  fake.url = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  fake.close = () => new Promise((r) => { server.closeAllConnections(); server.close(() => r()); });
  return fake;
}

/** A log whose oldest entry is long before 2026-01 and which has events of each severity in January 2026. */
export function standardLog(): Row[] {
  return [
    entry(1, '2024-05-01T00:00:00Z', 'OK'),
    entry(2, '2026-01-01T00:10:00Z', 'Critical', { Message: 'Fan 3 failed; password=hunter2 seen' }),
    entry(3, '2026-01-01T00:20:00+08:00', 'Warning'),
    entry(4, '2026-01-02T00:00:00Z', 'Warning'),
    entry(5, '2026-01-01T00:30:00Z', 'OK'),
    entry(6, '2026-01-03T00:00:00Z', 'Critical', { Oem: { Hpe: { ClassDescription: 'Power', Repaired: true } } }),
  ];
}
