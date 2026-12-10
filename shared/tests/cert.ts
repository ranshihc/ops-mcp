// A self-signed test certificate (EC P-256, 127.0.0.1 and localhost), made fresh for each run with plain DER encoding;
// no key or certificate is stored in the repository. Used by the fake TLS servers of the tests.
import { generateKeyPairSync, sign } from 'node:crypto';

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
