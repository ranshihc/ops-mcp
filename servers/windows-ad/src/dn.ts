// Distinguished names (RFC 4514) compared by their parts, never by their text: escapes (\, \2C), case, spaces around
// separators and multi-valued RDNs (a=1+b=2) all change the text but not the name. A text suffix is not a place in the
// tree: "OU=a\,DC=corp,DC=example,DC=local" ends with "DC=corp,DC=example,DC=local" yet is not below it.

/** the value of one attribute, decoded and lower-cased, with spaces around it removed */
function value(dn: string, from: number): { text: string; end: number } | null {
  const bytes: number[] = [];
  let pendingSpaces = 0;
  let i = from;
  const push = (b: Buffer) => { for (; pendingSpaces > 0; pendingSpaces--) bytes.push(0x20); for (const x of b) bytes.push(x); };
  // one whole code point at a time: a character outside the basic plane is two UTF-16 units but one character,
  // and a lone surrogate is not text at all
  const codePointAt = (k: number): string | null => {
    const c = String.fromCodePoint(dn.codePointAt(k) as number);
    return c.length === 1 && c >= '\ud800' && c <= '\udfff' ? null : c;
  };
  while (i < dn.length && dn[i] !== ',' && dn[i] !== '+' && dn[i] !== ';') {
    const c = codePointAt(i);
    if (c === null) return null;
    if (c === '\\') {
      const hex = dn.slice(i + 1, i + 3);
      if (/^[0-9a-fA-F]{2}$/.test(hex)) { push(Buffer.from([parseInt(hex, 16)])); i += 3; continue; }
      if (i + 1 >= dn.length) return null;
      const esc = codePointAt(i + 1);
      if (esc === null) return null;
      push(Buffer.from(esc, 'utf8'));
      i += 1 + esc.length;
      continue;
    }
    if (c === '"' || c === '<' || c === '>') return null;
    if (c === ' ') { if (bytes.length > 0) pendingSpaces++; i++; continue; }
    push(Buffer.from(c, 'utf8'));
    i += c.length;
  }
  let text: string;
  try {
    // escaped bytes (\F0\9F\98\80) and plain text together must be valid UTF-8
    text = new TextDecoder('utf-8', { fatal: true }).decode(Uint8Array.from(bytes)).toLowerCase();
  } catch { return null; }
  return text === '' ? null : { text, end: i };
}

/**
 * A DN as a list of normalized RDNs (as written, leaf first), or null when it is not a well-formed DN.
 * Each RDN is its attribute=value parts, with the value quoted so that no value can pass for a separator.
 */
export function parseDn(dn: string): string[] | null {
  if (dn.length === 0 || /[\u0000-\u001f]/.test(dn)) return null;
  const rdns: string[] = [];
  let i = 0;
  for (;;) {
    const parts: string[] = [];
    for (;;) {
      const eq = dn.indexOf('=', i);
      if (eq < 0) return null;
      const type = dn.slice(i, eq).trim().toLowerCase();
      if (!/^([a-z][a-z0-9-]*|\d+(\.\d+)*)$/.test(type)) return null;
      const v = value(dn, eq + 1);
      if (!v) return null;
      parts.push(`${type}=${JSON.stringify(v.text)}`);
      i = v.end;
      if (dn[i] === '+') { i++; continue; }
      break;
    }
    rdns.push(parts.sort().join('+'));
    if (i >= dn.length) return rdns;
    i++; // the , or ;
    if (i >= dn.length) return null;
  }
}

/** a key that is equal for two spellings of one DN (the DN's own text when it cannot be parsed) */
export function dnKey(dn: string): string {
  const p = parseDn(dn);
  return p ? p.join(',') : `?${dn.toLowerCase()}`;
}

/** true when `dn` is a strict descendant of `base`: whole RDNs, and at least one more */
export function isBelow(dn: string, base: string): boolean {
  const a = parseDn(dn);
  const b = parseDn(base);
  if (!a || !b || a.length <= b.length) return false;
  const tail = a.slice(a.length - b.length);
  return tail.every((r, k) => r === b[k]);
}
