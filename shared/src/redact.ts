// Masking of credential-looking text in free-text fields (log lines, event messages). Free-text tools are on by default
// (deployers may switch them off); masking and the byte cap always apply. Masking is best effort and is not a promise
// that no sensitive text passes: the deployer decides which callers get free-text tools.

const RULES: Array<[RegExp, string]> = [
  [/-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)/g, '[REDACTED PRIVATE KEY]'],
  [/\b(authorization|proxy-authorization)\s*[:=]\s*(?:bearer|basic|negotiate|ntlm|digest)?\s*[^\s,;]+/gi, '$1: [REDACTED]'],
  [/\b(bearer)\s+[A-Za-z0-9._~+/=-]{8,}/gi, '$1 [REDACTED]'],
  [/\b(password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|client[_-]?secret)(["']?\s*[:=]\s*["']?)[^\s"',;&]+/gi, '$1$2[REDACTED]'],
  [/\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}/g, '[REDACTED JWT]'],
  [/\b(AKIA|ASIA)[A-Z0-9]{16}\b/g, '[REDACTED AWS KEY]'],
  [/\bgh[pousr]_[A-Za-z0-9]{30,}\b/g, '[REDACTED GITHUB TOKEN]'],
  [/(:\/\/[^\s:/@]+:)[^\s@/]+@/g, '$1[REDACTED]@'],
];

/** Mask credential-looking parts and cap the text at maxBytes (UTF-8), marking a cut. */
export function redactText(text: string, maxBytes: number): { text: string; masked: boolean; cut: boolean } {
  let t = text.replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f]/g, '');
  let masked = false;
  for (const [re, rep] of RULES) {
    const next = t.replace(re, rep);
    if (next !== t) masked = true;
    t = next;
  }
  let cut = false;
  if (Buffer.byteLength(t, 'utf8') > maxBytes) {
    const b = Buffer.from(t, 'utf8').subarray(0, Math.max(0, maxBytes - 3));
    // drop a partial multi-byte character at the cut
    t = b.toString('utf8').replace(/\uFFFD+$/, '') + '...';
    cut = true;
  }
  return { text: t, masked, cut };
}
