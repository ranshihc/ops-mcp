"""Masking of credential-looking text in free-text fields (log lines, event messages).

Free-text tools are on by default (deployers may switch them off); masking and the byte cap always apply. Masking is
best effort and is not a promise that no sensitive text passes: the deployer decides which callers get free-text tools.
The rules are the TypeScript library's.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

_I = re.IGNORECASE
_RULES: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r'-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)'), '[REDACTED PRIVATE KEY]'),
    (re.compile(r'\b(authorization|proxy-authorization)\s*[:=]\s*(?:bearer|basic|negotiate|ntlm|digest)?\s*[^\s,;]+', _I), r'\1: [REDACTED]'),
    (re.compile(r'\b(bearer)\s+[A-Za-z0-9._~+/=-]{8,}', _I), r'\1 [REDACTED]'),
    (re.compile(r'''\b(password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|client[_-]?secret)(["']?\s*[:=]\s*["']?)[^\s"',;&]+''', _I), r'\1\2[REDACTED]'),
    (re.compile(r'\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}'), '[REDACTED JWT]'),
    (re.compile(r'\b(AKIA|ASIA)[A-Z0-9]{16}\b'), '[REDACTED AWS KEY]'),
    (re.compile(r'\bgh[pousr]_[A-Za-z0-9]{30,}\b'), '[REDACTED GITHUB TOKEN]'),
    (re.compile(r'(://[^\s:/@]+:)[^\s@/]+@'), r'\1[REDACTED]@'),
]
_CONTROL = re.compile('[\x00-\x08\x0b\x0c\x0e-\x1f]')


@dataclass(frozen=True)
class Redacted:
    text: str
    masked: bool
    cut: bool


def redact_text(text: str, max_bytes: int) -> Redacted:
    """Mask credential-looking parts and cap the text at max_bytes (UTF-8), marking a cut."""
    t = _CONTROL.sub('', text)
    masked = False
    for rx, rep in _RULES:
        nxt = rx.sub(rep, t)
        if nxt != t:
            masked = True
        t = nxt
    cut = False
    b = t.encode('utf-8', 'replace')
    if len(b) > max_bytes:
        # a partial multi-byte character at the cut is dropped
        t = b[:max(0, max_bytes - 3)].decode('utf-8', 'ignore') + '...'
        cut = True
    return Redacted(t, masked, cut)
