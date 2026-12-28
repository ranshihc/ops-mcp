"""Page cursors for a stateless service.

The cursor carries its own position, signed with HMAC-SHA256 and bound to the caller, the tool and the exact query (a
hash of the arguments without the cursor), with an expiry. Same format as the TypeScript library
(schema/cursor.schema.json). A tool that reads its source in order may add a resume state; that state can name source
records the caller may not see, so it is encrypted (field "k"): a keystream of HMAC-SHA256(state key, nonce || counter)
with a random 16-byte nonce, the state key derived from the cursor key. The signature covers the encrypted text.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import os
from typing import Any

from .errors import ToolError

# the description of every cursor parameter: models invent page numbers or offsets without it (rc.15)
CURSOR_HELP = 'only the exact nextCursor returned for the same query, with the other arguments unchanged; leave it out on the first call; when nextCursor is absent or null, do not invent one, and check status, coverage, truncation and limitations before saying the result is complete'


def _b64url(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).decode('ascii').rstrip('=')


def _unb64url(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + '=' * (-len(s) % 4))


def stable_json(v: Any) -> str:
    if isinstance(v, list):
        return '[' + ','.join(stable_json(x) for x in v) + ']'
    if isinstance(v, dict):
        return '{' + ','.join(json.dumps(k, ensure_ascii=False) + ':' + stable_json(v[k]) for k in sorted(v)) + '}'
    return json.dumps(v, ensure_ascii=False)


def query_hash(args: dict[str, Any]) -> str:
    rest = {k: v for k, v in args.items() if k != 'cursor'}
    return _b64url(hashlib.sha256(stable_json(rest).encode('utf-8')).digest())[:22]


def _invalid() -> ToolError:
    return ToolError('invalid_param', 'cursor_invalid', 'cursor is not valid: pass exactly the nextCursor of the previous answer, or leave cursor out to start from the first page')


def _safe_int(v: Any) -> bool:
    return isinstance(v, int) and not isinstance(v, bool) and -(2**53 - 1) <= v <= 2**53 - 1


class CursorCodec:
    def __init__(self, key: str, ttl_seconds: int) -> None:
        if len(key.encode('utf-8')) < 32:
            raise ValueError('the cursor key must be at least 32 bytes')
        self._key = key.encode('utf-8')
        self._ttl_ms = ttl_seconds * 1000
        self._state_key = hmac.new(self._key, b'ops-mcp cursor state v1', hashlib.sha256).digest()

    def _stream(self, nonce: bytes, n: int) -> bytes:
        out = bytearray()
        i = 0
        while len(out) < n:
            out += hmac.new(self._state_key, nonce + i.to_bytes(4, 'big'), hashlib.sha256).digest()
            i += 1
        return bytes(out[:n])

    def _seal(self, state: dict[str, Any]) -> str:
        raw = json.dumps(state, ensure_ascii=False, separators=(',', ':')).encode('utf-8')
        nonce = os.urandom(16)
        return _b64url(nonce + bytes(a ^ b for a, b in zip(raw, self._stream(nonce, len(raw)), strict=True)))

    def _open(self, sealed: Any) -> dict[str, Any]:
        if not isinstance(sealed, str):
            raise _invalid()
        try:
            b = _unb64url(sealed)
        except (ValueError, binascii.Error):
            raise _invalid() from None
        if len(b) < 17:
            raise _invalid()
        nonce, ct = b[:16], b[16:]
        try:
            state = json.loads(bytes(a ^ k for a, k in zip(ct, self._stream(nonce, len(ct)), strict=True)).decode('utf-8'))
        except (ValueError, UnicodeDecodeError):
            raise _invalid() from None
        if not isinstance(state, dict):
            raise _invalid()
        return state

    def encode(self, caller: str, tool: str, args: dict[str, Any], offset: int, now: int,
               state: dict[str, Any] | None = None) -> str:
        p: dict[str, Any] = {'c': caller, 't': tool, 'q': query_hash(args), 'o': offset, 'e': now + self._ttl_ms}
        if state is not None:
            # where a source read in order stopped (for example the last record read from a history collector)
            p['k'] = self._seal(state)
        body = _b64url(json.dumps(p, ensure_ascii=False, separators=(',', ':')).encode('utf-8'))
        return body + '.' + self._sign(body)

    def decode(self, cursor: Any, caller: str, tool: str, args: dict[str, Any], now: int) -> int:
        """Returns the offset; raises invalid_param cursor_expired / cursor_mismatch / cursor_invalid."""
        return self.decode_state(cursor, caller, tool, args, now)[0]

    def decode_state(self, cursor: Any, caller: str, tool: str, args: dict[str, Any],
                     now: int) -> tuple[int, dict[str, Any] | None]:
        """Returns the offset and the resume state (None when the cursor has none)."""
        if not isinstance(cursor, str) or len(cursor) > 1024 or not cursor.isascii():
            raise _invalid()
        parts = cursor.split('.')
        if len(parts) < 2 or not parts[0] or not parts[1]:
            raise _invalid()
        body, sig = parts[0], parts[1]
        if not hmac.compare_digest(self._sign(body).encode('ascii'), sig.encode('ascii')):
            raise _invalid()
        try:
            p = json.loads(_unb64url(body).decode('utf-8'))
        except (ValueError, binascii.Error):
            raise _invalid() from None
        if not isinstance(p, dict) or not _safe_int(p.get('e')):
            raise _invalid()
        if p['e'] <= now:
            raise ToolError('invalid_param', 'cursor_expired', 'cursor expired; run the query again without a cursor')
        if p.get('c') != caller or p.get('t') != tool or p.get('q') != query_hash(args):
            raise ToolError('invalid_param', 'cursor_mismatch', 'cursor belongs to another caller, tool or query')
        o = p.get('o')
        if not _safe_int(o) or o < 0:
            raise _invalid()
        k = p.get('k')
        return o, (None if k is None else self._open(k))

    def _sign(self, body: str) -> str:
        return _b64url(hmac.new(self._key, body.encode('utf-8'), hashlib.sha256).digest())
