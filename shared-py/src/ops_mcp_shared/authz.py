"""Caller authentication and authorization.

The service checks the token itself (a reverse proxy in front is only an extra layer); a caller sees and may call only
the tools it is granted, and only over the data scopes it is granted. Anything not granted is refused (default deny).
"""

from __future__ import annotations

import hashlib
import hmac
import re
from dataclasses import dataclass

from .config import CallerConfig

_BEARER = re.compile(r'Bearer ([\x21-\x7e]{16,512})', re.ASCII)


def sha256_hex(s: str) -> str:
    return hashlib.sha256(s.encode('utf-8')).hexdigest()


@dataclass(frozen=True)
class Caller:
    name: str
    tools: frozenset[str]
    scopes: dict[str, tuple[str, ...]]

    def allows_tool(self, tool: str) -> bool:
        return '*' in self.tools or tool in self.tools

    def allows_scope(self, kind: str, value: str) -> bool:
        """True when the value is inside the caller's scope of this kind ("*" or a matching glob)."""
        return any(glob_match(g, value) for g in self.scopes.get(kind, ()))

    def scope_patterns(self, kind: str) -> list[str] | None:
        """The scope patterns of a kind, or None when the caller has "*" (unrestricted) for it; [] means no access."""
        p = self.scopes.get(kind)
        if not p:
            return []
        return None if '*' in p else list(p)


def to_caller(c: CallerConfig) -> Caller:
    return Caller(c.name, frozenset(c.tools), {k: tuple(v) for k, v in c.scopes.items()})


def authenticate(authorization: str | None, callers: list[CallerConfig]) -> Caller | None:
    """Find the caller whose token hash matches; compares every configured hash in constant time."""
    if not isinstance(authorization, str):
        return None
    m = _BEARER.fullmatch(authorization.strip())
    if not m:
        return None
    got = hashlib.sha256(m.group(1).encode('utf-8')).digest()
    found: CallerConfig | None = None
    for c in callers:
        want = bytes.fromhex(c.tokenSha256)
        if hmac.compare_digest(want, got) and found is None:
            found = c
    return to_caller(found) if found else None


def glob_match(glob: str, value: str) -> bool:
    """Case-insensitive glob with "*" only."""
    pattern = '.*'.join(re.escape(part) for part in glob.split('*'))
    return re.fullmatch(pattern, value, re.IGNORECASE | re.DOTALL) is not None
