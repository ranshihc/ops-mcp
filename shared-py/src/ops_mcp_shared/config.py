"""Common configuration of every server.

Real endpoints, names and caller grants live only in the deployer's config file; secrets live only in files (for
example Docker secrets under /run/secrets) and are never part of the config itself. The JSON shape is the same as the
TypeScript servers'.
"""

from __future__ import annotations

import json
import os
import re
from typing import Annotated, Any, TypeVar

from pydantic import BaseModel, ConfigDict, Field, ValidationError

_SHA256_HEX = r'^[0-9a-f]{64}$'


class Strict(BaseModel):
    model_config = ConfigDict(extra='forbid', strict=True, frozen=True)


class CallerConfig(Strict):
    # a label for audit lines; never the token
    name: Annotated[str, Field(pattern=r'^[A-Za-z0-9_.-]{1,64}$')]
    # sha256 (hex) of the caller's bearer token; the token itself is never stored in the config
    tokenSha256: Annotated[str, Field(pattern=_SHA256_HEX)]
    # tool names this caller may list and call; "*" = every tool of the server
    tools: Annotated[list[Annotated[str, Field(min_length=1)]], Field(min_length=1)]
    # data scopes by kind (server specific, e.g. vcenters); a missing kind means no access to that kind
    scopes: dict[str, list[Annotated[str, Field(min_length=1)]]] = Field(default_factory=dict)


class Listen(Strict):
    host: str = '0.0.0.0'
    port: Annotated[int, Field(ge=0, le=65535)] = 8080


class CommonConfig(Strict):
    listen: Listen = Field(default_factory=Listen)
    # file holding the HMAC key for page cursors (32+ random bytes, any encoding)
    cursorKeyFile: Annotated[str, Field(min_length=1)]
    cursorTtlSeconds: Annotated[int, Field(ge=30, le=3600)] = 600
    # JSON-lines audit file; "-" = standard error
    auditFile: Annotated[str, Field(min_length=1)] = '-'
    maxResponseBytes: Annotated[int, Field(ge=4096, le=4_000_000)] = 200_000
    # tools a deployer switched off for everyone (they are not listed at all)
    disabledTools: list[str] = Field(default_factory=list)
    callers: Annotated[list[CallerConfig], Field(min_length=1)]


def is_loopback_host(host: str) -> bool:
    """True for addresses that never leave the host; only these may be reached without TLS."""
    h = host.lower()
    if h.startswith('[') and h.endswith(']'):
        h = h[1:-1]
    return h in ('localhost', '::1') or re.fullmatch(r'127\.\d{1,3}\.\d{1,3}\.\d{1,3}', h, re.ASCII) is not None


def read_secret_file(path: str, what: str) -> str:
    try:
        with open(path, encoding='utf-8') as f:
            text = f.read()
    except OSError:
        # the path is the deployer's, the content never appears in an error
        raise RuntimeError(f'cannot read the {what} file') from None
    v = text.strip()
    if not v:
        raise RuntimeError(f'the {what} file is empty')
    return v


M = TypeVar('M', bound=BaseModel)


def validation_issues(e: ValidationError) -> list[str]:
    """Field paths and messages only; values are not echoed."""
    out = []
    for i in e.errors(include_input=False, include_url=False, include_context=False):
        path = '.'.join(str(p) for p in i['loc']) or '(root)'
        out.append(f'{path}: {i["msg"]}')
    return out[:20]


def load_config(model: type[M], path: str | None = None) -> M:
    """Load and validate the JSON config named by OPS_MCP_CONFIG (or the given path)."""
    path = path or os.environ.get('OPS_MCP_CONFIG')
    if not path:
        raise RuntimeError('set OPS_MCP_CONFIG to the config file path')
    try:
        with open(path, encoding='utf-8') as f:
            raw: Any = json.load(f)
    except (OSError, ValueError) as e:
        raise RuntimeError(f'cannot read the config file: {type(e).__name__}') from None
    try:
        return model.model_validate(raw)
    except ValidationError as e:
        raise RuntimeError('invalid config:\n  ' + '\n  '.join(validation_issues(e))) from None
