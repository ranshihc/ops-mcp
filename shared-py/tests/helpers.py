"""Test helpers (synthetic values only)."""

from __future__ import annotations

import json
import tempfile
from pathlib import Path
from typing import Any

import jsonschema

from ops_mcp_shared import CommonConfig, sha256_hex

ROOT = Path(__file__).resolve().parents[2]
_SCHEMA = json.loads((ROOT / 'schema' / 'result.schema.json').read_text(encoding='utf-8'))
_VALIDATOR = jsonschema.Draft202012Validator(_SCHEMA)

TOKEN_ALL = 'test-token-all-0123456789abcdef'
TOKEN_LIMITED = 'test-token-limited-0123456789abcdef'


def assert_schema(r: Any) -> None:
    errors = list(_VALIDATOR.iter_errors(r))
    if errors:
        raise AssertionError('result does not match schema: ' + '; '.join(e.message for e in errors[:5]) + '\n'
                             + json.dumps(r)[:2000])


def temp_dir() -> Path:
    return Path(tempfile.mkdtemp(prefix='ops-mcp-test-'))


def common_config(d: Path, **extra: Any) -> CommonConfig:
    key = d / 'cursor.key'
    key.write_text('k' * 48, encoding='utf-8')
    raw: dict[str, Any] = {
        'listen': {'host': '127.0.0.1', 'port': 0},
        'cursorKeyFile': str(key),
        'cursorTtlSeconds': 600,
        'auditFile': str(d / 'audit.jsonl'),
        'maxResponseBytes': 200_000,
        'disabledTools': [],
        'callers': [
            {'name': 'all', 'tokenSha256': sha256_hex(TOKEN_ALL), 'tools': ['*'], 'scopes': {'views': ['*'], 'targets': ['*']}},
            {'name': 'limited', 'tokenSha256': sha256_hex(TOKEN_LIMITED), 'tools': ['echo'],
             'scopes': {'views': ['vms'], 'targets': ['web-*']}},
        ],
    }
    raw.update(extra)
    return CommonConfig.model_validate(raw)
