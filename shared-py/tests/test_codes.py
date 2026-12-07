"""The reason-code list (schema/reason-codes.json) and the cursor schema stay in step with the Python sources.

shared/tests/codes.test.ts checks the TypeScript sources in both directions; this test checks that every code a Python
source returns is listed under its status (a listed code may be used by the TypeScript servers only).
"""

from __future__ import annotations

import base64
import json
import re

import jsonschema
from helpers import ROOT

from ops_mcp_shared import CursorCodec

CODES = json.loads((ROOT / 'schema' / 'reason-codes.json').read_text(encoding='utf-8'))
PY_DIRS = [ROOT / 'shared-py' / 'src' / 'ops_mcp_shared', *sorted((ROOT / 'servers').glob('*/src/*'))]


def sources() -> str:
    return '\n'.join(p.read_text(encoding='utf-8') for d in PY_DIRS if d.is_dir() for p in sorted(d.rglob('*.py')))


def used_codes(text: str) -> list[tuple[str, str]]:
    used = [(m[1], m[2]) for m in re.finditer(r"ToolError\(\s*'([a-z_]+)',\s*'([a-z_]+)'", text)]
    used += [(m[1], m[2]) for m in re.finditer(r"error_result\([^,()]+,\s*[^,()]+,\s*'([a-z_]+)',\s*'([a-z_]+)'", text)]
    used += [(m[1], m[2]) for m in re.finditer(r"'status': '([a-z_]+)',\s*'reason': \{'code': '([a-z_]+)'", text)]
    return used


def test_every_reason_code_in_the_python_sources_is_listed_under_its_status() -> None:
    used = used_codes(sources())
    assert len(used) > 15
    for status, code in used:
        assert code in CODES.get(status, []), f'{status}/{code} is not in schema/reason-codes.json'


def test_the_scan_finds_the_patterns_it_looks_for() -> None:
    sample = "raise ToolError('denied', 'x_code', 'm')\nerror_result(rid, system, 'failed', 'y_code', 'm')"
    assert used_codes(sample) == [('denied', 'x_code'), ('failed', 'y_code')]


def test_cursor_payload_matches_schema() -> None:
    schema = json.loads((ROOT / 'schema' / 'cursor.schema.json').read_text(encoding='utf-8'))
    cur = CursorCodec('k' * 40, 600).encode('caller-a', 'list_assets', {'view': 'vms', 'limit': 5}, 10, 1_000_000)
    body = cur.split('.')[0]
    payload = json.loads(base64.urlsafe_b64decode(body + '=' * (-len(body) % 4)))
    jsonschema.validate(payload, schema, cls=jsonschema.Draft202012Validator)
    with_state = CursorCodec('k' * 40, 600).encode('caller-a', 'recent_tasks', {'limit': 5}, 0, 1_000_000, {'b': None})
    body = with_state.split('.')[0]
    payload = json.loads(base64.urlsafe_b64decode(body + '=' * (-len(body) % 4)))
    jsonschema.validate(payload, schema, cls=jsonschema.Draft202012Validator)
    assert isinstance(payload['k'], str)
