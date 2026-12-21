"""The vmware-vcenter server over HTTP with a synthetic source: health, tool list per caller, one call, and the example
configuration."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import httpx2 as httpx
import jsonschema
from fake_source import FakeSource
from helpers import TOKEN_ALL, TOKEN_LIMITED, assert_schema, sha256_hex, temp_dir

from ops_mcp_shared import serve_in_thread
from ops_mcp_vmware_vcenter.config import VCenterConfig
from ops_mcp_vmware_vcenter.main import build

ACCEPT = {'content-type': 'application/json', 'accept': 'application/json, text/event-stream'}
TOOLS = ['cluster_summary', 'datastore_usage', 'host_state', 'host_vms', 'recent_tasks', 'recent_vm_moves', 'resolve_vm', 'vm_location',
         'vm_state']
EXAMPLE = Path(__file__).resolve().parents[1] / 'config.example.json'


def rpc(base: str, token: str, method: str, params: dict[str, Any]) -> dict[str, Any]:
    r = httpx.post(base + '/mcp', json={'jsonrpc': '2.0', 'id': 1, 'method': method, 'params': params},
                   headers={**ACCEPT, 'authorization': 'Bearer ' + token}, timeout=10)
    assert r.status_code == 200, r.text
    return r.json()


def test_the_server_lists_its_tools_per_caller_and_answers_a_call() -> None:
    d = temp_dir()
    (d / 'cursor.key').write_text('k' * 48, encoding='utf-8')
    cfg = VCenterConfig.model_validate({
        'common': {'listen': {'host': '127.0.0.1', 'port': 0}, 'cursorKeyFile': str(d / 'cursor.key'),
                   'auditFile': str(d / 'audit.jsonl'),
                   'callers': [{'name': 'all', 'tokenSha256': sha256_hex(TOKEN_ALL), 'tools': ['*'], 'scopes': {'clusters': ['*']}},
                               {'name': 'limited', 'tokenSha256': sha256_hex(TOKEN_LIMITED), 'tools': ['resolve_vm'],
                                'scopes': {'clusters': ['prod-b']}}]},
        'vcenter': {'url': 'https://vcenter.example.local', 'userFile': '/run/secrets/u', 'passwordFile': '/run/secrets/p'}})
    with serve_in_thread(build(cfg, FakeSource())) as base:
        h = httpx.get(base + '/healthz').json()
        assert h['server'] == 'ops-mcp-vmware-vcenter' and 'lastSourceSuccessAt' in h and h['sourceCredentialsRefusedAt'] is None
        listed = rpc(base, TOKEN_ALL, 'tools/list', {})['result']['tools']
        assert sorted(t['name'] for t in listed) == TOOLS
        assert all(t['inputSchema']['additionalProperties'] is False for t in listed)
        assert [t['name'] for t in rpc(base, TOKEN_LIMITED, 'tools/list', {})['result']['tools']] == ['resolve_vm']
        res = rpc(base, TOKEN_LIMITED, 'tools/call', {'name': 'resolve_vm', 'arguments': {'vm': 'web-01'}})['result']
        body = json.loads(res['content'][0]['text'])
        assert_schema(body)
        assert body['status'] == 'not_found' and res['isError'] is False  # web-01 is in prod-a
        hidden = rpc(base, TOKEN_LIMITED, 'tools/call', {'name': 'vm_state', 'arguments': {'vm': 'web-01'}})['result']
        assert hidden['isError'] is True


def test_the_example_configuration_is_valid() -> None:
    cfg = VCenterConfig.model_validate(json.loads(EXAMPLE.read_text(encoding='utf-8')))
    assert cfg.vcenter.url.startswith('https://') and cfg.common.callers[1].scopes == {'clusters': ['web-*']}


def test_the_example_questions_fit_the_tool_schemas() -> None:
    cfg = VCenterConfig.model_validate(json.loads(EXAMPLE.read_text(encoding='utf-8')))
    defs = {t.name: t for t in build(cfg, FakeSource()).tools}
    questions = json.loads((EXAMPLE.parents[2] / 'examples' / 'prompts' / 'stage2.json').read_text(encoding='utf-8'))['questions']
    mine = [q for q in questions if q['server'] == 'vmware-vcenter']
    assert {q['tool'] for q in mine} == set(TOOLS)
    for q in mine:
        jsonschema.validate(q['args'], defs[q['tool']].input_schema)
