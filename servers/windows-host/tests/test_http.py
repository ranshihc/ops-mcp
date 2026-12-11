"""The windows-host server over HTTP with synthetic hosts: health, tool list per caller, one call."""

from __future__ import annotations

import json
from typing import Any

import httpx2 as httpx
from fake_host import FakeHosts
from helpers import TOKEN_ALL, TOKEN_LIMITED, assert_schema, sha256_hex, temp_dir

from ops_mcp_shared import serve_in_thread
from ops_mcp_windows_host.config import WindowsHostConfig
from ops_mcp_windows_host.main import build

ACCEPT = {'content-type': 'application/json', 'accept': 'application/json, text/event-stream'}
TOOLS = ['disk_usage', 'event_log_summary', 'installed_updates', 'services', 'uptime']


def rpc(base: str, token: str, method: str, params: dict[str, Any]) -> dict[str, Any]:
    r = httpx.post(base + '/mcp', json={'jsonrpc': '2.0', 'id': 1, 'method': method, 'params': params},
                   headers={**ACCEPT, 'authorization': 'Bearer ' + token}, timeout=15)
    assert r.status_code == 200, r.text
    return r.json()


def test_the_server_lists_its_tools_per_caller_and_answers_a_call() -> None:
    d = temp_dir()
    (d / 'cursor.key').write_text('k' * 48, encoding='utf-8')
    (d / 'pw').write_text('x' * 12, encoding='utf-8')
    cfg = WindowsHostConfig.model_validate({
        'common': {'listen': {'host': '127.0.0.1', 'port': 0}, 'cursorKeyFile': str(d / 'cursor.key'), 'auditFile': str(d / 'audit.jsonl'),
                   'callers': [{'name': 'all', 'tokenSha256': sha256_hex(TOKEN_ALL), 'tools': ['*'], 'scopes': {'hosts': ['*']}},
                               {'name': 'limited', 'tokenSha256': sha256_hex(TOKEN_LIMITED), 'tools': ['uptime'], 'scopes': {'hosts': ['web-*']}}]},
        'winrm': {'username': 'EXAMPLE\\opsmcp', 'passwordFile': str(d / 'pw')},
        'hosts': {'web-01': {'address': 'web-01.example.local'}, 'db-01': {'address': 'db-01.example.local'}}})
    api = FakeHosts()
    with serve_in_thread(build(cfg, api)) as base:
        h = httpx.get(base + '/healthz').json()
        assert h['server'] == 'ops-mcp-windows-host' and 'lastSourceSuccessAt' in h
        listed = rpc(base, TOKEN_ALL, 'tools/list', {})['result']['tools']
        assert sorted(t['name'] for t in listed) == TOOLS
        assert all(t['inputSchema']['additionalProperties'] is False and t['annotations']['readOnlyHint'] is True for t in listed)
        assert [t['name'] for t in rpc(base, TOKEN_LIMITED, 'tools/list', {})['result']['tools']] == ['uptime']
        res = rpc(base, TOKEN_LIMITED, 'tools/call', {'name': 'uptime', 'arguments': {'hosts': ['web-01']}})['result']
        body = json.loads(res['content'][0]['text'])
        assert_schema(body)
        assert body['status'] == 'ok' and body['facts'][0]['host'] == 'web-01' and res['isError'] is False
        out = rpc(base, TOKEN_LIMITED, 'tools/call', {'name': 'uptime', 'arguments': {'hosts': ['db-01']}})['result']
        assert json.loads(out['content'][0]['text'])['status'] == 'not_found'
        hidden = rpc(base, TOKEN_LIMITED, 'tools/call', {'name': 'disk_usage', 'arguments': {'hosts': ['web-01']}})['result']
        assert hidden['isError'] is True
        assert httpx.post(base + '/mcp', json={}, headers={**ACCEPT}, timeout=10).status_code == 401
    assert [c[0] for c in api.calls] == ['web-01']
