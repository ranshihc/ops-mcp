"""The cases of shared/tests/http.test.ts, for the Python service (MCP over HTTP, stateless JSON responses)."""

from __future__ import annotations

from typing import Any

import httpx2 as httpx
from helpers import TOKEN_ALL, TOKEN_LIMITED, assert_schema, common_config, temp_dir

from ops_mcp_shared import ServerOptions, ToolDef, base_result, exact_count, serve_in_thread

ACCEPT = {'content-type': 'application/json', 'accept': 'application/json, text/event-stream'}


def mk(name: str) -> ToolDef:
    async def handler(args: dict[str, Any], ctx: Any) -> dict[str, Any]:
        r = base_result(ctx.request_id, 'test')
        r['facts'] = [{'echo': args.get('value')}]
        r['count'] = exact_count(1)
        return r
    return ToolDef(name=name, title=name, description='synthetic tool', system='test', timeout_ms=1000, handler=handler,
                   input_schema={'type': 'object', 'properties': {'value': {'type': 'string', 'maxLength': 10}},
                                 'additionalProperties': False})


def rpc(base: str, token: str, method: str, params: dict[str, Any], rid: int = 1) -> dict[str, Any]:
    r = httpx.post(base + '/mcp', json={'jsonrpc': '2.0', 'id': rid, 'method': method, 'params': params},
                   headers={**ACCEPT, 'authorization': 'Bearer ' + token}, timeout=10)
    assert r.status_code == 200, r.text
    return r.json()


def test_healthz_auth_per_caller_tool_list_tool_call_stateless_methods() -> None:
    cfg = common_config(temp_dir())
    opts = ServerOptions(name='test-server', version='0.0.0', common=cfg, tools=[mk('echo'), mk('other')])
    with serve_in_thread(opts) as base:
        h = httpx.get(base + '/healthz')
        assert h.status_code == 200 and h.json()['status'] == 'ok'
        assert h.headers['cache-control'] == 'no-store'
        assert httpx.post(base + '/healthz').status_code == 404
        assert httpx.get(base + '/other').status_code == 404

        anon = httpx.post(base + '/mcp', headers=ACCEPT, content=b'{}')
        assert anon.status_code == 401 and anon.headers['www-authenticate'] == 'Bearer'
        bad = httpx.post(base + '/mcp', headers={**ACCEPT, 'authorization': 'Bearer not-a-known-token-123'}, content=b'{}')
        assert bad.status_code == 401
        get = httpx.get(base + '/mcp', headers={'authorization': 'Bearer ' + TOKEN_ALL})
        assert get.status_code == 405 and get.headers['allow'] == 'POST'
        broken = httpx.post(base + '/mcp', headers={**ACCEPT, 'authorization': 'Bearer ' + TOKEN_ALL}, content=b'{not json')
        assert broken.status_code == 400
        big = httpx.post(base + '/mcp', headers={**ACCEPT, 'authorization': 'Bearer ' + TOKEN_ALL},
                         content=b'{"a":"' + b'x' * 1_000_001 + b'"}')
        assert big.status_code == 400

        listed = rpc(base, TOKEN_ALL, 'tools/list', {})['result']['tools']
        assert sorted(t['name'] for t in listed) == ['echo', 'other']
        echo = next(t for t in listed if t['name'] == 'echo')
        assert echo['annotations'] == {'readOnlyHint': True, 'destructiveHint': False, 'idempotentHint': True,
                                       'openWorldHint': True}
        assert echo['inputSchema']['properties']['value']['maxLength'] == 10
        r = rpc(base, TOKEN_ALL, 'tools/call', {'name': 'echo', 'arguments': {'value': 'hi'}})['result']
        sc = r['structuredContent']
        assert_schema(sc)
        assert sc['facts'] == [{'echo': 'hi'}]
        assert r['isError'] is False
        assert r['content'][0]['type'] == 'text'
        # invalid arguments never reach the handler: an invalid_param result
        inv = rpc(base, TOKEN_ALL, 'tools/call', {'name': 'echo', 'arguments': {'value': 'way too long value'}})['result']
        assert inv['structuredContent']['status'] == 'invalid_param'
        assert_schema(inv['structuredContent'])

        assert [t['name'] for t in rpc(base, TOKEN_LIMITED, 'tools/list', {})['result']['tools']] == ['echo']
        hidden = rpc(base, TOKEN_LIMITED, 'tools/call', {'name': 'other', 'arguments': {'value': 'x'}})['result']
        assert hidden['isError'] is True
        assert 'structuredContent' not in hidden or hidden['structuredContent'] is None
