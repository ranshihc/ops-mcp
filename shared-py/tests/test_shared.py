"""The cases of shared/tests/shared.test.ts, for the Python library."""

from __future__ import annotations

import asyncio
import base64
import json
from datetime import UTC, datetime

import pytest
from helpers import TOKEN_ALL, TOKEN_LIMITED, assert_schema, common_config, temp_dir
from pydantic import ValidationError

from ops_mcp_shared import (
    CURSOR_HELP,
    CommonConfig,
    CursorCodec,
    ToolDef,
    ToolError,
    authenticate,
    base_result,
    byte_size,
    error_result,
    exact_count,
    fit_built,
    fit_page,
    fit_to_bytes,
    glob_match,
    int_in_range,
    lower_bound_count,
    make_runtime,
    name_or_ip,
    not_applicable_count,
    now_iso,
    one_of,
    redact_text,
    run_tool,
    settle_status,
    strip_control,
    time_window,
    to_caller,
    to_json,
    unknown_count,
)


def init() -> dict:
    return base_result('r1', 'test')


def ms(s: str) -> int:
    return int(datetime.fromisoformat(s).timestamp() * 1000)


def test_every_builder_output_matches_the_schema() -> None:
    ok = init()
    ok['count'] = exact_count(0, 'rows', 'all rows of the asked view')
    ok['coverage']['source'] = 'full'
    ok['time'] = {'kind': 'snapshot', 'observedAt': now_iso()}
    assert_schema(ok)
    for c in (lower_bound_count(5, 'events'), unknown_count('lines'), not_applicable_count()):
        r = init()
        r['count'] = c
        assert_schema(r)
    for s in ('failed', 'denied', 'unsupported', 'invalid_param', 'not_found', 'ambiguous'):
        assert_schema(error_result('r1', 'test', s, 'some_code', 'message'))
    assert error_result('r1', 'test', 'not_found', 'no_data', 'm')['count'] == {'value': 0, 'precision': 'exact'}
    win = init()
    win['time'] = {'kind': 'window', 'window': {'requested': {'start': 'a', 'end': 'b'},
                                                'effective': {'start': 'a', 'end': 'b'}, 'timezone': 'UTC'}}
    win['coverage']['targets'] = {'asked': 3, 'queried': 2, 'failed': 1, 'notAttempted': 0}
    assert_schema(win)
    with pytest.raises(ValueError):
        error_result('r1', 'test', 'ok', 'x', 'y')


def test_schema_rejects_unknown_count_with_value_and_error_without_reason() -> None:
    bad = init()
    bad['count'] = {'value': 3, 'precision': 'unknown'}
    with pytest.raises(AssertionError):
        assert_schema(bad)
    no_reason = init()
    no_reason['status'] = 'denied'
    with pytest.raises(AssertionError):
        assert_schema(no_reason)
    for v in (-1, 1.5, True):
        with pytest.raises(ValueError):
            exact_count(v)  # type: ignore[arg-type]


def test_three_kinds_of_nothing_stay_apart() -> None:
    complete = init()
    complete['count'] = exact_count(0)
    complete['coverage']['source'] = 'full'
    assert settle_status(complete)['status'] == 'ok'
    unfinished = init()
    unfinished['coverage']['truncated']['byTime'] = True
    assert settle_status(unfinished)['status'] == 'partial'
    missing = init()
    missing['coverage']['targets'] = {'asked': 4, 'queried': 3, 'failed': 0, 'notAttempted': 1}
    assert settle_status(missing)['status'] == 'partial'


def test_byte_budget_cuts_facts_marks_bybytes_and_never_stays_ok() -> None:
    r = init()
    r['facts'] = [{'i': i, 'text': 'x' * 100} for i in range(200)]
    r['count'] = exact_count(200)
    cut = fit_to_bytes(r, 8000)
    assert byte_size(cut) <= 8000
    assert 0 < len(cut['facts']) < 200
    assert cut['coverage']['truncated']['byBytes'] is True
    assert cut['status'] == 'partial'
    assert_schema(cut)
    # the input is not changed
    assert len(r['facts']) == 200 and r['coverage']['truncated']['byBytes'] is False
    # a cursor made for the uncut page would skip the dropped rows: it is withdrawn, and the result says so
    paged = fit_to_bytes({**r, 'nextCursor': 'cursor-for-row-200'}, 8000)
    assert paged['nextCursor'] is None
    assert any('cursor was withdrawn' in line for line in paged['limitations'])
    assert byte_size(paged) <= 8000
    # bytes are counted as UTF-8 of compact JSON, as the TypeScript servers count them
    assert byte_size({'a': 'é'}) == len('{"a":"é"}'.encode())


def test_fit_page_keeps_rows_for_the_next_page_and_refuses_one_oversized_row() -> None:
    page = init()
    page['facts'] = [{'i': i, 'text': 'y' * 100} for i in range(100)]
    page['count'] = exact_count(100)
    page['coverage']['source'] = 'full'
    made: list[int] = []

    def cursor_for(k: int) -> str | None:
        made.append(k)
        return f'next-{k}'

    r = fit_page(page, 6000, cursor_for)
    k = len(r['facts'])
    assert 0 < k < 100 and r['nextCursor'] == f'next-{k}'
    assert r['status'] == 'partial' and r['coverage']['truncated']['byBytes'] is True
    assert byte_size(r) <= 6000
    assert_schema(r)
    huge = init()
    huge['facts'] = [{'text': 'z' * 10_000}]
    failed = fit_page(huge, 5000, lambda k: None)
    assert failed['status'] == 'failed' and failed['reason']['code'] == 'row_too_large'
    assert_schema(failed)


def test_nul_and_control_characters_are_removed() -> None:
    assert strip_control({'a': 'x\x00y', 'b': ['\x07z\n']}) == {'a': 'xy', 'b': ['z\n']}


def test_params_names_ips_enums_ranges() -> None:
    assert name_or_ip(' 192.0.2.3 ') == ('192.0.2.3', 'ip')
    assert name_or_ip('web-01.example.local') == ('web-01.example.local', 'name')
    for bad in ('', 'a b', 'x;rm -rf /', '$(id)', 'a/b', 'a' * 300, 'tab\there', 5):
        with pytest.raises(ToolError) as e:
            name_or_ip(bad)
        assert e.value.status == 'invalid_param'
    assert one_of('cpu', ('cpu', 'memory'), 'metric') == 'cpu'
    with pytest.raises(ToolError):
        one_of('disk', ('cpu', 'memory'), 'metric')
    with pytest.raises(ToolError):
        int_in_range(0, 1, 10, 'n')
    with pytest.raises(ToolError):
        int_in_range(True, 0, 10, 'n')


def test_time_window_last_start_end_too_long_future_zone_required() -> None:
    now = ms('2026-01-10T00:00:00+00:00')
    w = time_window({'last': '24h'}, 30, now)
    assert w.effective['start'] == '2026-01-09T00:00:00.000Z'
    assert w.clipped is False
    f = time_window({'start': '2026-01-09T00:00:00+08:00', 'end': '2026-01-11T00:00:00Z'}, 30, now)
    assert f.clipped is True
    assert f.requested['start'] == '2026-01-08T16:00:00.000Z'
    assert f.effective['end'] == '2026-01-10T00:00:00.000Z'

    def code(v: dict) -> str:
        try:
            time_window(v, 30, now)
            return 'none'
        except ToolError as e:
            return e.code

    assert code({'last': '40d'}) == 'window_too_long'
    assert code({'start': '2026-01-09T00:00:00', 'end': '2026-01-10T00:00:00Z'}) == 'invalid_window'
    assert code({'start': '2026-02-01T00:00:00Z', 'end': '2026-02-02T00:00:00Z'}) == 'invalid_window'
    assert code({'last': '1h', 'start': '2026-01-01T00:00:00Z'}) == 'invalid_window'
    assert code({'start': '2026-02-30T00:00:00Z', 'end': '2026-03-02T00:00:00Z'}) == 'invalid_window'


def test_authentication_refuses_no_token_wrong_token_malformed_header() -> None:
    cfg = common_config(temp_dir())
    assert authenticate(None, cfg.callers) is None
    assert authenticate('Bearer wrong-token-0123456789', cfg.callers) is None
    assert authenticate('Basic ' + TOKEN_ALL, cfg.callers) is None
    assert authenticate('Bearer short', cfg.callers) is None
    assert authenticate('Bearer ' + TOKEN_ALL, cfg.callers).name == 'all'
    assert authenticate('Bearer ' + TOKEN_LIMITED, cfg.callers).name == 'limited'


def test_authorization_tools_and_scopes_are_default_deny() -> None:
    cfg = common_config(temp_dir())
    limited = to_caller(cfg.callers[1])
    assert limited.allows_tool('echo') is True
    assert limited.allows_tool('list_assets') is False
    assert limited.allows_scope('views', 'vms') is True
    assert limited.allows_scope('views', 'hosts') is False
    assert limited.allows_scope('targets', 'WEB-01') is True
    assert limited.allows_scope('targets', 'db-01') is False
    assert limited.allows_scope('namespaces', 'x') is False
    assert limited.scope_patterns('namespaces') == []
    assert to_caller(cfg.callers[0]).scope_patterns('views') is None
    assert glob_match('a.b*', 'a.bc') is True
    assert glob_match('a.b*', 'axbc') is False


def test_config_is_strict_and_never_echoes_values() -> None:
    d = temp_dir()
    good = json.loads(common_config(d).model_dump_json())
    with pytest.raises(ValidationError):
        CommonConfig.model_validate({**good, 'unknownField': 1})
    with pytest.raises(ValidationError):
        CommonConfig.model_validate({**good, 'maxResponseBytes': '200000'})
    with pytest.raises(ValidationError) as e:
        CommonConfig.model_validate({**good, 'callers': [{**good['callers'][0], 'tokenSha256': 'not-a-hash-value-xyz'}]})
    from ops_mcp_shared.config import validation_issues
    assert 'not-a-hash-value-xyz' not in '\n'.join(validation_issues(e.value))


def test_cursor_round_trip_expiry_other_caller_tool_query_tampering() -> None:
    c = CursorCodec('k' * 40, 600)
    args = {'view': 'vms', 'limit': 10}
    cur = c.encode('all', 'list_assets', args, 20, 1000)
    assert c.decode(cur, 'all', 'list_assets', {**args, 'cursor': cur}, 2000) == 20

    def code(fn) -> str:
        try:
            fn()
            return 'none'
        except ToolError as e:
            return e.code

    assert code(lambda: c.decode(cur, 'all', 'list_assets', args, 1000 + 601_000)) == 'cursor_expired'
    assert code(lambda: c.decode(cur, 'limited', 'list_assets', args, 2000)) == 'cursor_mismatch'
    assert code(lambda: c.decode(cur, 'all', 'count_assets', args, 2000)) == 'cursor_mismatch'
    assert code(lambda: c.decode(cur, 'all', 'list_assets', {'view': 'hosts', 'limit': 10}, 2000)) == 'cursor_mismatch'
    body, sig = cur.split('.')
    payload = json.loads(base64.urlsafe_b64decode(body + '=' * (-len(body) % 4)))
    forged = base64.urlsafe_b64encode(json.dumps({**payload, 'o': 9999}).encode()).decode().rstrip('=') + '.' + sig
    assert code(lambda: c.decode(forged, 'all', 'list_assets', args, 2000)) == 'cursor_invalid'
    assert code(lambda: c.decode('garbage', 'all', 'list_assets', args, 2000)) == 'cursor_invalid'
    assert code(lambda: c.decode('ünïcode.x', 'all', 'list_assets', args, 2000)) == 'cursor_invalid'
    with pytest.raises(ValueError):
        CursorCodec('short', 600)


def test_cursor_help_and_invalid_message_match_the_typescript_wording() -> None:
    # a missing nextCursor says only that there is no next page, never that everything was read (rc.15, Codex P1-02)
    assert CURSOR_HELP == ('only the exact nextCursor returned for the same query, with the other arguments unchanged; leave it out '
                           'on the first call; when nextCursor is absent or null, do not invent one, and check status, coverage, '
                           'truncation and limitations before saying the result is complete')
    c = CursorCodec('k' * 32, 600)
    with pytest.raises(ToolError) as e:
        c.decode('garbage', 'all', 'list_assets', {'view': 'vms'}, 2000)
    assert e.value.message == ('cursor is not valid: pass exactly the nextCursor of the previous answer, '
                               'or leave cursor out to start from the first page')


def test_cursor_is_the_typescript_format() -> None:
    # the same key, payload and arguments give the same cursor as shared/src/cursor.ts (value computed with Node)
    c = CursorCodec('k' * 40, 600)
    cur = c.encode('caller-a', 'list_assets', {'view': 'vms', 'limit': 5}, 10, 1_000_000)
    assert cur == TS_CURSOR


def test_cursor_state_round_trips_and_cannot_be_read_or_changed() -> None:
    c = CursorCodec('k' * 40, 600)
    args = {'window': {'last': '1d'}, 'limit': 5}
    state = {'w': [1, 2, 3, False], 'b': ['2026-01-09T05:00:00.000Z', 4711, '4711'], 'v': None}
    cur = c.encode('all', 'recent_vm_moves', args, 0, 1000, state)
    assert c.decode_state(cur, 'all', 'recent_vm_moves', args, 2000) == (0, state)
    body, sig = cur.split('.')
    payload = json.loads(base64.urlsafe_b64decode(body + '=' * (-len(body) % 4)))
    assert isinstance(payload['k'], str)
    sealed = base64.urlsafe_b64decode(payload['k'] + '=' * (-len(payload['k']) % 4))
    for plain in (b'2026-01-09', b'4711', b'"b"'):
        assert plain not in sealed and plain not in base64.urlsafe_b64decode(body + '=' * (-len(body) % 4))
    # a fresh nonce each time: the same state never gives the same text
    assert c.encode('all', 'recent_vm_moves', args, 0, 1000, state) != cur
    # another key cannot open it (the signature fails first), and a changed state is refused
    other = CursorCodec('j' * 40, 600)
    with pytest.raises(ToolError) as e:
        other.decode_state(cur, 'all', 'recent_vm_moves', args, 2000)
    assert e.value.code == 'cursor_invalid'
    flipped = payload['k'][:-2] + ('A' if payload['k'][-2] != 'A' else 'B') + payload['k'][-1]
    forged = base64.urlsafe_b64encode(json.dumps({**payload, 'k': flipped}, separators=(',', ':')).encode()).decode().rstrip('=')
    with pytest.raises(ToolError) as e:
        c.decode_state(forged + '.' + sig, 'all', 'recent_vm_moves', args, 2000)
    assert e.value.code == 'cursor_invalid'
    # a cursor without state decodes to no state, and is still the TypeScript format
    assert c.decode_state(c.encode('all', 'recent_vm_moves', args, 3, 1000), 'all', 'recent_vm_moves', args, 2000) == (3, None)


# node -e "import('./shared/src/cursor.ts').then(m=>console.log(new m.CursorCodec('k'.repeat(40),600)
#   .encode('caller-a','list_assets',{view:'vms',limit:5},10,1000000)))"
TS_CURSOR = ('eyJjIjoiY2FsbGVyLWEiLCJ0IjoibGlzdF9hc3NldHMiLCJxIjoiNXY2VmotZ2RJUUI3WjRfamFYc3JRVCIsIm8iOjEwLCJlIjoxNjAwMDAwfQ'
             '.venoqIb-SKpgt5-P5RpDxAGMcH1TAxqqdl5mOfn3eQs')


def test_redaction_masks_credential_looking_text_and_caps_bytes() -> None:
    r = redact_text('login ok password=Hunter2 token: abcdef123 Authorization: Bearer abc.def.ghi user=x', 1000)
    for s in ('Hunter2', 'abcdef123', 'abc.def.ghi'):
        assert s not in r.text, r.text
    assert r.masked is True
    key = redact_text('-----BEGIN ' + 'RSA PRIVATE KEY-----\nMIIEow\n-----END ' + 'RSA PRIVATE KEY----- tail', 1000)
    assert 'MIIEow' not in key.text
    url = redact_text('connect https://svc:' + 's3cret' + '@db.example.local/x', 1000)
    assert 's3cret' not in url.text
    long = redact_text('é' * 500, 100)
    assert long.cut is True
    assert len(long.text.encode()) <= 100
    assert '�' not in long.text
    plain = redact_text('nothing to hide here', 1000)
    assert plain.masked is False and plain.cut is False and plain.text == 'nothing to hide here'


# --- run_tool -------------------------------------------------------------------------------------------------------

SCHEMA = {'type': 'object', 'properties': {'x': {'type': 'string', 'maxLength': 5}}, 'additionalProperties': False}


async def _echo(args, ctx):
    r = base_result(ctx.request_id, 'test')
    r['count'] = exact_count(1)
    r['coverage']['source'] = 'full'
    return r


async def _slow(args, ctx):
    await asyncio.sleep(1)
    return init()


async def _boom(args, ctx):
    raise RuntimeError('secret source text that must not leak')


async def _refuse(args, ctx):
    raise ToolError('unsupported', 'source_version', 'not supported by this source version')


def tools() -> list[ToolDef]:
    def mk(name, handler, timeout=1000):
        return ToolDef(name=name, title='t', description='d', input_schema=SCHEMA, system='test', timeout_ms=timeout,
                       handler=handler)
    return [mk('echo', _echo), mk('slow', _slow, 50), mk('boom', _boom), mk('refuse', _refuse)]


def test_run_tool_denied_timeout_unexpected_error_tool_error_invalid_arguments_audit() -> None:
    d = temp_dir()
    cfg = common_config(d)
    rt = make_runtime(cfg)
    echo, slow, boom, refuse = tools()
    every, limited = to_caller(cfg.callers[0]), to_caller(cfg.callers[1])
    run = lambda t, a, c, conf=cfg: asyncio.run(run_tool(t, a, c, conf, rt))  # noqa: E731
    ok = run(echo, {}, limited)
    assert ok['status'] == 'ok'
    assert_schema(ok)
    denied = run(slow, {}, limited)
    assert denied['status'] == 'denied' and denied['reason']['code'] == 'tool_not_granted'
    assert_schema(denied)
    late = run(slow, {}, every)
    assert late['status'] == 'failed' and late['reason']['code'] == 'timeout'
    assert_schema(late)
    crashed = run(boom, {}, every)
    assert crashed['reason']['code'] == 'internal_error'
    assert 'secret source text' not in to_json(crashed)
    unsup = run(refuse, {}, every)
    assert unsup['status'] == 'unsupported'
    assert_schema(unsup)
    disabled = cfg.model_copy(update={'disabledTools': ['echo']})
    assert run(echo, {}, every, disabled)['status'] == 'denied'
    # arguments outside the input schema never reach the handler, and the value is not echoed
    too_long = run(echo, {'x': 'way-too-long-value'}, every)
    assert too_long['status'] == 'invalid_param' and too_long['reason']['code'] == 'invalid_text'
    assert 'way-too-long-value' not in to_json(too_long)
    extra = run(echo, {'y': 'secret-extra-name'}, every)
    assert extra['status'] == 'invalid_param' and 'secret-extra-name' not in to_json(extra)
    assert_schema(extra)
    lines = [json.loads(line) for line in (d / 'audit.jsonl').read_text(encoding='utf-8').strip().split('\n')]
    assert len(lines) == 8
    assert all(line['requestId'] and line['caller'] and line['tool'] and line['status'] and isinstance(line['durationMs'], int)
               for line in lines)
    assert TOKEN_ALL not in (d / 'audit.jsonl').read_text(encoding='utf-8')


def test_audit_keeps_short_scalars_and_windows_only() -> None:
    from ops_mcp_shared import summarize_args
    s = summarize_args({'name': 'vm-01', 'cursor': 'abc', 'window': {'last': '24h'}, 'text': 'x' * 200,
                        'list': [1, 2], 'nested': {'a': 1}, 'n': 3, 'b': True, 'none': None})
    assert s == {'name': 'vm-01', 'cursor': 'present', 'window': {'last': '24h'}, 'text': '[200 chars]',
                 'list': '[2 items]', 'nested': '[object]', 'n': 3, 'b': True, 'none': None}


def test_utc_iso_milliseconds_match_javascript() -> None:
    from ops_mcp_shared import iso_ms
    assert iso_ms(0) == '1970-01-01T00:00:00.000Z'
    assert iso_ms(ms('2026-01-09T00:00:00.123+00:00')) == '2026-01-09T00:00:00.123Z'
    assert datetime(2026, 1, 1, tzinfo=UTC)  # tz-aware arithmetic only


def test_fit_built_delivers_the_most_rows_that_fit_with_the_cursor_of_exactly_those_rows() -> None:
    def build(k: int) -> dict:
        r = init()
        r['facts'] = [{'i': i, 'pad': 'x' * 500} for i in range(k)]
        r['nextCursor'] = f'after-{k}' if k < 20 else None
        r['count'] = exact_count(k)
        return r

    r = fit_built(20, 4096, build)
    assert byte_size(r) <= 4096
    assert 0 < len(r['facts']) < 20
    assert r['nextCursor'] == f'after-{len(r["facts"])}'
    assert r['count']['value'] == len(r['facts'])
    assert len(fit_built(2, 200_000, build)['facts']) == 2

    def huge_build(k: int) -> dict:
        x = build(0)
        x['facts'] = [{'pad': 'y' * 5000}]
        return x

    huge = fit_built(1, 4096, huge_build)
    assert (huge['status'], huge['reason']['code']) == ('failed', 'row_too_large')
    assert_schema(r)
    assert_schema(huge)
