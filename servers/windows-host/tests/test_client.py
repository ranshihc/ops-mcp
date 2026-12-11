"""The WinRM client: what it sends, to which endpoint, how replies and errors become results, and that it can only ask the five fixed things.

The real pypsrp is used for what can be checked without a host: the keyword names of WSMan, and the first request on the wire
(the resource URI that names the JEA endpoint). The rest of the library is replaced by small fakes that record the calls.
"""

from __future__ import annotations

import inspect
import json
import re
import sys
import time
from pathlib import Path
from typing import Any

import pytest
import requests
from pypsrp.complex_objects import PSInvocationState
from pypsrp.exceptions import AuthenticationError, WinRMTransportError, WSManFaultError
from pypsrp.wsman import WSMan as RealWSMan

from ops_mcp_shared import ToolError
from ops_mcp_windows_host import client as client_mod
from ops_mcp_windows_host.client import OPS, PARAMS, REQUIRED, PsrpHostApi, check_request, map_error
from ops_mcp_windows_host.config import WindowsHostConfig

ROOT = Path(__file__).resolve().parents[1]
PSRC = (ROOT / 'remote' / 'OpsMcpRead.psrc').read_text(encoding='utf-8')


def make_cfg(tmp_path: Path, **winrm: Any) -> WindowsHostConfig:
    (tmp_path / 'cursor.key').write_text('k' * 48, encoding='utf-8')
    (tmp_path / 'pw').write_text('s3cret-pass-1234', encoding='utf-8')
    w: dict[str, Any] = {'username': 'EXAMPLE\\opsmcp', 'passwordFile': str(tmp_path / 'pw')}
    w.update(winrm)
    return WindowsHostConfig.model_validate({
        'common': {'cursorKeyFile': str(tmp_path / 'cursor.key'),
                   'callers': [{'name': 'all', 'tokenSha256': 'a' * 64, 'tools': ['*'], 'scopes': {'hosts': ['*']}}]},
        'winrm': w, 'hosts': {'web-01': {'address': 'web-01.example.local'}, 'web-02': {'address': '192.0.2.12', 'port': 5987}}})


# ---- fakes of the library ---------------------------------------------------------------------------------------------

class Rec:
    """What the fakes saw."""

    def __init__(self) -> None:
        self.wsman: list[dict[str, Any]] = []
        self.pool: list[dict[str, Any]] = []
        self.pipeline: list[tuple[str, Any]] = []
        self.closed: list[str] = []
        self.output: list[Any] = [json.dumps({'ok': True})]
        self.errors: list[str] = []
        self.invoke_error: Exception | None = None
        self.open_error: Exception | None = None
        self.polls: list[Any] = []        # the timeout given to every poll of the running pipeline
        self.poll_seconds = 0.0           # how long one poll takes
        self.polls_needed = 1             # polls before the pipeline ends; a large number = it never ends
        self.on_close: Any = None         # called whenever the pool or the connection is closed
        self.on_open: Any = None          # called when the runspace pool is opened
        self.on_poll: Any = None          # called at every poll of the pipeline
        self.close_seconds = 0.0          # how long closing the pool takes
        self.stuck_hosts: set[str] = set()   # addresses whose pipeline never ends
        self.slow_polls: dict[str, float] = {}   # address -> how long one poll of its pipeline does not come back


@pytest.fixture
def rec(monkeypatch: pytest.MonkeyPatch) -> Rec:
    r = Rec()

    class FakeWSMan:
        def __init__(self, server: str, **kw: Any) -> None:
            r.wsman.append({'server': server, **kw})

        def close(self) -> None:
            r.closed.append('wsman')
            if r.on_close:
                r.on_close()

    class FakePool:
        def __init__(self, wsman: Any, **kw: Any) -> None:
            r.pool.append(kw)

        def open(self) -> None:
            if r.on_open:
                r.on_open()
            if r.open_error:
                raise r.open_error

        def close(self) -> None:
            time.sleep(r.close_seconds)
            r.closed.append('pool')
            if r.on_close:
                r.on_close()

    class Rec2:
        def __init__(self, fq: str) -> None:
            self.fq_error = fq

    class FakePowerShell:
        # only these methods exist: anything else a caller used (add_script, add_statement, ...) is an AttributeError
        def __init__(self, pool: Any) -> None:
            self.had_errors = False
            self.streams = type('S', (), {'error': []})()
            self.state = PSInvocationState.NOT_STARTED
            self.output: list[Any] = []

        def add_cmdlet(self, name: str) -> FakePowerShell:
            r.pipeline.append(('cmdlet', name))
            return self

        def add_parameter(self, name: str, value: Any) -> FakePowerShell:
            r.pipeline.append(('param', (name, value)))
            return self

        def begin_invoke(self) -> None:
            if r.invoke_error:
                raise r.invoke_error
            self.state = PSInvocationState.RUNNING

        def poll_invoke(self, timeout: Any = None) -> None:
            r.polls.append(timeout)
            if r.on_poll:
                r.on_poll()
            time.sleep(r.slow_polls.get(r.wsman[-1]['server'], r.poll_seconds) if r.wsman else r.poll_seconds)
            if r.wsman and r.wsman[-1]['server'] in r.stuck_hosts:
                return
            if len(r.polls) >= r.polls_needed:
                if r.errors:
                    self.had_errors = True
                    self.streams.error = [Rec2(x) for x in r.errors]
                self.output = list(r.output)
                self.state = PSInvocationState.FAILED if r.errors else PSInvocationState.COMPLETED

    monkeypatch.setattr(PsrpHostApi, 'join_workers', True)       # so a test can read the end of the session too at once
    monkeypatch.setattr(client_mod, 'WSMan', FakeWSMan)
    monkeypatch.setattr(client_mod, 'RunspacePool', FakePool)
    monkeypatch.setattr(client_mod, 'PowerShell', FakePowerShell)
    return r


def deadline(seconds: float = 20) -> float:
    return time.monotonic() + seconds


# ---- what is sent -----------------------------------------------------------------------------------------------------

def test_wsman_gets_only_keyword_names_that_its_signature_has_and_https_with_the_certificate_checked(tmp_path: Path, rec: Rec) -> None:
    PsrpHostApi(make_cfg(tmp_path)).run('web-01', 'uptime', {}, deadline())
    kw = rec.wsman[0]
    # WSMan takes any keyword and ignores a typo: every name used here must be one of its real parameters
    real = set(inspect.signature(RealWSMan.__init__).parameters) - {'self', 'kwargs'}
    assert set(kw) - {'server'} <= real, set(kw) - {'server'} - real
    assert kw['server'] == 'web-01.example.local' and kw['port'] == 5986 and kw['ssl'] is True
    assert kw['auth'] == 'ntlm' and kw['username'] == 'EXAMPLE\\opsmcp' and kw['password'] == 's3cret-pass-1234'
    assert kw['cert_validation'] is True
    assert kw['reconnection_retries'] == 0 and kw['reconnection_backoff'] == 0.0


def test_a_private_ca_file_is_given_as_the_certificate_check_never_false(tmp_path: Path, rec: Rec) -> None:
    ca = tmp_path / 'ca.pem'
    ca.write_text('-----BEGIN CERTIFICATE-----\n-----END CERTIFICATE-----\n', encoding='utf-8')
    PsrpHostApi(make_cfg(tmp_path, caFile=str(ca))).run('web-02', 'uptime', {}, deadline())
    assert rec.wsman[0]['cert_validation'] == str(ca) and rec.wsman[0]['port'] == 5987 and rec.wsman[0]['ssl'] is True
    assert 'cert_validation=False' not in inspect.getsource(client_mod) and 'verify=False' not in inspect.getsource(client_mod)


def test_the_endpoint_name_goes_to_the_runspace_pool_and_the_pipeline_has_only_the_fixed_cmdlet_and_parameters(tmp_path: Path, rec: Rec) -> None:
    PsrpHostApi(make_cfg(tmp_path)).run('web-01', 'services', {'State': 'running', 'Name': 'W32*'}, deadline())
    assert rec.pool == [{'configuration_name': 'opsmcp.readonly'}]
    assert rec.pipeline == [('cmdlet', 'Get-OpsMcpServices'), ('param', ('State', 'running')), ('param', ('Name', 'W32*'))]
    assert rec.closed == ['pool', 'wsman']


def test_a_configured_endpoint_name_is_the_one_sent(tmp_path: Path, rec: Rec) -> None:
    PsrpHostApi(make_cfg(tmp_path, endpoint='ops.read.v2')).run('web-01', 'disk', {}, deadline())
    assert rec.pool == [{'configuration_name': 'ops.read.v2'}]


def test_on_the_wire_the_first_request_names_the_jea_endpoint_and_not_the_default_powershell(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    sent: list[bytes] = []

    class Stop(Exception):
        pass

    class WireWSMan(RealWSMan):
        def __init__(self, *a: Any, **kw: Any) -> None:
            super().__init__(*a, **kw)

            def capture(message: bytes, *_a: Any, **_k: Any) -> Any:
                sent.append(message)
                raise Stop()

            self.transport.send = capture  # nothing leaves the machine

    monkeypatch.setattr(client_mod, 'WSMan', WireWSMan)
    with pytest.raises(ToolError) as e:
        PsrpHostApi(make_cfg(tmp_path)).run('web-01', 'uptime', {}, deadline())
    assert e.value.code == 'source_error'
    xml = sent[0].decode('utf-8')
    assert 'schemas.microsoft.com/powershell/opsmcp.readonly' in xml
    assert 'powershell/Microsoft.PowerShell' not in xml


def test_the_endpoint_name_is_only_ever_given_to_the_runspace_pool() -> None:
    src = inspect.getsource(client_mod)
    assert src.count('configuration_name=') == 1 and 'RunspacePool(wsman, configuration_name=w.endpoint)' in src
    # the other ways to run something remotely are not used
    for forbidden in ('add_script', 'add_statement', 'execute_ps', 'execute_cmd', 'invoke_ps', 'Client(', 'WinRS', 'add_argument', 'add_parameters'):
        assert forbidden not in re.sub(r'#.*|""".*?"""', '', src, flags=re.S), forbidden
    assert len(re.findall(r'\.add_cmdlet\(', src)) == 1 and 'add_cmdlet(OPS[op])' in src


# ---- the fixed forms --------------------------------------------------------------------------------------------------

def test_the_exact_window_parameters_take_milliseconds_since_1970_and_nothing_else() -> None:
    for name in ('FromMs', 'ToMs'):
        for good in (0, 1_768_042_800_000, 4_102_444_800_000):
            check_request('events', {'Log': 'System', 'Level': 'error', 'StartUtc': '2026-01-10T00:00:00', 'EndUtc': '2026-01-10T01:00:00', name: good})
        for bad in (-1, 4_102_444_800_001, 1.5, '1', True, None):
            with pytest.raises(ValueError):
                check_request('events', {'Log': 'System', 'Level': 'error', 'StartUtc': '2026-01-10T00:00:00', 'EndUtc': '2026-01-10T01:00:00', name: bad})


def test_the_five_operations_and_their_parameters_are_the_functions_of_the_role_capability() -> None:
    visible = re.search(r'VisibleFunctions\s*=\s*@\((.*?)\)', PSRC, re.S)
    assert visible is not None
    assert set(re.findall(r"'(Get-OpsMcp\w+)'", visible.group(1))) == set(OPS.values())
    assert set(re.findall(r"Name\s*=\s*'(Get-OpsMcp\w+)'", PSRC)) == set(OPS.values())
    for op, fn in OPS.items():
        body = PSRC[PSRC.index(f"Name        = '{fn}'"):]
        start = body.index('param(')
        block = re.match(r'param\(\)', body[start:]) or re.match(r'param\((.*?)\n {16}\)\n', body[start:], re.S)
        assert block is not None, fn
        declared = set(re.findall(r'\$([A-Z][A-Za-z]+)\b', block.group(0)))
        assert declared == set(PARAMS[op]), (fn, declared, set(PARAMS[op]))


def test_the_forms_the_client_checks_are_the_validations_of_the_functions() -> None:
    assert re.search(r"ValidateSet\('problem', 'running', 'stopped', 'all'\)", PSRC)
    assert re.search(r"ValidateSet\('System', 'Application'\)", PSRC) and 'Security' not in re.sub(r'(?m)^\s*#.*$', '', PSRC)
    assert re.search(r"ValidateSet\('critical', 'error', 'warning'\)", PSRC)
    for rx in (client_mod._SERVICE, client_mod._PROVIDER, client_mod._TIME):
        assert f"ValidatePattern('{rx.pattern}')" in PSRC, rx.pattern
    assert 'ValidateRange(10, 2000)][int]$Max' in PSRC and 'ValidateRange(0, 50)][int]$Samples' in PSRC and 'ValidateRange(50, 2000)][int]$MessageChars' in PSRC
    assert PSRC.count('ValidateRange(0, 4102444800000)][long]$') == 2 and '$FromMs' in PSRC and '$ToMs' in PSRC


@pytest.mark.parametrize('op,params', [
    ('nope', {}), ('uptime', {'Anything': 1}), ('services', {'State': 'failed'}), ('services', {'Name': 'a b'}), ('services', {'Name': 'x;y'}),
    ('events', {'Log': 'Security', 'Level': 'error', 'StartUtc': '2026-01-10T00:00:00', 'EndUtc': '2026-01-10T01:00:00'}),
    ('events', {'Log': 'System', 'Level': 'error', 'StartUtc': '2026-01-10 00:00:00', 'EndUtc': '2026-01-10T01:00:00'}),
    ('events', {'Log': 'System', 'Level': 'error', 'StartUtc': '2026-01-10T00:00:00', 'EndUtc': '2026-01-10T01:00:00', 'Max': 5000}),
    ('events', {'Log': 'System', 'Level': 'error', 'StartUtc': '2026-01-10T00:00:00', 'EndUtc': '2026-01-10T01:00:00', 'Max': True}),
    ('events', {'Log': 'System', 'Level': 'error', 'StartUtc': '2026-01-10T00:00:00', 'EndUtc': '2026-01-10T01:00:00', 'Provider': '*'}),
    ('events', {'Log': 'System', 'Level': 'error'}),
])
def test_anything_that_is_not_a_fixed_request_form_is_refused_before_a_connection(tmp_path: Path, rec: Rec, op: str, params: dict[str, Any]) -> None:
    with pytest.raises(ValueError):
        check_request(op, params)
    with pytest.raises(ValueError):
        PsrpHostApi(make_cfg(tmp_path)).run('web-01', op, params, deadline())
    assert rec.wsman == [] and rec.pipeline == []


def test_required_parameters_are_the_ones_the_function_marks_mandatory() -> None:
    mandatory = set(re.findall(r'(?m)^\s*\[Parameter\(Mandatory\)\].*\$(\w+),?\s*$', PSRC))
    assert mandatory == set(REQUIRED['events'])


def test_an_unregistered_host_is_never_connected_to(tmp_path: Path, rec: Rec) -> None:
    with pytest.raises(ToolError) as e:
        PsrpHostApi(make_cfg(tmp_path)).run('db-99', 'uptime', {}, deadline())
    assert (e.value.status, e.value.code) == ('not_found', 'unknown_target') and rec.wsman == []


def test_no_time_left_is_a_timeout_without_a_connection(tmp_path: Path, rec: Rec) -> None:
    with pytest.raises(ToolError) as e:
        PsrpHostApi(make_cfg(tmp_path)).run('web-01', 'uptime', {}, time.monotonic() - 1)
    assert e.value.code == 'timeout' and rec.wsman == []


# ---- replies ----------------------------------------------------------------------------------------------------------

def test_the_reply_is_one_string_of_json_object(tmp_path: Path, rec: Rec) -> None:
    rec.output = ['{"a": 1}']
    api = PsrpHostApi(make_cfg(tmp_path))
    assert api.last_success_at() is None
    assert api.run('web-01', 'uptime', {}, deadline()) == {'a': 1}
    assert api.last_success_at() is not None


@pytest.mark.parametrize('output', [[], ['{"a":1}', '{"b":2}'], [42], ['not json'], ['[1,2]'], ['"text"'], [None]])
def test_any_other_reply_is_source_shape(tmp_path: Path, rec: Rec, output: list[Any]) -> None:
    rec.output = output
    with pytest.raises(ToolError) as e:
        PsrpHostApi(make_cfg(tmp_path)).run('web-01', 'uptime', {}, deadline())
    assert e.value.code == 'source_shape'


@pytest.mark.parametrize('fq,code', [
    (['ParameterArgumentValidationError,Get-OpsMcpEvents'], 'source_schema_mismatch'),
    (['NamedParameterNotFound,Get-OpsMcpUptime'], 'source_schema_mismatch'),
    (['CommandNotFoundException'], 'source_schema_mismatch'),
    (['UnauthorizedAccess'], 'source_permission_denied'),
    (['System.UnauthorizedAccessException'], 'source_permission_denied'),
    (['SomethingElse,Get-OpsMcpUptime'], 'source_error'),
])
def test_an_error_of_the_pipeline_is_mapped_to_a_fixed_code_and_its_text_is_not_passed_on(tmp_path: Path, rec: Rec, fq: list[str], code: str) -> None:
    rec.errors = fq
    with pytest.raises(ToolError) as e:
        PsrpHostApi(make_cfg(tmp_path)).run('web-01', 'uptime', {}, deadline())
    assert e.value.code == code and 'Get-OpsMcp' not in e.value.message


def test_the_connection_is_closed_when_the_read_fails(tmp_path: Path, rec: Rec) -> None:
    rec.invoke_error = RuntimeError('boom')
    with pytest.raises(ToolError):
        PsrpHostApi(make_cfg(tmp_path)).run('web-01', 'uptime', {}, deadline())
    assert rec.closed == ['pool', 'wsman']
    rec.closed.clear()
    rec.invoke_error = None
    rec.open_error = RuntimeError('no')
    with pytest.raises(ToolError):
        PsrpHostApi(make_cfg(tmp_path)).run('web-01', 'uptime', {}, deadline())
    assert rec.closed == ['pool', 'wsman']


# ---- errors -----------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize('exc,code', [
    (AuthenticationError('bad password for EXAMPLE\\opsmcp'), 'source_auth_rejected'),
    (WinRMTransportError('http', 401, 'denied'), 'source_auth_rejected'),
    (WinRMTransportError('http', 403, 'denied'), 'source_permission_denied'),
    (WinRMTransportError('http', 404, 'no'), 'source_unreachable'),
    (WinRMTransportError('http', 500, 'no'), 'source_error'),
    (WSManFaultError(2150858770, None, 'Access is denied.', None, None, None), 'source_permission_denied'),
    (WSManFaultError(1, 'host', 'The WS-Management service cannot process the request: the resource URI is not valid', None, None, None), 'source_schema_mismatch'),
    (WSManFaultError(2, None, 'something else', None, None, None), 'source_error'),
    (requests.exceptions.SSLError('certificate verify failed: hostname mismatch'), 'source_tls_failed'),
    (requests.exceptions.ConnectTimeout('slow'), 'timeout'),
    (requests.exceptions.ReadTimeout('slow'), 'timeout'),
    (requests.exceptions.ConnectionError('refused'), 'source_unreachable'),
    (ConnectionRefusedError('no'), 'source_unreachable'),
    (RuntimeError('anything else'), 'source_error'),
])
def test_library_errors_become_fixed_codes(exc: Exception, code: str) -> None:
    e = map_error(exc)
    assert (e.status, e.code) == ('failed', code)


def test_an_error_inside_another_is_found(tmp_path: Path, rec: Rec) -> None:
    try:
        try:
            raise requests.exceptions.SSLError('certificate verify failed')
        except Exception as inner:
            raise RuntimeError('wrapper') from inner
    except RuntimeError as e:
        assert map_error(e).code == 'source_tls_failed'


def test_nothing_a_host_says_or_the_password_appears_in_an_error(tmp_path: Path, rec: Rec) -> None:
    rec.invoke_error = RuntimeError('password=s3cret-pass-1234 at C:\\Windows\\secret.txt on web-01.example.local')
    with pytest.raises(ToolError) as e:
        PsrpHostApi(make_cfg(tmp_path)).run('web-01', 'uptime', {}, deadline())
    text = e.value.message + e.value.code
    assert 's3cret' not in text and 'secret.txt' not in text and 'example.local' not in text


def test_a_missing_password_file_is_an_error_without_its_path(tmp_path: Path, rec: Rec) -> None:
    cfg = make_cfg(tmp_path)
    (tmp_path / 'pw').unlink()
    with pytest.raises(ToolError) as e:
        PsrpHostApi(cfg).run('web-01', 'uptime', {}, deadline())
    assert e.value.code == 'source_error' and str(tmp_path) not in e.value.message and rec.wsman == []


def test_the_password_is_read_again_for_every_call(tmp_path: Path, rec: Rec) -> None:
    api = PsrpHostApi(make_cfg(tmp_path))
    api.run('web-01', 'uptime', {}, deadline())
    (tmp_path / 'pw').write_text('another-pass-5678', encoding='utf-8')
    api.run('web-01', 'uptime', {}, deadline())
    assert [w['password'] for w in rec.wsman] == ['s3cret-pass-1234', 'another-pass-5678']


@pytest.fixture(autouse=True)
def close_in_place(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(PsrpHostApi, 'join_workers', True)


@pytest.fixture(autouse=True)
def kerberos_files_are_per_test(monkeypatch: pytest.MonkeyPatch) -> None:
    """The Kerberos files are set in the environment of the process: every test starts without a claim and gets the environment back."""
    monkeypatch.setattr(client_mod, '_KRB_CLAIM', None)
    monkeypatch.setenv('KRB5_CLIENT_KTNAME', 'unset-by-test')
    monkeypatch.setenv('KRB5CCNAME', 'unset-by-test')
    monkeypatch.delenv('KRB5_CLIENT_KTNAME')
    monkeypatch.delenv('KRB5CCNAME')


def kerberos_cfg(tmp_path: Path, keytab: Path | None, **extra: Any) -> WindowsHostConfig:
    (tmp_path / 'cursor.key').write_text('k' * 48, encoding='utf-8')
    winrm: dict[str, Any] = {'username': 'opsmcp@EXAMPLE.LOCAL', 'auth': 'kerberos'}
    if keytab is not None:
        keytab.write_bytes(b'x')
        winrm['keytabFile'] = str(keytab)
    else:
        (tmp_path / 'pw').write_text('s3cret-pass-1234', encoding='utf-8')
        winrm['passwordFile'] = str(tmp_path / 'pw')
    winrm.update(extra)
    return WindowsHostConfig.model_validate({
        'common': {'cursorKeyFile': str(tmp_path / 'cursor.key'),
                   'callers': [{'name': 'all', 'tokenSha256': 'a' * 64, 'tools': ['*'], 'scopes': {'hosts': ['*']}}]},
        'winrm': winrm, 'hosts': {'web-01': {'address': 'web-01.example.local'}}})


def test_kerberos_with_a_keytab_uses_it_without_a_password(tmp_path: Path, rec: Rec) -> None:
    import os
    kt = tmp_path / 'opsmcp.keytab'
    PsrpHostApi(kerberos_cfg(tmp_path, kt)).run('web-01', 'uptime', {}, deadline())
    assert rec.wsman[0]['auth'] == 'kerberos' and rec.wsman[0]['password'] is None
    assert os.environ['KRB5_CLIENT_KTNAME'] == str(kt) and os.environ['KRB5CCNAME'] == 'MEMORY:ops-mcp'


def test_the_environment_the_process_was_started_with_does_not_decide_which_keytab_or_cache_is_used(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import os
    monkeypatch.setenv('KRB5_CLIENT_KTNAME', '/inherited/other.keytab')
    monkeypatch.setenv('KRB5CCNAME', 'FILE:/tmp/krb5cc_inherited')
    kt = tmp_path / 'opsmcp.keytab'
    PsrpHostApi(kerberos_cfg(tmp_path, kt))
    assert os.environ['KRB5_CLIENT_KTNAME'] == str(kt) and os.environ['KRB5CCNAME'] == 'MEMORY:ops-mcp'


def test_kerberos_with_a_password_uses_the_memory_cache_and_no_inherited_keytab(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import os
    monkeypatch.setenv('KRB5_CLIENT_KTNAME', '/inherited/other.keytab')
    monkeypatch.setenv('KRB5CCNAME', 'FILE:/tmp/krb5cc_inherited')
    PsrpHostApi(kerberos_cfg(tmp_path, None))
    assert 'KRB5_CLIENT_KTNAME' not in os.environ and os.environ['KRB5CCNAME'] == 'MEMORY:ops-mcp'


def test_a_second_service_object_with_another_keytab_is_refused_and_the_first_one_keeps_its_own(tmp_path: Path) -> None:
    import os
    first, second = tmp_path / 'one' / 'a.keytab', tmp_path / 'two' / 'b.keytab'
    first.parent.mkdir()
    second.parent.mkdir()
    PsrpHostApi(kerberos_cfg(tmp_path, first))
    with pytest.raises(ValueError) as e:
        PsrpHostApi(kerberos_cfg(tmp_path, second))
    assert str(first) not in str(e.value) and str(second) not in str(e.value)       # a fixed text, no path
    assert os.environ['KRB5_CLIENT_KTNAME'] == str(first)
    PsrpHostApi(kerberos_cfg(tmp_path, first))       # the same set again is fine (a restart of the service object)
    with pytest.raises(ValueError):                  # a password is another way to get a ticket than the keytab
        PsrpHostApi(kerberos_cfg(tmp_path, None))


def test_ntlm_does_not_touch_the_kerberos_environment(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import os
    monkeypatch.setenv('KRB5CCNAME', 'FILE:/tmp/krb5cc_inherited')
    PsrpHostApi(make_cfg(tmp_path))
    assert os.environ['KRB5CCNAME'] == 'FILE:/tmp/krb5cc_inherited' and client_mod._KRB_CLAIM is None


# ---- the transport: one address, one time limit per host ---------------------------------------------------------------------

def adapter_seen(monkeypatch: pytest.MonkeyPatch, handler: Any) -> list[tuple[str, Any]]:
    """Replace what Requests does at the end of a request (the connection): the requests are recorded and nothing leaves the machine."""
    seen: list[tuple[str, Any]] = []

    def send(self: Any, request: Any, **kw: Any) -> Any:
        seen.append((request.url, kw.get('timeout')))
        return handler(request, len(seen))

    monkeypatch.setattr(requests.adapters.HTTPAdapter, 'send', send)
    return seen


def response_of(request: Any, status: int, location: str | None = None) -> requests.Response:
    import io
    r = requests.Response()
    r.status_code = status
    r._content = b''
    r.url = request.url
    r.request = request
    r.raw = io.BytesIO(b'')
    if location:
        r.headers['Location'] = location
    return r


def test_the_library_would_follow_a_redirect_to_another_address_which_is_why_the_transport_does_not(monkeypatch: pytest.MonkeyPatch) -> None:
    """The control of the next tests: the same fake answer sends a plain Requests session to the second address."""
    def handler(request: Any, n: int) -> Any:
        return response_of(request, 302, 'https://other.example.local/wsman') if n == 1 else response_of(request, 200)

    seen = adapter_seen(monkeypatch, handler)
    requests.Session().send(requests.Session().prepare_request(requests.Request('POST', 'https://web-01.example.local:5986/wsman', data=b'x')))
    assert [u.split('/')[2] for u, _ in seen] == ['web-01.example.local:5986', 'other.example.local']


def test_a_redirect_is_an_error_and_no_second_request_is_made_through_the_real_library(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def handler(request: Any, n: int) -> Any:
        return response_of(request, 302, 'https://other.example.local/wsman') if n == 1 else response_of(request, 200)

    answers: list[requests.Response] = []

    closed: list[str] = []

    def keep(request: Any, n: int) -> Any:
        answers.append(handler(request, n))
        answers[-1].close = lambda: closed.append(sys._getframe(1).f_code.co_filename)      # type: ignore[method-assign]
        return answers[-1]

    seen = adapter_seen(monkeypatch, keep)
    with pytest.raises(ToolError) as e:
        PsrpHostApi(make_cfg(tmp_path)).run('web-01', 'uptime', {}, deadline())      # the real WSMan, RunspacePool and PowerShell
    assert any(f.endswith('client.py') for f in closed), closed        # the answer that was refused is released by the transport
    assert e.value.code == 'source_redirect' and e.value.status == 'failed'
    assert [u.split('/')[2] for u, _ in seen] == ['web-01.example.local:5986']       # nothing was sent anywhere else
    assert 'other.example' not in e.value.message


@pytest.mark.parametrize('status', [301, 302, 303, 307, 308])
def test_every_redirect_status_ends_the_exchange(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, status: int) -> None:
    seen = adapter_seen(monkeypatch, lambda request, n: response_of(request, status, 'https://other.example.local/'))
    with pytest.raises(ToolError) as e:
        PsrpHostApi(make_cfg(tmp_path)).run('web-01', 'uptime', {}, deadline())
    assert e.value.code == 'source_redirect' and len(seen) == 1


def test_the_transport_of_every_connection_is_bound_to_its_host_limits(tmp_path: Path) -> None:
    api = PsrpHostApi(make_cfg(tmp_path))
    guard = client_mod._Guard(time.monotonic() + 5)
    wsman = api._wsman('web-01', guard, 5)
    assert isinstance(wsman, RealWSMan) and wsman.transport._build_session.__name__ == 'build_guarded'
    assert wsman.transport.session is None      # built when the first request is sent, with the guard on its send


def test_a_read_that_never_answers_ends_at_the_deadline_of_the_host_not_after_the_retries_of_the_library(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """pypsrp retries a Receive that timed out five times (with a back-off); every attempt here waits the time left, at most 0.4 s."""
    def slow(request: Any, n: int) -> Any:
        time.sleep(0.4)
        raise requests.ReadTimeout()

    seen = adapter_seen(monkeypatch, slow)
    api = PsrpHostApi(make_cfg(tmp_path))
    guard = client_mod._Guard(time.monotonic() + 1.0)
    wsman = api._wsman('web-01', guard, 5)
    t0 = time.monotonic()
    with pytest.raises(client_mod._HostDeadline):
        wsman.transport.send(b'<x/>', retries_on_read_timeout=5)
    took = time.monotonic() - t0
    assert took < 1.5, took                    # without the guard: six attempts of 0.4 s and the back-off between them
    assert len(seen) <= 3
    waits = [t[1] for _, t in seen]
    assert all(w <= 1.0 for w in waits) and waits == sorted(waits, reverse=True)       # every wait is cut to the time left
    assert map_error(client_mod._HostDeadline()).code == 'timeout'


def test_a_pipeline_that_keeps_running_ends_at_the_command_timeout_and_does_not_hold_the_next_host(tmp_path: Path, rec: Rec) -> None:
    api = PsrpHostApi(make_cfg(tmp_path, commandTimeoutMs=1000, connectTimeoutMs=1000))
    rec.polls_needed = 10 ** 6
    rec.poll_seconds = 0.3
    t0 = time.monotonic()
    with pytest.raises(ToolError) as e:
        api.run('web-01', 'uptime', {}, deadline(20))         # the call has 20 s; the command timeout of the host is 1 s
    took = time.monotonic() - t0
    assert e.value.code == 'timeout' and 0.9 <= took < 2.0, took
    assert 2 <= len(rec.polls) <= 5 and all(isinstance(t, int) and 1 <= t <= 1 for t in rec.polls)     # one poll never waits longer than what is left
    assert rec.closed == ['pool', 'wsman']
    rec.polls_needed, rec.poll_seconds = 1, 0.0
    rec.polls.clear()
    assert api.run('web-02', 'uptime', {}, deadline(20)) == {'ok': True}      # the next host is read normally


def test_the_polls_share_one_deadline_and_do_not_start_it_again(tmp_path: Path, rec: Rec) -> None:
    api = PsrpHostApi(make_cfg(tmp_path, commandTimeoutMs=3000, connectTimeoutMs=1000))
    rec.polls_needed = 10 ** 6
    rec.poll_seconds = 0.5
    t0 = time.monotonic()
    with pytest.raises(ToolError):
        api.run('web-01', 'uptime', {}, deadline(1.2))        # the call has less than the command timeout: it is the limit
    assert time.monotonic() - t0 < 2.0 and len(rec.polls) <= 4


def test_an_ending_connection_gets_a_short_bounded_time_to_close(tmp_path: Path, rec: Rec, monkeypatch: pytest.MonkeyPatch) -> None:
    """After the time of a host is over the runspace is still asked to end (the guard would refuse every request), for a bounded time."""
    guards: list[Any] = []

    class Seen(client_mod._Guard):
        def __init__(self, deadline: float) -> None:
            super().__init__(deadline)
            guards.append(self)

    monkeypatch.setattr(client_mod, '_Guard', Seen)
    lefts: list[float] = []
    rec.on_close = lambda: lefts.append(guards[0].left())
    api = PsrpHostApi(make_cfg(tmp_path, commandTimeoutMs=1000, connectTimeoutMs=1000))
    rec.polls_needed = 10 ** 6
    rec.poll_seconds = 0.3
    with pytest.raises(ToolError):
        api.run('web-01', 'uptime', {}, deadline(20))
    assert len(lefts) == 2 and all(0.5 < v <= client_mod.CLOSE_GRACE_S + 0.1 for v in lefts), lefts      # the time of the host was over


def test_the_connection_has_the_connect_timeout_and_the_operation_starts_its_own_command_timeout_when_it_is_open(tmp_path: Path, rec: Rec, monkeypatch: pytest.MonkeyPatch) -> None:
    guards: list[Any] = []

    class Seen(client_mod._Guard):
        def __init__(self, deadline: float) -> None:
            super().__init__(deadline)
            guards.append(self)

    monkeypatch.setattr(client_mod, '_Guard', Seen)
    at_open: list[float] = []
    at_poll: list[float] = []
    rec.on_open = lambda: at_open.append(guards[-1].left())
    rec.on_poll = lambda: at_poll.append(guards[-1].left())
    PsrpHostApi(make_cfg(tmp_path, connectTimeoutMs=2000, commandTimeoutMs=9000)).run('web-01', 'uptime', {}, deadline(60))
    assert 1.5 < at_open[0] <= 2.0 and 8.0 < at_poll[0] <= 9.0, (at_open, at_poll)       # not 60 s, and not the connect time for the command
    at_open.clear()
    at_poll.clear()
    PsrpHostApi(make_cfg(tmp_path, connectTimeoutMs=2000, commandTimeoutMs=9000)).run('web-01', 'uptime', {}, deadline(4))
    assert at_open[0] <= 2.0 and 3.0 < at_poll[0] <= 4.0, (at_open, at_poll)           # the time of the call is the limit when it is shorter


def test_the_requests_of_the_authentication_round_trips_have_the_same_limits_as_all_others(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """After a 401 the authentication handler calls the adapter of the response itself, with the timeout of the first request."""
    def handler(request: Any, n: int) -> Any:
        return response_of(request, 302, 'https://other.example.local/') if n == 2 else response_of(request, 401)

    seen = adapter_seen(monkeypatch, handler)
    guard = client_mod._Guard(time.monotonic() + 1.0)
    session = PsrpHostApi(make_cfg(tmp_path))._wsman('web-01', guard, 5).transport._build_session()
    request = session.prepare_request(requests.Request('POST', 'https://web-01.example.local:5986/wsman', data=b'x'))
    adapter = session.get_adapter(request.url)             # what `response.connection` is in the handler of the library
    assert adapter.send(request, timeout=(100, 100)).status_code == 401
    connect, read = seen[0][1]
    assert connect <= 1.0 and read <= 1.0                  # not 100 seconds
    with pytest.raises(client_mod._Redirected):
        adapter.send(request, timeout=(100, 100))
    guard.deadline = time.monotonic() - 1
    with pytest.raises(client_mod._HostDeadline):
        adapter.send(request, timeout=(100, 100))
    assert len(seen) == 2                                  # nothing was sent after the deadline


def test_an_answer_that_comes_back_after_the_time_of_the_host_is_not_taken(tmp_path: Path, rec: Rec) -> None:
    api = PsrpHostApi(make_cfg(tmp_path, commandTimeoutMs=1000, connectTimeoutMs=1000))
    rec.poll_seconds = 1.25          # the only poll ends the pipeline, 0.25 s after the time of the host
    with pytest.raises(ToolError) as e:
        api.run('web-01', 'uptime', {}, deadline(20))
    assert e.value.code == 'timeout'


def test_a_slow_end_of_a_session_does_not_hold_the_place_of_the_next_host_in_the_same_call(tmp_path: Path, rec: Rec, monkeypatch: pytest.MonkeyPatch) -> None:
    import asyncio

    from ops_mcp_shared import make_runtime, run_tool, to_caller
    from ops_mcp_windows_host import tools as tools_mod

    monkeypatch.setattr(PsrpHostApi, 'join_workers', False)
    cfg = make_cfg(tmp_path, commandTimeoutMs=1000, connectTimeoutMs=1000).model_copy(update={'toolTimeoutMs': 2500, 'concurrency': 1, 'maxBatchTargets': 2})
    rec.stuck_hosts = {'web-01.example.local'}       # its pipeline never ends: the command timeout (1 s) ends it
    rec.poll_seconds = 0.2
    rec.close_seconds = 1.8                          # and ending its session is slow
    from fake_host import uptime_data
    rec.output = [json.dumps(uptime_data())]
    api = PsrpHostApi(cfg)
    defs = {t.name: t for t in tools_mod.Tools(cfg, api).defs()}
    caller = to_caller(cfg.common.callers[0])
    t0 = time.monotonic()
    r = asyncio.run(run_tool(defs['uptime'], {'hosts': ['web-01', 'web-02']}, caller, cfg.common, make_runtime(cfg.common)))
    took = time.monotonic() - t0
    rows = {f['host']: f for f in r['facts']}
    assert took < 2.0, took                          # with the end of the first session in place: 1 s + 1.8 s, more than the call has
    assert rows['web-01']['reason']['code'] == 'timeout' and rows['web-02']['status'] == 'ok', rows
    assert not r.get('nextCursor') and r['coverage']['targets']['notAttempted'] == 0
    deadline_ = time.monotonic() + 6
    while len(rec.closed) < 4 and time.monotonic() < deadline_:
        time.sleep(0.05)
    assert sorted(rec.closed) == ['pool', 'pool', 'wsman', 'wsman']       # both sessions were ended after all


def test_the_end_of_a_session_gets_its_own_fixed_time_not_what_was_left(tmp_path: Path, rec: Rec, monkeypatch: pytest.MonkeyPatch) -> None:
    guards: list[Any] = []

    class Seen(client_mod._Guard):
        def __init__(self, deadline: float) -> None:
            super().__init__(deadline)
            guards.append(self)

    monkeypatch.setattr(client_mod, '_Guard', Seen)
    lefts: list[float] = []
    rec.on_close = lambda: lefts.append(guards[0].left())
    PsrpHostApi(make_cfg(tmp_path)).run('web-01', 'uptime', {}, deadline(60))        # an answer with almost all of the time left
    assert lefts and all(v <= client_mod.CLOSE_GRACE_S + 0.1 for v in lefts), lefts


def test_the_millisecond_times_of_the_event_window_are_given_to_the_library_as_64_bit_values(tmp_path: Path, rec: Rec) -> None:
    from pypsrp.serializer import Serializer, TaggedValue
    params = {'Log': 'System', 'Level': 'error', 'StartUtc': '2026-01-10T11:00:00', 'EndUtc': '2026-01-10T12:00:01', 'Max': 1000, 'Samples': 0,
              'MessageChars': 300, 'FromMs': 1_768_042_800_100, 'ToMs': 1_768_042_800_900}
    PsrpHostApi(make_cfg(tmp_path)).run('web-01', 'events', params, deadline())
    sent = {k: v for kind, (k, v) in ((a, b) for a, b in rec.pipeline if a == 'param')}
    ser = Serializer()
    tags = {k: ser.serialize(v).tag for k, v in sent.items()}
    assert tags['FromMs'] == tags['ToMs'] == 'I64' and tags['Max'] == tags['Samples'] == tags['MessageChars'] == 'I32' and tags['Log'] == 'S'
    assert all(isinstance(sent[k], TaggedValue) and sent[k].value == params[k] for k in ('FromMs', 'ToMs'))     # the same numbers


# ---- the body of an answer and the end of a read are inside the time of the host, whatever the library does (third round) ----

def _trickle_server(chunked: bool, pieces: int = 10, pause: float = 0.3, first_pause: float | None = None) -> tuple[Any, str]:
    """A real HTTP server on the loopback: the answer starts at once and the body comes in small pieces, each of them in time."""
    import http.server
    import threading

    class H(http.server.BaseHTTPRequestHandler):
        protocol_version = 'HTTP/1.1'

        def do_POST(self) -> None:  # noqa: N802
            self.rfile.read(int(self.headers.get('Content-Length', 0)))
            self.send_response(200)
            if chunked:
                self.send_header('Transfer-Encoding', 'chunked')
            else:
                self.send_header('Content-Length', str(pieces))
            self.end_headers()
            try:
                for i in range(pieces):
                    time.sleep(first_pause if first_pause is not None and i == 1 else pause)
                    self.wfile.write((b'1\r\nx\r\n' if chunked else b'x'))
                    self.wfile.flush()
                if chunked:
                    self.wfile.write(b'0\r\n\r\n')
            except OSError:
                pass

        def log_message(self, *a: Any) -> None:
            pass

    server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), H)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, f'http://127.0.0.1:{server.server_address[1]}/'


def _guarded_session(guard: Any) -> requests.Session:
    session = requests.Session()
    session.trust_env = False
    guard.guard_session(session)
    return session


@pytest.mark.parametrize('chunked', [False, True])
def test_an_answer_that_keeps_coming_in_small_pieces_is_cut_at_the_time_of_the_host(chunked: bool) -> None:
    server, url = _trickle_server(chunked)          # every piece is in time (0.3 s), the whole answer takes 3 s
    try:
        guard = client_mod._Guard(time.monotonic() + 1.0)
        t0 = time.monotonic()
        with pytest.raises(client_mod._HostDeadline):
            _guarded_session(guard).post(url, data=b'x', timeout=(5, 5))
        took = time.monotonic() - t0
        assert took < 1.6, took
        # the control: without the guard the same session takes the whole 3 seconds
    finally:
        server.shutdown()
    server, url = _trickle_server(chunked, pieces=3, pause=0.1)
    try:
        t0 = time.monotonic()
        r = requests.Session().post(url, data=b'x', timeout=(5, 5))
        assert r.content == b'xxx' and time.monotonic() - t0 >= 0.25
        r = _guarded_session(client_mod._Guard(time.monotonic() + 5.0)).post(url, data=b'x', timeout=(5, 5))     # in time: the same body
        assert r.status_code == 200 and r.content == b'xxx' and b''.join(r.iter_content(2)) == b'xxx'
    finally:
        server.shutdown()


def test_a_read_that_does_not_come_back_is_given_up_at_the_time_of_the_host_and_its_place_is_free(tmp_path: Path, rec: Rec, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(PsrpHostApi, 'join_workers', False)
    rec.poll_seconds = 2.5          # one poll that does not come back (the library has no way to be cut from outside)
    rec.polls_needed = 99
    api = PsrpHostApi(make_cfg(tmp_path, commandTimeoutMs=1000, connectTimeoutMs=1000))
    t0 = time.monotonic()
    with pytest.raises(ToolError) as e:
        api.run('web-01', 'uptime', {}, deadline(20))
    took = time.monotonic() - t0
    assert e.value.code == 'timeout' and took < 1.0 + PsrpHostApi.WORKER_SLACK_S + 0.2, took
    time.sleep(2.0)                 # the poll comes back: nothing more is sent, and the session is ended
    assert len(rec.polls) == 1
    assert sorted(rec.closed) == ['pool', 'wsman']


def test_the_number_of_reads_that_are_still_ending_is_limited_and_the_limit_is_given_back(tmp_path: Path, rec: Rec, monkeypatch: pytest.MonkeyPatch) -> None:
    import threading
    monkeypatch.setattr(PsrpHostApi, 'join_workers', False)
    rec.poll_seconds = 4.0
    rec.polls_needed = 99
    api = PsrpHostApi(make_cfg(tmp_path, commandTimeoutMs=1000, connectTimeoutMs=1000))
    api._workers = threading.BoundedSemaphore(2)
    for _ in range(2):
        with pytest.raises(ToolError):
            api.run('web-01', 'uptime', {}, deadline(20))       # each ends after 1 s, the thread after 2 s
    t0 = time.monotonic()
    with pytest.raises(ToolError) as e:
        api.run('web-01', 'uptime', {}, deadline(20))
    assert e.value.code == 'timeout' and 'still being ended' in e.value.message and time.monotonic() - t0 < 0.2
    time.sleep(3.5)                                             # the two threads have ended
    rec.polls_needed = 1
    rec.poll_seconds = 0.0
    assert api.run('web-01', 'uptime', {}, deadline(20))


def test_the_connection_is_closed_at_the_end_of_the_fixed_time_also_when_the_close_of_the_runspace_does_not_return(tmp_path: Path, rec: Rec, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(PsrpHostApi, 'join_workers', False)
    rec.close_seconds = 4.0
    t0 = time.monotonic()
    PsrpHostApi(make_cfg(tmp_path)).run('web-01', 'uptime', {}, deadline(60))
    assert time.monotonic() - t0 < 1.0                          # the answer does not wait for the end of the session
    time.sleep(client_mod.CLOSE_GRACE_S + 0.7)
    assert 'wsman' in rec.closed and 'pool' not in rec.closed   # the connection at 2 s, the runspace is still being closed
    time.sleep(2.0)
    assert 'pool' in rec.closed


def test_a_read_that_does_not_come_back_does_not_hold_the_next_host_of_the_same_call(tmp_path: Path, rec: Rec, monkeypatch: pytest.MonkeyPatch) -> None:
    import asyncio

    from fake_host import uptime_data
    from ops_mcp_shared import make_runtime, run_tool, to_caller
    from ops_mcp_windows_host import tools as tools_mod

    monkeypatch.setattr(PsrpHostApi, 'join_workers', False)
    cfg = make_cfg(tmp_path, commandTimeoutMs=1000, connectTimeoutMs=1000).model_copy(update={'toolTimeoutMs': 2500, 'concurrency': 1, 'maxBatchTargets': 2})
    rec.output = [json.dumps(uptime_data())]
    rec.stuck_hosts = {'web-01.example.local'}
    rec.slow_polls = {'web-01.example.local': 1.7}       # the first host: one poll that comes back late, and the pipeline is not finished
    defs = {t.name: t for t in tools_mod.Tools(cfg, PsrpHostApi(cfg)).defs()}
    caller = to_caller(cfg.common.callers[0])
    t0 = time.monotonic()
    r = asyncio.run(run_tool(defs['uptime'], {'hosts': ['web-01', 'web-02']}, caller, cfg.common, make_runtime(cfg.common)))
    took = time.monotonic() - t0
    rows = {f['host']: f for f in r['facts']}
    assert took < 2.0, took
    assert rows['web-01']['reason']['code'] == 'timeout' and rows['web-02']['status'] == 'ok', rows
    assert not r.get('nextCursor') and r['coverage']['targets']['notAttempted'] == 0


def test_a_read_that_was_given_up_while_the_runspace_was_opening_sends_nothing_more(tmp_path: Path, rec: Rec, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(PsrpHostApi, 'join_workers', False)
    rec.on_open = lambda: time.sleep(1.8)               # the open does not come back in time (connect time 1 s, and a little)
    api = PsrpHostApi(make_cfg(tmp_path, connectTimeoutMs=1000))
    with pytest.raises(ToolError) as e:
        api.run('web-01', 'uptime', {}, deadline(20))
    assert e.value.code == 'timeout'
    time.sleep(1.2)                                     # the open comes back: the pipeline is not made, the session is ended
    assert rec.pipeline == [] and rec.polls == []
    assert sorted(rec.closed) == ['pool', 'wsman']


def test_one_wait_for_the_next_piece_is_cut_to_the_time_that_is_left_then_not_to_what_was_left_at_the_start() -> None:
    server, url = _trickle_server(False, pieces=3, pause=0.7, first_pause=4.0)       # the second piece comes after 4.7 s
    try:
        guard = client_mod._Guard(time.monotonic() + 1.0)
        t0 = time.monotonic()
        with pytest.raises(client_mod._HostDeadline):
            _guarded_session(guard).post(url, data=b'x', timeout=(5, 5))           # the first wait for a piece starts at 0.7 s, not 1 s from then
        assert time.monotonic() - t0 < 1.5, time.monotonic() - t0
    finally:
        server.shutdown()


def test_the_end_of_a_session_is_allowed_its_own_fixed_time_after_the_time_of_the_host_is_over(tmp_path: Path) -> None:
    left: list[float] = []
    guard = client_mod._Guard(time.monotonic() - 5.0)               # long over

    class Closer:
        def close(self) -> None:
            left.append(guard.left())

    PsrpHostApi(make_cfg(tmp_path))._release([Closer(), Closer()], guard)
    assert len(left) == 2 and all(0.5 < v <= client_mod.CLOSE_GRACE_S for v in left), left


# ---- cutting what is in flight (fourth round) ----

def _slow_header_server(status_line: bytes = b'HTTP/1.1 200 OK\r\n') -> tuple[Any, int]:
    """A real server on the loopback whose answer does not end: one byte of the headers every 0.4 s, each of them in time."""
    import socketserver

    class H(socketserver.BaseRequestHandler):
        def handle(self) -> None:
            try:
                self.request.recv(65536)
                self.request.sendall(status_line)
                for _ in range(100):
                    time.sleep(0.4)
                    self.request.sendall(b'X')
            except OSError:
                pass

    server = socketserver.ThreadingTCPServer(('127.0.0.1', 0), H)
    server.daemon_threads = True
    import threading
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, server.server_address[1]


def test_what_a_thread_waits_on_is_cut_by_abort_also_when_every_wait_is_short_and_in_time() -> None:
    import threading
    server, port = _slow_header_server()
    try:
        guard = client_mod._Guard(time.monotonic() + 1.0)
        errors: list[BaseException] = []

        def go() -> None:
            try:
                _guarded_session(guard).post(f'http://127.0.0.1:{port}/', data=b'x', timeout=(5, 5))
            except BaseException as e:  # noqa: BLE001
                errors.append(e)

        t = threading.Thread(target=go, daemon=True)
        t.start()
        time.sleep(1.4)
        assert t.is_alive()                       # past the time of the host, and the headers go on: the waits alone do not end it
        t0 = time.monotonic()
        guard.abort()
        t.join(1.0)
        assert not t.is_alive() and time.monotonic() - t0 < 0.8
        assert errors
    finally:
        server.shutdown()


@pytest.mark.skipif(sys.platform == 'win32', reason='on Windows a shutdown does not wake a wait of select(); the service runs on Linux (checked in the sandbox)')
def test_abort_ends_the_wait_of_a_real_connection_that_has_nothing_to_say(tmp_path: Path) -> None:
    import socketserver
    import threading

    class Silent(socketserver.BaseRequestHandler):
        def handle(self) -> None:
            self.request.recv(65536)
            time.sleep(10)

    server = socketserver.ThreadingTCPServer(('127.0.0.1', 0), Silent)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        guard = client_mod._Guard(time.monotonic() + 30)           # a long time left: only abort can end it
        done = threading.Event()

        def go() -> None:
            try:
                _guarded_session(guard).post(f'http://127.0.0.1:{server.server_address[1]}/', data=b'x', timeout=(30, 30))
            except BaseException:  # noqa: BLE001
                pass
            done.set()

        threading.Thread(target=go, daemon=True).start()
        time.sleep(0.5)
        guard.abort()
        assert done.wait(1.0)
    finally:
        server.shutdown()


def test_a_read_through_the_real_library_whose_headers_never_end_is_given_up_cut_and_its_place_is_free(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import threading

    from pypsrp.wsman import WSMan as RealWSMan
    server, port = _slow_header_server()
    try:
        def local(server: str, **kw: Any) -> Any:
            kw.update(ssl=False, port=port, auth='basic', cert_validation=True, encryption='never')
            return RealWSMan('127.0.0.1', **kw)

        monkeypatch.setattr(client_mod, 'WSMan', local)
        monkeypatch.setattr(PsrpHostApi, 'join_workers', False)
        api = PsrpHostApi(make_cfg(tmp_path, connectTimeoutMs=1000, commandTimeoutMs=1000))
        cap = api._workers._value
        t0 = time.monotonic()
        with pytest.raises(ToolError) as e:
            api.run('web-01', 'uptime', {}, deadline(20))
        took = time.monotonic() - t0
        assert e.value.code == 'timeout' and took < 1.0 + PsrpHostApi.WORKER_SLACK_S + 0.4, took
        end = time.monotonic() + 3.0
        while time.monotonic() < end and (api._workers._value != cap or any(t.name == 'ops-mcp-winrm' and t.is_alive() for t in threading.enumerate())):
            time.sleep(0.05)
        assert api._workers._value == cap         # the thread ended (it was cut) and gave its place back
        assert not any(t.name == 'ops-mcp-winrm' and t.is_alive() for t in threading.enumerate())
    finally:
        server.shutdown()


def test_at_the_end_of_the_fixed_time_what_the_close_of_the_runspace_waits_on_is_cut(tmp_path: Path) -> None:
    import socket

    a, b = socket.socketpair()
    guard = client_mod._Guard(time.monotonic() + 5)
    guard.track(b)
    closed: list[str] = []

    class Pool:
        def close(self) -> None:
            try:
                b.recv(1)                         # a close that waits for the host, and the host says nothing
            except OSError:
                pass
            closed.append('pool')

    class WS:
        def close(self) -> None:
            closed.append('wsman')

    t0 = time.monotonic()
    PsrpHostApi(make_cfg(tmp_path))._release([Pool(), WS()], guard)
    took = time.monotonic() - t0
    a.close()
    assert client_mod.CLOSE_GRACE_S - 0.2 < took < client_mod.CLOSE_GRACE_S + 1.0, took
    assert 'pool' in closed and 'wsman' in closed


def _status_server(status: int, body: bytes) -> tuple[Any, int]:
    import http.server
    import threading

    class H(http.server.BaseHTTPRequestHandler):
        protocol_version = 'HTTP/1.1'

        def do_POST(self) -> None:  # noqa: N802
            self.rfile.read(int(self.headers.get('Content-Length', 0)))
            self.send_response(status)
            if status == 401:
                self.send_header('WWW-Authenticate', 'Negotiate')
            self.send_header('Content-Length', str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a: Any) -> None:
            pass

    server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), H)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, server.server_address[1]


def test_the_body_of_a_401_is_left_to_the_authentication_which_takes_the_channel_binding_from_the_connection_first() -> None:
    import warnings

    from pypsrp.negotiate import HTTPNegotiateAuth
    server, port = _status_server(401, b'denied')
    try:
        guard = client_mod._Guard(time.monotonic() + 5)
        r = _guarded_session(guard).post(f'http://127.0.0.1:{port}/', data=b'x', timeout=(5, 5), hooks={'response': lambda resp, **kw: (setattr(resp, '_cbt_probe', warnings.catch_warnings(record=True)), resp)[1]})
        # the 401 reached the hooks of the session with its body unread and the connection open: what the library reads is still there
        r2 = requests.Session()
        r2.trust_env = False
        guard.guard_session(r2)
        seen: list[Any] = []

        def hook(resp: Any, **kw: Any) -> Any:
            with warnings.catch_warnings(record=True) as w:
                warnings.simplefilter('always')
                HTTPNegotiateAuth._get_cbt_data(resp)
            seen.append([str(x.message) for x in w])
            return resp

        resp = r2.post(f'http://127.0.0.1:{port}/', data=b'x', timeout=(5, 5), hooks={'response': hook})
        assert seen == [[]], seen                      # the library found the socket (it warns when it cannot)
        assert resp.status_code == 401 and resp.content == b'denied'
        del r
    finally:
        server.shutdown()


def test_the_body_of_an_answer_that_is_not_a_401_is_read_by_the_guard_empty_or_not_and_a_204_too() -> None:
    for status, body in ((200, b'abc'), (200, b''), (204, b'')):
        server, port = _status_server(status, body)
        try:
            r = _guarded_session(client_mod._Guard(time.monotonic() + 5)).post(f'http://127.0.0.1:{port}/', data=b'x', timeout=(5, 5))
            assert r.status_code == status and r.content == body
        finally:
            server.shutdown()


def test_the_guard_does_not_keep_connections_that_are_closed() -> None:
    import socket
    guard = client_mod._Guard(time.monotonic() + 5)
    pairs = [socket.socketpair() for _ in range(3)]
    for a, b in pairs:
        guard.track(a)
    for a, _ in pairs[:2]:
        a.close()
    guard.track(pairs[2][1])
    assert len(guard._socks) == 2                  # the third, and the one that was added
    guard.abort()
    assert guard._socks == []
    for a, b in pairs:
        a.close()
        b.close()


# ---- a connection that is still being made, and the proxy of the environment (fifth round) ----

def _making_a_connection(guard: Any) -> tuple[Any, Any, list[Any], Any, Any]:
    """A connection of a pool of the guard whose making stands between 'the socket exists' and 'the handshake is done' until the
    test lets it end. The socket is detached while it waits, as the wrapping for TLS does it (the descriptor goes to the new socket)."""
    import socket
    import threading

    entered, release = threading.Event(), threading.Event()
    peers: list[Any] = []
    made: list[Any] = []

    class Conn:
        def __init__(self, *a: Any, **kw: Any) -> None:
            self.sock: Any = None

        def _new_conn(self) -> Any:
            mine, theirs = socket.socketpair()
            peers.append(theirs)
            made.append(mine)
            return mine

        def connect(self) -> None:
            raw = self._new_conn()
            self.sock = raw
            family, kind, proto = raw.family, raw.type, raw.proto
            fd = raw.detach()
            entered.set()
            release.wait(10)
            self.sock = socket.socket(family, kind, proto, fileno=fd)

    class Pool:
        ConnectionCls = Conn

    conn = guard._tracked(lambda *a, **kw: Pool())().ConnectionCls()
    conn.made = made
    return conn, peers, entered, release, threading


def test_a_connection_that_is_cut_while_it_is_made_is_cut_at_once_and_never_used() -> None:
    guard = client_mod._Guard(time.monotonic() + 30)
    conn, peers, entered, release, threading = _making_a_connection(guard)
    errors: list[BaseException] = []

    def go() -> None:
        try:
            conn.connect()
        except BaseException as e:  # noqa: BLE001
            errors.append(e)

    t = threading.Thread(target=go, daemon=True)
    t.start()
    assert entered.wait(2)
    peers[0].settimeout(2)
    guard.abort()                                   # the handshake is on: the socket is not a part of the connection yet
    assert peers[0].recv(1) == b''                  # the other end saw the connection cut, with the thread still in the handshake
    assert t.is_alive()
    release.set()                                   # the handshake ends later: what it made is not used and not kept
    t.join(2)
    assert not t.is_alive()
    assert len(errors) == 1 and isinstance(errors[0], client_mod._HostDeadline)
    assert conn.sock.fileno() == -1
    assert guard._socks == []


def test_what_is_made_after_the_cut_is_cut_when_it_is_made() -> None:
    guard = client_mod._Guard(time.monotonic() + 30)
    conn, peers, entered, release, threading = _making_a_connection(guard)
    guard.abort()
    with pytest.raises(client_mod._HostDeadline):
        conn._new_conn()                            # the socket came after the cut: no thread gets to use it
    peers[0].settimeout(2)
    assert peers[0].recv(1) == b''
    assert conn.made[0].fileno() == -1              # (and the socket itself is closed, not only the twin of it)
    import socket
    a, b = socket.socketpair()
    with pytest.raises(client_mod._HostDeadline):
        guard.track(a)
    assert a.fileno() == -1 and b.recv(1) == b''
    assert guard._socks == []


def test_a_connection_that_is_made_after_the_time_of_the_host_is_not_used() -> None:
    guard = client_mod._Guard(time.monotonic() + 0.3)
    conn, peers, entered, release, threading = _making_a_connection(guard)
    errors: list[BaseException] = []

    def go() -> None:
        try:
            conn.connect()
        except BaseException as e:  # noqa: BLE001
            errors.append(e)

    t = threading.Thread(target=go, daemon=True)
    t.start()
    assert entered.wait(2)
    time.sleep(0.5)
    release.set()
    t.join(2)
    assert len(errors) == 1 and isinstance(errors[0], client_mod._HostDeadline) and conn.sock.fileno() == -1
    assert guard._socks == []


def test_a_connection_that_is_made_in_time_is_known_to_the_guard_and_the_twin_of_the_making_is_gone(monkeypatch: pytest.MonkeyPatch) -> None:
    import socket

    twins: list[Any] = []
    dup = socket.socket.dup

    def recording_dup(self: Any) -> Any:
        twin = dup(self)
        twins.append(twin)
        return twin

    monkeypatch.setattr(socket.socket, 'dup', recording_dup)
    guard = client_mod._Guard(time.monotonic() + 30)
    conn, peers, entered, release, threading = _making_a_connection(guard)
    release.set()
    conn.connect()
    assert len(twins) == 1 and twins[0].fileno() == -1      # closed by the guard, not left to the collector of garbage
    assert guard._socks == [conn.sock]
    peers[0].settimeout(2)
    conn.sock.close()                               # the twin that was known while it was made is closed: it would hold the connection open
    assert peers[0].recv(1) == b''


def test_a_connection_that_is_made_in_time_is_cut_by_abort() -> None:
    guard = client_mod._Guard(time.monotonic() + 30)
    conn, peers, entered, release, threading = _making_a_connection(guard)
    release.set()
    conn.connect()
    guard.abort()
    peers[0].settimeout(2)
    assert peers[0].recv(1) == b''


@pytest.mark.skipif(sys.platform == 'win32', reason='on Windows a shutdown does not wake a wait of select(); the service runs on Linux (checked in the sandbox)')
def test_a_real_tls_handshake_that_never_ends_is_cut_by_abort() -> None:
    import socketserver
    import threading

    class Mute(socketserver.BaseRequestHandler):
        def handle(self) -> None:
            self.request.recv(65536)                # the hello of the client is read, nothing is answered
            time.sleep(10)

    server = socketserver.ThreadingTCPServer(('127.0.0.1', 0), Mute)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        guard = client_mod._Guard(time.monotonic() + 30)    # a long time left: only abort can end it
        done = threading.Event()

        def go() -> None:
            try:
                _guarded_session(guard).post(f'https://127.0.0.1:{server.server_address[1]}/', data=b'x', timeout=(30, 30))
            except BaseException:  # noqa: BLE001
                pass
            done.set()

        threading.Thread(target=go, daemon=True).start()
        time.sleep(0.6)
        assert not done.is_set()
        guard.abort()
        assert done.wait(1.5)
    finally:
        server.shutdown()


def test_a_session_of_the_guard_does_not_use_a_proxy_of_the_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    import socket
    import threading

    from pypsrp.wsman import WSMan as RealWSMan
    listener = socket.socket()
    listener.bind(('127.0.0.1', 0))
    listener.listen(5)
    accepted: list[Any] = []

    def accept() -> None:
        while True:
            try:
                c, _ = listener.accept()
            except OSError:
                return
            accepted.append(c)
            c.close()

    threading.Thread(target=accept, daemon=True).start()
    proxy = f'http://127.0.0.1:{listener.getsockname()[1]}'
    for name in ('HTTP_PROXY', 'HTTPS_PROXY', 'http_proxy', 'https_proxy', 'ALL_PROXY', 'all_proxy'):
        monkeypatch.setenv(name, proxy)
    for name in ('NO_PROXY', 'no_proxy'):
        monkeypatch.delenv(name, raising=False)
    server, port = _status_server(200, b'ok')
    try:
        def wsman() -> Any:
            return RealWSMan('127.0.0.1', port=port, ssl=False, auth='basic', username='u', password='p', cert_validation=True, encryption='never')

        assert wsman().transport._build_session().proxies.get('http') == proxy      # (the library takes the proxy of the environment: why the guard must not)
        guard = client_mod._Guard(time.monotonic() + 10)
        w = wsman()
        guard.bind(w)
        session = w.transport._build_session()
        assert session.proxies == {} and session.trust_env is False
        url = f'http://127.0.0.1:{port}/'
        assert session.post(url, data=b'x', timeout=(5, 5)).status_code == 200
        prepared = requests.Request('POST', url, data=b'x').prepare()
        # the authentication of the library calls the adapter itself, with the proxies of the request
        assert session.get_adapter(url).send(prepared, proxies={'http': proxy}, timeout=(5, 5)).status_code == 200
        time.sleep(0.2)
        assert accepted == []
    finally:
        server.shutdown()
        listener.close()
