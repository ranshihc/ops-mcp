"""The pyVmomi side without a vCenter: record mapping, error translation, TLS settings, configuration checks and the
session handling of VimSource (synthetic vim data objects)."""

from __future__ import annotations

import datetime as dt
import socket
import ssl
import time
from typing import Any

import pytest
from pydantic import ValidationError
from pyVmomi import vim

from ops_mcp_shared import ToolError
from ops_mcp_vmware_vcenter.config import VCenter, VCenterConfig
from ops_mcp_vmware_vcenter.vim import VimSource, event_row, iso, naive_utc, ssl_context, task_row

T = dt.datetime(2026, 1, 9, 2, 0, 0, 123456, tzinfo=dt.UTC)


def vc(**kw: Any) -> VCenter:
    return VCenter.model_validate({'url': 'https://vcenter.example.local', 'userFile': '/run/secrets/u',
                                   'passwordFile': '/run/secrets/p', **kw})


def test_times_are_utc_with_milliseconds_and_filters_take_naive_utc() -> None:
    assert iso(T) == '2026-01-09T02:00:00.123Z'
    assert iso(dt.datetime(2026, 1, 9, 10, 0, tzinfo=dt.timezone(dt.timedelta(hours=8)))) == '2026-01-09T02:00:00.000Z'
    assert iso(None) is None
    n = naive_utc(int(T.timestamp() * 1000))
    assert n.tzinfo is None and n == dt.datetime(2026, 1, 9, 2, 0, 0, 123000)


def test_a_migration_event_becomes_fixed_fields_without_message_text() -> None:
    e = vim.event.DrsVmMigratedEvent(
        key=11, chainId=10, createdTime=T, userName='EXAMPLE\\operator', fullFormattedMessage='free text with password=x',
        vm=vim.event.VmEventArgument(name='web-01', vm=vim.VirtualMachine('vm-101')),
        host=vim.event.HostEventArgument(name='esx-02.example.local', host=vim.HostSystem('host-2')),
        sourceHost=vim.event.HostEventArgument(name='esx-01.example.local', host=vim.HostSystem('host-1')),
        computeResource=vim.event.ComputeResourceEventArgument(name='prod-a', computeResource=vim.ClusterComputeResource('domain-c1')),
        datacenter=vim.event.DatacenterEventArgument(name='dc-1', datacenter=vim.Datacenter('datacenter-1')))
    r = event_row(e)
    assert r == {'type': 'DrsVmMigratedEvent', 'time': '2026-01-09T02:00:00.123Z', 'key': 11, 'chainId': 10, 'vmId': 'vm-101',
                 'vmName': 'web-01', 'host': 'esx-02.example.local', 'hostId': 'host-2', 'sourceHost': 'esx-01.example.local',
                 'sourceHostId': 'host-1', 'cluster': 'prod-a',
                 'sourceCluster': None, 'datacenter': 'dc-1', 'user': 'EXAMPLE\\operator'}
    assert 'password' not in str(r)


def test_rename_clone_and_extended_events() -> None:
    rn = event_row(vim.event.VmRenamedEvent(key=1, chainId=1, createdTime=T, oldName='a', newName='b',
                                            vm=vim.event.VmEventArgument(name='a', vm=vim.VirtualMachine('vm-1'))))
    assert (rn['type'], rn['oldName'], rn['newName']) == ('VmRenamedEvent', 'a', 'b')
    cl = event_row(vim.event.VmClonedEvent(key=2, chainId=2, createdTime=T,
                                           sourceVm=vim.event.VmEventArgument(name='tpl', vm=vim.VirtualMachine('vm-2'))))
    assert cl['fromVmName'] == 'tpl'
    ha = event_row(vim.event.EventEx(key=3, chainId=3, createdTime=T, eventTypeId='com.vmware.vc.ha.VmRestartedByHAEvent'))
    assert ha['type'] == 'com.vmware.vc.ha.VmRestartedByHAEvent'


def test_a_task_becomes_fixed_fields_with_its_error_kept_for_masking() -> None:
    t = vim.TaskInfo(key='task-9', descriptionId='VirtualMachine.reconfigure', entity=vim.VirtualMachine('vm-7'),
                     entityName='web-02', state='error', cancelled=False, queueTime=T, startTime=T, completeTime=T,
                     reason=vim.TaskReasonUser(userName='EXAMPLE\\operator'), eventChainId=5,
                     error=vim.fault.InvalidState(msg='the operation is not allowed', faultMessage=[]))
    r = task_row(t)
    assert (r['task'], r['entityId'], r['entityType'], r['state'], r['initiatedBy'], r['user']) == (
        'VirtualMachine.reconfigure', 'vm-7', 'VirtualMachine', 'error', 'user', 'EXAMPLE\\operator')
    assert (r['errorType'], r['errorMessage'], r['queued']) == ('InvalidState', 'the operation is not allowed', '2026-01-09T02:00:00.123Z')
    s = task_row(vim.TaskInfo(key='task-10', descriptionId='x', state='success', reason=vim.TaskReasonSystem(), queueTime=T))
    assert (s['initiatedBy'], s['user'], s['entityId'], s['errorType']) == ('system', None, None, None)


class Collector:
    """A history collector over plain rows: ReadNext gives the next n, oldest first."""

    def __init__(self, rows: list[dict[str, Any]]) -> None:
        self.rows, self.pos, self.reads, self.destroyed = rows, 0, [], False

    def RewindCollector(self) -> None:  # noqa: N802
        self.pos = 0

    def read(self, n: int) -> list[dict[str, Any]]:
        self.reads.append(n)
        got = self.rows[self.pos:self.pos + n]
        self.pos += len(got)
        return got

    def DestroyCollector(self) -> None:  # noqa: N802
        self.destroyed = True


def test_a_collector_read_passes_over_records_up_to_the_resume_point_without_counting_them() -> None:
    rows = [{'time': '2026-01-09T05:00:00.000Z', 'key': 200 + i} for i in range(25)]
    col = Collector(rows)
    deadline = time.monotonic() + 30
    got, stopped = VimSource._read_collector(None, col, lambda c, n: c.read(n), dict, 'time',  # type: ignore[arg-type]
                                             ('2026-01-09T05:00:00.000Z', 211, '211'), 10, 4, deadline)
    assert [r['key'] for r in got] == list(range(212, 222)) and stopped == 'limit'
    assert max(col.reads) <= 4 and col.destroyed
    rest, stopped = VimSource._read_collector(None, Collector(rows), lambda c, n: c.read(n), dict, 'time',  # type: ignore[arg-type]
                                              ('2026-01-09T05:00:00.000Z', 221, '221'), 10, 4, deadline)
    assert [r['key'] for r in rest] == [222, 223, 224] and stopped is None
    late, stopped = VimSource._read_collector(None, Collector(rows), lambda c, n: c.read(n), dict, 'time',  # type: ignore[arg-type]
                                              None, 10, 4, time.monotonic())
    assert late == [] and stopped == 'deadline'


def test_certificate_checks_are_always_on() -> None:
    ctx = ssl_context(vc())
    assert ctx is not None and ctx.verify_mode == ssl.CERT_REQUIRED and ctx.check_hostname is True
    assert ssl_context(vc(url='http://127.0.0.1:8989')) is None
    with pytest.raises(OSError):
        ssl_context(vc(caFile='/nonexistent/ca.pem'))


@pytest.mark.parametrize('url', ['http://vcenter.example.local', 'https://vcenter.example.local/sdk', 'ftp://x.example.local',
                                 'https://user:pw' + '@vcenter.example.local', 'https://vcenter.example.local?x=1', 'vcenter.example.local'])
def test_the_vcenter_url_is_strict(url: str) -> None:
    with pytest.raises(ValidationError):
        vc(url=url)


def test_the_config_refuses_unknown_fields_and_bad_limits() -> None:
    with pytest.raises(ValidationError):
        vc(password='inline')
    base = {'common': {'cursorKeyFile': '/k', 'callers': [{'name': 'a', 'tokenSha256': 'a' * 64, 'tools': ['*']}]},
            'vcenter': {'url': 'https://vcenter.example.local', 'userFile': '/u', 'passwordFile': '/p'}}
    VCenterConfig.model_validate(base)
    for bad in ({'events': {'pageSize': 5000}}, {'events': {'maxRead': 5}}, {'maxPageRows': 0}, {'freeText': {'maxBytes': 10}}):
        with pytest.raises(ValidationError):
            VCenterConfig.model_validate({**base, **bad})


# ---- session handling -------------------------------------------------------------------------------------------

class FakeSi:
    def __init__(self) -> None:
        self.content = object()

    def RetrieveContent(self) -> Any:  # noqa: N802 - pyVmomi name
        return self.content


class Connector:
    def __init__(self, fail: BaseException | None = None) -> None:
        self.logins = 0
        self.fail = fail
        self.kwargs: dict[str, Any] = {}

    def __call__(self, **kw: Any) -> FakeSi:
        self.logins += 1
        self.kwargs = kw
        if self.fail:
            raise self.fail
        return FakeSi()


@pytest.fixture
def secrets(tmp_path: Any) -> dict[str, str]:
    (tmp_path / 'u').write_text('svc-read\n')
    (tmp_path / 'p').write_text('not-a-real-password\n')
    return {'userFile': str(tmp_path / 'u'), 'passwordFile': str(tmp_path / 'p')}


def test_login_reads_the_secret_files_and_checks_certificates(secrets: dict[str, str]) -> None:
    c = Connector()
    src = VimSource(vc(**secrets), connect=c)
    assert src._run(lambda: 'ok', time.monotonic() + 5) == 'ok'
    assert (c.kwargs['user'], c.kwargs['pwd'], c.kwargs['host'], c.kwargs['port'], c.kwargs['protocol']) == (
        'svc-read', 'not-a-real-password', 'vcenter.example.local', 443, 'https')
    assert c.kwargs['sslContext'].verify_mode == ssl.CERT_REQUIRED
    src._run(lambda: 'again', time.monotonic() + 5)
    assert c.logins == 1  # the session is reused
    assert src.last_success_at() is not None


def test_an_expired_session_is_renewed_once(secrets: dict[str, str]) -> None:
    c = Connector()
    src = VimSource(vc(**secrets), connect=c)
    calls = {'n': 0}

    def op() -> str:
        calls['n'] += 1
        if calls['n'] == 1:
            raise vim.fault.NotAuthenticated()
        return 'read'

    assert src._run(op, time.monotonic() + 5) == 'read' and c.logins == 2

    def always() -> str:
        raise vim.fault.NotAuthenticated()

    with pytest.raises(ToolError) as e:
        src._run(always, time.monotonic() + 5)
    assert e.value.code == 'source_permission_denied'


@pytest.mark.parametrize('exc,code', [
    (vim.fault.InvalidLogin(), 'source_auth_rejected'), (vim.fault.NoPermission(), 'source_permission_denied'),
    (ssl.SSLCertVerificationError('x'), 'source_unreachable'), (socket.timeout(), 'timeout'),
    (ConnectionRefusedError(), 'source_unreachable'), (TypeError('For "entity" expected type'), 'source_shape'),
    (vim.fault.InvalidState(), 'source_error'), (RuntimeError('cookie=secret'), 'source_error'),
])
def test_errors_become_codes_without_source_text(secrets: dict[str, str], exc: BaseException, code: str) -> None:
    src = VimSource(vc(**secrets), connect=Connector())

    def op() -> None:
        raise exc

    with pytest.raises(ToolError) as e:
        src._run(op, time.monotonic() + 5)
    assert e.value.code == code and 'secret' not in e.value.message


def test_a_login_failure_and_a_busy_session(secrets: dict[str, str]) -> None:
    c = Connector(vim.fault.InvalidLogin())
    src = VimSource(vc(**secrets), connect=c)
    with pytest.raises(ToolError) as e:
        src._run(lambda: None, time.monotonic() + 5)
    assert e.value.code == 'source_auth_rejected' and src.refused_at() is not None
    busy = VimSource(vc(**secrets), connect=Connector())
    busy._lock.acquire()
    with pytest.raises(ToolError) as e:
        busy._run(lambda: None, time.monotonic() + 0.1)
    assert e.value.code == 'timeout'


def test_an_idle_session_is_closed_before_the_next_read(secrets: dict[str, str], monkeypatch: pytest.MonkeyPatch) -> None:
    c = Connector()
    src = VimSource(vc(idleLogoutSeconds=30, **secrets), connect=c)
    closed = []
    monkeypatch.setattr(src, 'close', lambda: (closed.append(1), setattr(src, '_si', None)))
    src._run(lambda: None, time.monotonic() + 5)
    src._last_use -= 31
    src._run(lambda: None, time.monotonic() + 5)
    assert closed == [1] and c.logins == 2


def test_a_refused_login_stops_the_source_until_restart(secrets: dict[str, str]) -> None:
    # the account may be shared: after the first refusal no login is tried again, whatever the later calls are
    c = Connector(vim.fault.InvalidLogin())
    src = VimSource(vc(**secrets), connect=c)
    with pytest.raises(ToolError):
        src._run(lambda: None, time.monotonic() + 5)
    at = src.refused_at()
    c.fail = None   # even if the password were right again
    for _ in range(3):
        with pytest.raises(ToolError) as e:
            src._run(lambda: 'read', time.monotonic() + 5)
        assert e.value.code == 'source_auth_rejected' and at in e.value.message and 'restarted' in e.value.message
    assert c.logins == 1 and src.refused_at() == at


def test_a_read_waiting_while_the_login_is_refused_does_not_log_in(secrets: dict[str, str]) -> None:
    import threading
    entered, go = threading.Event(), threading.Event()

    class Slow(Connector):
        def __call__(self, **kw: Any) -> FakeSi:
            entered.set()
            go.wait(5)
            return super().__call__(**kw)
    c = Slow(vim.fault.InvalidLogin())
    src = VimSource(vc(**secrets), connect=c)
    codes: list[str] = []

    def call() -> None:
        try:
            src._run(lambda: 'read', time.monotonic() + 5)
        except ToolError as e:
            codes.append(e.code)
    first = threading.Thread(target=call)
    first.start()
    assert entered.wait(5)
    second = threading.Thread(target=call)   # passes the first check (no refusal yet) and waits for the lock
    second.start()
    time.sleep(0.3)
    go.set()
    first.join(5)
    second.join(5)
    assert codes == ['source_auth_rejected', 'source_auth_rejected'] and c.logins == 1


def test_after_a_refusal_a_read_does_not_wait_for_a_busy_session(secrets: dict[str, str]) -> None:
    src = VimSource(vc(**secrets), connect=Connector())
    src._refused = '2026-12-21T00:00:00.000Z'
    src._lock.acquire()   # another read holds the session
    t0 = time.monotonic()
    with pytest.raises(ToolError) as e:
        src._run(lambda: 'read', time.monotonic() + 2)
    src._lock.release()
    assert e.value.code == 'source_auth_rejected' and time.monotonic() - t0 < 1


def test_an_expired_password_is_a_refusal_too(secrets: dict[str, str]) -> None:
    c = Connector(vim.fault.PasswordExpired())
    src = VimSource(vc(**secrets), connect=c)
    with pytest.raises(ToolError) as e:
        src._run(lambda: None, time.monotonic() + 5)
    assert e.value.code == 'source_auth_rejected' and src.refused_at() is not None


def test_a_refusal_on_renewing_an_expired_session_stops_the_source(secrets: dict[str, str]) -> None:
    class Second(Connector):
        def __call__(self, **kw: Any) -> FakeSi:
            if self.logins == 1:
                self.fail = vim.fault.InvalidLogin()
            return super().__call__(**kw)
    c = Second()
    src = VimSource(vc(**secrets), connect=c)

    def expired() -> None:
        raise vim.fault.NotAuthenticated()

    with pytest.raises(ToolError) as e:
        src._run(expired, time.monotonic() + 5)
    assert e.value.code == 'source_auth_rejected' and c.logins == 2
    with pytest.raises(ToolError) as e:
        src._run(lambda: None, time.monotonic() + 5)
    assert e.value.code == 'source_auth_rejected' and c.logins == 2


def test_a_permission_error_is_not_a_refusal(secrets: dict[str, str]) -> None:
    # a read the account may not do is answered by vCenter after a good login: it does not count as a failed login
    c = Connector()
    src = VimSource(vc(**secrets), connect=c)

    def denied() -> None:
        raise vim.fault.NoPermission()

    with pytest.raises(ToolError) as e:
        src._run(denied, time.monotonic() + 5)
    assert e.value.code == 'source_permission_denied' and src.refused_at() is None
    assert src._run(lambda: 'read', time.monotonic() + 5) == 'read' and c.logins == 1
