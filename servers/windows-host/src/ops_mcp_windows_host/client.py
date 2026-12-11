"""The only code that talks to a Windows host: PowerShell remoting (PSRP over WinRM, HTTPS) into one JEA endpoint.

What the service can ask a host is fixed here, in three steps:
  1. OPS names the five operations and the cmdlet of each (the five functions of remote/OpsMcpRead.psrc); nothing else is
     ever added to a pipeline. There is no script text, no other cmdlet and no way to give one.
  2. every parameter is checked against a fixed form (a set of words, a pattern or a range) before it is sent; the endpoint
     checks it again (the validation attributes of the functions), and its session is NoLanguage with only these functions visible.
  3. a reply is one string of JSON; it is parsed here and the projections (project.py) copy only known fields from it.

The transport is bound to one address and one time limit per host (class _Guard): a redirect is never followed (the library
hands the request to Requests, which follows redirects by default, so a host could send the service to any other address),
and every request of one host, including every retry and poll of the library, shares one monotonic deadline.

Two things are easy to get wrong with pypsrp, and are tested: the endpoint name must be given to the RunspacePool (a
`configuration_name` given anywhere else is swallowed without an error and the session lands in the full, unrestricted
default PowerShell endpoint), and WSMan takes unknown keyword arguments silently, so the names used here are checked
against its signature in the tests. Nothing a host says in an error is passed on: errors are mapped to a fixed code.
"""

from __future__ import annotations

import json
import os
import re
import socket
import threading
import time
from dataclasses import dataclass
from typing import Any, Protocol

from pypsrp.complex_objects import PSInvocationState
from pypsrp.exceptions import AuthenticationError, WinRMError, WinRMTransportError, WSManFaultError
from pypsrp.powershell import PowerShell, RunspacePool
from pypsrp.serializer import TaggedValue
from pypsrp.wsman import WSMan

from ops_mcp_shared import ToolError, iso_ms, now_ms, read_secret_file

from .config import WindowsHostConfig

# operation -> the function of the role capability (remote/OpsMcpRead.psrc) it calls
OPS: dict[str, str] = {
    'uptime': 'Get-OpsMcpUptime',
    'services': 'Get-OpsMcpServices',
    'disk': 'Get-OpsMcpDisk',
    'updates': 'Get-OpsMcpUpdates',
    'events': 'Get-OpsMcpEvents',
}
_TIME = re.compile(r'^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}$')
_SERVICE = re.compile(r'^[A-Za-z0-9_.@$*-]{1,100}$')
_PROVIDER = re.compile(r'^[A-Za-z0-9][A-Za-z0-9 ._()-]{0,99}$')


def _int_in(lo: int, hi: int):
    return lambda v: isinstance(v, int) and not isinstance(v, bool) and lo <= v <= hi


def _word_in(*words: str):
    return lambda v: isinstance(v, str) and v in words


def _matches(rx: re.Pattern[str]):
    return lambda v: isinstance(v, str) and rx.fullmatch(v) is not None


# operation -> parameter -> check (the same forms as the validation attributes of the functions)
PARAMS: dict[str, dict[str, Any]] = {
    'uptime': {},
    'services': {'State': _word_in('problem', 'running', 'stopped', 'all'), 'Name': _matches(_SERVICE)},
    'disk': {},
    'updates': {},
    'events': {
        'Log': _word_in('System', 'Application'),
        'Level': _word_in('critical', 'error', 'warning'),
        'StartUtc': _matches(_TIME),
        'EndUtc': _matches(_TIME),
        'Provider': _matches(_PROVIDER),
        'Max': _int_in(10, 2000),
        'Samples': _int_in(0, 50),
        'MessageChars': _int_in(50, 2000),
        # the exact window in milliseconds since 1970; the message slots go to the events inside it
        'FromMs': _int_in(0, 4_102_444_800_000),
        'ToMs': _int_in(0, 4_102_444_800_000),
    },
}
# parameters the endpoint declares [long]: pypsrp tags a Python int as 32 bits (I32), and the endpoint binds the value after it was
# decoded, so a millisecond time since 1970 must be tagged as 64 bits (I64) where it is handed to the library
LONG_PARAMS = ('FromMs', 'ToMs')
REQUIRED: dict[str, tuple[str, ...]] = {'events': ('Log', 'Level', 'StartUtc', 'EndUtc')}


class HostApi(Protocol):
    """What the tools need from the hosts. Synchronous: it is called in a worker thread."""

    def run(self, host: str, op: str, params: dict[str, Any], deadline: float) -> dict[str, Any]:
        """One operation on one registered host. `deadline` is a time.monotonic() value; returns the parsed JSON of the reply."""
        ...

    def last_success_at(self) -> str | None: ...


def check_request(op: str, params: dict[str, Any]) -> None:
    """Refuse (as a programming error, not a user error) anything that is not one of the fixed request forms."""
    allowed = PARAMS.get(op)
    if allowed is None:
        raise ValueError('unknown operation')
    for k, v in params.items():
        check = allowed.get(k)
        if check is None or not check(v):
            raise ValueError(f'parameter {k} of {op} is not a fixed form')
    for k in REQUIRED.get(op, ()):
        if k not in params:
            raise ValueError(f'parameter {k} of {op} is missing')


class _HostDeadline(Exception):
    """The time this host may take is over (raised by the transport guard, mapped to `timeout`)."""


class _Redirected(Exception):
    """The host answered with a redirect, which is never followed (mapped to `source_redirect`)."""


# the time the end of a remote session may take: its own, fixed, whatever was left of the time of the host
CLOSE_GRACE_S = 2.0


def _is_urllib3(raw: Any) -> bool:
    return type(raw).__module__.startswith('urllib3')


class _Guard:
    """The one address and the one time limit of one host: bound to the HTTP transport of the WSMan of that host.

    The guard sits on the connection adapters of the session, below everything else: the authentication round trips (the
    library answers a 401 by calling the adapter directly, with the first timeout) go through it as well as every request of
    the session. Every request is refused after the deadline, its connect and read waits are cut to the time left (the library
    retries a read that timed out up to five times, and polls a running pipeline until it ends; both end here at the deadline),
    and an answer that is a redirect is an error before any of it is read: no second request to another address, and no
    waiting for the body of such an answer.
    """

    def __init__(self, deadline: float) -> None:
        self.deadline = deadline
        self._socks: list[Any] = []
        self._socks_lock = threading.Lock()
        self._aborted = False

    @staticmethod
    def _cut(sock: Any) -> None:
        for end in (lambda: sock.shutdown(socket.SHUT_RDWR), sock.close):
            try:
                end()
            except Exception:  # noqa: BLE001 - already closed or not connected: nothing to cut
                pass

    def track(self, sock: Any) -> None:
        """Make a connection known, so that abort() can cut it. After abort() nothing is made known any more: it is cut at once and
        the thread that made it is stopped (a connection that was still being made when the read was given up never lives on)."""
        with self._socks_lock:
            if not self._aborted:
                self._socks = [x for x in self._socks if x.fileno() != -1]
                self._socks.append(sock)
                return
        self._cut(sock)
        raise _HostDeadline()

    def untrack(self, sock: Any) -> None:
        with self._socks_lock:
            self._socks = [x for x in self._socks if x is not sock]

    def abort(self) -> None:
        """Cut every connection of this host that is open now, also one a thread is waiting on: the wait ends with an error at once.
        (Closing the session only clears its pool; a connection that is in use goes on.) What is made after this is cut when it is made."""
        with self._socks_lock:
            self._aborted = True
            socks, self._socks = self._socks, []
        for sock in socks:
            self._cut(sock)

    def left(self) -> float:
        return self.deadline - time.monotonic()

    def _cut_socket(self, raw: Any, left: float) -> None:
        # the wait of one read of the socket is the time left, not the time that was left when the request was sent
        sock = getattr(getattr(raw, 'connection', None), 'sock', None)
        if sock is not None:
            try:
                sock.settimeout(left)
            except Exception:  # noqa: BLE001 - a socket that is already closed has nothing to cut
                pass

    def _read_body(self, response: Any) -> None:
        """Read the body of an answer here, piece by piece, each read inside the time left: Requests would read all of it after the
        adapter returned, and a host that keeps sending slowly (every wait is short) could take as long as it likes."""
        raw = response.raw
        reader = getattr(raw, 'read1', None)
        if reader is None:
            return
        parts: list[bytes] = []
        try:
            while True:
                left = self.left()
                if left <= 0:
                    raise _HostDeadline()
                self._cut_socket(raw, left)
                chunk = reader(65536, decode_content=True) if _is_urllib3(raw) else reader(65536)
                if not chunk:
                    break
                parts.append(chunk)
        except BaseException as e:
            response.close()
            if not isinstance(e, _HostDeadline) and self.left() <= 0.05:
                raise _HostDeadline() from None      # the wait of the socket ended at the time of the host: that is the deadline
            raise
        response._content = b''.join(parts)       # (Response.content marks it as consumed when it is first read)

    def bind(self, wsman: Any) -> None:
        transport = getattr(wsman, 'transport', None)
        if transport is None:  # a test double; the real WSMan always has one (a test checks that it is bound)
            return
        build = transport._build_session

        def build_guarded() -> Any:
            session = build()
            self.guard_session(session)
            return session

        transport._build_session = build_guarded

    def guard_session(self, session: Any) -> None:
        """The guard on the connection adapters of a session: every send is checked and cut to the time left, and every connection
        that is made is known to the guard (so that it can be cut), from the moment its socket exists. The session never uses a proxy:
        the library takes the proxy variables of the environment into the session, and a connection through a proxy is made by a pool
        the guard does not know."""
        session.trust_env = False
        session.proxies = {}
        done: set[int] = set()
        for adapter in list(session.adapters.values()):
            if id(adapter) in done:
                continue
            done.add(id(adapter))
            adapter.send = self._wrap(adapter.send)
            classes = getattr(getattr(adapter, 'poolmanager', None), 'pool_classes_by_scheme', None)
            if isinstance(classes, dict):
                adapter.poolmanager.pool_classes_by_scheme = {scheme: self._tracked(make) for scheme, make in classes.items()}

    def _tracked(self, make_pool: Any) -> Any:
        guard = self

        def make(*a: Any, **kw: Any) -> Any:
            pool = make_pool(*a, **kw)
            make_conn = pool.ConnectionCls

            def conn(*ca: Any, **ckw: Any) -> Any:
                c = make_conn(*ca, **ckw)
                new_conn = c._new_conn
                connect = c.connect
                during: list[Any] = []     # the duplicates of the sockets that are being connected

                def new_conn_known() -> Any:
                    # The socket is known from the moment it exists, not when the connection is complete: the handshake of TLS takes
                    # place in between, and wrapping the socket takes the descriptor from the socket that was made (it is detached),
                    # so what is known is a duplicate of it: a shutdown of the duplicate ends the wait of the handshake, and a duplicate
                    # does not hold the connection open for longer than the making of it (see connect_known).
                    sock = new_conn()
                    try:
                        twin = sock.dup()
                    except BaseException:
                        guard._cut(sock)
                        raise
                    try:
                        guard.track(twin)
                    except BaseException:
                        guard._cut(sock)
                        raise
                    during.append(twin)
                    return sock

                def connect_known() -> Any:
                    try:
                        r = connect()
                    finally:
                        for twin in during:
                            guard.untrack(twin)
                            twin.close()
                        during.clear()
                    if guard.left() <= 0:
                        guard._cut(c.sock)         # the time of the host went while the connection was made: nothing is sent over it
                        raise _HostDeadline()
                    guard.track(c.sock)
                    return r

                c._new_conn = new_conn_known
                c.connect = connect_known
                return c

            pool.ConnectionCls = conn
            return pool

        return make

    def _wrap(self, send: Any) -> Any:
        def guarded(request: Any, **kw: Any) -> Any:
            left = self.left()
            if left <= 0:
                raise _HostDeadline()
            t = kw.get('timeout')
            connect, read = t if isinstance(t, tuple) else (t, t)
            kw['timeout'] = (min(connect, left) if connect else left, min(read, left) if read else left)
            kw['proxies'] = {}                        # (the authentication of the library calls this with the proxies of the request)
            response = send(request, **kw)
            if 300 <= response.status_code < 400:
                response.close()
                raise _Redirected()
            if response._content is False and response.status_code != 401:
                # (the body of a 401 is left to the authentication of the library: it takes the certificate for the channel binding
                # from the connection first, and a body that was read to its end has closed it; what holds it up is cut by abort())
                self._read_body(response)
            return response

        return guarded


def _chain(e: BaseException) -> list[BaseException]:
    out: list[BaseException] = []
    seen: set[int] = set()
    cur: BaseException | None = e
    while cur is not None and id(cur) not in seen and len(out) < 8:
        out.append(cur)
        seen.add(id(cur))
        cur = cur.__cause__ or cur.__context__
    return out


def map_error(e: BaseException) -> ToolError:
    """A fixed code for what went wrong; the text of the error (it can carry host names and paths) is never passed on."""
    chain = _chain(e)
    if any(isinstance(x, _Redirected) for x in chain):
        return ToolError('failed', 'source_redirect', 'the host answered with a redirect; the service does not follow redirects')
    if any(isinstance(x, _HostDeadline) for x in chain):
        return ToolError('failed', 'timeout', 'the host did not answer in time')
    names = {type(x).__name__ for x in chain}
    text = ' '.join(str(x) for x in chain).lower()
    if any(isinstance(x, AuthenticationError) for x in chain) or 'SpnegoError' in names or 'NativeError' in names:
        return ToolError('failed', 'source_auth_rejected', 'the host did not accept the account (password, keytab or ticket)')
    if 'SSLError' in names or 'ssl' in text and 'certificate' in text:
        return ToolError('failed', 'source_tls_failed', 'the certificate of the host was not accepted (name, validity or CA)')
    if names & {'ConnectTimeout', 'ReadTimeout', 'Timeout', 'TimeoutError'} or 'timed out' in text:
        return ToolError('failed', 'timeout', 'the host did not answer in time')
    for x in chain:
        if isinstance(x, WinRMTransportError):
            if x.code == 401:
                return ToolError('failed', 'source_auth_rejected', 'the host did not accept the account (password, keytab or ticket)')
            if x.code == 403:
                return ToolError('failed', 'source_permission_denied', 'the host refused the account')
            if x.code == 404:
                return ToolError('failed', 'source_unreachable', 'the host has no WinRM service at this address and port')
            return ToolError('failed', 'source_error', 'the host answered with a WinRM error')
        if isinstance(x, WSManFaultError):
            low = str(x).lower()
            if 'access is denied' in low or 'access denied' in low:
                return ToolError('failed', 'source_permission_denied', 'the host refused the account for this endpoint')
            if 'resource uri' in low or 'configuration' in low and 'not' in low:
                return ToolError('failed', 'source_schema_mismatch', 'the host has no endpoint of this name (is it registered?)')
            return ToolError('failed', 'source_error', 'the host answered with a WS-Management fault')
    if 'ConnectionError' in names or 'ConnectionRefusedError' in names or 'gaierror' in names or 'OSError' in names:
        return ToolError('failed', 'source_unreachable', 'the host is not reachable')
    return ToolError('failed', 'source_error', 'the read on the host failed')


# FullyQualifiedErrorIds a function of the endpoint can end with, and what each means for the service
_FQ_MISMATCH = ('ParameterArgumentValidationError', 'NamedParameterNotFound', 'CommandNotFoundException', 'AmbiguousParameter', 'MissingMandatoryParameter')


def _error_of(ps: Any) -> ToolError:
    ids = []
    for rec in getattr(getattr(ps, 'streams', None), 'error', []) or []:
        fq = getattr(rec, 'fq_error', None)
        if isinstance(fq, str):
            ids.append(fq)
    if any(i.startswith(_FQ_MISMATCH) for i in ids):
        return ToolError('failed', 'source_schema_mismatch', 'the endpoint on the host does not accept this request (a different version of the role?)')
    if any('UnauthorizedAccess' in i or 'AccessDenied' in i for i in ids):
        return ToolError('failed', 'source_permission_denied', 'the account of the endpoint on the host may not read this')
    return ToolError('failed', 'source_error', 'the read on the host failed')


@dataclass
class _Session:
    wsman: Any
    pool: Any


# the Kerberos files this process uses: MIT Kerberos reads them from the environment of the process, so there can be only one
# set per process. They are set explicitly (not "if not set"): whatever the environment of the process had is replaced, and a
# second service object that wants another keytab is refused instead of silently using the first one's.
_KRB_LOCK = threading.Lock()
_KRB_CLAIM: tuple[str, str] | None = None
KRB_CACHE = 'MEMORY:ops-mcp'


def _bind_kerberos(keytab: str | None) -> None:
    global _KRB_CLAIM
    claim = (keytab or '', KRB_CACHE)
    with _KRB_LOCK:
        if _KRB_CLAIM is not None and _KRB_CLAIM != claim:
            raise ValueError('this process already uses another Kerberos keytab or ticket cache; one service process uses one set')
        os.environ['KRB5CCNAME'] = KRB_CACHE
        if keytab is not None:
            os.environ['KRB5_CLIENT_KTNAME'] = keytab
        else:
            os.environ.pop('KRB5_CLIENT_KTNAME', None)
        _KRB_CLAIM = claim


class PsrpHostApi:
    """HostApi over pypsrp: one WinRM connection, one runspace of the JEA endpoint and one pipeline per call."""

    def __init__(self, cfg: WindowsHostConfig) -> None:
        self.cfg = cfg
        self._last: str | None = None
        self._lock = threading.Lock()
        self._workers = threading.BoundedSemaphore(max(8, 4 * cfg.concurrency))
        if cfg.winrm.auth == 'kerberos':
            _bind_kerberos(cfg.winrm.keytabFile)

    def last_success_at(self) -> str | None:
        with self._lock:
            return self._last

    def _wsman(self, host: str, guard: _Guard, operation_s: float) -> Any:
        w = self.cfg.winrm
        h = self.cfg.hosts.get(host)
        if h is None:
            raise ToolError('not_found', 'unknown_target', 'no such registered host')
        password = read_secret_file(w.passwordFile, 'WinRM password') if w.passwordFile else None
        connect = max(1, min(w.connectTimeoutMs / 1000, guard.left()))
        operation = max(1, int(operation_s))
        # these names are checked against the signature of WSMan in the tests (it takes any keyword and ignores a typo)
        wsman = WSMan(
            h.address,
            port=h.port,
            ssl=True,
            auth=w.auth,
            username=w.username,
            password=password,
            cert_validation=w.caFile if w.caFile else True,
            connection_timeout=int(connect),
            operation_timeout=operation,
            read_timeout=operation + 5,
            encryption='auto',
            reconnection_retries=0,
            reconnection_backoff=0.0,
        )
        guard.bind(wsman)
        return wsman

    # One read of one host runs in a thread of its own and the caller waits for it only until the time of the host (plus a little): a
    # blocking call of the library cannot be cut from outside, so whatever it still does after that is cut at its next request or read
    # (the guard refuses everything once the caller has stopped waiting), and the place of the host in the reading of the others is free.
    # The threads that are still ending are counted: a new read is refused while too many of them are.
    WORKER_SLACK_S = 0.25
    join_workers = False   # a test may wait for the end of a read, the end of its session included

    def _quiet(self, call: Any) -> None:
        try:
            call()
        except Exception:  # noqa: BLE001 - a dead connection cannot be closed cleanly; nothing to report
            pass

    def _cut_and_close(self, guard: _Guard, wsman: Any) -> None:
        """The end of the fixed time: whatever is still waiting on a connection of the host is cut, then the session is closed."""
        self._quiet(guard.abort)
        self._quiet(wsman.close)

    def _release(self, held: list[Any], guard: _Guard) -> None:
        """End the runspace and the connection, for a fixed short time of their own (not what is left of the time of the host)."""
        pool, wsman = held
        if pool is None and wsman is None:
            return
        guard.deadline = time.monotonic() + CLOSE_GRACE_S
        timer = None
        if wsman is not None:
            # the connection is closed at the end of the fixed time also when the close of the runspace does not return
            timer = threading.Timer(CLOSE_GRACE_S, self._cut_and_close, (guard, wsman))
            timer.daemon = True
            timer.start()
        if pool is not None:
            self._quiet(pool.close)
        if wsman is not None:
            self._quiet(wsman.close)
        if timer is not None:
            timer.cancel()

    def _exchange(self, host: str, op: str, params: dict[str, Any], deadline: float, guard: _Guard, held: list[Any], start: float) -> dict[str, Any]:
        w = self.cfg.winrm
        try:
            wsman = self._wsman(host, guard, min(deadline - start, w.commandTimeoutMs / 1000))
            held[1] = wsman
            # the endpoint name goes to the RunspacePool; anywhere else it would be ignored (see the top of this file)
            pool = RunspacePool(wsman, configuration_name=w.endpoint)
            held[0] = pool
            pool.open()
            if guard.left() <= 0:
                raise _HostDeadline()        # the open came back after the time of the host (the caller may have stopped waiting): nothing more is sent
            guard.deadline = min(deadline, time.monotonic() + w.commandTimeoutMs / 1000)
            ps = PowerShell(pool)
            ps.add_cmdlet(OPS[op])
            for k, v in params.items():
                ps.add_parameter(k, TaggedValue('I64', v) if k in LONG_PARAMS else v)
            # the library's own invoke() polls without a limit of its own; the wait is bounded here, poll by poll
            ps.begin_invoke()
            while ps.state == PSInvocationState.RUNNING:
                left = guard.left()
                if left <= 0:
                    raise _HostDeadline()
                ps.poll_invoke(timeout=max(1, int(left)))
            out = ps.output
            if guard.left() <= 0:
                # the last poll came back after the time of the host: an answer that late is not taken
                raise _HostDeadline()
            if ps.had_errors:
                raise _error_of(ps)
        except ToolError:
            raise
        except Exception as e:  # noqa: BLE001 - every library error becomes a fixed code
            raise map_error(e) from None
        return out

    def run(self, host: str, op: str, params: dict[str, Any], deadline: float) -> dict[str, Any]:
        check_request(op, params)
        start = time.monotonic()
        if deadline - start <= 0:
            raise ToolError('failed', 'timeout', 'no time was left to read the host')
        if not self._workers.acquire(blocking=False):
            raise ToolError('failed', 'timeout', 'earlier reads of hosts are still being ended; try again in a moment')
        w = self.cfg.winrm
        # one host: the connection (connect timeout), then the operation (command timeout), both inside the deadline of the call
        guard = _Guard(min(deadline, start + w.connectTimeoutMs / 1000))
        box: dict[str, Any] = {}
        held: list[Any] = [None, None]
        finished = threading.Event()

        def work() -> None:
            try:
                try:
                    out = self._exchange(host, op, params, deadline, guard, held, start)
                    box['data'] = self._parse(out)
                except BaseException as e:  # noqa: BLE001 - handed to the caller
                    box['error'] = e
                finally:
                    finished.set()
                self._release(held, guard)
            finally:
                self._workers.release()

        try:
            worker = threading.Thread(target=work, name='ops-mcp-winrm', daemon=True)
            worker.start()
        except BaseException:
            self._workers.release()
            raise
        while not finished.is_set():
            left = guard.left()
            if left < -self.WORKER_SLACK_S:
                guard.abort()        # what the thread is waiting on ends with an error now, and its place in the count is given back
                raise ToolError('failed', 'timeout', 'the host did not answer in time')
            finished.wait(max(0.01, min(0.1, left + self.WORKER_SLACK_S)))
        if self.join_workers:
            worker.join()
        if 'error' in box:
            raise box['error']
        return box['data']

    def _parse(self, out: Any) -> dict[str, Any]:
        if len(out) != 1 or not isinstance(out[0], str):
            raise ToolError('failed', 'source_shape', 'the endpoint did not answer in the expected form (one JSON string)')
        try:
            data = json.loads(out[0])
        except ValueError:
            raise ToolError('failed', 'source_shape', 'the endpoint did not answer in the expected form (not JSON)') from None
        if not isinstance(data, dict):
            raise ToolError('failed', 'source_shape', 'the endpoint did not answer in the expected form (not an object)')
        with self._lock:
            self._last = iso_ms(now_ms())
        return data
