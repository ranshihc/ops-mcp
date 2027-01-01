"""The vCenter source through the vim API (pyVmomi): PropertyCollector reads and EventManager / TaskManager history
collectors. Nothing here calls a method that changes vCenter; the only objects created are a container view and history
collectors, which are destroyed after each read.

One session per server process, opened on first use, renewed once when vCenter reports it expired, logged out after
`idleLogoutSeconds` without a call. One read at a time (pyVmomi sessions are not shared between threads).

The account may be shared with other programs, and vCenter locks an account after repeated failed logins: the first
login vCenter refuses (InvalidLogin, also an expired password) stops the source. No login is tried after it, and every
read fails with source_auth_rejected until the service is restarted; /healthz shows when (sourceCredentialsRefusedAt).
"""

from __future__ import annotations

import datetime as dt
import socket
import ssl
import threading
import time
from collections.abc import Callable
from typing import Any, TypeVar
from urllib.parse import urlsplit

from ops_mcp_shared import ToolError, now_iso, read_secret_file

from .config import VCenter
from .source import HistoryKey, HistoryRead, INVENTORY_KINDS, Snapshot, history_key

T = TypeVar('T')


def iso(t: Any) -> str | None:
    """A vCenter time as ISO 8601 UTC with milliseconds."""
    if not isinstance(t, dt.datetime):
        return None
    if t.tzinfo is None:
        t = t.replace(tzinfo=dt.UTC)
    return t.astimezone(dt.UTC).isoformat(timespec='milliseconds').replace('+00:00', 'Z')


def naive_utc(ms: int) -> dt.datetime:
    # history filters take UTC times without a zone (the form the C reader verified on vCenter 7.0)
    return dt.datetime.fromtimestamp(ms / 1000, dt.UTC).replace(tzinfo=None)


def _s(v: Any) -> str | None:
    return None if v is None else str(v)


def _i(v: Any) -> int | None:
    return int(v) if isinstance(v, int) and not isinstance(v, bool) else None


def _b(v: Any) -> bool | None:
    return v if isinstance(v, bool) else None


def _moid(v: Any) -> str | None:
    m = getattr(v, '_moId', None)
    return str(m) if m is not None else None


def ssl_context(cfg: VCenter) -> ssl.SSLContext | None:
    """Certificate checks always on; a private CA comes from caFile. None for plain http (loopback only)."""
    if urlsplit(cfg.url).scheme == 'http':
        return None
    return ssl.create_default_context(cafile=cfg.caFile) if cfg.caFile else ssl.create_default_context()


class VimSource:
    system = 'vcenter'

    def __init__(self, cfg: VCenter, page_size: int = 500, connect: Callable[..., Any] | None = None) -> None:
        self._cfg = cfg
        self._page = page_size
        self._connect_fn = connect
        self._lock = threading.Lock()
        self._si: Any = None
        self._content: Any = None
        self._last_use = 0.0
        self._last_ok: str | None = None
        self._refused: str | None = None

    # ---- session -------------------------------------------------------------------------------------------------

    def last_success_at(self) -> str | None:
        return self._last_ok

    def refused_at(self) -> str | None:
        """When vCenter refused the login; from then on no login is tried until the service is restarted."""
        return self._refused

    def _refusal(self) -> ToolError:
        return ToolError('failed', 'source_auth_rejected',
                         f'vCenter refused the login at {self._refused}; no login is tried until the service is restarted')

    def _connect(self) -> None:
        from pyVim.connect import SmartConnect

        u = urlsplit(self._cfg.url)
        user = read_secret_file(self._cfg.userFile, 'vCenter user')
        pwd = read_secret_file(self._cfg.passwordFile, 'vCenter password')
        fn = self._connect_fn or SmartConnect
        si = fn(protocol=u.scheme, host=u.hostname, port=u.port or (443 if u.scheme == 'https' else 80), user=user,
                pwd=pwd, sslContext=ssl_context(self._cfg), httpConnectionTimeout=self._cfg.timeoutMs / 1000)
        self._content = si.RetrieveContent()
        self._si = si

    def close(self) -> None:
        si, self._si, self._content = self._si, None, None
        if si is not None:
            try:
                from pyVim.connect import Disconnect
                Disconnect(si)
            except Exception:  # noqa: BLE001 - a failed logout leaves the session to expire on vCenter
                pass

    def _translate(self, e: BaseException) -> ToolError:
        """vim and socket errors as result codes; the original text never leaves (it may hold session data)."""
        from pyVmomi import vim, vmodl
        if isinstance(e, ToolError):
            return e
        if isinstance(e, vim.fault.InvalidLogin):
            return ToolError('failed', 'source_auth_rejected', 'vCenter refused the login')
        if isinstance(e, (vim.fault.NoPermission, vim.fault.NotAuthenticated)):
            return ToolError('failed', 'source_permission_denied', 'the vCenter account may not read this')
        if isinstance(e, ssl.SSLCertVerificationError):
            return ToolError('failed', 'source_unreachable', 'the vCenter certificate is not trusted (set vcenter.caFile)')
        if isinstance(e, (socket.timeout, TimeoutError)):
            return ToolError('failed', 'timeout', 'vCenter did not answer in time')
        if isinstance(e, (ConnectionError, OSError)):
            return ToolError('failed', 'source_unreachable', 'vCenter is not reachable')
        if isinstance(e, (TypeError, ValueError)):
            # pyVmomi refuses a record whose fields do not have the declared types; the whole page is lost
            return ToolError('failed', 'source_shape', 'vCenter returned a record of an unexpected shape')
        if isinstance(e, (vmodl.MethodFault, vmodl.RuntimeFault)):
            return ToolError('failed', 'source_error', f'vCenter answered with {type(e).__name__.split(".")[-1]}')
        return ToolError('failed', 'source_error', 'the vCenter read failed')

    def _run(self, op: Callable[[], T], deadline: float) -> T:
        from pyVmomi import vim
        if self._refused:
            raise self._refusal()
        if not self._lock.acquire(timeout=max(0.0, deadline - time.monotonic())):
            raise ToolError('failed', 'timeout', 'an earlier vCenter read is still running')
        try:
            if self._refused:   # refused while this read waited
                raise self._refusal()
            if self._si is not None and time.monotonic() - self._last_use > self._cfg.idleLogoutSeconds:
                self.close()
            for attempt in (1, 2):
                try:
                    if self._si is None:
                        self._connect()
                    out = op()
                    self._last_ok = now_iso()
                    return out
                except vim.fault.InvalidLogin:
                    # a refused login (also on renewing an expired session) stops the source: no second try
                    self._refused = now_iso()
                    self._si = self._content = None
                    raise self._refusal() from None
                except vim.fault.NotAuthenticated:
                    # the session expired on vCenter: one new login, then the read again
                    self._si = self._content = None
                    if attempt == 2:
                        raise ToolError('failed', 'source_permission_denied', 'vCenter ended the session twice') from None
                except Exception as e:  # noqa: BLE001
                    if isinstance(e, (ConnectionError, OSError, socket.timeout)) and not isinstance(e, ssl.SSLCertVerificationError):
                        # a broken connection is not reused
                        self._si = self._content = None
                    raise self._translate(e) from None
            raise ToolError('failed', 'source_error', 'the vCenter read failed')
        finally:
            self._last_use = time.monotonic()
            self._lock.release()

    # ---- property reads ------------------------------------------------------------------------------------------

    def _retrieve(self, view_types: list[Any], specs: dict[Any, list[str]], deadline: float) -> tuple[dict[str, tuple[Any, dict[str, Any]]], list[dict[str, Any]]]:
        """One PropertyCollector read over a container view of the given types; returns {moId: (type, props)} and the
        properties vCenter did not return (missingSet)."""
        from pyVmomi import vim, vmodl
        pcq = vmodl.query.PropertyCollector
        content = self._content
        view = content.viewManager.CreateContainerView(content.rootFolder, view_types, True)
        try:
            ts = pcq.TraversalSpec(name='view', path='view', skip=False, type=vim.view.ContainerView)
            fs = pcq.FilterSpec(objectSet=[pcq.ObjectSpec(obj=view, skip=True, selectSet=[ts])],
                                propSet=[pcq.PropertySpec(type=t, pathSet=p, all=False) for t, p in specs.items()])
            pc = content.propertyCollector
            res = pc.RetrievePropertiesEx([fs], pcq.RetrieveOptions(maxObjects=500))
            out: dict[str, tuple[Any, dict[str, Any]]] = {}
            errors: list[dict[str, Any]] = []
            while res is not None:
                for oc in res.objects or []:
                    mo = _moid(oc.obj) or ''
                    out[mo] = (type(oc.obj), {p.name: p.val for p in oc.propSet or []})
                    for m in oc.missingSet or []:
                        errors.append({'id': mo, 'property': str(m.path), 'fault': type(m.fault).__name__.split('.')[-1]})
                if not res.token:
                    break
                if time.monotonic() > deadline:
                    pc.CancelRetrievePropertiesEx(res.token)
                    raise ToolError('failed', 'timeout', 'vCenter inventory read did not finish in time')
                res = pc.ContinueRetrievePropertiesEx(res.token)
            return out, errors
        finally:
            try:
                view.Destroy()
            except Exception:  # noqa: BLE001
                pass

    def snapshot(self, kinds: frozenset[str], deadline: float) -> Snapshot:
        if not kinds <= INVENTORY_KINDS:
            raise ValueError('unknown inventory kind')
        return self._run(lambda: self._snapshot(kinds, deadline), deadline)

    def _snapshot(self, kinds: frozenset[str], deadline: float) -> Snapshot:
        from pyVmomi import vim
        specs: dict[Any, list[str]] = {
            vim.HostSystem: ['name', 'parent', 'runtime.connectionState', 'runtime.powerState', 'runtime.inMaintenanceMode',
                             'runtime.bootTime', 'overallStatus', 'summary.hardware.numCpuCores',
                             'summary.hardware.numCpuThreads', 'summary.hardware.cpuMhz', 'summary.hardware.memorySize',
                             'summary.quickStats.overallCpuUsage', 'summary.quickStats.overallMemoryUsage',
                             'summary.quickStats.uptime'],
            vim.ClusterComputeResource: ['name', 'configurationEx'],
        }
        if 'vms' in kinds:
            specs[vim.VirtualMachine] = ['name', 'config.instanceUuid', 'config.template', 'runtime.powerState',
                                         'runtime.connectionState', 'runtime.host', 'runtime.bootTime', 'overallStatus',
                                         'guest.hostName', 'guest.ipAddress', 'guest.net', 'guest.toolsRunningStatus',
                                         'config.hardware.numCPU', 'config.hardware.memoryMB',
                                         'summary.quickStats.overallCpuUsage', 'summary.quickStats.guestMemoryUsage',
                                         'summary.quickStats.uptimeSeconds', 'datastore']
        if 'datastores' in kinds:
            specs[vim.Datastore] = ['name', 'summary.type', 'summary.capacity', 'summary.freeSpace', 'summary.uncommitted',
                                    'summary.accessible', 'summary.maintenanceMode', 'host', 'vm']
        objs, errors = self._retrieve(list(specs), specs, deadline)
        kind_of = {vim.VirtualMachine: 'vm', vim.HostSystem: 'host', vim.ClusterComputeResource: 'cluster', vim.Datastore: 'datastore'}
        snap = Snapshot(observed_at=now_iso())
        for e in errors:
            t = objs.get(e['id'], (None, {}))[0]
            e['kind'] = next((k for c, k in kind_of.items() if t is not None and issubclass(t, c)), 'object')
        snap.errors = errors
        for mo, (t, p) in objs.items():
            if issubclass(t, vim.HostSystem):
                parent = p.get('parent')
                snap.hosts.append({
                    'id': mo, 'name': _s(p.get('name')),
                    'clusterId': _moid(parent) if isinstance(parent, vim.ClusterComputeResource) else None,
                    'connectionState': _s(p.get('runtime.connectionState')), 'powerState': _s(p.get('runtime.powerState')),
                    'inMaintenanceMode': _b(p.get('runtime.inMaintenanceMode')), 'overallStatus': _s(p.get('overallStatus')),
                    'bootTime': iso(p.get('runtime.bootTime')),
                    'numCpuCores': _i(p.get('summary.hardware.numCpuCores')),
                    'numCpuThreads': _i(p.get('summary.hardware.numCpuThreads')),
                    'cpuMhz': _i(p.get('summary.hardware.cpuMhz')),
                    'memoryMB': _i(p.get('summary.hardware.memorySize')) // 1048576 if _i(p.get('summary.hardware.memorySize')) is not None else None,
                    'cpuUsageMHz': _i(p.get('summary.quickStats.overallCpuUsage')),
                    'memoryUsageMB': _i(p.get('summary.quickStats.overallMemoryUsage')),
                    'uptimeSeconds': _i(p.get('summary.quickStats.uptime')),
                })
            elif issubclass(t, vim.ClusterComputeResource):
                cfg = p.get('configurationEx')
                drs, das = getattr(cfg, 'drsConfig', None), getattr(cfg, 'dasConfig', None)
                snap.clusters.append({'id': mo, 'name': _s(p.get('name')), 'drsEnabled': _b(getattr(drs, 'enabled', None)),
                                      'drsBehavior': _s(getattr(drs, 'defaultVmBehavior', None)),
                                      'haEnabled': _b(getattr(das, 'enabled', None))})
            elif issubclass(t, vim.VirtualMachine):
                ips: list[str] = []
                for nic in p.get('guest.net') or []:
                    for a in getattr(nic, 'ipAddress', None) or []:
                        if isinstance(a, str) and a not in ips:
                            ips.append(a)
                first = p.get('guest.ipAddress')
                if isinstance(first, str) and first not in ips:
                    ips.insert(0, first)
                snap.vms.append({
                    'id': mo, 'name': _s(p.get('name')), 'instanceUuid': _s(p.get('config.instanceUuid')),
                    'template': _b(p.get('config.template')), 'powerState': _s(p.get('runtime.powerState')),
                    'connectionState': _s(p.get('runtime.connectionState')), 'overallStatus': _s(p.get('overallStatus')),
                    'hostId': _moid(p.get('runtime.host')), 'bootTime': iso(p.get('runtime.bootTime')),
                    'guestHostName': _s(p.get('guest.hostName')), 'ipAddresses': ips[:16],
                    'toolsRunningStatus': _s(p.get('guest.toolsRunningStatus')),
                    'numCpu': _i(p.get('config.hardware.numCPU')), 'memoryMB': _i(p.get('config.hardware.memoryMB')),
                    'cpuUsageMHz': _i(p.get('summary.quickStats.overallCpuUsage')),
                    'guestMemoryUsageMB': _i(p.get('summary.quickStats.guestMemoryUsage')),
                    'uptimeSeconds': _i(p.get('summary.quickStats.uptimeSeconds')),
                    'datastoreIds': [d for d in (_moid(x) for x in p.get('datastore') or []) if d],
                })
            elif issubclass(t, vim.Datastore):
                mounts = p.get('host') or []
                snap.datastores.append({
                    'id': mo, 'name': _s(p.get('name')), 'type': _s(p.get('summary.type')),
                    'capacityBytes': _i(p.get('summary.capacity')), 'freeBytes': _i(p.get('summary.freeSpace')),
                    'uncommittedBytes': _i(p.get('summary.uncommitted')), 'accessible': _b(p.get('summary.accessible')),
                    'maintenanceMode': _s(p.get('summary.maintenanceMode')),
                    'hostIds': [h for h in (_moid(getattr(m, 'key', None)) for m in mounts
                                            if getattr(getattr(m, 'mountInfo', None), 'mounted', True) is not False) if h],
                    'vmCount': len(p.get('vm') or []),
                })
        return snap

    # ---- history collectors --------------------------------------------------------------------------------------

    def _read_collector(self, col: Any, read: Callable[[Any, int], list[Any]], convert: Callable[[Any], dict[str, Any]],
                        time_field: str, after: HistoryKey | None, limit: int, page: int,
                        deadline: float) -> tuple[list[dict[str, Any]], str | None]:
        """Read a collector oldest first. Records at or before `after` are passed over and not counted, so a run of
        records sharing one millisecond never stops the reading; at most `limit` later records are returned."""
        got: list[dict[str, Any]] = []
        stopped: str | None = None
        try:
            col.RewindCollector()
            while True:
                if len(got) >= limit:
                    stopped = 'limit'
                    break
                if time.monotonic() > deadline - 1.0:
                    stopped = 'deadline'
                    break
                raw = read(col, min(page, limit - len(got)))
                if not raw:
                    break
                for x in raw:
                    row = convert(x)
                    if after is None or history_key(row, time_field) > after:
                        got.append(row)
        finally:
            try:
                col.DestroyCollector()
            except Exception:  # noqa: BLE001
                pass
        return got, stopped

    def _oldest(self, kind: str, deadline: float) -> tuple[str | None, bool]:
        """Time of the oldest event (or task) vCenter still keeps; events and tasks have their own retention."""
        from pyVmomi import vim
        if time.monotonic() > deadline - 1.0:
            return None, False
        since = dt.datetime(2000, 1, 1)
        if kind == 'events':
            col = self._content.eventManager.CreateCollectorForEvents(filter=vim.event.EventFilterSpec(
                time=vim.event.EventFilterSpec.ByTime(beginTime=since)))
        else:
            col = self._content.taskManager.CreateCollectorForTasks(filter=vim.TaskFilterSpec(time=vim.TaskFilterSpec.ByTime(
                timeType=vim.TaskFilterSpec.TimeOption.queuedTime, beginTime=since)))
        try:
            col.RewindCollector()
            first = col.ReadNextEvents(1) if kind == 'events' else col.ReadNextTasks(1)
            return (iso(first[0].createdTime if kind == 'events' else first[0].queueTime) if first else None), True
        finally:
            try:
                col.DestroyCollector()
            except Exception:  # noqa: BLE001
                pass

    def oldest_kept(self, kind: str, deadline: float) -> tuple[str | None, bool]:
        """rc.17: the oldest record of one kind alone (a window refused as too long names it), through the same session
        rules as every other read."""
        if kind not in ('events', 'tasks'):
            raise ValueError(kind)
        return self._run(lambda: self._oldest(kind, deadline), deadline)

    def events(self, types: tuple[str, ...], begin_ms: int, end_ms: int, vm_id: str | None, limit: int,
               deadline: float, with_oldest: bool = True, after: HistoryKey | None = None) -> HistoryRead:
        def op() -> HistoryRead:
            from pyVmomi import vim
            em = self._content.eventManager
            spec = vim.event.EventFilterSpec(eventTypeId=list(types), time=vim.event.EventFilterSpec.ByTime(
                beginTime=naive_utc(begin_ms), endTime=naive_utc(end_ms)))
            if vm_id:
                spec.entity = vim.event.EventFilterSpec.ByEntity(
                    entity=vim.VirtualMachine(vm_id, self._si._stub), recursion=vim.event.EventFilterSpec.RecursionOption.self)
            got, stopped = self._read_collector(em.CreateCollectorForEvents(filter=spec), lambda c, n: c.ReadNextEvents(n),
                                                event_row, 'time', after, limit, self._page, deadline)
            oldest, oldest_read = self._oldest('events', deadline) if with_oldest else (None, False)
            return HistoryRead(got, stopped, oldest, oldest_read)
        return self._run(op, deadline)

    def tasks(self, begin_ms: int, end_ms: int, entity: tuple[str, str] | None, limit: int, deadline: float,
              with_oldest: bool = True, after: HistoryKey | None = None) -> HistoryRead:
        def op() -> HistoryRead:
            from pyVmomi import vim
            tm = self._content.taskManager
            spec = vim.TaskFilterSpec(time=vim.TaskFilterSpec.ByTime(
                timeType=vim.TaskFilterSpec.TimeOption.queuedTime, beginTime=naive_utc(begin_ms), endTime=naive_utc(end_ms)))
            if entity:
                kind, moid = entity
                cls = vim.VirtualMachine if kind == 'vm' else vim.HostSystem
                spec.entity = vim.TaskFilterSpec.ByEntity(entity=cls(moid, self._si._stub),
                                                          recursion=vim.TaskFilterSpec.RecursionOption.self)
            got, stopped = self._read_collector(tm.CreateCollectorForTasks(filter=spec), lambda c, n: c.ReadNextTasks(n),
                                                task_row, 'queued', after, limit, self._page, deadline)
            oldest, oldest_read = self._oldest('tasks', deadline) if with_oldest else (None, False)
            return HistoryRead(got, stopped, oldest, oldest_read)
        return self._run(op, deadline)


def event_type(e: Any) -> str:
    typ = type(e).__name__.split('.')[-1]
    tid = getattr(e, 'eventTypeId', None)
    return str(tid) if typ == 'EventEx' and tid else typ


def event_row(e: Any) -> dict[str, Any]:
    """One event as fixed fields: names and ids only, no message text."""
    def name(attr: str) -> str | None:
        return _s(getattr(getattr(e, attr, None), 'name', None))

    def host_id(attr: str) -> str | None:
        # the reference of a HostEventArgument: decisive where it is given, as a name can later belong to another host
        return _moid(getattr(getattr(e, attr, None), 'host', None))
    vm = getattr(e, 'vm', None)
    row: dict[str, Any] = {
        'type': event_type(e), 'time': iso(getattr(e, 'createdTime', None)), 'key': _i(getattr(e, 'key', None)),
        'chainId': _i(getattr(e, 'chainId', None)), 'vmId': _moid(getattr(vm, 'vm', None)), 'vmName': _s(getattr(vm, 'name', None)),
        'host': name('host'), 'hostId': host_id('host'), 'sourceHost': name('sourceHost'), 'sourceHostId': host_id('sourceHost'),
        'cluster': name('computeResource'),
        'sourceCluster': name('sourceComputeResource'), 'datacenter': name('datacenter'), 'user': _s(getattr(e, 'userName', None)),
    }
    if row['type'] == 'VmRenamedEvent':
        row['oldName'], row['newName'] = _s(getattr(e, 'oldName', None)), _s(getattr(e, 'newName', None))
    if row['type'] in ('VmClonedEvent', 'VmDeployedEvent'):
        src = getattr(e, 'sourceVm', None) or getattr(e, 'srcTemplate', None)
        row['fromVmName'] = _s(getattr(src, 'name', None))
    return row


def task_row(t: Any) -> dict[str, Any]:
    """One task as fixed fields; the error message is the only free text (masked later by the tool)."""
    from pyVmomi import vim
    reason = getattr(t, 'reason', None)
    if isinstance(reason, vim.TaskReasonUser):
        by = 'user'
        user = _s(getattr(reason, 'userName', None))
    else:
        by = {vim.TaskReasonSchedule: 'schedule', vim.TaskReasonAlarm: 'alarm', vim.TaskReasonSystem: 'system'}.get(type(reason), None)
        user = None
    ent = getattr(t, 'entity', None)
    err = getattr(t, 'error', None)
    return {
        'key': _s(getattr(t, 'key', None)), 'task': _s(getattr(t, 'descriptionId', None)),
        'entityId': _moid(ent), 'entityType': type(ent).__name__.split('.')[-1] if ent is not None else None,
        'entityName': _s(getattr(t, 'entityName', None)), 'state': _s(getattr(t, 'state', None)),
        'cancelled': _b(getattr(t, 'cancelled', None)), 'initiatedBy': by, 'user': user,
        'queued': iso(getattr(t, 'queueTime', None)), 'started': iso(getattr(t, 'startTime', None)),
        'completed': iso(getattr(t, 'completeTime', None)),
        'errorType': type(err).__name__.split('.')[-1] if err is not None else None,
        # pyVmomi gives the localized message of the task's fault as msg
        'errorMessage': _s(getattr(err, 'msg', None) or getattr(err, 'localizedMessage', None)) if err is not None else None,
        'chainId': _i(getattr(t, 'eventChainId', None)),
    }
