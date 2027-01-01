"""A synthetic vCenter for the tool tests (documentation names and addresses only)."""

from __future__ import annotations

import copy
from datetime import datetime
import time
from typing import Any

from ops_mcp_shared import ToolError, now_iso
from ops_mcp_vmware_vcenter.source import HistoryKey, HistoryRead, Snapshot, history_key

CLUSTERS = [
    {'id': 'domain-c1', 'name': 'prod-a', 'drsEnabled': True, 'drsBehavior': 'fullyAutomated', 'haEnabled': True},
    {'id': 'domain-c2', 'name': 'prod-b', 'drsEnabled': False, 'drsBehavior': None, 'haEnabled': True},
]


def _host(i: int, cluster: str | None, **kw: Any) -> dict[str, Any]:
    h = {'id': f'host-{i}', 'name': f'esx-0{i}.example.local', 'clusterId': cluster, 'connectionState': 'connected',
         'powerState': 'poweredOn', 'inMaintenanceMode': False, 'overallStatus': 'green', 'bootTime': '2026-01-01T00:00:00.000Z',
         'numCpuCores': 16, 'numCpuThreads': 32, 'cpuMhz': 2000, 'memoryMB': 262144, 'cpuUsageMHz': 8000,
         'memoryUsageMB': 131072, 'uptimeSeconds': 86400}
    h.update(kw)
    return h


HOSTS = [
    _host(1, 'domain-c1'), _host(2, 'domain-c1', inMaintenanceMode=True, cpuUsageMHz=100),
    _host(3, 'domain-c2', connectionState='notResponding'), _host(4, None),
]


def _vm(i: int, name: str, host: str | None, **kw: Any) -> dict[str, Any]:
    v = {'id': f'vm-{i}', 'name': name, 'instanceUuid': f'5000{i:04d}-0000-4000-8000-00000000{i:04d}', 'template': False,
         'powerState': 'poweredOn', 'connectionState': 'connected', 'overallStatus': 'green', 'hostId': host,
         'bootTime': '2026-01-05T00:00:00.000Z', 'guestHostName': None, 'ipAddresses': [], 'toolsRunningStatus': 'guestToolsRunning',
         'numCpu': 2, 'memoryMB': 4096, 'cpuUsageMHz': 300, 'guestMemoryUsageMB': 1024, 'uptimeSeconds': 3600,
         'datastoreIds': ['datastore-1']}
    v.update(kw)
    return v


VMS = [
    _vm(101, 'web-01', 'host-1', guestHostName='web-01.example.local', ipAddresses=['192.0.2.11', '2001:db8::11']),
    _vm(102, 'app', 'host-1'), _vm(103, 'APP', 'host-3', datastoreIds=['datastore-2']),
    _vm(104, 'db (old)', 'host-2', powerState='poweredOff', toolsRunningStatus='guestToolsNotRunning'),
    _vm(105, 'tpl-linux', 'host-1', template=True, powerState='poweredOff'),
    _vm(106, 'standalone-vm', 'host-4', datastoreIds=['datastore-3']),
    _vm(107, 'web-02', 'host-3', guestHostName='srv-web-02', ipAddresses=['192.0.2.12']),
    _vm(108, 'orphan', None),
]

DATASTORES = [
    {'id': 'datastore-1', 'name': 'ds-a', 'type': 'VMFS', 'capacityBytes': 1000, 'freeBytes': 100, 'uncommittedBytes': 300,
     'accessible': True, 'maintenanceMode': 'normal', 'hostIds': ['host-1', 'host-2'], 'vmCount': 4},
    {'id': 'datastore-2', 'name': 'ds-b', 'type': 'NFS', 'capacityBytes': 1000, 'freeBytes': 600, 'uncommittedBytes': 0,
     'accessible': True, 'maintenanceMode': 'normal', 'hostIds': ['host-3'], 'vmCount': 2},
    {'id': 'datastore-3', 'name': 'ds-local', 'type': 'VMFS', 'capacityBytes': 500, 'freeBytes': 50, 'uncommittedBytes': 0,
     'accessible': False, 'maintenanceMode': 'normal', 'hostIds': ['host-4'], 'vmCount': 1},
]


def ev(t: str, typ: str, vm: str, vm_id: str | None, host: str | None, cluster: str | None, key: int, **kw: Any) -> dict[str, Any]:
    e = {'type': typ, 'time': t, 'key': key, 'chainId': key, 'vmId': vm_id, 'vmName': vm, 'host': host, 'hostId': None, 'sourceHost': None, 'sourceHostId': None,
         'cluster': cluster, 'sourceCluster': None, 'datacenter': 'dc-1', 'user': 'EXAMPLE\\operator'}
    e.update(kw)
    return e


EVENTS = [
    ev('2026-01-09T01:00:00.000Z', 'VmPoweredOnEvent', 'web-01', 'vm-101', 'esx-01.example.local', 'prod-a', 10),
    ev('2026-01-09T02:00:00.000Z', 'DrsVmMigratedEvent', 'web-01', 'vm-101', 'esx-02.example.local', 'prod-a', 11,
       sourceHost='esx-01.example.local', sourceCluster='prod-a'),
    ev('2026-01-09T03:00:00.000Z', 'VmMigratedEvent', 'web-02', 'vm-107', 'esx-03.example.local', 'prod-b', 12,
       sourceHost='esx-01.example.local', sourceCluster='prod-a'),
    ev('2026-01-09T04:00:00.000Z', 'VmRenamedEvent', 'old-name', 'vm-109', None, 'prod-b', 13, oldName='old-name', newName='gone-vm'),
    ev('2026-01-09T05:00:00.000Z', 'VmRemovedEvent', 'gone-vm', 'vm-109', 'esx-03.example.local', 'prod-b', 14),
    ev('2026-01-09T23:59:59.999Z', 'VmPoweredOnEvent', 'app', 'vm-102', 'esx-01.example.local', 'prod-a', 15),
    ev('2026-01-10T00:00:00.000Z', 'VmPoweredOnEvent', 'app', 'vm-102', 'esx-01.example.local', 'prod-a', 16),
]

TASKS = [
    {'key': 'task-1', 'task': 'VirtualMachine.powerOn', 'entityId': 'vm-101', 'entityType': 'VirtualMachine', 'entityName': 'web-01',
     'state': 'success', 'cancelled': False, 'initiatedBy': 'user', 'user': 'EXAMPLE\\operator',
     'queued': '2026-01-09T01:00:00.000Z', 'started': '2026-01-09T01:00:01.000Z', 'completed': '2026-01-09T01:00:05.000Z',
     'errorType': None, 'errorMessage': None, 'chainId': 1},
    {'key': 'task-2', 'task': 'VirtualMachine.reconfigure', 'entityId': 'vm-107', 'entityType': 'VirtualMachine',
     'entityName': 'web-02', 'state': 'error', 'cancelled': False, 'initiatedBy': 'user', 'user': 'EXAMPLE\\operator',
     'queued': '2026-01-09T02:00:00.000Z', 'started': '2026-01-09T02:00:01.000Z', 'completed': '2026-01-09T02:00:02.000Z',
     'errorType': 'InvalidArgument', 'errorMessage': 'connect failed password=Hunter2 for ' + 'x' * 600, 'chainId': 2},
    {'key': 'task-3', 'task': 'HostSystem.enterMaintenanceMode', 'entityId': 'host-2', 'entityType': 'HostSystem',
     'entityName': 'esx-02.example.local', 'state': 'running', 'cancelled': False, 'initiatedBy': 'system', 'user': None,
     'queued': '2026-01-09T03:00:00.000Z', 'started': '2026-01-09T03:00:00.000Z', 'completed': None,
     'errorType': None, 'errorMessage': None, 'chainId': 3},
]


def ms(iso: str) -> int:
    return round(datetime.fromisoformat(iso).timestamp() * 1000)


def key_num(k: Any) -> int:
    return k if isinstance(k, int) else int(str(k).rsplit('-', 1)[-1])


class FakeSource:
    system = 'vcenter'

    def __init__(self) -> None:
        self.snap = Snapshot(observed_at=now_iso(), vms=copy.deepcopy(VMS), hosts=copy.deepcopy(HOSTS),
                             clusters=copy.deepcopy(CLUSTERS), datastores=copy.deepcopy(DATASTORES))
        self.events_rows = copy.deepcopy(EVENTS)
        self.task_rows = copy.deepcopy(TASKS)
        self.oldest: str | None = '2025-12-01T00:00:00.000Z'
        self.oldest_read = True
        self.oldest_tasks: str | None = None  # rc.17: oldest_kept() of tasks when set (else `oldest`), to tell the kinds apart
        self.stopped: str | None = None
        self.stall = 0  # this many reads find nothing before their deadline
        self.slow_reads: dict[int, float] = {}  # history read number (0-based) -> seconds it blocks before answering
        self.fail: ToolError | None = None
        self.delay = 0.0
        self.calls: list[tuple[str, Any]] = []
        self.reads: list[tuple[int, int]] = []
        self.refused: str | None = None
        self.refuse_during: str | None = None  # set as `refused` by the next read, which still answers

    def last_success_at(self) -> str | None:
        return None

    def refused_at(self) -> str | None:
        return self.refused

    def _gate(self) -> None:
        if self.refuse_during:
            self.refused, self.refuse_during = self.refuse_during, None
        if self.delay:
            time.sleep(self.delay)
        if self.fail:
            raise self.fail

    def snapshot(self, kinds: frozenset[str], deadline: float) -> Snapshot:
        # like VimSource: clusters and hosts always, VMs and datastores only when asked for
        self.calls.append(('snapshot', kinds))
        self._gate()
        s = copy.deepcopy(self.snap)
        if 'vms' not in kinds:
            s.vms = []
        if 'datastores' not in kinds:
            s.datastores = []
        return s

    def _read(self, rows: list[dict[str, Any]], field: str, begin_ms: int, end_ms: int, limit: int,
              with_oldest: bool, after: HistoryKey | None) -> HistoryRead:
        # like VimSource over a vCenter collector: begin and end inclusive, oldest first; records at or before `after`
        # are passed over without counting; at most `limit` later records
        n = len(self.reads)
        if n in self.slow_reads:
            time.sleep(self.slow_reads[n])
        if self.stall:
            self.stall -= 1
            self.reads.append((begin_ms, 0))
            return HistoryRead([], 'deadline', self.oldest if with_oldest else None, self.oldest_read if with_oldest else False)
        inside = sorted((r for r in rows if begin_ms <= ms(r[field]) <= end_ms), key=lambda r: (r[field], key_num(r['key'])))
        inside = [r for r in inside if after is None or history_key(r, field) > after]
        got = inside[:limit]
        stopped = self.stopped or ('limit' if len(inside) > limit else None)
        self.reads.append((begin_ms, len(got)))
        return HistoryRead(copy.deepcopy(got), stopped, self.oldest if with_oldest else None,
                           self.oldest_read if with_oldest else False)

    def events(self, types: tuple[str, ...], begin_ms: int, end_ms: int, vm_id: str | None, limit: int,
               deadline: float, with_oldest: bool = True, after: HistoryKey | None = None) -> HistoryRead:
        self.calls.append(('events', vm_id))
        self._gate()
        rows = [e for e in self.events_rows if e['type'] in types and (not vm_id or e['vmId'] == vm_id)]
        return self._read(rows, 'time', begin_ms, end_ms, limit, with_oldest, after)

    def oldest_kept(self, kind: str, deadline: float) -> tuple[str | None, bool]:
        self.calls.append(('oldest_kept', kind))
        self._gate()
        return self.oldest_tasks if kind == 'tasks' and self.oldest_tasks else self.oldest, self.oldest_read

    def tasks(self, begin_ms: int, end_ms: int, entity: tuple[str, str] | None, limit: int, deadline: float,
              with_oldest: bool = True, after: HistoryKey | None = None) -> HistoryRead:
        self.calls.append(('tasks', entity))
        self._gate()
        rows = [t for t in self.task_rows if not entity or t['entityId'] == entity[1]]
        return self._read(rows, 'queued', begin_ms, end_ms, limit, with_oldest, after)
