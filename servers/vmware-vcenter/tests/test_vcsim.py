"""The pyVmomi source and the tools against vcsim, the vCenter simulator of govmomi (no network: vcsim listens on the
loopback of the test container). Runs only when OPS_MCP_VCSIM_URL is set; see docs/*/testing.md.

vcsim is started with: -l 127.0.0.1:8989 -tls=false -username u -password p -cluster 2 -host 2 -standalone-host 1
-vm 2 -ds 1 -api-version 7.0, and changed here with govc (power off/on, migrate, destroy).

Where vcsim differs from vCenter (so these tests do not assert it): its event type filter leaves out power-on events
raised through govc (it keeps those of its own start-up); VmMigratedEvent.host is the source host (vCenter gives the
destination); a destroy records a task whose entity is the VirtualDiskManager, which pyVmomi cannot read.
"""

from __future__ import annotations

import asyncio
import os
import subprocess
import time
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from helpers import TOKEN_ALL, assert_schema, sha256_hex, temp_dir
from pyVmomi import vim

from ops_mcp_shared import make_runtime, run_tool, to_caller
from ops_mcp_vmware_vcenter.config import VCenterConfig
from ops_mcp_vmware_vcenter.source import INVENTORY_KINDS, MOVE_TYPES
from ops_mcp_vmware_vcenter.tools import Tools
from ops_mcp_vmware_vcenter.vim import VimSource

URL = os.environ.get('OPS_MCP_VCSIM_URL')
GOVC = os.environ.get('OPS_MCP_GOVC', 'govc')
pytestmark = pytest.mark.skipif(not URL, reason='set OPS_MCP_VCSIM_URL to run against vcsim')


def govc(*args: str) -> str:
    env = {**os.environ, 'GOVC_URL': f'{URL}/sdk', 'GOVC_USERNAME': 'u', 'GOVC_PASSWORD': 'p', 'GOVC_INSECURE': '1'}
    return subprocess.run([GOVC, *args], env=env, check=True, capture_output=True, text=True, timeout=60).stdout


def iso(t: datetime) -> str:
    return t.astimezone(UTC).isoformat(timespec='milliseconds').replace('+00:00', 'Z')


def make_cfg(password: str = 'p', url: str | None = None, **extra: Any) -> VCenterConfig:
    d = temp_dir()
    (d / 'cursor.key').write_text('k' * 48, encoding='utf-8')
    (d / 'user').write_text('u\n', encoding='utf-8')
    (d / 'password').write_text(password + '\n', encoding='utf-8')
    raw = {'common': {'cursorKeyFile': str(d / 'cursor.key'), 'auditFile': str(d / 'audit.jsonl'),
                      'callers': [{'name': 'all', 'tokenSha256': sha256_hex(TOKEN_ALL), 'tools': ['*'], 'scopes': {'clusters': ['*']}},
                                  {'name': 'c1', 'tokenSha256': 'c' * 64, 'tools': ['*'], 'scopes': {'clusters': ['DC0_C1']}}]},
           'vcenter': {'url': url or URL, 'userFile': str(d / 'user'), 'passwordFile': str(d / 'password'), 'timeoutMs': 5000}}
    raw.update(extra)
    return VCenterConfig.model_validate(raw)


class Env:
    def __init__(self, cfg: VCenterConfig, page: int = 500) -> None:
        self.cfg = cfg
        self.src = VimSource(cfg.vcenter, page)
        self.rt = make_runtime(cfg.common)
        self.defs = {t.name: t for t in Tools(cfg, self.src).defs()}

    def call(self, tool: str, args: dict[str, Any], caller: str = 'all') -> dict[str, Any]:
        c = to_caller(next(x for x in self.cfg.common.callers if x.name == caller))
        r = asyncio.run(run_tool(self.defs[tool], args, c, self.cfg.common, self.rt))
        assert_schema(r)
        return r


@pytest.fixture(scope='module')
def changes() -> dict[str, Any]:
    """Make the history the tests read: a power cycle, a migration and a removal, after a start mark."""
    t0 = datetime.now(UTC) - timedelta(seconds=2)
    time.sleep(2.1)
    govc('vm.power', '-off', 'DC0_C0_RP0_VM0')
    govc('vm.power', '-on', 'DC0_C0_RP0_VM0')
    govc('vm.migrate', '-host', 'DC0_C0/DC0_C0_H0', 'DC0_C0_RP0_VM0')
    time.sleep(0.3)
    t1 = datetime.now(UTC)
    time.sleep(0.3)
    govc('vm.power', '-off', 'DC0_C1_RP0_VM1')
    govc('vm.destroy', 'DC0_C1_RP0_VM1')
    time.sleep(1.1)
    return {'t0': t0, 'window': {'start': iso(t0), 'end': iso(datetime.now(UTC) + timedelta(seconds=1))},
            'before_destroy': {'start': iso(t0), 'end': iso(t1)}}


@pytest.fixture(scope='module')
def env(changes: dict[str, Any]) -> Env:
    return Env(make_cfg())


def test_snapshot_reads_every_kind_and_places_hosts_in_clusters(env: Env) -> None:
    snap = env.src.snapshot(INVENTORY_KINDS, time.monotonic() + 20)
    names = {v['name'] for v in snap.vms}
    assert {'DC0_C0_RP0_VM0', 'DC0_C0_RP0_VM1', 'DC0_C1_RP0_VM0', 'DC0_H0_VM0'} <= names
    assert 'DC0_C1_RP0_VM1' not in names
    clusters = {c['id']: c['name'] for c in snap.clusters}
    assert sorted(clusters.values()) == ['DC0_C0', 'DC0_C1']
    by_name = {h['name']: h for h in snap.hosts}
    assert clusters[by_name['DC0_C0_H0']['clusterId']] == 'DC0_C0'
    assert by_name['DC0_H0']['clusterId'] is None
    assert all(h['connectionState'] == 'connected' and h['numCpuCores'] for h in snap.hosts)
    assert snap.datastores and all(d['capacityBytes'] and d['hostIds'] for d in snap.datastores)
    vm0 = next(v for v in snap.vms if v['name'] == 'DC0_C0_RP0_VM0')
    assert vm0['powerState'] == 'poweredOn' and vm0['instanceUuid'] and vm0['datastoreIds']
    assert snap.errors == []


def test_tools_answer_from_the_simulator(env: Env) -> None:
    r = env.call('vm_location', {'vm': 'DC0_C0_RP0_VM0'})
    assert r['status'] == 'ok', r
    assert (r['facts'][0]['host'], r['facts'][0]['cluster']) == ('DC0_C0_H0', 'DC0_C0')
    assert env.call('host_state', {'host': 'DC0_C0_H0'})['facts'][0]['vmCount'] >= 1
    s = env.call('cluster_summary', {})
    assert [c['name'] for c in s['facts']] == ['DC0_C0', 'DC0_C1'] and s['status'] == 'ok'
    assert env.call('datastore_usage', {})['facts'][0]['capacityBytes'] > 0
    # rc.14: one datastore also names the hosts that mount it and the VMs on it; a restricted caller sees its clusters only
    one = env.call('datastore_usage', {'datastore': 'LocalDS_0'})
    assert one['status'] == 'ok', one
    d = one['facts'][0]
    assert 'DC0_C0_H0' in d['hosts'] and {'DC0_C0_RP0_VM0', 'DC0_C1_RP0_VM0'} <= {v['name'] for v in d['vms']}
    assert d['vmsListed'] == len(d['vms'])
    c1 = env.call('datastore_usage', {'datastore': 'LocalDS_0'}, 'c1')['facts'][0]
    assert {v['name'] for v in c1['vms']} and all(v['name'].startswith('DC0_C1_') for v in c1['vms'])
    assert all(h.startswith('DC0_C1_') for h in c1['hosts'])
    assert env.call('resolve_vm', {'vm': 'DC0_C0_RP0_VM0'}, 'c1')['status'] == 'not_found'
    assert env.call('resolve_vm', {'vm': 'DC0_C1_RP0_VM0'}, 'c1')['status'] == 'ok'


def test_move_events_of_the_window(env: Env, changes: dict[str, Any]) -> None:
    r = env.call('recent_vm_moves', {'window': changes['window']})
    assert r['status'] == 'ok', r
    got = {(e['type'], e['vmName'], e['role']) for e in r['facts']}
    assert ('VmMigratedEvent', 'DC0_C0_RP0_VM0', 'landing') in got
    assert ('VmRemovedEvent', 'DC0_C1_RP0_VM1', 'identity') in got
    assert all(e['type'] in MOVE_TYPES for e in r['facts'])
    times = [e['time'] for e in r['facts']]
    assert times == sorted(times)  # oldest first, as vCenter keeps them
    assert r['time']['dataRange']['first'] <= changes['window']['start']
    one = env.call('recent_vm_moves', {'window': changes['window'], 'vm': 'DC0_C0_RP0_VM0'})
    assert [e['type'] for e in one['facts']] == ['VmMigratedEvent']
    # the start-up of vcsim: VMs created on, and powered on at, their hosts
    hour = env.call('recent_vm_moves', {'window': {'last': '1h'}})
    roles = {(e['type'], e['role']) for e in hour['facts']}
    assert {('VmCreatedEvent', 'created'), ('VmPoweredOnEvent', 'landing')} <= roles
    gone = env.call('recent_vm_moves', {'window': changes['window'], 'vm': 'DC0_C1_RP0_VM1'})
    assert [e['type'] for e in gone['facts']] == ['VmRemovedEvent']
    limited = env.call('recent_vm_moves', {'window': changes['window']}, 'c1')
    assert {e['cluster'] for e in limited['facts']} == {'DC0_C1'}


def test_small_pages_read_the_same_events_and_paging_reads_past_the_read_limit(changes: dict[str, Any]) -> None:
    full = Env(make_cfg()).call('recent_vm_moves', {'window': changes['window']})
    paged = Env(make_cfg(), page=1).call('recent_vm_moves', {'window': changes['window']})
    assert [e['key'] for e in paged['facts']] == [e['key'] for e in full['facts']]
    # the whole start-up hour with at most 10 records read per call: the pages hold every event of one big read, once
    window = {'start': iso(changes['t0'] - timedelta(hours=1)), 'end': changes['window']['end']}
    everything = Env(make_cfg()).call('recent_vm_moves', {'window': window, 'limit': 200})
    assert everything['nextCursor'] is None and len(everything['facts']) > 10
    small = Env(make_cfg(events={'maxRead': 10}))
    # one call reads batch after batch of 10 until the window is read
    one = small.call('recent_vm_moves', {'window': window, 'limit': 200})
    assert one['nextCursor'] is None and [e['key'] for e in one['facts']] == [e['key'] for e in everything['facts']]
    # pages of 7 hold the same events, once each
    keys: list[int] = []
    r = small.call('recent_vm_moves', {'window': window, 'limit': 7})
    pages = 1
    while r['nextCursor']:
        keys += [e['key'] for e in r['facts']]
        r = small.call('recent_vm_moves', {'window': window, 'limit': 7, 'cursor': r['nextCursor']})
        pages += 1
    keys += [e['key'] for e in r['facts']]
    assert pages > 1 and keys == [e['key'] for e in everything['facts']]


def test_tasks_of_the_window(env: Env, changes: dict[str, Any]) -> None:
    w = changes['before_destroy']
    r = env.call('recent_tasks', {'window': w})
    assert r['status'] == 'ok', r
    tasks = {(t['task'], t['entityType'], t['state']) for t in r['facts']}
    assert ('VirtualMachine.powerOn', 'VirtualMachine', 'success') in tasks, tasks
    assert ('VirtualMachine.relocateVm', 'VirtualMachine', 'success') in tasks, tasks
    one = env.call('recent_tasks', {'window': w, 'vm': 'DC0_C0_RP0_VM0'})
    assert one['facts'] and {t['entityId'] for t in one['facts']} == {r['facts'][0]['entityId']}
    # a record pyVmomi cannot read (here the destroy task of vcsim) fails the read, it is not skipped silently
    bad = env.call('recent_tasks', {'window': changes['window']})
    assert bad['status'] == 'failed' and bad['reason']['code'] == 'source_shape'


def test_a_window_too_long_names_the_oldest_event_vcenter_keeps_rc17(env: Env, changes: dict[str, Any]) -> None:
    oldest, read = env.src.oldest_kept('events', time.monotonic() + 10)
    assert read and oldest and oldest <= iso(changes['t0'])
    r = env.call('recent_vm_moves', {'window': {'last': '40d'}})
    assert r['reason']['code'] == 'window_too_long'
    assert r['reason']['message'] == f'the window may be at most 31 days; vCenter keeps history only from {oldest}; events before that are not known'
    # a limited caller: the refusal as before
    assert env.call('recent_vm_moves', {'window': {'last': '40d'}}, 'c1')['reason']['message'] == 'the window may be at most 31 days'
    tasks, tread = env.src.oldest_kept('tasks', time.monotonic() + 10)
    assert tread and tasks


def test_wrong_password_unreachable_vcenter_and_expired_session(changes: dict[str, Any]) -> None:
    wrong = Env(make_cfg(password='wrong'))
    bad = wrong.call('cluster_summary', {})
    assert bad['status'] == 'failed' and bad['reason']['code'] == 'source_auth_rejected'
    # the refusal stops the source: the next call does not log in again
    at = wrong.src.refused_at()
    again = wrong.call('vm_state', {'vm': 'DC0_C0_RP0_VM0'})
    assert again['reason']['code'] == 'source_auth_rejected' and at in again['reason']['message'] and wrong.src.refused_at() == at
    down = Env(make_cfg(url='http://127.0.0.1:1')).call('cluster_summary', {})
    assert down['status'] == 'failed' and down['reason']['code'] == 'source_unreachable'
    e = Env(make_cfg())
    assert e.call('cluster_summary', {})['status'] == 'ok'
    # vCenter ends the session: the next read logs in again
    e.src._si.content.sessionManager.Logout()
    assert e.call('cluster_summary', {})['status'] == 'ok'


def test_every_tool_through_an_all_powerful_account_changes_nothing(env: Env, changes: dict[str, Any]) -> None:
    """The vcsim account may do anything; a call of every tool still leaves the inventory as it was and records no event
    (other than a session one) and no task: the program has no write path, apart from the account's rights."""
    def inventory() -> tuple[Any, ...]:
        snap = env.src.snapshot(INVENTORY_KINDS, time.monotonic() + 20)
        return (sorted((v['id'], v['name'], v['powerState'], v['hostId']) for v in snap.vms),
                sorted((h['id'], h['name'], h['connectionState'], h['inMaintenanceMode']) for h in snap.hosts),
                sorted((d['id'], d['freeBytes']) for d in snap.datastores))

    def since(begin: datetime) -> tuple[list[str], list[str]]:
        content = env.src._si.content
        naive = begin.astimezone(UTC).replace(tzinfo=None)
        ec = content.eventManager.CreateCollectorForEvents(
            filter=vim.event.EventFilterSpec(time=vim.event.EventFilterSpec.ByTime(beginTime=naive)))
        tc = content.taskManager.CreateCollectorForTasks(
            filter=vim.TaskFilterSpec(time=vim.TaskFilterSpec.ByTime(timeType='queuedTime', beginTime=naive)))
        try:
            ec.RewindCollector()
            tc.RewindCollector()
            return ([type(e).__name__.split('.')[-1] for e in ec.ReadNextEvents(1000)],
                    [t.descriptionId for t in tc.ReadNextTasks(1000)])
        finally:
            ec.DestroyCollector()
            tc.DestroyCollector()

    before = inventory()
    mark = datetime.now(UTC)
    time.sleep(0.2)
    for tool, args in (('resolve_vm', {'vm': 'DC0_C0_RP0_VM0'}), ('vm_state', {'vm': 'DC0_C0_RP0_VM0'}),
                       ('vm_location', {'vm': 'DC0_C0_RP0_VM0'}), ('host_state', {'host': 'DC0_C0_H0'}),
                       ('cluster_summary', {}), ('datastore_usage', {}), ('datastore_usage', {'datastore': 'LocalDS_0'}),
                       ('recent_vm_moves', {'window': changes['window']}), ('recent_tasks', {'window': changes['before_destroy']})):
        assert env.call(tool, args)['status'] in ('ok', 'partial'), tool
    assert inventory() == before
    events, tasks = since(mark)
    assert [e for e in events if e not in ('UserLoginSessionEvent', 'UserLogoutSessionEvent')] == [] and tasks == []
