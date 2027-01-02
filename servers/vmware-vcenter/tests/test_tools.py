"""vmware-vcenter tools against a synthetic source: normal and abnormal cases, caller scope, paging, history coverage."""

from __future__ import annotations

import asyncio
import base64
import copy
import json
import re
from datetime import UTC, datetime
from typing import Any

import fake_source
import pytest
from fake_source import FakeSource, ev
from helpers import TOKEN_ALL, assert_schema, sha256_hex, temp_dir

from ops_mcp_shared import ToolError, make_runtime, run_tool, to_caller
from ops_mcp_vmware_vcenter import tools as tools_mod
from ops_mcp_vmware_vcenter.config import VCenterConfig

NOW = int(datetime(2026, 1, 10, 0, 0, tzinfo=UTC).timestamp() * 1000)
WIN = {'start': '2026-01-09T00:00:00Z', 'end': '2026-01-10T00:00:00Z'}


def config(d, **extra: Any) -> VCenterConfig:
    (d / 'cursor.key').write_text('k' * 48, encoding='utf-8')
    raw = {
        'common': {
            'cursorKeyFile': str(d / 'cursor.key'), 'auditFile': str(d / 'audit.jsonl'),
            'callers': [
                {'name': 'all', 'tokenSha256': sha256_hex(TOKEN_ALL), 'tools': ['*'], 'scopes': {'clusters': ['*']}},
                {'name': 'prod-a-team', 'tokenSha256': 'a' * 64, 'tools': ['*'], 'scopes': {'clusters': ['PROD-A']}},
                {'name': 'none', 'tokenSha256': 'b' * 64, 'tools': ['*'], 'scopes': {}},
            ],
        },
        'vcenter': {'url': 'https://vcenter.example.local', 'userFile': '/run/secrets/u', 'passwordFile': '/run/secrets/p'},
        'toolTimeoutMs': 2000,
    }
    raw.update(extra)
    return VCenterConfig.model_validate(raw)


class Env:
    def __init__(self, **extra: Any) -> None:
        self.dir = temp_dir()
        self.cfg = config(self.dir, **extra)
        self.src = FakeSource()
        self.rt = make_runtime(self.cfg.common)
        self.defs = {t.name: t for t in tools_mod.Tools(self.cfg, self.src).defs()}

    def call(self, tool: str, args: dict[str, Any], caller: str = 'all') -> dict[str, Any]:
        c = to_caller(next(x for x in self.cfg.common.callers if x.name == caller))
        r = asyncio.run(run_tool(self.defs[tool], args, c, self.cfg.common, self.rt))
        assert_schema(r)
        return r


@pytest.fixture(autouse=True)
def fixed_now(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(tools_mod, 'now_ms', lambda: NOW)


@pytest.fixture
def env() -> Env:
    return Env()


# ---- resolve_vm ----------------------------------------------------------------------------------------------------

@pytest.mark.parametrize('arg,expect,by', [
    ('web-01', 'vm-101', 'name'), ('WEB-01', 'vm-101', 'name'), ('web-01.example.local', 'vm-101', 'name (short form of the FQDN)'),
    ('192.0.2.11', 'vm-101', 'ipAddress'), ('vm-101', 'vm-101', 'id'), ('50000101-0000-4000-8000-000000000101', 'vm-101', 'instanceUuid'),
    ('srv-web-02', 'vm-107', 'guestHostName'), ('srv-web-02.example.local', 'vm-107', 'guestHostName'), ('db (old)', 'vm-104', 'name'),
])
def test_resolve_vm_finds_one_vm_by_each_kind_of_name(env: Env, arg: str, expect: str, by: str) -> None:
    r = env.call('resolve_vm', {'vm': arg})
    assert r['status'] == 'ok', r
    assert [f['id'] for f in r['facts']] == [expect]
    assert r['facts'][0]['matchedBy'] == by
    assert r['count'] == {'value': 1, 'precision': 'exact', 'unit': 'VMs'}
    assert r['time']['kind'] == 'snapshot'


def test_resolve_vm_same_name_in_two_clusters_is_ambiguous_with_candidates(env: Env) -> None:
    r = env.call('resolve_vm', {'vm': 'app'})
    assert r['status'] == 'ambiguous' and r['reason']['code'] == 'multiple_assets'
    assert sorted(f['id'] for f in r['facts']) == ['vm-102', 'vm-103']
    assert {f['cluster'] for f in r['facts']} == {'prod-a', 'prod-b'}


def test_resolve_vm_not_found_says_nothing_about_the_world(env: Env) -> None:
    r = env.call('resolve_vm', {'vm': 'nope-99'})
    assert r['status'] == 'not_found' and r['reason']['code'] == 'not_in_inventory'
    assert 'says nothing' in r['reason']['message']
    assert r['count'] == {'value': 0, 'precision': 'exact'}


def test_arguments_are_checked_before_the_source_is_read(env: Env) -> None:
    for bad in ({'vm': ''}, {'vm': 'x' * 300}, {}, {'vm': 'a', 'other': 1}, {'vm': 5}):
        r = env.call('resolve_vm', bad)
        assert r['status'] == 'invalid_param', (bad, r)
    r = env.call('resolve_vm', {'vm': 'bad\x01name'})
    assert r['status'] == 'invalid_param' and r['reason']['code'] == 'invalid_text'
    assert env.src.calls == [('snapshot', frozenset({'vms'}))]


# ---- caller scope ----------------------------------------------------------------------------------------------------

def test_scope_limits_vms_hosts_and_standalone_hosts(env: Env) -> None:
    r = env.call('resolve_vm', {'vm': 'app'}, 'prod-a-team')
    assert r['status'] == 'ok' and r['facts'][0]['id'] == 'vm-102'
    assert any("caller's clusters" in x for x in r['limitations'])
    for name in ('web-02', 'standalone-vm', 'orphan'):
        assert env.call('resolve_vm', {'vm': name}, 'prod-a-team')['status'] == 'not_found'
    assert env.call('resolve_vm', {'vm': 'standalone-vm'})['status'] == 'ok'
    assert env.call('resolve_vm', {'vm': 'orphan'})['status'] == 'ok'
    assert env.call('host_state', {'host': 'esx-04.example.local'}, 'prod-a-team')['status'] == 'not_found'
    s = env.call('cluster_summary', {}, 'prod-a-team')
    assert [c['name'] for c in s['facts']] == ['prod-a']


def test_a_caller_without_cluster_scope_is_denied(env: Env) -> None:
    r = env.call('resolve_vm', {'vm': 'web-01'}, 'none')
    assert r['status'] == 'denied' and r['reason']['code'] == 'scope_not_granted'


# ---- vm_state, vm_location, host_state -------------------------------------------------------------------------------

def test_vm_state_gives_state_usage_and_placement(env: Env) -> None:
    r = env.call('vm_state', {'vm': 'web-01'})
    f = r['facts'][0]
    assert r['status'] == 'ok'
    assert (f['powerState'], f['host'], f['cluster'], f['numCpu'], f['memoryMB']) == ('poweredOn', 'esx-01.example.local', 'prod-a', 2, 4096)
    off = env.call('vm_state', {'vm': 'db (old)'})
    assert any('not powered on' in x for x in off['limitations'])
    assert any('VMware Tools is not running' in x for x in off['limitations'])
    assert env.call('vm_state', {'vm': 'app'})['status'] == 'ambiguous'


def test_vm_state_up_since_and_a_gap_to_boot_time_said_without_a_cause(env: Env) -> None:
    # rc.20 (R20-3, Codex P1-03): upSince from uptimeSeconds; a gap of more than a day to bootTime is a number of days, no cause
    env.src.snap.observed_at = '2027-01-02T00:00:00.000Z'
    vm = env.src.snap.vms[0]
    vm.update(bootTime='2026-12-15T00:00:00.000Z', uptimeSeconds=165 * 86400)
    r = env.call('vm_state', {'vm': 'web-01'})
    assert r['facts'][0]['upSince'] == '2026-07-21T00:00:00.000Z'
    note = [x for x in r['limitations'] if 'upSince' in x]
    assert note == ['bootTime is 147.0 days later than upSince (the observation time minus uptimeSeconds); vCenter records no '
                    'restart of the guest system, so which of the two is its last start is not known: give both, each by its name']
    vm.update(bootTime='2026-09-01T00:00:00.000Z', uptimeSeconds=3 * 86400)
    r = env.call('vm_state', {'vm': 'web-01'})
    assert r['facts'][0]['upSince'] == '2026-12-30T00:00:00.000Z'
    assert any(x.startswith('bootTime is 120.0 days earlier than upSince') for x in r['limitations'])
    # VMware Tools not running: the same sentence, still without a cause
    vm.update(toolsRunningStatus='guestToolsNotRunning')
    r = env.call('vm_state', {'vm': 'web-01'})
    assert any(x.startswith('bootTime is 120.0 days earlier than upSince') for x in r['limitations'])
    vm.update(toolsRunningStatus='guestToolsRunning')
    # no sentence states a cause in either direction
    for text in r['limitations']:
        assert not any(w in text for w in ('restarted', 'changed without', 'has been running since'))
    # within a day: no sentence
    vm.update(bootTime='2026-12-30T02:00:00.000Z')
    r = env.call('vm_state', {'vm': 'web-01'})
    assert not any('upSince' in x for x in r['limitations'])
    # not powered on, or no uptime: no upSince and no sentence
    vm.update(uptimeSeconds=None)
    r = env.call('vm_state', {'vm': 'web-01'})
    assert 'upSince' not in r['facts'][0]
    off = env.call('vm_state', {'vm': 'db (old)'})
    assert 'upSince' not in off['facts'][0]
    d = env.defs['vm_state'].description
    assert 'upSince the observation time minus it (an estimate)' in d and 'neither is a record of a guest system restart' in d
    assert 'VMware Tools)' not in d


def test_missing_properties_make_the_result_partial_and_say_which(env: Env) -> None:
    env.src.snap.errors = [{'kind': 'vm', 'id': 'vm-101', 'property': 'guest.net', 'fault': 'NoPermission'}]
    env.src.snap.vms[0]['ipAddresses'] = []
    r = env.call('vm_state', {'vm': 'web-01'})
    assert r['status'] == 'partial' and r['coverage']['source'] == 'partial'
    assert any('guest.net' in x for x in r['limitations'])
    # an error on another object does not touch this answer
    assert env.call('vm_state', {'vm': 'web-02'})['status'] == 'ok'


def test_vm_location_now_and_where_history_lives(env: Env) -> None:
    r = env.call('vm_location', {'vm': 'APP', })
    assert r['status'] == 'ambiguous'
    r = env.call('vm_location', {'vm': 'vm-103'})
    f = r['facts'][0]
    assert (f['host'], f['cluster'], f['datastores']) == ('esx-03.example.local', 'prod-b', ['ds-b'])
    assert any('location_history' in x for x in r['limitations'])
    o = env.call('vm_location', {'vm': 'orphan'})
    assert o['facts'][0]['host'] is None and any('no host' in x for x in o['limitations'])


def test_vm_location_never_names_a_datastore_outside_the_caller_scope(env: Env) -> None:
    # web-01 (prod-a) also uses ds-b, which only host-3 of prod-b mounts
    next(v for v in env.src.snap.vms if v['id'] == 'vm-101')['datastoreIds'] = ['datastore-1', 'datastore-2']
    before = env.call('vm_location', {'vm': 'web-01'}, 'prod-a-team')
    next(v for v in env.src.snap.vms if v['id'] == 'vm-101')['datastoreIds'] = ['datastore-1', 'datastore-2']
    limited = env.call('vm_location', {'vm': 'web-01'}, 'prod-a-team')
    f = limited['facts'][0]
    assert (f['host'], f['cluster'], f['datastores']) == ('esx-01.example.local', 'prod-a', ['ds-a'])
    assert 'ds-b' not in json.dumps(limited)
    # the out-of-scope datastore changes nothing a limited caller sees, not even a note
    assert (limited['facts'], limited['limitations'], limited['status']) == (before['facts'], before['limitations'], before['status'])
    assert any('only datastores mounted' in x for x in limited['limitations'])
    assert [d['name'] for d in env.call('datastore_usage', {}, 'prod-a-team')['facts']] == ['ds-a']
    full = env.call('vm_location', {'vm': 'web-01'})
    assert full['facts'][0]['datastores'] == ['ds-a', 'ds-b'] and not any('datastores' in x for x in full['limitations'])
    # for "*" a datastore vCenter did not return is said to be missing
    env.src.snap.datastores = [d for d in env.src.snap.datastores if d['id'] != 'datastore-2']
    gap = env.call('vm_location', {'vm': 'web-01'})
    assert gap['facts'][0]['datastores'] == ['ds-a'] and any('did not return some datastores' in x for x in gap['limitations'])


def test_host_state_counts_vms_and_flags_a_host_not_connected(env: Env) -> None:
    r = env.call('host_state', {'host': 'esx-01.example.local'})
    f = r['facts'][0]
    assert (f['vmCount'], f['poweredOnVmCount'], f['templateCount'], f['cluster']) == (2, 2, 1, 'prod-a')
    short = env.call('host_state', {'host': 'esx-03'})
    assert short['status'] == 'ok' and any('not connected' in x for x in short['limitations'])
    assert env.call('host_state', {'host': 'host-2'})['facts'][0]['inMaintenanceMode'] is True
    assert env.call('host_state', {'host': 'esx-09'})['status'] == 'not_found'
    assert env.call('host_state', {'host': 'bad host'})['status'] == 'invalid_param'


# ---- cluster_summary, datastore_usage ----------------------------------------------------------------------------

def test_cluster_summary_totals_and_usage_of_hosts_in_service(env: Env) -> None:
    r = env.call('cluster_summary', {})
    a = next(c for c in r['facts'] if c['name'] == 'prod-a')
    assert a['hosts'] == {'total': 2, 'connected': 2, 'inMaintenance': 1, 'notConnected': 0}
    assert a['vms'] == {'total': 3, 'poweredOn': 2}
    assert (a['cpuMhzTotal'], a['cpuUsageMHz'], a['memoryMBTotal']) == (64000, 8000, 524288)
    assert r['count']['value'] == 2
    assert any('no cluster' in x for x in r['limitations'])
    one = env.call('cluster_summary', {'cluster': 'PROD-B'})
    assert [c['name'] for c in one['facts']] == ['prod-b'] and one['facts'][0]['cpuUsageMHz'] == 0
    assert env.call('cluster_summary', {'cluster': 'nope'})['status'] == 'not_found'


def test_cluster_sum_is_unknown_when_one_host_value_is_unknown(env: Env) -> None:
    env.src.snap.hosts[0]['memoryMB'] = None
    a = next(c for c in env.call('cluster_summary', {})['facts'] if c['name'] == 'prod-a')
    assert a['memoryMBTotal'] is None


def test_datastore_usage_fullest_first_with_paging_that_never_skips(env: Env) -> None:
    r = env.call('datastore_usage', {})
    # ds-a and ds-local are both 90 % used: the name breaks the tie
    assert [d['name'] for d in r['facts']] == ['ds-a', 'ds-local', 'ds-b']
    a = r['facts'][0]
    assert (a['usedPercent'], a['provisionedPercent']) == (90.0, 120.0)
    assert any('inaccessible' in x for x in r['limitations'])
    seen, args = [], {'limit': 1}
    while True:
        p = env.call('datastore_usage', args)
        seen += [d['name'] for d in p['facts']]
        if not p['nextCursor']:
            break
        args = {'limit': 1, 'cursor': p['nextCursor']}
    assert seen == ['ds-a', 'ds-local', 'ds-b']
    assert [d['name'] for d in env.call('datastore_usage', {'cluster': 'prod-b'})['facts']] == ['ds-b']
    assert env.call('datastore_usage', {'datastore': 'zz'})['status'] == 'not_found'
    lim = env.call('datastore_usage', {}, 'prod-a-team')
    assert [d['name'] for d in lim['facts']] == ['ds-a']


def test_one_datastore_also_names_its_hosts_and_vms_rc14(env: Env) -> None:
    r = env.call('datastore_usage', {'datastore': 'DS-A'})
    assert r['status'] == 'ok' and r['count']['value'] == 1
    a = r['facts'][0]
    assert a['hosts'] == ['esx-01.example.local', 'esx-02.example.local']
    # every VM with files on datastore-1, templates and the VM placed on no host included, by name
    assert [v['name'] for v in a['vms']] == ['app', 'db (old)', 'orphan', 'tpl-linux', 'web-01', 'web-02']
    assert a['vmsListed'] == 6 and a['vmCount'] == 4
    assert a['vms'][1] == {'name': 'db (old)', 'powerState': 'poweredOff', 'template': False, 'host': 'esx-02.example.local'}
    assert a['vms'][2]['host'] is None and a['vms'][3]['template'] is True
    assert any('vmsListed counts them' in x for x in r['limitations'])
    assert_schema(r)
    # a list call stays as it was: no hosts / vms on any row
    assert all('vms' not in d and 'hosts' not in d for d in env.call('datastore_usage', {})['facts'])


def test_one_datastore_for_a_restricted_caller_names_only_its_clusters_rc14(env: Env) -> None:
    r = env.call('datastore_usage', {'datastore': 'ds-a'}, 'prod-a-team')
    a = r['facts'][0]
    assert a['hosts'] == ['esx-01.example.local', 'esx-02.example.local']
    assert [v['name'] for v in a['vms']] == ['app', 'db (old)', 'tpl-linux', 'web-01']
    assert any("only those in the caller's clusters" in x for x in r['limitations'])
    assert not any('vmsListed counts them' in x for x in r['limitations'])
    # a datastore outside the caller's clusters stays not_found
    assert env.call('datastore_usage', {'datastore': 'ds-b'}, 'prod-a-team')['status'] == 'not_found'


def test_one_datastore_names_at_most_the_cap_and_says_so_rc14(env: Env, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(tools_mod, 'DATASTORE_VMS_SHOWN', 2)
    r = env.call('datastore_usage', {'datastore': 'ds-a'})
    a = r['facts'][0]
    assert [v['name'] for v in a['vms']] == ['app', 'db (old)'] and a['vmsListed'] == 6
    assert any('6 VMs use this datastore; the first 2 by name are listed' in x for x in r['limitations'])


def test_one_datastore_with_read_errors_of_its_vms_or_hosts_is_partial_codex_p1_04(env: Env) -> None:
    # web-01 did not return its datastores: its datastoreIds are empty, so it is not matched to ds-a
    next(v for v in env.src.snap.vms if v['id'] == 'vm-101')['datastoreIds'] = []
    env.src.snap.errors = [{'kind': 'vm', 'id': 'vm-101', 'property': 'datastore', 'fault': 'NoPermission'}]
    r = env.call('datastore_usage', {'datastore': 'ds-a'})
    a = r['facts'][0]
    assert 'web-01' not in [v['name'] for v in a['vms']] and a['vmsListed'] == 5
    assert (r['status'], r['coverage']['source']) == ('partial', 'partial')
    assert any('1 VM(s) did not return which datastores they use' in x for x in r['limitations'])
    # a matched VM with another property missing: partial too
    env.src.snap.vms = copy.deepcopy(fake_source.VMS)
    env.src.snap.errors = [{'kind': 'vm', 'id': 'vm-102', 'property': 'guest.net', 'fault': 'NoPermission'}]
    r = env.call('datastore_usage', {'datastore': 'ds-a'})
    assert (r['status'], r['coverage']['source'], r['facts'][0]['vmsListed']) == ('partial', 'partial', 6)
    # a mounting host whose name was not returned: listed by id, and the result says a property is missing
    for h in env.src.snap.hosts:
        if h['id'] == 'host-2':
            h['name'] = None
    env.src.snap.errors = [{'kind': 'host', 'id': 'host-2', 'property': 'name', 'fault': 'NoPermission'}]
    r = env.call('datastore_usage', {'datastore': 'ds-a'})
    assert 'host-2' in r['facts'][0]['hosts']
    assert (r['status'], r['coverage']['source']) == ('partial', 'partial')
    env.src.snap.hosts = copy.deepcopy(fake_source.HOSTS)
    # an error of a VM outside the caller's clusters stays out of a restricted answer, its id and name included
    env.src.snap.vms = copy.deepcopy(fake_source.VMS)
    next(v for v in env.src.snap.vms if v['id'] == 'vm-107')['datastoreIds'] = []
    env.src.snap.errors = [{'kind': 'vm', 'id': 'vm-107', 'property': 'datastore', 'fault': 'NoPermission'}]
    lim = env.call('datastore_usage', {'datastore': 'ds-a'}, 'prod-a-team')
    assert (lim['status'], lim['coverage']['source']) == ('ok', 'full')
    assert 'vm-107' not in json.dumps(lim) and 'web-02' not in json.dumps(lim)
    # no errors: the normal answer; a list call reads no VMs and the VM error does not touch it
    env.src.snap.errors = []
    env.src.snap.vms = copy.deepcopy(fake_source.VMS)
    assert env.call('datastore_usage', {'datastore': 'ds-a'})['status'] == 'ok'
    for v in env.src.snap.vms:
        if 'datastore-2' in v['datastoreIds']:
            v['datastoreIds'] = ['datastore-1']
    empty = env.call('datastore_usage', {'datastore': 'ds-b'})
    assert (empty['status'], empty['facts'][0]['vms'], empty['facts'][0]['vmsListed']) == ('ok', [], 0)
    env.src.snap.vms = copy.deepcopy(fake_source.VMS)
    env.src.snap.errors = [{'kind': 'vm', 'id': 'vm-101', 'property': 'datastore', 'fault': 'NoPermission'}]
    env.src.calls.clear()
    lst = env.call('datastore_usage', {})
    assert all(k == ('snapshot', frozenset({'datastores'})) for k in env.src.calls if k[0] == 'snapshot')
    assert lst['status'] == 'ok'


def test_a_cursor_is_bound_to_its_caller_and_arguments(env: Env) -> None:
    p = env.call('datastore_usage', {'limit': 1})
    r = env.call('datastore_usage', {'limit': 2, 'cursor': p['nextCursor']})
    assert r['status'] == 'invalid_param' and r['reason']['code'] == 'cursor_mismatch'
    r = env.call('datastore_usage', {'limit': 1, 'cursor': p['nextCursor']}, 'prod-a-team')
    assert r['reason']['code'] == 'cursor_mismatch'


def test_limit_above_the_page_maximum_is_refused() -> None:
    e = Env(maxPageRows=5)
    r = e.call('datastore_usage', {'limit': 6})
    assert r['status'] == 'invalid_param' and r['reason']['code'] == 'out_of_range'


# ---- recent_vm_moves ---------------------------------------------------------------------------------------------

def test_moves_in_a_half_open_window_oldest_first_with_roles(env: Env) -> None:
    r = env.call('recent_vm_moves', {'window': WIN})
    assert r['status'] == 'ok' and r['nextCursor'] is None
    keys = [e['key'] for e in r['facts']]
    assert keys == [10, 11, 12, 13, 14, 15]  # 16 is at the window end and is outside [start, end)
    assert {e['key']: e['role'] for e in r['facts']}[11] == 'landing'
    assert {e['key']: e['role'] for e in r['facts']}[14] == 'identity'
    assert r['count'] == {'value': 6, 'precision': 'exact', 'unit': 'rows'}
    assert r['time']['kind'] == 'window' and r['time']['dataRange']['first'] == '2025-12-01T00:00:00.000Z'


def test_moves_of_one_vm_are_read_by_entity(env: Env) -> None:
    r = env.call('recent_vm_moves', {'window': WIN, 'vm': 'web-01'})
    assert [e['key'] for e in r['facts']] == [10, 11]
    assert ('events', 'vm-101') in env.src.calls


def test_moves_of_a_vm_that_no_longer_exists_match_the_name_it_had(env: Env) -> None:
    r = env.call('recent_vm_moves', {'window': WIN, 'vm': 'gone-vm'})
    assert [e['key'] for e in r['facts']] == [13, 14]
    assert any('name the VM had' in x for x in r['limitations'])
    r = env.call('recent_vm_moves', {'window': WIN, 'vm': 'vm-109'})
    assert [e['key'] for e in r['facts']] == [13, 14]


def test_moves_of_one_cluster_include_moves_out_of_it(env: Env) -> None:
    r = env.call('recent_vm_moves', {'window': WIN, 'cluster': 'prod-a'})
    assert [e['key'] for e in r['facts']] == [10, 11, 12, 15]


def test_moves_seen_by_a_limited_caller(env: Env) -> None:
    r = env.call('recent_vm_moves', {'window': WIN}, 'prod-a-team')
    assert [e['key'] for e in r['facts']] == [10, 11, 12, 15]


def test_history_before_the_oldest_kept_event_is_partial(env: Env) -> None:
    env.src.oldest = '2026-01-09T03:30:00.000Z'
    r = env.call('recent_vm_moves', {'window': WIN})
    assert r['status'] == 'partial' and r['coverage']['source'] == 'partial'
    assert r['count']['precision'] == 'lower_bound'
    assert any('only from 2026-01-09T03:30:00.000Z' in x for x in r['limitations'])


def test_no_events_at_all_is_not_proof_of_no_moves(env: Env) -> None:
    env.src.events_rows, env.src.oldest = [], None
    r = env.call('recent_vm_moves', {'window': WIN})
    assert r['status'] == 'partial' and r['coverage']['source'] == 'unknown'
    assert r['count']['precision'] == 'lower_bound'
    env.src.events_rows, env.src.oldest_read = [], False
    assert env.call('recent_vm_moves', {'window': WIN})['status'] == 'partial'


def test_a_read_stopped_by_the_deadline_continues_on_the_next_page(env: Env) -> None:
    env.src.stopped = 'deadline'
    env.src.events_rows = [e for e in env.src.events_rows if e['key'] != 16]  # the read stops before the window end
    r = env.call('recent_vm_moves', {'window': WIN})
    assert [e['key'] for e in r['facts']] == [10, 11, 12, 13, 14, 15] and r['nextCursor']
    assert r['count']['precision'] == 'lower_bound' and any('nextCursor' in x for x in r['limitations'])
    nothing = Env()
    nothing.src.events_rows, nothing.src.stopped = [], 'deadline'
    n = nothing.call('recent_vm_moves', {'window': WIN})
    assert n['status'] == 'partial' and n['coverage']['truncated']['byTime'] is True


def test_a_first_page_without_progress_still_gives_a_cursor_and_paging_ends_after_three() -> None:
    e = Env(events={'maxRead': 10})
    e.src.events_rows = many_events(12)
    e.src.stall = 2  # the first two calls read nothing before their deadline, then the source answers again
    keys, pages = page_through(e, 'recent_vm_moves', {'window': WIN, 'limit': 50})
    assert [len(p['facts']) for p in pages] == [0, 0, 12]
    assert keys == [x['key'] for x in sorted(e.src.events_rows, key=lambda x: (x['time'], x['key']))]
    assert all(p['status'] == 'partial' and p['coverage']['truncated']['byTime'] and p['nextCursor'] for p in pages[:2])
    assert pages[-1]['count'] == {'value': 12, 'precision': 'exact', 'unit': 'rows'}
    # a source that never answers: the third call in a row without progress ends the paging and names what was not read
    s = Env()
    s.src.stall = 99
    keys, pages = page_through(s, 'recent_vm_moves', {'window': WIN})
    assert len(pages) == 3 and pages[-1]['nextCursor'] is None and pages[-1]['status'] == 'partial'
    assert any('paging ends here' in x and 'from 2026-01-09T00:00:00.000Z up to 2026-01-10T00:00:00.000Z' in x
               for x in pages[-1]['limitations'])
    assert pages[-1]['count']['precision'] == 'lower_bound'


def test_more_records_in_one_millisecond_than_max_read_are_all_read() -> None:
    e = Env(events={'maxRead': 10})
    e.src.events_rows = [ev('2026-01-09T05:00:00.000Z', 'VmPoweredOnEvent', f'vm-{i}', f'vm-{2000 + i}',
                            'esx-01.example.local', 'prod-a', 200 + i) for i in range(25)]
    one = e.call('recent_vm_moves', {'window': WIN, 'limit': 100})
    assert [x['key'] for x in one['facts']] == list(range(200, 225)) and one['nextCursor'] is None
    assert one['count'] == {'value': 25, 'precision': 'exact', 'unit': 'rows'}
    assert max(n for _, n in e.src.reads) <= 10 and len(e.src.reads) >= 3  # several reads within the one call
    for limit in (1, 4, 10):
        keys, _ = page_through(e, 'recent_vm_moves', {'window': WIN, 'limit': limit})
        assert keys == list(range(200, 225))


def test_one_call_reads_on_past_batches_the_caller_may_not_see() -> None:
    e = Env(events={'maxRead': 10})
    hidden = [ev(f'2026-01-09T01:{i:02d}:00.000Z', 'VmPoweredOnEvent', f'b-{i}', f'vm-{3000 + i}',
                 'esx-03.example.local', 'prod-b', 300 + i) for i in range(35)]
    seen = [ev(f'2026-01-09T03:0{i}:00.000Z', 'VmPoweredOnEvent', f'a-{i}', f'vm-{4000 + i}', 'esx-01.example.local',
               'prod-a', 400 + i) for i in range(3)]
    e.src.events_rows = hidden + seen
    r = e.call('recent_vm_moves', {'window': WIN, 'limit': 50}, 'prod-a-team')
    assert [x['key'] for x in r['facts']] == [400, 401, 402] and r['nextCursor'] is None
    assert r['count'] == {'value': 3, 'precision': 'exact', 'unit': 'rows'}
    # pages that end on hidden records and on a stall: neither the cursor nor the text names a hidden record
    tail = ev('2026-01-09T04:00:00.000Z', 'VmPoweredOnEvent', 'b-x', 'vm-3999', 'esx-03.example.local', 'prod-b', 399)
    e.src.events_rows = hidden + seen + [tail]
    pages = []
    r = e.call('recent_vm_moves', {'window': WIN, 'limit': 1}, 'prod-a-team')
    while True:
        pages.append(r)
        if not r['nextCursor']:
            break
        if len(pages) == 3:
            e.src.stopped = 'deadline'  # the next page ends on the hidden record after 402
        if len(pages) == 4:
            e.src.stall = 1  # and the call after that makes no progress
        r = e.call('recent_vm_moves', {'window': WIN, 'limit': 1, 'cursor': r['nextCursor']}, 'prod-a-team')
    assert [x['key'] for p in pages for x in p['facts']] == [400, 401, 402]
    assert any(p['coverage']['truncated']['byTime'] for p in pages)
    assert any('after 2026-01-09T03:02:00.000Z' in x for p in pages for x in p['limitations'])  # the last one delivered
    text = json.dumps([{**p, 'nextCursor': None} for p in pages])  # cursors are random text; read below
    for h in hidden + [tail]:
        assert h['time'] not in text and h['time'][11:19] not in text
        assert not re.search(rf'\b{h["key"]}\b', text) and h['vmId'] not in text
    for p in pages:
        if p['nextCursor']:
            body = p['nextCursor'].split('.')[0]
            assert '2026' not in base64.urlsafe_b64decode(body + '=' * (-len(body) % 4)).decode()


def test_vcenter_removing_records_while_paging_keeps_every_later_page_partial() -> None:
    e = Env(events={'maxRead': 10})
    e.src.events_rows = many_events(12)
    r = e.call('recent_vm_moves', {'window': WIN, 'limit': 2})
    assert r['status'] == 'ok' and r['nextCursor']
    # vCenter drops the next two records, not read yet, and keeps from the third one on
    rows = sorted(e.src.events_rows, key=lambda x: (x['time'], x['key']))
    e.src.events_rows = rows[:2] + rows[4:]
    e.src.oldest = rows[4]['time']
    pages = [r]
    while r['nextCursor']:
        r = e.call('recent_vm_moves', {'window': WIN, 'limit': 2, 'cursor': r['nextCursor']})
        pages.append(r)
    assert [x['key'] for p in pages for x in p['facts']] == [x['key'] for x in rows[:2] + rows[4:]]
    for p in pages[1:]:  # from the page that saw it to the last one
        assert p['status'] == 'partial' and p['coverage']['source'] == 'partial'
        assert any(f'after {rows[1]["time"]} and before {rows[4]["time"]} may be missing' in x for x in p['limitations'])
    assert pages[-1]['count'] == {'value': 10, 'precision': 'lower_bound', 'unit': 'rows'}


@pytest.mark.parametrize('ending', ['read through', 'retention moved', 'history cleared'])
@pytest.mark.parametrize('tool,field', [('recent_vm_moves', 'time'), ('recent_tasks', 'queued')])
def test_how_paging_ends_when_vcenter_keeps_moves_or_clears_its_history(tool: str, field: str, ending: str) -> None:
    e = Env(events={'maxRead': 10})
    e.src.events_rows = many_events(12)
    base = e.src.task_rows[0]
    e.src.task_rows = [{**base, 'key': f'task-{i}', 'entityId': 'vm-101', 'queued': f'2026-01-09T{i:02d}:30:00.000Z'}
                       for i in range(1, 13)]
    rows = sorted(e.src.events_rows if tool == 'recent_vm_moves' else e.src.task_rows,
                  key=lambda x: (x[field], int(str(x['key']).rsplit('-', 1)[-1])))
    r = e.call(tool, {'window': WIN, 'limit': 1})
    assert r['status'] == 'ok' and len(r['facts']) == 1 and r['nextCursor']
    kept = rows
    if ending == 'retention moved':
        kept = rows[:1] + rows[3:]
        e.src.oldest = rows[3][field]
    elif ending == 'history cleared':
        kept = []
        e.src.oldest = None  # vCenter answers, and keeps nothing any more
    if tool == 'recent_vm_moves':
        e.src.events_rows = list(kept)
    else:
        e.src.task_rows = list(kept)
    pages = [r]
    while r['nextCursor']:
        r = e.call(tool, {'window': WIN, 'limit': 1, 'cursor': r['nextCursor']})
        pages.append(r)
    delivered = [x['key'] for p in pages for x in p['facts']]
    assert delivered == [x['key'] for x in rows[:1] + [x for x in kept if x is not rows[0]]]
    last = pages[-1]
    if ending == 'read through':
        assert last['status'] == 'ok' and last['coverage']['source'] == 'full'
        assert last['count'] == {'value': 12, 'precision': 'exact', 'unit': 'rows'}
    else:
        assert all(p['status'] == 'partial' and p['coverage']['source'] == 'partial' for p in pages[1:])
        assert last['count'] == {'value': len(delivered), 'precision': 'lower_bound', 'unit': 'rows'}
        # the gap runs from the last record delivered before the removal to where vCenter's records start again, or to
        # the window end when it keeps none
        gap_end = rows[3][field] if ending == 'retention moved' else '2026-01-10T00:00:00.000Z'
        assert any(f'after {rows[0][field]} and before {gap_end} may be missing' in x for x in last['limitations'])


@pytest.mark.parametrize('tool,field', [('recent_vm_moves', 'time'), ('recent_tasks', 'queued')])
def test_a_limited_caller_never_gets_the_time_of_the_oldest_record_vcenter_keeps(tool: str, field: str) -> None:
    e = Env(events={'maxRead': 10})
    e.src.events_rows = many_events(12)
    base = e.src.task_rows[0]
    e.src.task_rows = [{**base, 'key': f'task-{i}', 'entityId': 'vm-101', 'queued': f'2026-01-09T{i:02d}:30:00.000Z'}
                       for i in range(1, 12)]
    secret = '2026-01-09T00:07:13.000Z'  # the oldest record vCenter keeps; it may be one the caller may not see
    e.src.oldest = secret
    pages_all = []
    pages_lim = []
    for caller, pages in (('all', pages_all), ('prod-a-team', pages_lim)):
        e.src.oldest = secret
        r = e.call(tool, {'window': WIN, 'limit': 2}, caller)
        pages.append(r)
        e.src.oldest = '2026-01-09T00:59:59.000Z'  # it moves on while the pages are read
        while r['nextCursor']:
            r = e.call(tool, {'window': WIN, 'limit': 2, 'cursor': r['nextCursor']}, caller)
            pages.append(r)
    # the caller who sees everything gets the times; the limited caller gets the coverage, never the times
    assert pages_all[0]['time']['dataRange']['first'] == secret and secret in json.dumps(pages_all)
    text = json.dumps([{**p, 'nextCursor': None} for p in pages_lim])
    assert secret not in text and '00:07:13' not in text and '00:59:59' not in text
    assert all(p['time']['dataRange']['first'] is None for p in pages_lim)
    assert pages_lim[0]['status'] == 'partial' and pages_lim[0]['coverage']['source'] == 'partial'
    assert any('no longer keeps' in x for x in pages_lim[0]['limitations'])
    assert pages_lim[-1]['count']['precision'] == 'lower_bound'


def test_a_batch_that_does_not_answer_in_time_ends_the_page_not_the_call() -> None:
    e = Env(events={'maxRead': 10}, toolTimeoutMs=2000)
    e.src.events_rows = many_events(25)
    e.src.slow_reads = {1: 3.0}  # the second batch blocks past the tool deadline
    r = e.call('recent_vm_moves', {'window': WIN, 'limit': 100})
    assert r['status'] == 'partial' and r['coverage']['truncated']['byTime'] and r['nextCursor']
    assert len(r['facts']) == 10
    keys = [x['key'] for x in r['facts']]
    while r['nextCursor']:
        r = e.call('recent_vm_moves', {'window': WIN, 'limit': 100, 'cursor': r['nextCursor']})
        keys += [x['key'] for x in r['facts']]
    assert keys == [x['key'] for x in sorted(e.src.events_rows, key=lambda x: (x['time'], x['key']))]
    # a source that gives up on time (its own timeout, or an earlier read still holding the session) is a call without
    # progress, not a failed call
    t = Env()
    t.src.events_rows = many_events(5)
    real = t.src.events
    calls = {'n': 0}

    def flaky(*a, **kw):
        calls['n'] += 1
        if calls['n'] == 1:
            raise ToolError('failed', 'timeout', 'vCenter did not answer in time')
        return real(*a, **kw)

    t.src.events = flaky  # type: ignore[method-assign]
    first = t.call('recent_vm_moves', {'window': WIN})
    assert first['status'] == 'partial' and first['facts'] == [] and first['nextCursor']
    nxt = t.call('recent_vm_moves', {'window': WIN, 'cursor': first['nextCursor']})
    assert len(nxt['facts']) == 5 and nxt['nextCursor'] is None


def test_records_added_while_paging_are_read_when_they_come_after_the_position() -> None:
    e = Env(events={'maxRead': 10})
    e.src.events_rows = many_events(20)
    r = e.call('recent_vm_moves', {'window': WIN, 'limit': 5})
    last = r['facts'][-1]['time']
    e.src.events_rows.append(ev('2026-01-09T20:00:00.000Z', 'VmPoweredOnEvent', 'new', 'vm-5000', None, 'prod-a', 500))
    e.src.events_rows.append(ev('2026-01-10T00:00:00.000Z', 'VmPoweredOnEvent', 'end', 'vm-5001', None, 'prod-a', 501))
    keys = [x['key'] for x in r['facts']]
    while r['nextCursor']:
        r = e.call('recent_vm_moves', {'window': WIN, 'limit': 5, 'cursor': r['nextCursor']})
        keys += [x['key'] for x in r['facts']]
    # the new record later in the window is read; the window end stays the end of the first page
    assert 500 in keys and 501 not in keys and len(keys) == 21 and last < '2026-01-09T20:00:00.000Z'


@pytest.mark.parametrize('budget', range(4096, 7000, 61))
def test_tasks_notes_count_in_the_byte_limit_and_paging_reads_every_task(budget: int) -> None:
    common = {**json.loads(Env().cfg.common.model_dump_json()), 'maxResponseBytes': budget}
    e = Env(events={'maxRead': 10}, common=common)
    base = e.src.task_rows[1]  # a failed task with an error message that is masked and cut
    e.src.task_rows = [{**base, 'key': f'task-{i}', 'entityId': 'vm-101', 'queued': f'2026-01-09T{i - 1:02d}:00:00.000Z'}
                       for i in range(1, 25)]
    keys, pages = page_through(e, 'recent_tasks', {'window': WIN, 'limit': 8}, time_field='queued')
    assert keys == [f'task-{i}' for i in range(1, 25)]
    assert all(p['nextCursor'] for p in pages[:-1]) and pages[-1]['count']['value'] == 24
    assert all(any('masked' in x for x in p['limitations']) for p in pages)
    assert all(not any('withdrawn' in x for x in p['limitations']) for p in pages)


def many_events(n: int) -> list[dict[str, Any]]:
    """n move events in the window, several sharing a millisecond, alternating between prod-a and prod-b."""
    out = []
    for i in range(n):
        t = f'2026-01-09T{i // 10:02d}:{(i // 2) % 5 * 10:02d}:00.000Z'  # pairs share a millisecond
        out.append(ev(t, 'VmPoweredOnEvent', f'vm-{i}', f'vm-{1000 + i}', 'esx-01.example.local',
                      'prod-a' if i % 2 else 'prod-b', 100 + i))
    return out


def page_through(e: Env, tool: str, args: dict[str, Any], caller: str = 'all', time_field: str = 'time',
                 between: Any = None) -> tuple[list[Any], list[dict[str, Any]]]:
    keys: list[Any] = []
    pages = []
    r = e.call(tool, args, caller)
    while True:
        assert r['status'] in ('ok', 'partial'), r
        pages.append(r)
        keys += [x['key'] for x in r['facts']]
        if not r['nextCursor']:
            return keys, pages
        assert len(pages) < 200
        if between:
            between()
        r = e.call(tool, {**args, 'cursor': r['nextCursor']}, caller)


@pytest.mark.parametrize('limit', [1, 7, 50])
def test_paging_reads_every_event_of_the_window_once_beyond_max_read(limit: int) -> None:
    e = Env(events={'maxRead': 10})
    e.src.events_rows = many_events(57) + [ev('2026-01-10T00:00:00.000Z', 'VmPoweredOnEvent', 'late', 'vm-9', None, 'prod-a', 999)]
    want = sorted((x for x in e.src.events_rows if x['time'] < '2026-01-10'), key=lambda x: (x['time'], x['key']))
    keys, pages = page_through(e, 'recent_vm_moves', {'window': WIN, 'limit': limit})
    assert keys == [x['key'] for x in want]  # all 57, oldest first, none twice, none after the window end
    assert max(n for _, n in e.src.reads) <= 10  # no single read goes past maxRead
    assert pages[-1]['count'] == {'value': 57, 'precision': 'exact', 'unit': 'rows'}
    assert all(p['count']['precision'] == 'lower_bound' for p in pages[:-1])
    # a limited caller pages through its own events only, also across pages that hold none of them
    keys_a, _ = page_through(e, 'recent_vm_moves', {'window': WIN, 'limit': limit}, 'prod-a-team')
    assert keys_a == [x['key'] for x in want if x['cluster'] == 'prod-a']


def test_paging_survives_the_byte_limit_and_a_moving_now(monkeypatch: pytest.MonkeyPatch) -> None:
    e = Env(events={'maxRead': 10})
    e.src.events_rows = many_events(40)
    small = Env(events={'maxRead': 40}, common={**json.loads(e.cfg.common.model_dump_json()), 'maxResponseBytes': 4096})
    small.src.events_rows = e.src.events_rows
    keys, pages = page_through(small, 'recent_vm_moves', {'window': WIN, 'limit': 50})
    assert keys == [x['key'] for x in sorted(e.src.events_rows, key=lambda x: (x['time'], x['key']))]
    assert any(p['coverage']['truncated']['byBytes'] for p in pages)
    # a relative window keeps the range of its first page while the clock moves on
    clock = {'now': NOW}
    monkeypatch.setattr(tools_mod, 'now_ms', lambda: clock['now'])

    def later() -> None:
        clock['now'] += 60_000  # within the cursor lifetime; a moving window would drop the events at 00:00

    rel, rpages = page_through(e, 'recent_vm_moves', {'window': {'last': '1d'}, 'limit': 7}, between=later)
    assert rel == keys and all(p['time']['window']['effective'] == rpages[0]['time']['window']['effective'] for p in rpages)


def test_a_cursor_is_bound_to_its_caller_and_arguments_in_history(env: Env) -> None:
    e = Env(events={'maxRead': 10})
    e.src.events_rows = many_events(30)
    r = e.call('recent_vm_moves', {'window': WIN, 'limit': 5})
    assert e.call('recent_vm_moves', {'window': WIN, 'limit': 6, 'cursor': r['nextCursor']})['reason']['code'] == 'cursor_mismatch'
    assert e.call('recent_vm_moves', {'window': WIN, 'limit': 5, 'cursor': r['nextCursor']}, 'prod-a-team')['reason']['code'] == 'cursor_mismatch'


def test_window_rules(env: Env) -> None:
    assert env.call('recent_vm_moves', {'window': {'last': '40d'}})['reason']['code'] == 'window_too_long'
    assert env.call('recent_vm_moves', {'window': {'start': '2026-01-09T00:00:00', 'end': '2026-01-10T00:00:00Z'}})['reason']['code'] == 'invalid_window'
    r = env.call('recent_vm_moves', {'window': {'start': '2026-01-09T00:00:00Z', 'end': '2026-01-11T00:00:00Z'}})
    assert any('future' in x for x in r['limitations'])


# ---- recent_tasks ------------------------------------------------------------------------------------------------

def test_tasks_oldest_first_with_masked_and_capped_error_text(env: Env) -> None:
    r = env.call('recent_tasks', {'window': WIN})
    assert [t['key'] for t in r['facts']] == ['task-1', 'task-2', 'task-3']
    err = r['facts'][1]
    assert 'Hunter2' not in json.dumps(r) and '[REDACTED]' in err['errorMessage']
    assert len(err['errorMessage'].encode()) <= 300
    assert any('masked' in x for x in r['limitations']) and any('longer than 300 bytes were cut' in x for x in r['limitations'])


def test_task_messages_switched_off_are_never_returned() -> None:
    e = Env(freeText={'taskMessages': False})
    r = e.call('recent_tasks', {'window': WIN})
    assert all('errorMessage' not in t for t in r['facts'])
    assert 'connect failed' not in json.dumps(r)
    assert r['facts'][1]['errorType'] == 'InvalidArgument'


def test_tasks_by_state_vm_host_and_scope(env: Env) -> None:
    assert [t['key'] for t in env.call('recent_tasks', {'window': WIN, 'state': 'error'})['facts']] == ['task-2']
    assert [t['key'] for t in env.call('recent_tasks', {'window': WIN, 'vm': 'web-01'})['facts']] == ['task-1']
    assert ('tasks', ('host', 'host-2')) in env.src.calls or env.call('recent_tasks', {'window': WIN, 'host': 'esx-02'})
    assert [t['key'] for t in env.call('recent_tasks', {'window': WIN, 'host': 'esx-02'})['facts']] == ['task-3']
    both = env.call('recent_tasks', {'window': WIN, 'vm': 'web-01', 'host': 'esx-02'})
    assert both['status'] == 'invalid_param' and both['reason']['code'] == 'invalid_target'
    assert env.call('recent_tasks', {'window': WIN, 'state': 'done'})['status'] == 'invalid_param'
    lim = env.call('recent_tasks', {'window': WIN}, 'prod-a-team')
    assert [t['key'] for t in lim['facts']] == ['task-1', 'task-3']  # task-1 is on web-01, a VM of prod-a
    assert env.src.calls[-2] == ('snapshot', frozenset({'vms'}))


def test_tasks_page_through_every_task_once_beyond_max_read() -> None:
    e = Env(events={'maxRead': 10})
    base = e.src.task_rows[0]
    e.src.task_rows = [{**base, 'key': f'task-{i}', 'entityId': 'vm-101' if i % 2 else 'vm-107',
                        'queued': f'2026-01-09T{i // 4:02d}:{(i * 11) % 60:02d}:00.000Z'} for i in range(1, 34)]
    want = sorted(e.src.task_rows, key=lambda t: (t['queued'], int(t['key'][5:])))
    keys, pages = page_through(e, 'recent_tasks', {'window': WIN, 'limit': 4}, time_field='queued')
    assert keys == [t['key'] for t in want] and pages[-1]['count']['value'] == 33
    keys_a, _ = page_through(e, 'recent_tasks', {'window': WIN, 'limit': 4}, 'prod-a-team', time_field='queued')
    assert keys_a == [t['key'] for t in want if t['entityId'] == 'vm-101']


# ---- source failures ---------------------------------------------------------------------------------------------

@pytest.mark.parametrize('code', ['source_unreachable', 'source_permission_denied', 'source_error', 'timeout'])
def test_source_failures_are_failed_results_with_their_code(env: Env, code: str) -> None:
    env.src.fail = ToolError('failed', code, 'synthetic')
    for tool, args in (('vm_state', {'vm': 'web-01'}), ('recent_vm_moves', {'window': WIN}), ('recent_tasks', {'window': WIN})):
        r = env.call(tool, args)
        assert r['status'] == 'failed' and r['reason']['code'] == code


def test_a_source_slower_than_the_tool_deadline_gives_timeout() -> None:
    e = Env(toolTimeoutMs=1000)
    e.src.delay = 2.0
    r = e.call('cluster_summary', {})
    assert r['status'] == 'failed' and r['reason']['code'] == 'timeout'


def test_unexpected_source_errors_do_not_leak_text(env: Env) -> None:
    env.src.fail = RuntimeError('session cookie vmware_soap_session=SECRET')  # type: ignore[assignment]
    r = env.call('vm_state', {'vm': 'web-01'})
    assert r['reason']['code'] == 'internal_error' and 'SECRET' not in json.dumps(r)


def test_every_tool_is_read_only_annotated_and_strict() -> None:
    e = Env()
    assert sorted(e.defs) == sorted(['resolve_vm', 'vm_state', 'vm_location', 'host_state', 'host_vms', 'cluster_summary',
                                     'datastore_usage', 'recent_vm_moves', 'recent_tasks'])
    for t in e.defs.values():
        assert t.input_schema['additionalProperties'] is False
        t.validator()


# ---- host_vms (VMs on one host now) --------------------------------------------------------------------------------

def test_host_vms_lists_the_vms_of_one_host_by_each_kind_of_host_name(env: Env) -> None:
    host_state = env.call('host_state', {'host': 'esx-01.example.local'})['facts'][0]
    for arg in ('esx-01.example.local', 'esx-01', 'host-1', 'ESX-01'):
        r = env.call('host_vms', {'host': arg})
        assert r['status'] == 'ok' and r['coverage']['source'] == 'full', arg
        assert [f['name'] for f in r['facts']] == ['app', 'web-01'], arg
        # the same VMs host_state counts: templates are counted apart there and not listed here
        assert r['count'] == {'value': host_state['vmCount'], 'precision': 'exact', 'unit': 'rows'}, arg
        assert any('1 template(s) on this host are not listed' in x for x in r['limitations']), arg
    web = env.call('host_vms', {'host': 'host-1'})['facts'][1]
    assert (web['id'], web['powerState'], web['guestHostName'], web['ipAddresses']) == ('vm-101', 'poweredOn', 'web-01.example.local', ['192.0.2.11', '2001:db8::11'])
    # a host with no template has no template note
    off = env.call('host_vms', {'host': 'host-2'})
    assert [f['name'] for f in off['facts']] == ['db (old)'] and not any('template' in x for x in off['limitations'])


def test_host_vms_by_power_state_and_the_clean_empty_answer(env: Env) -> None:
    assert [f['name'] for f in env.call('host_vms', {'host': 'host-2', 'powerState': 'poweredOff'})['facts']] == ['db (old)']
    on = env.call('host_vms', {'host': 'host-1', 'powerState': 'poweredOn'})
    assert on['count']['value'] == 2 and on['count']['precision'] == 'exact'
    none = env.call('host_vms', {'host': 'host-2', 'powerState': 'poweredOn'})
    assert (none['status'], none['facts'], none['count']['value'], none['count']['precision']) == ('ok', [], 0, 'exact')
    assert env.call('host_vms', {'host': 'host-1', 'powerState': 'on'})['status'] == 'invalid_param'


def test_host_vms_a_power_state_that_cannot_be_read_is_not_taken_as_a_mismatch(env: Env) -> None:
    for v in env.src.snap.vms:
        if v['id'] == 'vm-102':
            v['powerState'] = None
    # no power filter: the VM is listed, its state null, and the count is exact
    plain = env.call('host_vms', {'host': 'host-1'})
    assert [f['name'] for f in plain['facts']] == ['app', 'web-01'] and plain['count']['precision'] == 'exact'
    # with a power filter it may be of the kind asked for: not listed, and the count is a lower bound, partial
    r = env.call('host_vms', {'host': 'host-1', 'powerState': 'poweredOn'})
    assert [f['name'] for f in r['facts']] == ['web-01']
    assert (r['status'], r['count']['precision'], r['coverage']['source']) == ('partial', 'lower_bound', 'partial')
    assert any('1 VM(s) on this host have a power state that cannot be read' in x for x in r['limitations'])


def test_host_vms_not_found_ambiguous_and_scope(env: Env) -> None:
    assert env.call('host_vms', {'host': 'esx-99'})['status'] == 'not_found'
    # a host outside the caller's clusters is not found, the same as one that does not exist
    assert env.call('host_vms', {'host': 'esx-03'}, 'prod-a-team')['status'] == 'not_found'
    mine = env.call('host_vms', {'host': 'esx-01'}, 'prod-a-team')
    assert [f['name'] for f in mine['facts']] == ['app', 'web-01'] and mine['count']['precision'] == 'exact'
    env.src.snap.hosts.append({**env.src.snap.hosts[0], 'id': 'host-9', 'name': 'esx-01.other.local'})
    amb = env.call('host_vms', {'host': 'esx-01'})
    assert amb['status'] == 'ambiguous' and sorted(f['id'] for f in amb['facts']) == ['host-1', 'host-9']
    assert env.call('host_vms', {'host': 'host-9'})['facts'] == []


def _same_but_ids(a: dict[str, Any], b: dict[str, Any]) -> bool:
    drop = ('requestId', 'time', 'source')
    return {k: v for k, v in a.items() if k not in drop} == {k: v for k, v in b.items() if k not in drop}


def test_host_vms_a_vm_whose_host_vcenter_did_not_return_may_be_on_the_host(env: Env) -> None:
    # control: no such error, exact
    assert env.call('host_vms', {'host': 'host-1'})['count']['precision'] == 'exact'
    env.src.snap.errors = [{'kind': 'vm', 'id': 'vm-108', 'property': 'runtime.host', 'fault': 'NoPermission'}]
    r = env.call('host_vms', {'host': 'host-1'})
    assert (r['status'], r['count']['precision'], r['coverage']['source']) == ('partial', 'lower_bound', 'partial')
    assert any('did not return the host of 1 VM(s)' in x for x in r['limitations'])
    # a limited caller cannot see that VM: what it gets does not depend on it, with or without the error
    lim = env.call('host_vms', {'host': 'host-1'}, 'prod-a-team')
    assert 'vm-108' not in json.dumps(lim)
    env.src.snap.errors = []
    clean = env.call('host_vms', {'host': 'host-1'}, 'prod-a-team')
    assert _same_but_ids(lim, clean)
    assert (lim['status'], lim['count']['precision'], lim['coverage']['source']) == ('ok', 'exact', 'full')
    assert any('no host is not shown to this caller' in x for x in lim['limitations'])
    env.src.snap.errors = [{'kind': 'vm', 'id': 'vm-108', 'property': 'runtime.host', 'fault': 'NoPermission'}]
    # an error on another property does not matter
    env.src.snap.errors = [{'kind': 'vm', 'id': 'vm-108', 'property': 'guest.net', 'fault': 'NoPermission'}]
    assert env.call('host_vms', {'host': 'host-1'})['count']['precision'] == 'exact'


def test_host_vms_pages_list_every_vm_once(env: Env) -> None:
    seen: list[str] = []
    r = env.call('host_vms', {'host': 'host-1', 'limit': 1})
    seen += [f['name'] for f in r['facts']]
    assert r['nextCursor'] is not None
    r = env.call('host_vms', {'host': 'host-1', 'limit': 1, 'cursor': r['nextCursor']})
    seen += [f['name'] for f in r['facts']]
    assert seen == ['app', 'web-01'] and r['nextCursor'] is None and r['count']['value'] == 2


# ---- recent_vm_moves with a host -----------------------------------------------------------------------------------

def test_moves_of_one_host_are_events_that_land_on_it_or_leave_it(env: Env) -> None:
    # 14 (removed on esx-03) is no move of esx-01; 13 (a rename that names no host) may concern it and is marked
    r = env.call('recent_vm_moves', {'window': WIN, 'host': 'esx-01.example.local'})
    assert [e['key'] for e in r['facts']] == [10, 11, 12, 13, 15]
    assert [e['key'] for e in r['facts'] if e.get('hostUnknown')] == [13]
    assert (r['status'], r['coverage']['source']) == ('partial', 'partial')
    # the count is of the events known to concern the host; the unknown one is named apart and the count is a lower bound
    assert r['count'] == {'value': 4, 'precision': 'lower_bound', 'unit': 'rows'}
    assert any('1 event(s) read so far name no host' in x and 'hostUnknown: true' in x and 'the 4 event(s)' in x for x in r['limitations'])
    # the same host by short name and by id
    assert [e['key'] for e in env.call('recent_vm_moves', {'window': WIN, 'host': 'esx-01'})['facts']] == [10, 11, 12, 13, 15]
    assert [e['key'] for e in env.call('recent_vm_moves', {'window': WIN, 'host': 'host-1'})['facts']] == [10, 11, 12, 13, 15]
    assert [e['key'] for e in env.call('recent_vm_moves', {'window': WIN, 'host': 'esx-02'})['facts']] == [11, 13]
    assert [e['key'] for e in env.call('recent_vm_moves', {'window': WIN, 'host': 'esx-03'})['facts']] == [12, 13, 14]


def test_moves_of_one_host_without_an_event_that_does_not_say_are_full(env: Env) -> None:
    env.src.events_rows = [e for e in env.src.events_rows if e['key'] != 13]
    r = env.call('recent_vm_moves', {'window': WIN, 'host': 'esx-02'})
    assert [e['key'] for e in r['facts']] == [11]
    assert (r['status'], r['coverage']['source']) == ('ok', 'full')
    assert not any(e.get('hostUnknown') for e in r['facts']) and not any('hostUnknown' in x for x in r['limitations'])
    assert r['count'] == {'value': 1, 'precision': 'exact', 'unit': 'rows'}
    # a host with no event in the window: a clean, empty, complete answer
    env.src.snap.hosts.append({**env.src.snap.hosts[0], 'id': 'host-9', 'name': 'esx-09.example.local'})
    empty = env.call('recent_vm_moves', {'window': WIN, 'host': 'host-9'})
    assert (empty['status'], empty['facts'], empty['count']['value']) == ('ok', [], 0)


def test_a_migration_that_does_not_name_the_host_it_left_may_have_left_the_host(env: Env) -> None:
    env.src.events_rows = [e for e in env.src.events_rows if e['key'] != 13]
    env.src.events_rows.append(ev('2026-01-09T06:00:00.000Z', 'VmMigratedEvent', 'web-01', 'vm-101', 'esx-03.example.local', 'prod-b', 17))
    r = env.call('recent_vm_moves', {'window': WIN, 'host': 'esx-01'})
    assert [e['key'] for e in r['facts']] == [10, 11, 12, 17, 15]
    assert [e['key'] for e in r['facts'] if e.get('hostUnknown')] == [17]
    # on the host it landed on it is a plain match
    on3 = env.call('recent_vm_moves', {'window': WIN, 'host': 'esx-03'})
    assert 17 in [e['key'] for e in on3['facts']] and not any(e.get('hostUnknown') and e['key'] == 17 for e in on3['facts'])


def test_moves_of_a_host_that_is_gone_match_the_name_it_had_and_an_id_or_address_is_not_found(env: Env) -> None:
    r = env.call('recent_vm_moves', {'window': WIN, 'host': 'esx-07.example.local'})
    assert any('no host with this name is in vCenter now' in x for x in r['limitations'])
    assert [e['key'] for e in r['facts']] == [13]  # only the event that names no host
    assert env.call('recent_vm_moves', {'window': WIN, 'host': 'host-99'})['status'] == 'not_found'
    assert env.call('recent_vm_moves', {'window': WIN, 'host': '192.0.2.50'})['status'] == 'not_found'
    assert env.call('recent_vm_moves', {'window': WIN, 'host': 'bad host'})['status'] == 'invalid_param'


def test_moves_with_a_host_and_other_filters_and_paging(env: Env) -> None:
    both = env.call('recent_vm_moves', {'window': WIN, 'host': 'esx-02', 'vm': 'web-01'})
    assert [e['key'] for e in both['facts']] == [11]
    seen: list[int] = []
    r = env.call('recent_vm_moves', {'window': WIN, 'host': 'esx-01', 'limit': 2})
    seen += [e['key'] for e in r['facts']]
    for _ in range(6):
        if not r['nextCursor']:
            break
        r = env.call('recent_vm_moves', {'window': WIN, 'host': 'esx-01', 'limit': 2, 'cursor': r['nextCursor']})
        seen += [e['key'] for e in r['facts']]
    assert seen == [10, 11, 12, 13, 15]
    # a limited caller sees only events of its clusters
    lim = env.call('recent_vm_moves', {'window': WIN, 'host': 'esx-01'}, 'prod-a-team')
    assert {e['key'] for e in lim['facts']} <= {10, 11, 12, 13, 15} and 10 in {e['key'] for e in lim['facts']}
    env.src.snap.hosts.append({**env.src.snap.hosts[0], 'id': 'host-9', 'name': 'esx-01.other.local'})
    amb = env.call('recent_vm_moves', {'window': WIN, 'host': 'esx-01'})
    assert amb['status'] == 'ambiguous' and sorted(f['id'] for f in amb['facts']) == ['host-1', 'host-9']


# ---- review: unreadable kind and power state, host without a name, unknown events across pages ----------------------

@pytest.mark.parametrize('state', ['', 'notReported', 'unknown-state'])
def test_host_vms_a_power_state_vcenter_does_not_define_is_not_taken_as_a_mismatch(env: Env, state: str) -> None:
    for v in env.src.snap.vms:
        if v['id'] == 'vm-102':
            v['powerState'] = state
    plain = env.call('host_vms', {'host': 'host-1'})
    assert [f['name'] for f in plain['facts']] == ['app', 'web-01'] and plain['count']['precision'] == 'exact'
    r = env.call('host_vms', {'host': 'host-1', 'powerState': 'poweredOn'})
    assert [f['name'] for f in r['facts']] == ['web-01']
    assert (r['status'], r['count']['precision'], r['coverage']['source']) == ('partial', 'lower_bound', 'partial')
    assert any('1 VM(s) on this host have a power state that cannot be read' in x for x in r['limitations'])
    # a state that is known and differs is simply not of the kind asked for
    off = env.call('host_vms', {'host': 'host-1', 'powerState': 'suspended'})
    assert off['facts'] == [] and off['count']['precision'] == 'lower_bound' and off['status'] == 'partial'


def test_host_vms_a_template_flag_that_cannot_be_read_is_not_taken_as_a_running_vm(env: Env) -> None:
    control = env.call('host_vms', {'host': 'host-1'})
    assert [f['name'] for f in control['facts']] == ['app', 'web-01'] and control['count']['precision'] == 'exact'
    assert any('1 template(s) on this host are not listed' in x for x in control['limitations'])
    for v in env.src.snap.vms:
        if v['id'] == 'vm-102':
            v['template'] = None
    r = env.call('host_vms', {'host': 'host-1'})
    assert [f['name'] for f in r['facts']] == ['web-01']
    assert (r['status'], r['count']['value'], r['count']['precision'], r['coverage']['source']) == ('partial', 1, 'lower_bound', 'partial')
    assert any('1 VM(s) on this host have a template flag that cannot be read' in x for x in r['limitations'])
    assert any('1 template(s) on this host are not listed' in x for x in r['limitations'])
    r2 = env.call('host_vms', {'host': 'host-1', 'powerState': 'poweredOn'})
    assert (r2['status'], r2['count']['precision']) == ('partial', 'lower_bound')


def test_moves_of_a_host_whose_name_vcenter_did_not_return_cannot_be_selected(env: Env) -> None:
    for h in env.src.snap.hosts:
        if h['id'] == 'host-1':
            h['name'] = None
    r = env.call('recent_vm_moves', {'window': WIN, 'host': 'host-1'})
    assert r['status'] == 'failed' and r['reason']['code'] == 'host_name_unreadable'
    assert r['facts'] == []
    # a host that has its name is unaffected, and a call without a host is the whole history
    assert env.call('recent_vm_moves', {'window': WIN, 'host': 'host-2'})['status'] == 'partial'
    assert len(env.call('recent_vm_moves', {'window': WIN})['facts']) == 6


def test_events_that_may_concern_the_host_stay_counted_apart_over_every_page(env: Env) -> None:
    args = {'window': WIN, 'host': 'host-1', 'limit': 2}
    p1 = env.call('recent_vm_moves', args)
    p2 = env.call('recent_vm_moves', {**args, 'cursor': p1['nextCursor']})
    p3 = env.call('recent_vm_moves', {**args, 'cursor': p2['nextCursor']})
    assert [[e['key'] for e in p['facts']] for p in (p1, p2, p3)] == [[10, 11], [12, 13], [15]]
    assert [e.get('hostUnknown') for e in p2['facts']] == [None, True]
    # the first page has nothing unknown yet; from the page that lists event 13 on, every page is partial and says so
    assert not any('hostUnknown' in x for x in p1['limitations'])
    assert (p2['status'], p2['coverage']['source']) == ('partial', 'partial')
    assert p3['nextCursor'] is None
    assert (p3['status'], p3['coverage']['source']) == ('partial', 'partial')
    assert p3['count'] == {'value': 4, 'precision': 'lower_bound', 'unit': 'rows'}
    assert any('1 event(s) read so far name no host' in x for x in p3['limitations'])
    # without the unknown event the same paging ends exact and full
    env.src.events_rows = [e for e in env.src.events_rows if e['key'] != 13]
    q1 = env.call('recent_vm_moves', args)
    q2 = env.call('recent_vm_moves', {**args, 'cursor': q1['nextCursor']})
    assert (q2['status'], q2['coverage']['source'], q2['count']) == ('ok', 'full', {'value': 4, 'precision': 'exact', 'unit': 'rows'})


@pytest.mark.parametrize('limit', [5, 14])
@pytest.mark.parametrize('budget', range(4096, 5600, 97))
def test_unknown_host_events_are_counted_once_whatever_the_byte_limit_cuts(budget: int, limit: int) -> None:
    common = {**json.loads(Env().cfg.common.model_dump_json()), 'maxResponseBytes': budget}
    e = Env(common=common)
    rows = []
    for i in range(1, 15):
        t = f'2026-01-09T{i:02d}:00:00.000Z'
        # every third event names no host: it may or may not concern esx-01
        host = None if i % 3 == 0 else 'esx-01.example.local'
        rows.append(ev(t, 'VmRenamedEvent' if host is None else 'VmPoweredOnEvent', 'web-01', 'vm-101', host, 'prod-a', 200 + i))
    e.src.events_rows = rows
    unknown = [200 + i for i in range(1, 15) if i % 3 == 0]
    keys, pages = page_through(e, 'recent_vm_moves', {'window': WIN, 'host': 'host-1', 'limit': limit})
    assert keys == [200 + i for i in range(1, 15)]
    marked = [x['key'] for p in pages for x in p['facts'] if x.get('hostUnknown')]
    assert marked == unknown
    last = pages[-1]
    assert last['count'] == {'value': 14 - len(unknown), 'precision': 'lower_bound', 'unit': 'rows'}
    assert last['coverage']['source'] == 'partial'
    assert any(f'{len(unknown)} event(s) read so far name no host' in x for x in last['limitations'])
    # the note never says a page lists rows it may not hold: a cut page leaves a row for the next one
    assert all(not any('each is listed' in x for x in p['limitations']) for p in pages)
    assert any('where it is listed' in x for x in last['limitations'])
    # what a page says it has read never goes below what it and the pages before it delivered
    delivered_unknown = 0
    for p in pages:
        delivered_unknown += sum(1 for x in p['facts'] if x.get('hostUnknown'))
        said = [int(x.split(' ', 1)[0]) for x in p['limitations'] if 'event(s) read so far name no host' in x]
        assert delivered_unknown == 0 or (said and said[0] >= delivered_unknown)


def _page_with(env: Env, args: dict[str, Any], change: Any) -> list[dict[str, Any]]:
    """Pages of recent_vm_moves; `change` is called once, after the first page."""
    pages = [env.call('recent_vm_moves', args)]
    change()
    while pages[-1]['nextCursor'] and len(pages) < 20:
        pages.append(env.call('recent_vm_moves', {**args, 'cursor': pages[-1]['nextCursor']}))
    return pages


def _rename_host(env: Env, name: str | None) -> None:
    for h in env.src.snap.hosts:
        if h['id'] == 'host-1':
            h['name'] = name


def test_a_host_renamed_while_paging_does_not_end_the_moves_early_or_claim_they_are_complete(env: Env) -> None:
    args = {'window': WIN, 'host': 'host-1', 'limit': 1}
    # control: nothing changes
    clean = _page_with(env, args, lambda: None)
    assert [x['key'] for p in clean for x in p['facts']] == [10, 11, 12, 13, 15]
    # the name changes after the first page: every event is still read, and the answer says the host changed
    pages = _page_with(env, args, lambda: _rename_host(env, 'esx-renamed.example.local'))
    assert [x['key'] for p in pages for x in p['facts']] == [10, 11, 12, 13, 15]
    last = pages[-1]
    assert last['nextCursor'] is None
    assert (last['status'], last['coverage']['source'], last['count']['precision']) == ('partial', 'partial', 'lower_bound')
    assert any('another name' in x and 'esx-01.example.local' in x for x in last['limitations'])
    assert not any('another name' in x for x in pages[0]['limitations'])


@pytest.mark.parametrize('change,words', [
    (lambda e: _rename_host(e, None), 'no readable name'),
    (lambda e: e.src.snap.hosts.__setitem__(slice(None), [h for h in e.src.snap.hosts if h['id'] != 'host-1']), 'no longer in the inventory'),
])
def test_a_host_that_loses_its_name_or_leaves_the_inventory_while_paging_keeps_the_first_page_question(env: Env, change: Any, words: str) -> None:
    args = {'window': WIN, 'host': 'host-1', 'limit': 1}
    pages = _page_with(env, args, lambda: change(env))
    assert [x['key'] for p in pages for x in p['facts']] == [10, 11, 12, 13, 15]
    assert (pages[-1]['status'], pages[-1]['count']['precision']) == ('partial', 'lower_bound')
    assert any(words in x for x in pages[-1]['limitations'])


def test_a_host_name_that_becomes_ambiguous_while_paging_keeps_the_first_page_question(env: Env) -> None:
    args = {'window': WIN, 'host': 'esx-01', 'limit': 1}
    pages = _page_with(env, args, lambda: env.src.snap.hosts.append({**env.src.snap.hosts[0], 'id': 'host-9', 'name': 'esx-01.other.local'}))
    assert [x['key'] for p in pages for x in p['facts']] == [10, 11, 12, 13, 15]
    assert any('now matches several hosts' in x for x in pages[-1]['limitations'])


def test_a_host_that_changed_and_changed_back_is_still_named_as_changed(env: Env) -> None:
    args = {'window': WIN, 'host': 'host-1', 'limit': 1}
    pages = [env.call('recent_vm_moves', args)]
    _rename_host(env, 'esx-renamed.example.local')
    pages.append(env.call('recent_vm_moves', {**args, 'cursor': pages[-1]['nextCursor']}))
    _rename_host(env, 'esx-01.example.local')
    while pages[-1]['nextCursor']:
        pages.append(env.call('recent_vm_moves', {**args, 'cursor': pages[-1]['nextCursor']}))
    assert pages[-1]['status'] == 'partial' and any('changed while the pages were read (as on an earlier page)' in x for x in pages[-1]['limitations'])


def test_a_host_text_that_means_another_host_after_the_first_page_never_brings_that_hosts_events(env: Env) -> None:
    args = {'window': WIN, 'host': 'esx-01', 'limit': 1}
    clean = _page_with(env, args, lambda: None)
    assert [x['key'] for p in clean for x in p['facts']] == [10, 11, 12, 13, 15]

    def swap() -> None:
        for h in env.src.snap.hosts:
            if h['id'] == 'host-1':
                h['name'] = 'retired.example.local'
            if h['id'] == 'host-3':
                h['name'] = 'esx-01.replacement.local'
        for e in env.src.events_rows:
            if e['key'] == 14:
                e['host'] = 'esx-01.replacement.local'

    pages = _page_with(env, args, swap)
    # event 14 happened on the other host: it is not one of host-1's, and the answer says what changed
    assert [x['key'] for p in pages for x in p['facts']] == [10, 11, 12, 13, 15]
    last = pages[-1]
    assert (last['status'], last['count']['precision']) == ('partial', 'lower_bound')
    assert any('means another host' in x and 'esx-01.example.local' in x for x in last['limitations'])


def test_a_vm_text_that_means_another_vm_after_the_first_page_keeps_the_vm_of_the_first_page(env: Env) -> None:
    args = {'window': WIN, 'host': 'host-1', 'vm': 'web-01', 'limit': 1}
    clean = _page_with(env, args, lambda: None)
    assert [x['key'] for p in clean for x in p['facts']] == [10, 11]
    assert clean[-1]['count'] == {'value': 2, 'precision': 'exact', 'unit': 'rows'}

    def swap() -> None:
        for v in env.src.snap.vms:
            if v['id'] == 'vm-101':
                v['name'] = 'web-01-old'
            if v['id'] == 'vm-107':
                v['name'] = 'web-01'

    pages = _page_with(env, args, swap)
    keys = [x['key'] for p in pages for x in p['facts']]
    assert keys == [10, 11] and 12 not in keys
    assert any('now refers to another VM' in x and 'vm-101' in x for x in pages[-1]['limitations'])
    assert not any('now refers to another VM' in x for x in pages[0]['limitations'])


def test_a_vm_name_that_is_in_vcenter_only_after_the_first_page_is_still_matched_by_name(env: Env) -> None:
    args = {'window': WIN, 'vm': 'gone-vm', 'limit': 1}
    pages = _page_with(env, args, lambda: env.src.snap.vms.append({**env.src.snap.vms[0], 'id': 'vm-200', 'name': 'gone-vm'}))
    assert [x['key'] for p in pages for x in p['facts']] == [13, 14]
    assert any('a VM with this name is in vCenter now' in x for x in pages[-1]['limitations'])


def _take_over_the_name(env: Env) -> None:
    """host-1 gets a new name and host-3 takes the full name host-1 had; event 14 (host-3's) now carries that name."""
    for h in env.src.snap.hosts:
        if h['id'] == 'host-1':
            h['name'] = 'retired.example.local'
        if h['id'] == 'host-3':
            h['name'] = 'esx-01.example.local'
    for e in env.src.events_rows:
        if e['key'] == 14:
            e['host'] = 'esx-01.example.local'


def test_a_name_that_another_host_took_over_never_makes_an_event_a_confirmed_one_of_the_first_host(env: Env) -> None:
    args = {'window': WIN, 'host': 'host-1', 'limit': 1}
    pages = _page_with(env, args, lambda: _take_over_the_name(env))
    rows = [x for p in pages for x in p['facts']]
    # event 10 was read before the change and is confirmed; after it the events that carry only the name cannot be
    # attributed, event 14 (the other host's) among them, and every one of them is marked
    assert [x['key'] for x in rows] == [10, 11, 12, 13, 14, 15]
    assert [x['key'] for x in rows if not x.get('hostUnknown')] == [10]
    last = pages[-1]
    assert last['count'] == {'value': 1, 'precision': 'lower_bound', 'unit': 'rows'}
    assert last['status'] == 'partial' and any('used by another host' in x for x in last['limitations'])


def test_events_that_carry_the_host_id_are_judged_by_it_whatever_name_a_host_has_now(env: Env) -> None:
    ids = {'esx-01.example.local': 'host-1', 'esx-02.example.local': 'host-2', 'esx-03.example.local': 'host-3'}
    for e in env.src.events_rows:
        e['hostId'], e['sourceHostId'] = ids.get(e['host']), ids.get(e['sourceHost'])
    args = {'window': WIN, 'host': 'host-1', 'limit': 1}
    pages = _page_with(env, args, lambda: _take_over_the_name(env))
    rows = [x for p in pages for x in p['facts']]
    # event 14 is host-3's by id, so it is no event of host-1 even though it now carries host-1's old name; 13 names no host
    assert [x['key'] for x in rows] == [10, 11, 12, 13, 15]
    assert [x['key'] for x in rows if x.get('hostUnknown')] == [13]
    assert pages[-1]['count'] == {'value': 4, 'precision': 'lower_bound', 'unit': 'rows'}
    # a rename of the same host, with ids, is read through as before
    env2 = Env()
    for e in env2.src.events_rows:
        e['hostId'], e['sourceHostId'] = ids.get(e['host']), ids.get(e['sourceHost'])
    renamed = _page_with(env2, args, lambda: _rename_host(env2, 'esx-renamed.example.local'))
    assert [x['key'] for p in renamed for x in p['facts']] == [10, 11, 12, 13, 15]


def test_a_name_another_host_gave_up_again_still_leaves_the_events_of_that_time_unattributed(env: Env) -> None:
    args = {'window': WIN, 'host': 'host-1', 'limit': 1}
    p1 = env.call('recent_vm_moves', args)
    _take_over_the_name(env)
    p2 = env.call('recent_vm_moves', {**args, 'cursor': p1['nextCursor']})
    assert any('is, or was while the pages were read, used by another host' in x for x in p2['limitations'])
    # host-3 gives the name up: the events of the time it held it are still not known to be host-1's
    for h in env.src.snap.hosts:
        if h['id'] == 'host-3':
            h['name'] = 'esx-03.example.local'
    pages = [p1, p2]
    while pages[-1]['nextCursor']:
        pages.append(env.call('recent_vm_moves', {**args, 'cursor': pages[-1]['nextCursor']}))
    rows = [x for p in pages for x in p['facts']]
    assert [x['key'] for x in rows] == [10, 11, 12, 13, 14, 15]
    assert [x['key'] for x in rows if not x.get('hostUnknown')] == [10]
    assert pages[-1]['count'] == {'value': 1, 'precision': 'lower_bound', 'unit': 'rows'}
    assert pages[-1]['status'] == 'partial'
    # a clean same-id rename (nobody takes the name) keeps its result
    clean = _page_with(env.__class__(), args, lambda: None)
    assert [x['key'] for p in clean for x in p['facts']] == [10, 11, 12, 13, 15]


def _set_names(env: Env, **names: str) -> None:
    for h in env.src.snap.hosts:
        if h['id'] in names:
            h['name'] = names[h['id']]


def _run_script(env: Env, steps: list[dict[str, str]]) -> list[dict[str, Any]]:
    """Pages of recent_vm_moves of host-1, one event a page; steps[i] renames hosts before page i + 2."""
    for e in env.src.events_rows:
        if e['key'] == 14:
            e['host'] = 'esx-second.example.local'
    args = {'window': WIN, 'host': 'host-1', 'limit': 1}
    pages = [env.call('recent_vm_moves', args)]
    i = 0
    while pages[-1]['nextCursor']:
        if i < len(steps):
            _set_names(env, **steps[i])
        i += 1
        pages.append(env.call('recent_vm_moves', {**args, 'cursor': pages[-1]['nextCursor']}))
    return pages


def _outcome(pages: list[dict[str, Any]]) -> tuple[Any, Any, Any]:
    rows = [x for p in pages for x in p['facts']]
    return ([x['key'] for x in rows], [x['key'] for x in rows if x.get('hostUnknown')],
            (pages[-1]['status'], pages[-1]['count']))


def test_a_name_seen_in_use_by_another_host_stays_known_when_the_host_leaves_it_and_takes_it_again() -> None:
    second = 'esx-second.example.local'
    # the host takes the second name while host-3 uses it too (page 2 sees it); then host-3 leaves, and the host goes
    # through a third name and back to the second one before event 14 (which carries only the second name) is read
    wander = _run_script(Env(), [{'host-1': second, 'host-3': second}, {'host-3': 'esx-03.example.local', 'host-1': 'esx-third.example.local'},
                                 {'host-1': second}])
    # control: the host keeps the second name all the time and host-3 leaves it after page 2
    steady = _run_script(Env(), [{'host-1': second, 'host-3': second}, {'host-3': 'esx-03.example.local'}])
    assert 14 in _outcome(wander)[1] and 14 in _outcome(steady)[1]
    assert _outcome(wander)[2] == _outcome(steady)[2] and _outcome(wander)[2][1]['precision'] == 'lower_bound'


def test_past_four_seen_names_every_hit_by_name_alone_stays_unattributed() -> None:
    e = Env()
    for k in (21, 22, 23):
        e.src.events_rows.append(ev(f'2026-01-09T{k - 14:02d}:00:00.000Z', 'VmPoweredOnEvent', 'app', 'vm-102', 'esx-01.example.local', 'prod-a', k))
    # a different name is in use by host-3 before each of five pages: the fifth seen name is more than the cursor keeps
    steps = [{'host-1': f'esx-n{i}.example.local', 'host-3': f'esx-n{i}.example.local'} for i in range(5)]
    # the last user of a name gives it up before the final pages: what was seen stays seen
    steps.append({'host-3': 'esx-03.example.local'})
    pages = _run_script(e, steps)
    rows = [x for p in pages for x in p['facts']]
    assert [x['key'] for x in rows] == [10, 11, 12, 13, 21, 22, 23, 15]
    # the rows read after the fifth name was seen are all unattributed, and the first-page name matches them by name only
    assert all(x.get('hostUnknown') for x in pages[-1]['facts']) and pages[-1]['status'] == 'partial'
    assert pages[-1]['count']['precision'] == 'lower_bound'


# ---- a refused login ----------------------------------------------------------------------------------------------

ALL_CALLS = [('resolve_vm', {'vm': 'web-01'}), ('vm_state', {'vm': 'web-01'}), ('vm_location', {'vm': 'web-01'}),
             ('host_state', {'host': 'esx-01.example.local'}), ('host_vms', {'host': 'esx-01.example.local'}),
             ('cluster_summary', {}), ('datastore_usage', {}),
             ('recent_vm_moves', {'window': {'last': '24h'}}), ('recent_tasks', {'window': {'last': '24h'}})]


@pytest.mark.parametrize('tool,args', ALL_CALLS)
def test_after_a_refused_login_every_tool_answers_source_auth_rejected_without_reading(tool: str, args: dict[str, Any]) -> None:
    e = Env()
    e.src.refused = '2026-01-09T08:00:00.000Z'
    r = e.call(tool, args)
    assert (r['status'], r['reason']['code']) == ('failed', 'source_auth_rejected')
    assert '2026-01-09T08:00:00.000Z' in r['reason']['message'] and 'restarted' in r['reason']['message'] and not r['facts']
    assert e.src.calls == []


@pytest.mark.parametrize('tool,args', ALL_CALLS)
def test_a_refusal_met_during_a_call_is_its_answer_even_when_the_tool_had_an_answer(tool: str, args: dict[str, Any]) -> None:
    e = Env()
    e.src.refuse_during = '2026-01-09T08:00:00.000Z'
    r = e.call(tool, args)
    assert (r['status'], r['reason']['code']) == ('failed', 'source_auth_rejected') and not r['facts']


# ---- rc.17: datastores above a level, cluster names offered, the window refusal names what vCenter keeps ------------

def _accessible(env: Env) -> None:
    """ds-local (90 % used) is inaccessible in the synthetic vCenter; tests of the level itself make it accessible."""
    next(d for d in env.src.snap.datastores if d['id'] == 'datastore-3')['accessible'] = True


def test_min_used_percent_an_inaccessible_datastore_is_of_unknown_usage_never_a_settled_no_rc17_r2(env: Env) -> None:
    # Codex P1-02 row 4: ds-local is inaccessible and shows the 90 % vCenter saw last
    high = env.call('datastore_usage', {'minUsedPercent': 95})
    assert (high['status'], high['coverage']['source'], high['facts']) == ('partial', 'partial', [])
    assert high['count'] == {'value': 0, 'precision': 'lower_bound', 'unit': 'rows', 'population': 'datastores at or above 95% used'}
    assert 'no datastore with a known used percent is at or above 95% used; the fullest of those is ds-a at 90% used' in high['limitations']
    assert any(x.startswith('1 datastore(s) whose used percent is not known now') and 'not known to be accessible' in x for x in high['limitations'])
    assert 'no datastore is at or above 95% used' not in ' '.join(high['limitations'])
    low = env.call('datastore_usage', {'minUsedPercent': 80})
    assert [d['name'] for d in low['facts']] == ['ds-a'] and low['count']['precision'] == 'lower_bound'
    # without the level it is listed with what vCenter saw last, as before
    plain = env.call('datastore_usage', {})
    assert 'ds-local' in [d['name'] for d in plain['facts']]
    assert 'an inaccessible datastore reports the capacity and free space vCenter saw last' in plain['limitations']


def test_min_used_percent_accessibility_not_read_is_of_unknown_usage_rc17_r3(env: Env) -> None:
    # Codex r2 diff review P1-02: summary.accessible not returned (NoPermission): ds-local's 90 % may be a last-seen value
    ds = next(d for d in env.src.snap.datastores if d['id'] == 'datastore-3')
    ds['accessible'] = None
    env.src.snap.errors = [{'kind': 'datastore', 'id': 'datastore-3', 'property': 'summary.accessible', 'fault': 'NoPermission'}]
    for floor in (80, 95):
        r = env.call('datastore_usage', {'minUsedPercent': floor})
        assert 'ds-local' not in [d['name'] for d in r['facts']], floor
        assert (r['status'], r['coverage']['source'], r['count']['precision']) == ('partial', 'partial', 'lower_bound'), floor
        assert any(x.startswith('1 datastore(s) whose used percent is not known now') for x in r['limitations']), floor
        # the read error of the datastore left out stays in the answer
        assert any('summary.accessible' in x for x in r['limitations']), floor
    # 80: ds-a (accessible, 90 %) is still listed; 95: the fullest named is only one whose usage is current
    assert [d['name'] for d in env.call('datastore_usage', {'minUsedPercent': 80})['facts']] == ['ds-a']
    high = env.call('datastore_usage', {'minUsedPercent': 95})
    assert 'no datastore with a known used percent is at or above 95% used; the fullest of those is ds-a at 90% used' in high['limitations']
    assert not any(x.startswith('no datastore is at or above') for x in high['limitations'])
    # pages keep the level and the lower bound
    p = env.call('datastore_usage', {'minUsedPercent': 0, 'limit': 1})
    assert p['count']['precision'] == 'lower_bound' and p['nextCursor']
    q = env.call('datastore_usage', {'minUsedPercent': 0, 'limit': 1, 'cursor': p['nextCursor']})
    assert q['count']['precision'] == 'lower_bound'
    # without a level it is listed, as before
    assert 'ds-local' in [d['name'] for d in env.call('datastore_usage', {})['facts']]


def test_cluster_datastores_that_cannot_be_placed_make_the_answer_partial_rc17_r2(env: Env) -> None:
    # Codex P1-02 row 3: vCenter did not return which hosts mount ds-a (the source then has no host ids for it)
    _accessible(env)
    ds = next(d for d in env.src.snap.datastores if d['id'] == 'datastore-1')
    ds['hostIds'] = []
    env.src.snap.errors = [{'kind': 'datastore', 'id': 'datastore-1', 'property': 'host', 'fault': 'NoPermission'}]
    r = env.call('datastore_usage', {'minUsedPercent': 80, 'cluster': 'prod-a'})
    assert (r['status'], r['coverage']['source'], r['facts']) == ('partial', 'partial', [])
    assert r['count']['precision'] == 'lower_bound'
    assert any(x.startswith('1 datastore(s) are not listed because vCenter did not return which hosts mount them') for x in r['limitations'])
    assert 'no datastore known to be in this cluster is at or above 80% used' in r['limitations']
    assert not any(x.startswith('no datastore is at or above') for x in r['limitations'])
    # the same gap without a level: the cluster list is partial too
    plain = env.call('datastore_usage', {'cluster': 'prod-a'})
    assert (plain['status'], plain['count']['precision']) == ('partial', 'lower_bound')
    # ds-a cannot be placed in any cluster, so prod-b cannot rule it out either
    assert env.call('datastore_usage', {'minUsedPercent': 30, 'cluster': 'prod-b'})['count']['precision'] == 'lower_bound'
    # no cluster asked (unrestricted): every datastore is in the list, nothing to place
    every = env.call('datastore_usage', {'minUsedPercent': 80})
    assert [d['name'] for d in every['facts']] == ['ds-a', 'ds-local'] and every['count']['precision'] == 'exact'


def test_cluster_a_host_without_its_cluster_leaves_its_datastores_unplaced_rc17_r2(env: Env) -> None:
    # one sure hit (ds-a in prod-a) and one datastore on a host whose cluster vCenter did not return (ds-local on host-4)
    _accessible(env)
    env.src.snap.errors = [{'kind': 'host', 'id': 'host-4', 'property': 'parent', 'fault': 'NoPermission'}]
    r = env.call('datastore_usage', {'minUsedPercent': 80, 'cluster': 'prod-a'})
    assert [d['name'] for d in r['facts']] == ['ds-a']
    assert (r['status'], r['count']['value'], r['count']['precision']) == ('partial', 1, 'lower_bound')
    assert any(x.startswith('1 datastore(s) are not listed') for x in r['limitations'])
    # across pages the count stays a lower bound
    p = env.call('datastore_usage', {'minUsedPercent': 0, 'cluster': 'prod-a', 'limit': 1})
    assert p['count']['precision'] == 'lower_bound'


def test_cluster_with_no_host_and_no_gap_is_an_exact_zero_rc17_r2(env: Env) -> None:
    env.src.snap.clusters.append({'id': 'domain-c9', 'name': 'empty', 'drsEnabled': False, 'drsBehavior': None, 'haEnabled': False})
    r = env.call('datastore_usage', {'minUsedPercent': 80, 'cluster': 'empty'})
    assert (r['status'], r['facts'], r['count']['value'], r['count']['precision']) == ('ok', [], 0, 'exact')


def test_cluster_gap_outside_a_restricted_callers_view_is_told_without_names_or_counts_rc17_r2(env: Env) -> None:
    _accessible(env)
    ds = next(d for d in env.src.snap.datastores if d['id'] == 'datastore-2')
    ds['hostIds'] = []
    env.src.snap.errors = [{'kind': 'datastore', 'id': 'datastore-2', 'property': 'host', 'fault': 'NoPermission'}]
    for args in ({'minUsedPercent': 95}, {'minUsedPercent': 95, 'cluster': 'prod-a'}, {}):
        r = env.call('datastore_usage', args, 'prod-a-team')
        assert (r['status'], r['count']['precision']) == ('partial', 'lower_bound'), args
        assert ("vCenter did not say where some datastores or hosts belong, so datastores of the caller's clusters may be "
                'missing from this list') in r['limitations']
        text = json.dumps(r)
        assert 'ds-b' not in text and 'datastore-2' not in text and '1 datastore' not in text, args
    # no gap anywhere: the restricted answer is as before
    env.src.snap.errors = []
    ds['hostIds'] = ['host-3']
    assert env.call('datastore_usage', {'minUsedPercent': 95}, 'prod-a-team')['count']['precision'] == 'exact'

def test_min_used_percent_lists_only_datastores_at_or_above_the_level_rc17(env: Env) -> None:
    _accessible(env)
    r = env.call('datastore_usage', {'minUsedPercent': 50})
    assert r['status'] == 'ok', r
    assert [d['name'] for d in r['facts']] == ['ds-a', 'ds-local']
    assert r['count'] == {'value': 2, 'precision': 'exact', 'unit': 'rows', 'population': 'datastores at or above 50% used'}
    # the level itself is in (at or above); 0 lists every datastore with a known usage
    assert [d['name'] for d in env.call('datastore_usage', {'minUsedPercent': 90})['facts']] == ['ds-a', 'ds-local']
    assert [d['name'] for d in env.call('datastore_usage', {'minUsedPercent': 0})['facts']] == ['ds-a', 'ds-local', 'ds-b']
    assert [d['name'] for d in env.call('datastore_usage', {'minUsedPercent': 30, 'cluster': 'prod-b'})['facts']] == ['ds-b']
    assert env.call('datastore_usage', {'minUsedPercent': 80.5})['count']['population'] == 'datastores at or above 80.5% used'
    # a restricted caller: only its datastores
    assert [d['name'] for d in env.call('datastore_usage', {'minUsedPercent': 30}, 'prod-a-team')['facts']] == ['ds-a']
    # without the argument nothing changes: no population, every datastore
    plain = env.call('datastore_usage', {})
    assert 'population' not in plain['count'] and len(plain['facts']) == 3


def test_min_used_percent_with_none_at_the_level_states_the_fullest_rc17(env: Env) -> None:
    _accessible(env)
    r = env.call('datastore_usage', {'minUsedPercent': 95})
    assert (r['status'], r['facts'], r['nextCursor']) == ('ok', [], None)
    assert r['count'] == {'value': 0, 'precision': 'exact', 'unit': 'rows', 'population': 'datastores at or above 95% used'}
    # ds-a and ds-local are both 90 %: the name breaks the tie, as in the row order
    assert 'no datastore is at or above 95% used; the fullest is ds-a at 90% used' in r['limitations']
    lim = env.call('datastore_usage', {'minUsedPercent': 95, 'cluster': 'prod-b'})
    assert 'no datastore is at or above 95% used; the fullest is ds-b at 40% used' in lim['limitations']
    # a restricted caller hears only of its own datastores
    mine = env.call('datastore_usage', {'minUsedPercent': 95}, 'prod-a-team')
    assert 'no datastore is at or above 95% used; the fullest is ds-a at 90% used' in mine['limitations']
    assert 'ds-b' not in json.dumps(mine) and 'ds-local' not in json.dumps(mine)
    # a level that some datastores reach says nothing of the fullest
    assert not any('the fullest is' in x for x in env.call('datastore_usage', {'minUsedPercent': 50})['limitations'])


def test_min_used_percent_leaves_out_unknown_usage_and_counts_it_rc17(env: Env) -> None:
    _accessible(env)
    next(d for d in env.src.snap.datastores if d['id'] == 'datastore-2')['capacityBytes'] = 0
    r = env.call('datastore_usage', {'minUsedPercent': 30})
    assert [d['name'] for d in r['facts']] == ['ds-a', 'ds-local']
    assert (r['status'], r['coverage']['source']) == ('partial', 'partial')
    assert r['count']['precision'] == 'lower_bound' and r['count']['value'] == 2
    assert ('1 datastore(s) whose used percent is not known now (no free space reported, or not known to be accessible: vCenter keeps the '
            'last value it saw) are not listed, so it is not known whether they are at or above 30%') in r['limitations']
    none = env.call('datastore_usage', {'minUsedPercent': 95})
    assert 'no datastore with a known used percent is at or above 95% used; the fullest of those is ds-a at 90% used' in none['limitations']
    assert none['status'] == 'partial' and none['count'] == {'value': 0, 'precision': 'lower_bound', 'unit': 'rows',
                                                             'population': 'datastores at or above 95% used'}
    # without the argument the datastore of unknown usage is listed last, as before
    assert [d['name'] for d in env.call('datastore_usage', {})['facts']] == ['ds-a', 'ds-local', 'ds-b']
    # no datastore with a known usage: no fullest is named
    for d in env.src.snap.datastores:
        d['freeBytes'] = None
    allgone = env.call('datastore_usage', {'minUsedPercent': 10})
    assert 'no datastore with a known used percent is at or above 10% used' in allgone['limitations']
    assert '3 datastore(s) whose used percent is not known' in ' '.join(allgone['limitations'])


def test_min_used_percent_read_errors_of_datastores_left_out_do_not_touch_the_answer_rc17(env: Env) -> None:
    _accessible(env)
    env.src.snap.errors = [{'kind': 'datastore', 'id': 'datastore-2', 'property': 'summary.type', 'fault': 'NoPermission'}]
    assert env.call('datastore_usage', {'minUsedPercent': 50})['status'] == 'ok'
    assert env.call('datastore_usage', {'minUsedPercent': 30})['status'] == 'partial'
    assert env.call('datastore_usage', {})['status'] == 'partial'


def test_min_used_percent_pages_with_the_filter_bound_in_the_cursor_rc17(env: Env) -> None:
    _accessible(env)
    p = env.call('datastore_usage', {'minUsedPercent': 50, 'limit': 1})
    assert [d['name'] for d in p['facts']] == ['ds-a'] and p['nextCursor']
    q = env.call('datastore_usage', {'minUsedPercent': 50, 'limit': 1, 'cursor': p['nextCursor']})
    assert [d['name'] for d in q['facts']] == ['ds-local'] and q['nextCursor'] is None
    assert q['count']['value'] == 2
    # the cursor of one level does not continue another level, or the unfiltered list, and the other way round
    for other in ({'minUsedPercent': 40, 'limit': 1}, {'limit': 1}):
        bad = env.call('datastore_usage', {**other, 'cursor': p['nextCursor']})
        assert bad['reason']['code'] == 'cursor_mismatch', other
    u = env.call('datastore_usage', {'limit': 1})
    assert env.call('datastore_usage', {'minUsedPercent': 50, 'limit': 1, 'cursor': u['nextCursor']})['reason']['code'] == 'cursor_mismatch'


@pytest.mark.parametrize('value,code', [(-1, 'out_of_range'), (101, 'out_of_range'), (100.01, 'out_of_range'),
                                        ('x', 'invalid_type'), ('80', 'invalid_type'), (True, 'invalid_type'),
                                        (None, 'invalid_type')])
def test_min_used_percent_out_of_range_or_not_a_number_is_refused_before_reading_rc17(env: Env, value: Any, code: str) -> None:
    r = env.call('datastore_usage', {'minUsedPercent': value})
    assert (r['status'], r['reason']['code']) == ('invalid_param', code)
    assert env.src.calls == []


def test_min_used_percent_is_in_the_schema_and_description_rc17() -> None:
    d = Env().defs['datastore_usage']
    assert d.input_schema['properties']['minUsedPercent']['minimum'] == 0
    assert d.input_schema['properties']['minUsedPercent']['maximum'] == 100
    assert 'To ask for datastores above a level, use minUsedPercent.' in d.description


@pytest.mark.parametrize('tool', ['datastore_usage', 'cluster_summary'])
def test_a_cluster_not_found_lists_the_cluster_names_the_caller_may_see_rc17(env: Env, tool: str) -> None:
    r = env.call(tool, {'cluster': 'prod-c'})
    assert (r['status'], r['reason']['code']) == ('not_found', 'not_in_inventory')
    assert r['reason']['message'] == 'no cluster visible to this server has this name; clusters visible to this caller: prod-a, prod-b'
    lim = env.call(tool, {'cluster': 'prod-b'}, 'prod-a-team')
    assert lim['reason']['message'] == 'no cluster visible to this server has this name; clusters visible to this caller: prod-a'
    assert 'prod-b' not in lim['reason']['message']


@pytest.mark.parametrize('tool', ['datastore_usage', 'cluster_summary'])
def test_a_cluster_not_found_names_at_most_twenty_clusters_rc17(env: Env, tool: str) -> None:
    env.src.snap.clusters = [{'id': f'domain-c{i}', 'name': f'c-{i:02d}'} for i in range(25)] + [{'id': 'domain-cx', 'name': None}]
    msg = env.call(tool, {'cluster': 'nope'})['reason']['message']
    assert msg == ('no cluster visible to this server has this name; clusters visible to this caller: '
                   + ', '.join(f'c-{i:02d}' for i in range(20)) + ' and 5 more')
    env.src.snap.clusters = [{'id': f'domain-c{i}', 'name': f'c-{i:02d}'} for i in range(20)]
    assert env.call(tool, {'cluster': 'nope'})['reason']['message'].endswith('c-18, c-19')
    env.src.snap.clusters = []
    assert env.call(tool, {'cluster': 'nope'})['reason']['message'] == \
        'no cluster visible to this server has this name; this caller sees no cluster'


def test_datastores_of_a_cluster_without_hosts_are_an_empty_answer_rc17(env: Env) -> None:
    env.src.snap.clusters.append({'id': 'domain-c3', 'name': 'empty-c'})
    r = env.call('datastore_usage', {'cluster': 'EMPTY-C'})
    assert (r['status'], r['facts'], r['count']['value']) == ('ok', [], 0)


WINDOW_ONLY = 'the window may be at most 31 days'


def test_a_window_too_long_names_from_when_vcenter_keeps_events_rc17(env: Env) -> None:
    r = env.call('recent_vm_moves', {'window': {'last': '40d'}})
    assert (r['status'], r['reason']['code']) == ('invalid_param', 'window_too_long')
    assert r['reason']['message'] == (f'{WINDOW_ONLY}; vCenter keeps history only from 2025-12-01T00:00:00.000Z; events '
                                      'before that are not known')
    # one read, of the oldest record alone; the inventory is not read
    assert env.src.calls == [('oldest_kept', 'events')]
    # tasks have their own retention
    env.src.oldest_tasks = '2025-12-20T00:00:00.000Z'
    env.src.calls.clear()
    t = env.call('recent_tasks', {'window': {'start': '2025-11-01T00:00:00Z', 'end': '2026-01-09T00:00:00Z'}})
    assert t['reason']['message'] == (f'{WINDOW_ONLY}; vCenter keeps history only from 2025-12-20T00:00:00.000Z; tasks '
                                      'before that are not known')
    assert env.src.calls == [('oldest_kept', 'tasks')]
    env.src.oldest = None
    assert env.call('recent_vm_moves', {'window': {'last': '40d'}})['reason']['message'] == \
        f'{WINDOW_ONLY}; vCenter keeps no events at all'


@pytest.mark.parametrize('tool', ['recent_vm_moves', 'recent_tasks'])
def test_a_limited_caller_gets_the_window_refusal_as_before_without_a_read_rc17(env: Env, tool: str) -> None:
    r = env.call(tool, {'window': {'last': '40d'}}, 'prod-a-team')
    assert (r['reason']['code'], r['reason']['message']) == ('window_too_long', WINDOW_ONLY)
    assert env.src.calls == []
    assert '2025-12-01' not in json.dumps(r)


@pytest.mark.parametrize('change', [
    lambda s: setattr(s, 'fail', ToolError('failed', 'source_unreachable', 'synthetic')),
    lambda s: setattr(s, 'fail', ToolError('failed', 'timeout', 'synthetic')),
    lambda s: setattr(s, 'fail', RuntimeError('vmware_soap_session=SECRET')),
    lambda s: setattr(s, 'oldest_read', False),
])
def test_a_failed_oldest_read_leaves_the_window_refusal_as_it_was_rc17(env: Env, change: Any) -> None:
    change(env.src)
    r = env.call('recent_vm_moves', {'window': {'last': '40d'}})
    assert (r['status'], r['reason']['code'], r['reason']['message']) == ('invalid_param', 'window_too_long', WINDOW_ONLY)
    assert 'SECRET' not in json.dumps(r)


def test_a_slow_oldest_read_leaves_the_window_refusal_as_it_was_in_time_rc17() -> None:
    e = Env(toolTimeoutMs=1000)
    e.src.delay = 1.5
    r = e.call('recent_vm_moves', {'window': {'last': '40d'}})
    assert (r['status'], r['reason']['code'], r['reason']['message']) == ('invalid_param', 'window_too_long', WINDOW_ONLY)


def test_a_refused_login_met_on_the_oldest_read_is_the_answer_rc17(env: Env) -> None:
    env.src.refuse_during = '2026-01-09T08:00:00.000Z'
    r = env.call('recent_vm_moves', {'window': {'last': '40d'}})
    assert (r['status'], r['reason']['code']) == ('failed', 'source_auth_rejected')


def test_other_window_errors_and_later_pages_read_nothing_more_rc17(env: Env) -> None:
    r = env.call('recent_vm_moves', {'window': {'start': '2026-01-09T00:00:00', 'end': '2026-01-10T00:00:00Z'}})
    assert r['reason']['code'] == 'invalid_window' and env.src.calls == []


HINT = 'only VMs are looked up here; datastores are read with datastore_usage and clusters with cluster_summary'


@pytest.mark.parametrize('tool', ['resolve_vm', 'vm_location', 'vm_state'])
def test_a_vm_not_found_says_where_datastores_and_clusters_are_read_rc17(env: Env, tool: str) -> None:
    for name in ('ds-a', 'prod-a'):
        r = env.call(tool, {'vm': name})
        assert (r['status'], r['reason']['code']) == ('not_found', 'not_in_inventory')
        assert r['reason']['message'].endswith(f'; {HINT}') and 'says nothing' in r['reason']['message']
    # a VM that is found has no such words
    assert HINT not in json.dumps(env.call(tool, {'vm': 'web-01'}))
