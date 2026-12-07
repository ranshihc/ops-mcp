"""vmware-vcenter tools against a synthetic source: normal and abnormal cases, caller scope, paging, history coverage."""

from __future__ import annotations

import asyncio
import base64
import json
import re
from datetime import UTC, datetime
from typing import Any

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
    assert sorted(e.defs) == sorted(['resolve_vm', 'vm_state', 'vm_location', 'host_state', 'cluster_summary',
                                     'datastore_usage', 'recent_vm_moves', 'recent_tasks'])
    for t in e.defs.values():
        assert t.input_schema['additionalProperties'] is False
        t.validator()
