"""windows-host tools against synthetic hosts: normal and abnormal cases, caller scope, groups and cursors, the size limit,
lower bounds, one host failing, and what is sent to the hosts."""

from __future__ import annotations

import asyncio
import json
from datetime import UTC, datetime
from typing import Any

import pytest
from fake_host import NOW, FakeHosts, disk_data, down, events_data, services_data, uptime_data
from helpers import TOKEN_ALL, assert_schema, sha256_hex, temp_dir

from ops_mcp_shared import make_runtime, run_tool, to_caller
from ops_mcp_windows_host import tools as tools_mod
from ops_mcp_windows_host.client import OPS, PARAMS
from ops_mcp_windows_host.config import WindowsHostConfig

HOSTS = {f'web-{i:02d}': {'address': f'web-{i:02d}.example.local'} for i in range(1, 4)} | {'db-01': {'address': 'db-01.example.local'}}


def config(d, max_bytes: int | None = None, **extra: Any) -> WindowsHostConfig:
    (d / 'cursor.key').write_text('k' * 48, encoding='utf-8')
    (d / 'pw').write_text('x' * 12, encoding='utf-8')
    raw: dict[str, Any] = {
        'common': {
            'cursorKeyFile': str(d / 'cursor.key'), 'auditFile': str(d / 'audit.jsonl'),
            'callers': [
                {'name': 'all', 'tokenSha256': sha256_hex(TOKEN_ALL), 'tools': ['*'], 'scopes': {'hosts': ['*']}},
                {'name': 'web-team', 'tokenSha256': 'a' * 64, 'tools': ['uptime', 'services'], 'scopes': {'hosts': ['web-*']}},
                {'name': 'none', 'tokenSha256': 'b' * 64, 'tools': ['*'], 'scopes': {}},
            ],
        },
        'winrm': {'username': 'EXAMPLE\\opsmcp', 'passwordFile': str(d / 'pw')},
        'hosts': HOSTS,
        'groups': {'web': ['web-01', 'web-02', 'web-03'], 'all': ['web-01', 'web-02', 'web-03', 'db-01']},
        'toolTimeoutMs': 5000,
    }
    if max_bytes is not None:
        raw['common']['maxResponseBytes'] = max_bytes
    raw.update(extra)
    return WindowsHostConfig.model_validate(raw)


class Env:
    def __init__(self, **extra: Any) -> None:
        self.dir = temp_dir()
        self.cfg = config(self.dir, **extra)
        self.api = FakeHosts()
        self.rt = make_runtime(self.cfg.common)
        self.defs = {t.name: t for t in tools_mod.Tools(self.cfg, self.api).defs()}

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


def rows(r: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {f['host']: f for f in r['facts']}


# ---- uptime ---------------------------------------------------------------------------------------------------------

def test_uptime_gives_uptime_memory_clock_and_a_pending_restart(env: Env) -> None:
    env.api.replies[('web-01', 'uptime')] = uptime_data(boot_hours_ago=50.5, load=37.5, reboot=True, skew_s=3)
    r = env.call('uptime', {'hosts': ['web-01']})
    assert r['status'] == 'ok' and r['coverage']['source'] == 'full'
    f = r['facts'][0]
    assert f['host'] == 'web-01' and f['status'] == 'ok'
    # the uptime is the host's own clock minus its boot time, so a host clock that is 3 s ahead adds 3 s to it
    assert f['uptimeSeconds'] == int(50.5 * 3600) + 3 and f['bootedAt'] == '2026-01-08T09:30:00.000Z'
    assert f['cpus'] == 8 and f['cpuLoadPercent'] == 37.5 and f['rebootPending'] is True
    assert f['memory'] == {'totalBytes': 16 * 1024 ** 3, 'freeBytes': 4 * 1024 ** 3, 'usedPercent': 75.0}
    assert f['os'].startswith('Microsoft Windows Server') and f['osBuild'] == '20348'
    # the clock offset is the host's "now" minus ours at the middle of the exchange (the fake answers at once)
    assert f['clockOffsetSeconds'] == 3
    assert r['time']['kind'] == 'snapshot' and r['count'] == {'value': 1, 'precision': 'exact', 'unit': 'hosts answered', 'population': 'this call'}
    assert env.api.calls == [('web-01', 'uptime', {})]


def test_uptime_keeps_unknown_values_as_null_not_zero(env: Env) -> None:
    env.api.replies[('web-01', 'uptime')] = uptime_data(load=None, reboot=None)
    f = env.call('uptime', {'hosts': ['web-01']})['facts'][0]
    assert f['cpuLoadPercent'] is None and f['rebootPending'] is None


@pytest.mark.parametrize('bad', [{}, {'now': 'x'}, {**uptime_data(), 'cpus': -1}, {**uptime_data(), 'cpuLoadPercent': 250}, {**uptime_data(), 'rebootPending': 'yes'}])
def test_a_reply_that_is_not_in_the_expected_form_is_source_shape(env: Env, bad: dict[str, Any]) -> None:
    env.api.replies[('web-01', 'uptime')] = bad
    r = env.call('uptime', {'hosts': ['web-01']})
    assert r['status'] == 'failed' and r['reason']['code'] == 'source_shape'


def test_fields_the_endpoint_adds_are_not_passed_on(env: Env) -> None:
    env.api.replies[('web-01', 'uptime')] = {**uptime_data(), 'secret': 'password=abc123', 'rootPath': 'C:\\x'}
    f = env.call('uptime', {'hosts': ['web-01']})['facts'][0]
    assert 'secret' not in f and 'rootPath' not in f and 'abc123' not in str(f)


# ---- services -------------------------------------------------------------------------------------------------------

def test_services_default_is_the_problem_list_with_counts(env: Env) -> None:
    r = env.call('services', {'hosts': ['web-01']})
    f = r['facts'][0]
    assert env.api.calls == [('web-01', 'services', {'State': 'problem'})]
    assert f['stateAsked'] == 'problem' and f['counts'] == {'total': 120, 'running': 100, 'stopped': 20, 'other': 0, 'autoNotRunning': 6}
    assert f['matching'] == 6 and len(f['services']) == 6 and f['servicesOmitted'] == 0
    assert f['services'][0] == {'name': 'Svc000', 'displayName': 'Example service 0', 'state': 'Stopped', 'startMode': 'Auto', 'delayedStart': True, 'exitCode': 1066}
    assert any('exitCode' in x for x in r['limitations'])


def test_services_pass_the_state_and_name_and_list_at_most_max_rows() -> None:
    e = Env(maxRows=3)
    e.api.replies[('web-01', 'services')] = services_data(n=7)
    r = e.call('services', {'hosts': ['web-01'], 'state': 'all', 'name': 'Svc*'})
    f = r['facts'][0]
    assert e.api.calls == [('web-01', 'services', {'State': 'all', 'Name': 'Svc*'})]
    assert f['nameAsked'] == 'Svc*' and len(f['services']) == 3 and f['servicesOmitted'] == 4 and f['matching'] == 7
    assert f['counts']['total'] == 120


@pytest.mark.parametrize('args,code', [
    ({'state': 'failed'}, 'invalid_enum'),
    ({'name': 'a b'}, 'invalid_text'),
    ({'name': 'x;calc'}, 'invalid_text'),
    ({'name': 'a' * 101}, 'invalid_text'),
    ({'extra': 1}, 'invalid_type'),
])
def test_services_refuse_a_value_that_is_not_a_fixed_form(env: Env, args: dict[str, Any], code: str) -> None:
    r = env.call('services', {'hosts': ['web-01'], **args})
    assert r['status'] == 'invalid_param' and r['reason']['code'] == code
    assert env.api.calls == []


def test_a_service_without_a_start_type_is_a_normal_row(env: Env) -> None:
    # a real Windows host reports 'Unknown' for a few built-in services (found by running the function on Windows 11)
    d = services_data(n=2)
    d['rows'][1]['startMode'] = 'Unknown'
    env.api.replies[('web-01', 'services')] = d
    f = env.call('services', {'hosts': ['web-01']})['facts'][0]
    assert len(f['services']) == 2 and 'unreadableRows' not in f and f['services'][1]['startMode'] == 'Unknown'


def test_a_service_row_that_cannot_be_read_is_counted_not_guessed(env: Env) -> None:
    d = services_data(n=2)
    d['rows'][1]['state'] = 'Exploded'
    env.api.replies[('web-01', 'services')] = d
    f = env.call('services', {'hosts': ['web-01']})['facts'][0]
    assert len(f['services']) == 1 and f['unreadableRows'] == 1


# ---- disk_usage -----------------------------------------------------------------------------------------------------

def test_disk_usage_lists_the_fullest_first_and_counts_what_it_skips(env: Env) -> None:
    f = env.call('disk_usage', {'hosts': ['web-01']})['facts'][0]
    assert [v['mount'] for v in f['volumes']] == ['D:\\', 'C:\\', 'E:\\data\\']
    assert [v['usedPercent'] for v in f['volumes']] == [90.0, 80.0, 50.0]
    assert f['volumesListed'] == 3 and f['volumesWithoutMountPoint'] == 2 and f['volumesMatching'] == 3
    assert f['volumes'][1]['sizeBytes'] == 100 * 1024 ** 3 and f['volumes'][1]['freeBytes'] == 20 * 1024 ** 3


def test_disk_usage_can_ask_only_for_the_full_ones(env: Env) -> None:
    f = env.call('disk_usage', {'hosts': ['web-01'], 'min_used_percent': 75})['facts'][0]
    assert [v['mount'] for v in f['volumes']] == ['D:\\', 'C:\\'] and f['volumesMatching'] == 2 and f['volumesListed'] == 3


def test_disk_usage_refuses_a_percent_out_of_range(env: Env) -> None:
    assert env.call('disk_usage', {'hosts': ['web-01'], 'min_used_percent': 101})['reason']['code'] == 'out_of_range'


def test_disk_rows_that_are_impossible_are_source_shape(env: Env) -> None:
    env.api.replies[('web-01', 'disk')] = {'volumes': 1, 'skipped': 0, 'rows': [{'mount': 'C:\\', 'fs': 'NTFS', 'size': 10, 'free': 50}]}
    assert env.call('disk_usage', {'hosts': ['web-01']})['reason']['code'] == 'source_shape'


# ---- installed_updates ----------------------------------------------------------------------------------------------

def test_installed_updates_answers_for_named_kbs_and_says_when_one_is_missing(env: Env) -> None:
    f = env.call('installed_updates', {'hosts': ['web-01'], 'kbs': ['kb5034441', 'KB5000000']})['facts'][0]
    assert f['updates'] == [{'kb': 'KB5034441', 'installed': True, 'installedOn': '2026-01-05'},
                            {'kb': 'KB5000000', 'installed': False, 'installedOn': None}]
    assert f['updatesOnHost'] == 5 and f['newestInstalledOn'] == '2026-01-09' and f['datesUnknown'] == 0


def test_installed_updates_without_kbs_lists_the_recent_ones_newest_first(env: Env) -> None:
    r = env.call('installed_updates', {'hosts': ['web-01'], 'since_days': 30})
    f = r['facts'][0]
    # "today" of the answer is the real clock, so only the dates that are always old or always in the window are checked here
    assert f['sinceDays'] == 30 and f['updatesMatching'] == len(f['updates'])
    assert all(u['installedOn'] for u in f['updates']) and f['updates'] == sorted(f['updates'], key=lambda u: (u['installedOn'], u['kb']), reverse=True)
    assert any('not every kind of update' in x for x in r['limitations'])


def test_installed_updates_since_days_picks_by_date(monkeypatch: pytest.MonkeyPatch) -> None:
    from datetime import UTC, datetime
    e = Env()

    class Clock(datetime):
        @classmethod
        def now(cls, tz=None):  # noqa: ANN001
            return datetime(2026, 1, 10, 12, 0, tzinfo=UTC)

    monkeypatch.setattr(tools_mod, 'datetime', Clock)
    f = e.call('installed_updates', {'hosts': ['web-01'], 'since_days': 7})['facts'][0]
    assert [u['kb'] for u in f['updates']] == ['KB5029999', 'KB5034441']
    assert f['updatesMatching'] == 2
    wide = e.call('installed_updates', {'hosts': ['web-01'], 'since_days': 90})['facts'][0]
    assert [u['kb'] for u in wide['updates']] == ['KB5029999', 'KB5034441', 'KB5030000', 'KB5033118']   # the newest first


@pytest.mark.parametrize('args,code', [
    ({'kbs': ['KB5034441'], 'since_days': 5}, 'invalid_filter'),
    ({'kbs': ['5034441']}, 'invalid_text'),
    ({'kbs': ['KB1']}, 'invalid_text'),
    ({'kbs': []}, 'out_of_range'),
    ({'since_days': 0}, 'out_of_range'),
    ({'since_days': 400}, 'out_of_range'),
])
def test_installed_updates_refuse_what_is_not_a_fixed_form(env: Env, args: dict[str, Any], code: str) -> None:
    r = env.call('installed_updates', {'hosts': ['web-01'], **args})
    assert r['status'] == 'invalid_param' and r['reason']['code'] == code
    assert env.api.calls == []


# ---- event_log_summary ----------------------------------------------------------------------------------------------

def test_event_log_summary_counts_by_level_provider_and_id_and_widens_the_window_outward(env: Env) -> None:
    r = env.call('event_log_summary', {'hosts': ['web-01'], 'window': {'start': '2026-01-10T11:00:00.400Z', 'end': '2026-01-10T11:59:59.200Z'}})
    assert env.api.calls[0][1] == 'events'
    p = env.api.calls[0][2]
    # whole seconds, down for the start and up for the end
    assert p['StartUtc'] == '2026-01-10T11:00:00' and p['EndUtc'] == '2026-01-10T12:00:00'
    assert p['Log'] == 'System' and p['Level'] == 'error' and p['Max'] == 1000 and p['Samples'] == 5 and 'Provider' not in p
    f = r['facts'][0]
    assert f['eventsCounted'] == 2 and f['entriesAreLowerBound'] is False   # the event 61 minutes ago is outside the window
    assert f['byLevel'] == {'critical': 0, 'error': 2, 'warning': 0}
    assert f['topProviders'] == [{'provider': 'Service Control Manager', 'count': 2}]
    assert f['topEvents'] == [{'provider': 'Service Control Manager', 'eventId': 7034, 'count': 2}]
    assert f['newest'] == '2026-01-10T11:55:00.000Z' and f['oldestRead'] == '2026-01-10T11:30:00.000Z'
    assert r['time']['kind'] == 'window' and r['time']['window']['timezone'] == 'UTC'


def test_events_outside_the_exact_window_are_dropped_even_inside_the_widened_second(env: Env) -> None:
    # the host is asked from 10:30:00 (widened down) but the window starts at 10:30:00.400; an event at 10:30:00.100 is not in it
    d = {'events': [{'t': '2026-01-10T10:30:00.1000000Z', 'l': 2, 'id': 1, 'p': 'X'}, {'t': '2026-01-10T10:30:01.0000000Z', 'l': 2, 'id': 1, 'p': 'X'}],
         'providerFound': True}
    env.api.replies[('web-01', 'events')] = d
    f = env.call('event_log_summary', {'hosts': ['web-01'], 'window': {'start': '2026-01-10T10:30:00.400Z', 'end': '2026-01-10T11:00:00Z'}})['facts'][0]
    assert f['eventsCounted'] == 1


def test_event_log_summary_samples_are_masked_cut_and_only_in_source_text() -> None:
    e = Env(messageBytes=60)
    e.api.replies[('web-01', 'events')] = events_data([5, 30], text='login failed password=hunter2 for user ' + 'x' * 200, samples=2)
    f = e.call('event_log_summary', {'hosts': ['web-01']})['facts'][0]
    samples = f['sourceText']['samples']
    assert len(samples) == 2 and samples[0]['provider'] == 'Service Control Manager' and samples[0]['eventId'] == 7034
    assert 'hunter2' not in str(f) and '[REDACTED]' in samples[0]['message'] and len(samples[0]['message'].encode()) <= 60
    assert 'message' not in {k for k in f if k != 'sourceText'}


def test_without_source_text_no_message_is_asked_for_or_returned() -> None:
    e = Env(sourceText=False)
    e.api.replies[('web-01', 'events')] = events_data([5], samples=1)
    r = e.call('event_log_summary', {'hosts': ['web-01']})
    assert e.api.calls[0][2]['Samples'] == 0
    assert 'sourceText' not in r['facts'][0] and not any('sourceText holds' in x for x in r['limitations'])


def test_the_event_limit_makes_the_counts_a_lower_bound() -> None:
    e = Env(eventsMaxEvents=10)
    e.api.replies[('web-01', 'events')] = events_data(list(range(1, 11)))
    r = e.call('event_log_summary', {'hosts': ['web-01']})
    f = r['facts'][0]
    assert f['eventsCounted'] == 10 and f['entriesAreLowerBound'] is True
    assert r['status'] == 'partial' and r['coverage']['truncated']['byRows'] is True


def test_an_event_provider_the_host_does_not_have_is_said_not_counted_as_zero(env: Env) -> None:
    env.api.replies[('web-01', 'events')] = events_data([], found=False)
    r = env.call('event_log_summary', {'hosts': ['web-01'], 'provider': 'No Such Provider'})
    f = r['facts'][0]
    assert f['providerFound'] is False and f['eventsCounted'] == 0 and 'no event provider' in f['notes'][0]
    assert r['status'] == 'partial' and env.api.calls[0][2]['Provider'] == 'No Such Provider'


def test_no_events_at_all_is_a_complete_answer(env: Env) -> None:
    env.api.replies[('web-01', 'events')] = events_data([])
    r = env.call('event_log_summary', {'hosts': ['web-01']})
    assert r['status'] == 'ok' and r['facts'][0]['eventsCounted'] == 0 and r['facts'][0]['entriesAreLowerBound'] is False


def test_unreadable_event_rows_make_it_partial_and_a_lower_bound(env: Env) -> None:
    d = events_data([5])
    d['events'].append({'t': 'yesterday', 'l': 2, 'id': 1, 'p': 'X'})
    env.api.replies[('web-01', 'events')] = d
    r = env.call('event_log_summary', {'hosts': ['web-01']})
    f = r['facts'][0]
    assert f['unreadableRows'] == 1 and f['entriesAreLowerBound'] is True and r['status'] == 'partial'


@pytest.mark.parametrize('args,code', [
    ({'log': 'Security'}, 'invalid_enum'),
    ({'level': 'info'}, 'invalid_enum'),
    ({'provider': 'a;b'}, 'invalid_text'),
    ({'provider': 'Evil*'}, 'invalid_text'),
    ({'window': {'last': '9d'}}, 'window_too_long'),
    ({'window': {'last': 'soon'}}, 'invalid_text'),
    ({'window': {'start': '2026-01-10T10:00:00Z'}}, 'invalid_window'),
])
def test_event_log_summary_refuses_what_is_not_a_fixed_form(env: Env, args: dict[str, Any], code: str) -> None:
    r = env.call('event_log_summary', {'hosts': ['web-01'], **args})
    assert r['status'] == 'invalid_param' and r['reason']['code'] == code
    assert env.api.calls == []


def test_the_window_of_the_first_call_is_kept_across_the_parts_of_one_question(monkeypatch: pytest.MonkeyPatch) -> None:
    e = Env(maxBatchTargets=1)
    first = e.call('event_log_summary', {'group': 'web', 'window': {'last': '2h'}})
    assert first['nextCursor']
    p1 = e.api.calls[0][2]
    # five minutes later (inside the cursor's life) the same cursor still reads the same window, not the last two hours from now
    monkeypatch.setattr(tools_mod, 'now_ms', lambda: NOW + 300_000)
    second = e.call('event_log_summary', {'group': 'web', 'window': {'last': '2h'}, 'cursor': first['nextCursor']})
    p2 = e.api.calls[1][2]
    assert (p2['StartUtc'], p2['EndUtc']) == (p1['StartUtc'], p1['EndUtc'])
    assert second['time']['window']['effective'] == first['time']['window']['effective']


# ---- hosts, groups, scope, cursors ----------------------------------------------------------------------------------

def test_a_group_is_read_in_parts_and_the_cursor_continues_after_the_last_host() -> None:
    e = Env(maxBatchTargets=2)
    a = e.call('uptime', {'group': 'all'})
    assert [f['host'] for f in a['facts']] == ['web-01', 'web-02'] and a['nextCursor'] and a['status'] == 'partial'
    assert a['coverage']['targets'] == {'asked': 4, 'queried': 2, 'failed': 0, 'notAttempted': 2}
    b = e.call('uptime', {'group': 'all', 'cursor': a['nextCursor']})
    assert [f['host'] for f in b['facts']] == ['web-03', 'db-01'] and b['nextCursor'] is None and b['status'] == 'ok'


def test_a_cursor_belongs_to_one_question() -> None:
    e = Env(maxBatchTargets=2)
    a = e.call('uptime', {'group': 'all'})
    assert e.call('uptime', {'group': 'web', 'cursor': a['nextCursor']})['reason']['code'] == 'cursor_mismatch'
    assert e.call('services', {'group': 'all', 'cursor': a['nextCursor']})['reason']['code'] == 'cursor_mismatch'
    assert e.call('uptime', {'group': 'all', 'cursor': a['nextCursor'][:-3] + 'abc'})['reason']['code'] == 'cursor_invalid'
    assert e.call('uptime', {'group': 'all', 'cursor': 'x'})['reason']['code'] == 'cursor_invalid'


def test_a_cursor_is_refused_when_the_hosts_the_caller_may_read_have_changed() -> None:
    e = Env(maxBatchTargets=2)
    a = e.call('uptime', {'group': 'all'})
    # the same question, but the group now has other members (a configuration change between two calls)
    e.cfg.groups['all'].remove('db-01')
    r = e.call('uptime', {'group': 'all', 'cursor': a['nextCursor']})
    assert r['status'] == 'invalid_param' and r['reason']['code'] == 'cursor_mismatch'


def test_a_host_name_is_matched_without_regard_to_case_and_answered_under_its_registered_name() -> None:
    e = Env(hosts={'Web-A1': {'address': 'web-a1.example.local'}, 'db-01': {'address': 'db-01.example.local'}}, groups={})
    r = e.call('uptime', {'hosts': ['WEB-a1', 'DB-01']})
    assert [f['host'] for f in r['facts']] == ['Web-A1', 'db-01'] and r['status'] == 'ok'
    assert sorted(h for h, _, _ in e.api.calls) == ['Web-A1', 'db-01']


def test_a_host_named_twice_is_read_once_and_an_unknown_name_named_twice_is_listed_once(env: Env) -> None:
    r = env.call('uptime', {'hosts': ['web-01', 'WEB-01', 'web-01', 'ghost', 'ghost', 'Ghost']})
    assert [h for h, _, _ in env.api.calls] == ['web-01']
    assert [f['host'] for f in r['facts'] if f['status'] == 'failed'] == ['ghost', 'Ghost']
    assert r['coverage']['targets'] == {'asked': 3, 'queried': 3, 'failed': 2, 'notAttempted': 0}


def test_give_hosts_or_a_group_not_both_not_none(env: Env) -> None:
    assert env.call('uptime', {})['reason']['code'] == 'invalid_target'
    assert env.call('uptime', {'hosts': ['web-01'], 'group': 'web'})['reason']['code'] == 'invalid_target'
    assert env.call('uptime', {'group': 'nope'})['reason']['code'] == 'invalid_target'
    assert env.api.calls == []


def test_unknown_and_out_of_scope_names_get_the_same_refusal_and_no_connection(env: Env) -> None:
    unknown = env.call('uptime', {'hosts': ['nope-01']}, 'web-team')
    outside = env.call('uptime', {'hosts': ['db-01']}, 'web-team')
    assert unknown['status'] == outside['status'] == 'not_found' and unknown['reason'] == outside['reason']
    assert unknown['reason']['code'] == 'unknown_target' and env.api.calls == []
    assert [f['status'] for f in unknown['facts']] == ['failed']


def test_a_caller_reads_only_the_hosts_of_its_scope_and_a_mixed_list_is_partial(env: Env) -> None:
    r = env.call('uptime', {'hosts': ['web-01', 'db-01', 'WEB-02']}, 'web-team')
    assert [f['host'] for f in r['facts']] == ['db-01', 'web-01', 'web-02']
    assert r['status'] == 'partial' and r['coverage']['targets'] == {'asked': 3, 'queried': 3, 'failed': 1, 'notAttempted': 0}
    assert sorted(h for h, _, _ in env.api.calls) == ['web-01', 'web-02']
    assert env.call('uptime', {'group': 'all'}, 'web-team')['coverage']['targets']['asked'] == 3
    assert env.call('uptime', {'hosts': ['web-01']}, 'none')['reason']['code'] == 'scope_not_granted'


def test_a_tool_the_caller_may_not_use_is_denied(env: Env) -> None:
    assert env.call('disk_usage', {'hosts': ['web-01']}, 'web-team')['reason']['code'] == 'tool_not_granted'


def test_more_than_20_unknown_names_are_counted_and_listed_once() -> None:
    e = Env(maxBatchTargets=1)
    names = [f'ghost-{i:02d}' for i in range(30)]
    a = e.call('uptime', {'hosts': ['web-01', 'web-02', *names]})
    unknown_rows = [f for f in a['facts'] if f['status'] == 'failed']
    assert len(unknown_rows) == 21 and unknown_rows[-1]['host'] == '(10 more names)'
    b = e.call('uptime', {'hosts': ['web-01', 'web-02', *names], 'cursor': a['nextCursor']})
    assert [f['host'] for f in b['facts']] == ['web-02']


# ---- one host failing, timeouts -------------------------------------------------------------------------------------

def test_one_host_failing_does_not_hide_the_others(env: Env) -> None:
    env.api.errors['web-02'] = down()
    r = env.call('uptime', {'group': 'web'})
    by = rows(r)
    assert by['web-01']['status'] == 'ok' and by['web-03']['status'] == 'ok'
    assert by['web-02'] == {'host': 'web-02', 'status': 'failed', 'reason': {'code': 'source_unreachable', 'message': 'the host is not reachable'}}
    assert r['status'] == 'partial' and r['count']['value'] == 2 and r['coverage']['targets']['failed'] == 1


def test_every_host_failing_the_same_way_is_that_failure() -> None:
    e = Env()
    for h in HOSTS:
        e.api.errors[h] = down('source_auth_rejected', 'the host did not accept the account (password, keytab or ticket)')
    r = e.call('uptime', {'group': 'all'})
    assert r['status'] == 'failed' and r['reason']['code'] == 'source_auth_rejected' and len(r['facts']) == 4


def test_hosts_failing_in_different_ways_are_source_all_failed(env: Env) -> None:
    env.api.errors['web-01'] = down()
    env.api.errors['web-02'] = down('source_tls_failed', 'the certificate of the host was not accepted')
    r = env.call('uptime', {'hosts': ['web-01', 'web-02']})
    assert r['status'] == 'failed' and r['reason']['code'] == 'source_all_failed'


def test_an_unexpected_error_of_one_host_is_internal_error_without_its_text(env: Env) -> None:
    env.api.errors['web-01'] = RuntimeError('password=hunter2 in C:\\secret')
    r = env.call('uptime', {'hosts': ['web-01', 'web-02']})
    f = rows(r)['web-01']
    assert f['reason'] == {'code': 'internal_error', 'message': 'the read failed unexpectedly'} and 'hunter2' not in str(r)


def test_a_slow_host_costs_its_own_row_and_not_the_whole_answer() -> None:
    e = Env(toolTimeoutMs=1000)
    e.api.delay['web-02'] = 3.0
    r = e.call('uptime', {'group': 'web'})
    by = rows(r)
    assert by['web-01']['status'] == 'ok' and by['web-03']['status'] == 'ok'
    assert by['web-02']['reason']['code'] == 'timeout' and r['status'] == 'partial'


def test_hosts_read_at_the_same_time_up_to_the_concurrency() -> None:
    import time as t
    e = Env(concurrency=4)
    for h in HOSTS:
        e.api.delay[h] = 0.4
    start = t.monotonic()
    r = e.call('uptime', {'group': 'all'})
    assert r['status'] == 'ok' and t.monotonic() - start < 1.2


# ---- the size limit -------------------------------------------------------------------------------------------------

def test_a_group_larger_than_the_response_limit_is_delivered_in_parts_each_host_once() -> None:
    hosts = {f'srv-{i:02d}': {'address': f'srv-{i:02d}.example.local'} for i in range(12)}
    e = Env(max_bytes=4096, hosts=hosts, groups={'all': list(hosts)}, maxBatchTargets=12)
    seen: list[str] = []
    cursor = None
    parts = 0
    for _ in range(20):
        r = e.call('uptime', {'group': 'all', **({'cursor': cursor} if cursor else {})})
        assert len(json.dumps(r, ensure_ascii=False, separators=(',', ':')).encode()) <= 4096   # the way the server measures
        seen += [f['host'] for f in r['facts']]
        parts += 1
        cursor = r['nextCursor']
        if not cursor:
            break
    assert seen == list(hosts) and parts > 1


def test_a_row_too_large_alone_is_delivered_with_its_lists_shortened_and_says_so() -> None:
    e = Env(max_bytes=4096, maxRows=100)
    e.api.replies[('web-01', 'services')] = services_data(n=100)
    r = e.call('services', {'hosts': ['web-01'], 'state': 'all'})
    f = r['facts'][0]
    assert len(f['services']) == 3 and 'detailCut' in f and f['counts']['total'] == 120 and f['matching'] == 100
    assert r['status'] == 'partial' and r['coverage']['truncated']['byRows'] is True


# ---- what is sent to the hosts --------------------------------------------------------------------------------------

def test_every_request_is_one_of_the_fixed_operations_with_fixed_parameter_names(env: Env) -> None:
    env.call('uptime', {'hosts': ['web-01']})
    env.call('services', {'hosts': ['web-01'], 'state': 'running', 'name': 'W32Time'})
    env.call('disk_usage', {'hosts': ['web-01']})
    env.call('installed_updates', {'hosts': ['web-01']})
    env.call('event_log_summary', {'hosts': ['web-01'], 'level': 'critical', 'log': 'Application', 'provider': 'Application Error'})
    assert {op for _, op, _ in env.api.calls} == set(OPS)
    for _, op, params in env.api.calls:
        assert set(params) <= set(PARAMS[op])
        for k, v in params.items():
            assert PARAMS[op][k](v), (op, k, v)


def test_the_tools_are_read_only_and_listed_with_strict_schemas(env: Env) -> None:
    assert sorted(env.defs) == ['disk_usage', 'event_log_summary', 'installed_updates', 'services', 'uptime']
    for t in env.defs.values():
        assert t.input_schema['additionalProperties'] is False and t.system == 'windows-host'


# ---- the handlers check every value again themselves (the input schema is the first check, these are the second) -----------

def call_without_schema_limits(e: Env, tool: str, args: dict[str, Any]) -> dict[str, Any]:
    """Run a tool with an input schema that only names the properties: a value the schema would have refused reaches the handler."""
    from ops_mcp_shared import ToolDef
    d = e.defs[tool]
    loose = {'type': 'object', 'additionalProperties': False, 'properties': {k: {} for k in d.input_schema['properties']}}
    relaxed = ToolDef(name=d.name, title=d.title, description=d.description, input_schema=loose, system=d.system, timeout_ms=d.timeout_ms, handler=d.handler)
    c = to_caller(next(x for x in e.cfg.common.callers if x.name == 'all'))
    return asyncio.run(run_tool(relaxed, args, c, e.cfg.common, e.rt))


@pytest.mark.parametrize('tool,args,code', [
    ('services', {'hosts': ['web-01'], 'name': 'x;calc'}, 'invalid_name'),
    ('services', {'hosts': ['web-01'], 'state': 'bogus'}, 'invalid_enum'),
    ('disk_usage', {'hosts': ['web-01'], 'min_used_percent': True}, 'out_of_range'),
    ('disk_usage', {'hosts': ['web-01'], 'min_used_percent': 101}, 'out_of_range'),
    ('disk_usage', {'hosts': ['web-01'], 'min_used_percent': 'x'}, 'out_of_range'),
    ('installed_updates', {'hosts': ['web-01'], 'kbs': ['5034441']}, 'invalid_name'),
    ('installed_updates', {'hosts': ['web-01'], 'kbs': ['KB1']}, 'invalid_name'),
    ('installed_updates', {'hosts': ['web-01'], 'kbs': []}, 'invalid_filter'),
    ('installed_updates', {'hosts': ['web-01'], 'kbs': ['KB5034441'] * 21}, 'invalid_filter'),
    ('installed_updates', {'hosts': ['web-01'], 'since_days': True}, 'out_of_range'),
    ('installed_updates', {'hosts': ['web-01'], 'since_days': 400}, 'out_of_range'),
    ('event_log_summary', {'hosts': ['web-01'], 'provider': 'a;b'}, 'invalid_name'),
    ('event_log_summary', {'hosts': ['web-01'], 'log': 'Security'}, 'invalid_enum'),
    ('event_log_summary', {'hosts': ['web-01'], 'level': 'info'}, 'invalid_enum'),
])
def test_a_value_the_schema_did_not_catch_is_refused_by_the_handler_before_any_connection(env: Env, tool: str, args: dict[str, Any], code: str) -> None:
    r = call_without_schema_limits(env, tool, args)
    assert r['status'] == 'invalid_param' and r['reason']['code'] == code, r.get('reason')
    assert env.api.calls == []


# ---- time, concurrency and the size limit: what the first tests did not pin ------------------------------------------------

def test_time_is_kept_back_for_the_answer_so_a_slow_host_does_not_cost_the_answer() -> None:
    import time as t
    e = Env(toolTimeoutMs=3000)
    e.api.delay['web-02'] = 6.0
    start = t.monotonic()
    r = e.call('uptime', {'group': 'web'})
    took = t.monotonic() - start
    assert took < 2.9, took     # the read stopped before the end of the 3 s allowed, with time left to build the answer
    by = rows(r)
    assert by['web-01']['status'] == 'ok' and by['web-02']['reason']['code'] == 'timeout' and r['status'] == 'partial'


def test_hosts_not_started_when_the_time_for_reading_ends_are_left_for_the_next_part() -> None:
    e = Env(concurrency=1, toolTimeoutMs=2000)
    for h in HOSTS:
        e.api.delay[h] = 0.7
    r = e.call('uptime', {'group': 'all'})
    by = rows(r)
    assert list(by) == ['web-01', 'web-02', 'web-03']      # db-01 was never started: not a row, not a failure
    assert by['web-01']['status'] == by['web-02']['status'] == 'ok' and by['web-03']['reason']['code'] == 'timeout'
    assert r['nextCursor'] and r['coverage']['targets'] == {'asked': 4, 'queried': 3, 'failed': 1, 'notAttempted': 1}
    assert [h for h, _, _ in e.api.calls] == ['web-01', 'web-02', 'web-03']


def test_when_no_time_is_left_to_read_any_host_the_call_says_so(monkeypatch: pytest.MonkeyPatch) -> None:
    import time as real_time
    from types import SimpleNamespace
    n = {'calls': 0}

    def monotonic() -> float:
        n['calls'] += 1
        return real_time.monotonic() + (0 if n['calls'] == 1 else 1000)    # the time for reading is over right after it began

    monkeypatch.setattr(tools_mod, 'time', SimpleNamespace(monotonic=monotonic))
    e = Env()
    r = e.call('uptime', {'hosts': ['web-01']})
    assert r['status'] == 'failed' and r['reason']['code'] == 'timeout' and e.api.calls == []


def test_up_to_the_configured_number_of_hosts_are_read_at_the_same_time_even_above_the_default_thread_limit() -> None:
    hosts = {f'srv-{i:02d}': {'address': f'srv-{i:02d}.example.local'} for i in range(60)}
    e = Env(hosts=hosts, groups={'all': list(hosts)}, maxBatchTargets=60, concurrency=50, toolTimeoutMs=20000, max_bytes=None)
    for h in hosts:
        e.api.delay[h] = 0.4
    r = e.call('uptime', {'group': 'all'})
    assert r['coverage']['targets']['queried'] == 60 or r['nextCursor'] is not None
    assert e.api.peak == 50, e.api.peak


def test_a_part_that_leaves_read_hosts_for_the_next_one_because_of_the_size_limit_says_so() -> None:
    hosts = {f'srv-{i:02d}': {'address': f'srv-{i:02d}.example.local'} for i in range(12)}
    e = Env(max_bytes=4096, hosts=hosts, groups={'all': list(hosts)}, maxBatchTargets=12)
    first = e.call('uptime', {'group': 'all'})
    assert first['nextCursor'] and first['coverage']['truncated']['byBytes'] is True
    assert any('response size limit' in x for x in first['limitations'])
    last = first
    while last['nextCursor']:
        last = e.call('uptime', {'group': 'all', 'cursor': last['nextCursor']})
    assert last['coverage']['truncated']['byBytes'] is False


def test_a_row_whose_lists_do_not_fit_even_shortened_to_three_loses_them_all_and_says_so() -> None:
    e = Env(max_bytes=4096, messageBytes=2000, eventsSamples=10)
    e.api.replies[('web-01', 'events')] = events_data(list(range(1, 11)), samples=10, text='x' * 3000)
    r = e.call('event_log_summary', {'hosts': ['web-01']})
    f = r['facts'][0]
    assert len(json.dumps(r, ensure_ascii=False, separators=(',', ':')).encode()) <= 4096
    assert 'detailCut' in f and f['sourceText']['samples'] == [] and f['eventsCounted'] == 10 and r['status'] == 'partial'


def test_the_default_for_installed_updates_is_the_last_30_days(monkeypatch: pytest.MonkeyPatch) -> None:
    from datetime import UTC, datetime

    class Clock(datetime):
        @classmethod
        def now(cls, tz=None):  # noqa: ANN001
            return datetime(2026, 1, 10, 12, 0, tzinfo=UTC)

    monkeypatch.setattr(tools_mod, 'datetime', Clock)
    e = Env()
    e.api.replies[('web-01', 'updates')] = {'total': 3, 'rows': [
        {'kb': 'KB5000001', 'installedOn': '2025-12-25', 'description': 'Update'},    # 16 days ago
        {'kb': 'KB5000002', 'installedOn': '2025-12-11', 'description': 'Update'},    # 30 days ago: the edge, in
        {'kb': 'KB5000003', 'installedOn': '2025-12-10', 'description': 'Update'}]}   # 31 days ago: out
    f = e.call('installed_updates', {'hosts': ['web-01']})['facts'][0]
    assert f['sinceDays'] == 30 and [u['kb'] for u in f['updates']] == ['KB5000001', 'KB5000002']


def test_a_cursor_that_carries_an_impossible_window_is_refused() -> None:
    e = Env(maxBatchTargets=2)
    names = ['web-01', 'web-02', 'web-03', 'db-01']
    base = {'group': 'all'}

    def with_state(state: dict[str, Any]) -> dict[str, Any]:
        cursor = e.rt.cursors.encode('all', 'event_log_summary', base, 2, NOW, {'h': tools_mod._hash_names(names), **state})
        return e.call('event_log_summary', {**base, 'cursor': cursor})

    ok = with_state({'ws': NOW - 3_600_000, 'we': NOW})
    assert ok['status'] in ('ok', 'partial') and [f['host'] for f in ok['facts']] == ['web-03', 'db-01']
    for state in ({'ws': NOW, 'we': NOW}, {'ws': NOW, 'we': NOW - 1}, {'ws': 'x', 'we': NOW}, {'ws': NOW - 1000.5, 'we': NOW}, {'ws': True, 'we': NOW}, {}):
        r = with_state(state)
        assert r['status'] == 'invalid_param' and r['reason']['code'] == 'cursor_mismatch', state


def test_a_providerfound_that_is_not_true_or_false_is_source_shape(env: Env) -> None:
    env.api.replies[('web-01', 'events')] = {'events': [], 'providerFound': 'yes'}
    assert env.call('event_log_summary', {'hosts': ['web-01']})['reason']['code'] == 'source_shape'


# ---- the projections: what the first tests did not pin --------------------------------------------------------------------

def test_memory_that_is_free_beyond_the_total_has_no_used_percent_and_a_boot_after_now_is_zero_uptime(env: Env) -> None:
    d = uptime_data()
    d['memFreeKb'] = d['memTotalKb'] + 1
    env.api.replies[('web-01', 'uptime')] = d
    env.api.replies[('web-02', 'uptime')] = uptime_data(boot_hours_ago=-3)
    r = env.call('uptime', {'hosts': ['web-01', 'web-02']})
    by = rows(r)
    assert by['web-01']['memory']['usedPercent'] is None
    assert by['web-02']['uptimeSeconds'] == 0 and by['web-02']['bootedAt'] > '2026-01-10T12:00:00'


def test_a_service_with_an_unknown_start_mode_word_is_unreadable_not_listed(env: Env) -> None:
    d = services_data(n=3)
    d['rows'][1]['startMode'] = 'Weird'
    env.api.replies[('web-01', 'services')] = d
    f = env.call('services', {'hosts': ['web-01']})['facts'][0]
    assert [s['name'] for s in f['services']] == ['Svc000', 'Svc002'] and f['unreadableRows'] == 1


def test_an_event_at_the_end_of_the_window_is_not_in_it_and_one_at_the_start_is(env: Env) -> None:
    env.api.replies[('web-01', 'events')] = {'events': [
        {'t': '2026-01-10T11:00:00.0000000Z', 'l': 2, 'id': 1, 'p': 'X'},      # the end: the window is [start, end)
        {'t': '2026-01-10T10:59:59.0000000Z', 'l': 2, 'id': 2, 'p': 'X'},
        {'t': '2026-01-10T10:00:00.0000000Z', 'l': 2, 'id': 3, 'p': 'X'}], 'providerFound': True}      # the start: in
    f = env.call('event_log_summary', {'hosts': ['web-01'], 'window': {'start': '2026-01-10T10:00:00Z', 'end': '2026-01-10T11:00:00Z'}})['facts'][0]
    assert f['eventsCounted'] == 2 and f['newest'] == '2026-01-10T10:59:59.000Z' and f['oldestRead'] == '2026-01-10T10:00:00.000Z'


def test_a_kb_listed_twice_is_installed_on_its_later_date_whatever_the_order(env: Env) -> None:
    for rows_ in ([('2026-01-05'), ('2026-01-08')], [('2026-01-08'), ('2026-01-05')]):
        env.api.replies[('web-01', 'updates')] = {'total': 2, 'rows': [{'kb': 'KB5034441', 'installedOn': d, 'description': 'U'} for d in rows_]}
        f = env.call('installed_updates', {'hosts': ['web-01'], 'kbs': ['kb5034441', 'KB5099999']})['facts'][0]
        assert f['updates'] == [{'kb': 'KB5034441', 'installed': True, 'installedOn': '2026-01-08'},
                                {'kb': 'KB5099999', 'installed': False, 'installedOn': None}]


def test_an_update_installed_exactly_since_days_ago_is_included(monkeypatch: pytest.MonkeyPatch) -> None:
    from datetime import UTC, datetime

    class Clock(datetime):
        @classmethod
        def now(cls, tz=None):  # noqa: ANN001
            return datetime(2026, 1, 10, 12, 0, tzinfo=UTC)

    monkeypatch.setattr(tools_mod, 'datetime', Clock)
    e = Env()
    e.api.replies[('web-01', 'updates')] = {'total': 2, 'rows': [{'kb': 'KB5000001', 'installedOn': '2026-01-03', 'description': 'U'},
                                                              {'kb': 'KB5000002', 'installedOn': '2026-01-02', 'description': 'U'}]}
    f = e.call('installed_updates', {'hosts': ['web-01'], 'since_days': 7})['facts'][0]
    assert [u['kb'] for u in f['updates']] == ['KB5000001']


def test_the_clock_offset_is_taken_at_the_middle_of_the_exchange_and_samples_need_the_text_switch() -> None:
    from ops_mcp_windows_host.project import Event, project_uptime, summarize_events
    assert project_uptime(uptime_data(), NOW - 2000, NOW + 2000)['clockOffsetSeconds'] == 0
    assert project_uptime(uptime_data(skew_s=5), NOW - 2000, NOW + 2000)['clockOffsetSeconds'] == 5
    ev = [Event(NOW, 2, 1, 'X', 'a message')]
    assert 'sourceText' not in summarize_events(ev, sent=1, asked_max=100, unreadable=0, samples=5, text=False, max_bytes=300)
    assert 'sourceText' in summarize_events(ev, sent=1, asked_max=100, unreadable=0, samples=5, text=True, max_bytes=300)


# ---- what is not complete is not "ok": services, volumes and updates -------------------------------------------------------------

def test_a_matching_service_that_could_not_be_read_makes_the_row_partial_and_is_not_called_omitted(env: Env) -> None:
    d = services_data(n=3)
    d['rows'][1]['state'] = 'Weird'
    env.api.replies[('web-01', 'services')] = d
    r = env.call('services', {'hosts': ['web-01']})
    f = r['facts'][0]
    assert r['status'] == 'partial' and r['coverage']['source'] == 'partial' and 'could not be read' in r['coverage']['reason']
    assert f['matching'] == 3 and [s['name'] for s in f['services']] == ['Svc000', 'Svc002'] and f['unreadableRows'] == 1
    assert f['servicesOmitted'] == 0 and any('short by that many' in n for n in f['notes'])


def test_a_list_of_services_that_is_all_read_stays_complete(env: Env) -> None:
    r = env.call('services', {'hosts': ['web-01']})
    assert r['status'] == 'ok' and r['coverage']['source'] == 'full' and 'unreadableRows' not in r['facts'][0]


def test_volumes_the_host_listed_only_in_part_are_a_lower_bound_and_the_answer_says_so(env: Env) -> None:
    vols = [(f'V{i:03d}:\\', 100, 10) for i in range(500)]
    d = disk_data(vols, skipped=0, listed=501)            # the host had 501 and sent the first 500
    d['volumes'] = 501
    env.api.replies[('web-01', 'disk')] = d
    r = env.call('disk_usage', {'hosts': ['web-01'], 'min_used_percent': 50})
    f = r['facts'][0]
    assert r['status'] == 'partial' and r['coverage']['truncated']['byRows'] is True and '500 of its 501' in r['coverage']['reason']
    assert f['sourceListCut'] is True and f['volumesListed'] == 500


def test_a_mounted_volume_without_size_data_is_told_apart_from_one_without_a_mount_point(env: Env) -> None:
    env.api.replies[('web-01', 'disk')] = disk_data(skipped=2, no_size=1)
    r = env.call('disk_usage', {'hosts': ['web-01']})
    f = r['facts'][0]
    assert f['volumesWithoutMountPoint'] == 2 and f['volumesWithoutSizeData'] == 1 and 'sourceListCut' not in f
    assert r['status'] == 'partial' and 'did not report a size' in r['coverage']['reason']


def test_a_full_short_list_of_volumes_is_complete(env: Env) -> None:
    r = env.call('disk_usage', {'hosts': ['web-01']})
    assert r['status'] == 'ok' and r['coverage']['source'] == 'full' and r['coverage']['truncated']['byRows'] is False
    assert 'volumesWithoutSizeData' not in r['facts'][0]


def test_a_volume_with_more_free_space_than_size_is_source_shape(env: Env) -> None:
    env.api.replies[('web-01', 'disk')] = {'volumes': 1, 'noMount': 0, 'noSize': 0, 'listed': 1, 'rows': [{'mount': 'C:\\', 'fs': 'NTFS', 'size': 10, 'free': 50}]}
    assert env.call('disk_usage', {'hosts': ['web-01']})['reason']['code'] == 'source_shape'


def test_a_volume_reply_from_another_version_of_the_role_is_source_shape(env: Env) -> None:
    env.api.replies[('web-01', 'disk')] = {'volumes': 1, 'skipped': 0, 'rows': []}       # the old form: no noMount, noSize, listed
    assert env.call('disk_usage', {'hosts': ['web-01']})['reason']['code'] == 'source_shape'


def updates_reply(total: int, rows: list[tuple[str, str | None]]) -> dict[str, Any]:
    return {'total': total, 'rows': [{'kb': k, 'installedOn': d, 'description': 'Update'} for k, d in rows]}


def test_a_kb_that_is_not_in_a_list_the_host_cut_is_unknown_not_missing(env: Env) -> None:
    env.api.replies[('web-01', 'updates')] = updates_reply(3001, [('KB5034441', '2026-01-05'), ('KB5033118', '2025-11-20')])      # 3001 had, 2 sent
    r = env.call('installed_updates', {'hosts': ['web-01'], 'kbs': ['KB5034441', 'KB5099999']})
    f = r['facts'][0]
    assert f['updates'] == [{'kb': 'KB5034441', 'installed': True, 'installedOn': '2026-01-05'},
                            {'kb': 'KB5099999', 'installed': None, 'installedOn': None}]
    assert r['status'] == 'partial' and f['sourceListCut'] is True and r['coverage']['truncated']['byRows'] is True
    assert 'unknown (installed: null)' in r['coverage']['reason']


def test_a_kb_that_is_not_in_a_list_with_an_unreadable_row_is_unknown_too(env: Env) -> None:
    d = updates_reply(3, [('KB5034441', '2026-01-05'), ('KB5033118', '2025-11-20')])
    d['rows'].append({'kb': 'garbage', 'installedOn': None})
    env.api.replies[('web-01', 'updates')] = d
    r = env.call('installed_updates', {'hosts': ['web-01'], 'kbs': ['KB5099999']})
    assert r['facts'][0]['updates'][0]['installed'] is None and r['status'] == 'partial'


def test_a_kb_that_is_not_in_a_whole_list_is_not_installed_even_when_another_update_has_no_date(env: Env) -> None:
    env.api.replies[('web-01', 'updates')] = updates_reply(2, [('KB5034441', '2026-01-05'), ('KB5033118', None)])
    r = env.call('installed_updates', {'hosts': ['web-01'], 'kbs': ['KB5033118', 'KB5099999']})
    assert r['facts'][0]['updates'] == [{'kb': 'KB5033118', 'installed': True, 'installedOn': None},
                                        {'kb': 'KB5099999', 'installed': False, 'installedOn': None}]
    assert r['status'] == 'ok' and r['coverage']['source'] == 'full'


def test_an_update_without_a_date_cannot_be_placed_in_the_period_so_the_recent_list_is_partial(monkeypatch: pytest.MonkeyPatch) -> None:
    from datetime import UTC, datetime

    class Clock(datetime):
        @classmethod
        def now(cls, tz=None):  # noqa: ANN001
            return datetime(2026, 1, 10, 12, 0, tzinfo=UTC)

    monkeypatch.setattr(tools_mod, 'datetime', Clock)
    e = Env()
    e.api.replies[('web-01', 'updates')] = updates_reply(1, [('KB5030000', None)])      # the only update has no date
    r = e.call('installed_updates', {'hosts': ['web-01'], 'since_days': 7})
    f = r['facts'][0]
    assert f['updatesMatching'] == 0 and f['updatesMatchingIsLowerBound'] is True and f['datesUnknown'] == 1
    assert r['status'] == 'partial' and 'no install date' in r['coverage']['reason'] and '7 days' in r['coverage']['reason']
    e.api.replies[('web-01', 'updates')] = updates_reply(2, [('KB5030000', '2026-01-08'), ('KB5030001', '2025-01-01')])      # all dated: complete
    r2 = e.call('installed_updates', {'hosts': ['web-01'], 'since_days': 7})
    assert r2['status'] == 'ok' and 'updatesMatchingIsLowerBound' not in r2['facts'][0]


def test_a_cut_update_list_makes_the_recent_count_a_lower_bound(env: Env) -> None:
    env.api.replies[('web-01', 'updates')] = updates_reply(4000, [('KB5030000', '2999-01-01')])
    r = env.call('installed_updates', {'hosts': ['web-01'], 'since_days': 30})
    f = r['facts'][0]
    assert f['updatesMatchingIsLowerBound'] is True and f['sourceListCut'] is True and r['status'] == 'partial'
    assert r['coverage']['truncated']['byRows'] is True


# ---- events: the exact window, and the messages ----------------------------------------------------------------------------------

def event_row(t: str, **extra: Any) -> dict[str, Any]:
    return {'t': t, 'l': 2, 'id': 7034, 'p': 'X', **extra}


def test_the_window_is_compared_at_the_precision_of_the_host_not_in_milliseconds() -> None:
    from ops_mcp_windows_host.project import parse_events
    lo, hi = 1_000_000_100, 1_000_000_900          # [.100, .900) in milliseconds
    base = '1970-01-12T13:46:40'                   # 1,000,000 s
    d = {'events': [event_row(f'{base}.8999000Z'), event_row(f'{base}.0999000Z'), event_row(f'{base}.1000000Z'),
                    event_row(f'{base}.9000000Z'), event_row(f'{base}.8999999Z'), event_row(f'{base}.0999999Z')]}
    got, sent, bad = parse_events(d, lo, hi)
    assert sent == 6 and bad == 0
    assert sorted(f'{e.ticks % 10_000_000:07d}' for e in got) == ['1000000', '8999000', '8999999']
    assert [e.ticks for e in got] == sorted((e.ticks for e in got), reverse=True)       # newest first, by the exact time


def test_an_event_inside_the_window_by_less_than_a_millisecond_is_counted_and_one_outside_is_not(env: Env) -> None:
    env.api.replies[('web-01', 'events')] = {'events': [event_row('2026-01-10T11:00:00.8999000Z'), event_row('2026-01-10T11:00:00.0999000Z')],
                                             'providerFound': True}
    r = env.call('event_log_summary', {'hosts': ['web-01'], 'window': {'start': '2026-01-10T11:00:00.100Z', 'end': '2026-01-10T11:00:00.900Z'}})
    f = r['facts'][0]
    assert f['eventsCounted'] == 1 and f['newest'] == '2026-01-10T11:00:00.899Z'


def test_the_host_is_asked_for_the_message_slots_of_the_exact_window(env: Env) -> None:
    env.call('event_log_summary', {'hosts': ['web-01'], 'window': {'start': '2026-01-10T11:00:00.100Z', 'end': '2026-01-10T11:00:00.900Z'}})
    params = next(p for _, op, p in env.api.calls if op == 'events')
    assert params['StartUtc'] == '2026-01-10T11:00:00' and params['EndUtc'] == '2026-01-10T11:00:01'     # widened to whole seconds
    ms = int(datetime(2026, 1, 10, 11, 0, 0, tzinfo=UTC).timestamp() * 1000)
    assert params['FromMs'] == ms + 100 and params['ToMs'] == ms + 900


def test_a_message_the_host_could_not_read_is_not_an_empty_message(env: Env) -> None:
    env.api.replies[('web-01', 'events')] = {'events': [event_row('2026-01-10T11:30:00.0000000Z', mx=True),
                                                         event_row('2026-01-10T11:20:00.0000000Z', m='The service terminated unexpectedly.')],
                                             'providerFound': True}
    r = env.call('event_log_summary', {'hosts': ['web-01']})
    samples = r['facts'][0]['sourceText']['samples']
    assert samples[0]['message'] is None and samples[0]['messageUnavailable'] is True
    assert samples[1]['message'] == 'The service terminated unexpectedly.' and 'messageUnavailable' not in samples[1]
    assert r['status'] == 'partial' and 'no message for 1 of the newest events' in r['coverage']['reason']
    assert r['facts'][0]['sampleMessagesMissing'] == 1


def test_a_sampled_event_with_no_message_from_the_host_at_all_is_marked_the_same_way(env: Env) -> None:
    env.api.replies[('web-01', 'events')] = {'events': [event_row('2026-01-10T11:30:00.0000000Z')], 'providerFound': True}
    r = env.call('event_log_summary', {'hosts': ['web-01']})
    assert r['facts'][0]['sourceText']['samples'][0]['message'] is None and r['status'] == 'partial'


def test_events_after_the_message_slots_are_counted_and_do_not_make_the_answer_partial(env: Env) -> None:
    env.api.replies[('web-01', 'events')] = events_data(list(range(1, 10)), samples=5)
    r = env.call('event_log_summary', {'hosts': ['web-01']})
    assert len(r['facts'][0]['sourceText']['samples']) == 5 and r['status'] == 'ok' and 'sampleMessagesMissing' not in r['facts'][0]


def test_the_example_questions_fit_the_tool_schemas_and_cover_every_tool(env: Env) -> None:
    from pathlib import Path

    import jsonschema
    prompts = json.loads((Path(__file__).resolve().parents[3] / 'examples' / 'prompts' / 'stage3.json').read_text(encoding='utf-8'))
    qs = [q for q in prompts['questions'] if q['server'] == 'windows-host']
    assert sorted({q['tool'] for q in qs}) == sorted(env.defs)
    for q in qs:
        jsonschema.Draft202012Validator(env.defs[q['tool']].input_schema).validate(q['args'])
