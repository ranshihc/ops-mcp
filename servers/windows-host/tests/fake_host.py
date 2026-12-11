"""A synthetic HostApi: the replies of the JEA endpoint for the five functions, errors, delays, and a record of every request."""

from __future__ import annotations

import copy
import threading
import time
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any

from ops_mcp_shared import ToolError

# the instant the tests live at: 2026-01-10 12:00:00 UTC
NOW = int(datetime(2026, 1, 10, 12, 0, tzinfo=UTC).timestamp() * 1000)


def iso7(ms: int) -> str:
    """An instant the way the endpoint writes it ('o' format: UTC, 7 fractional digits)."""
    d = datetime.fromtimestamp(ms / 1000, tz=UTC)
    return d.strftime('%Y-%m-%dT%H:%M:%S.') + f'{d.microsecond * 10:07d}Z'


def uptime_data(boot_hours_ago: float = 50.5, load: float | None = 12.0, reboot: bool | None = False, skew_s: int = 0) -> dict[str, Any]:
    return {'now': iso7(NOW + skew_s * 1000), 'boot': iso7(NOW - int(boot_hours_ago * 3_600_000)), 'cpus': 8, 'cpuLoadPercent': load,
            'os': 'Microsoft Windows Server 2022 Standard', 'version': '10.0.20348', 'build': '20348',
            'memTotalKb': 16_777_216, 'memFreeKb': 4_194_304, 'rebootPending': reboot}


def services_data(n: int = 6, total: int = 120, running: int = 100, stopped: int = 20, auto_down: int | None = None) -> dict[str, Any]:
    rows = [{'name': f'Svc{i:03d}', 'displayName': f'Example service {i}', 'state': 'Stopped', 'startMode': 'Auto', 'delayed': i % 2 == 0,
             'exitCode': 0 if i % 3 else 1066} for i in range(n)]
    return {'total': total, 'running': running, 'stopped': stopped, 'autoNotRunning': n if auto_down is None else auto_down,
            'matching': n, 'rows': rows}


def disk_data(volumes: list[tuple[str, int, int]] | None = None, skipped: int = 2, no_size: int = 0, listed: int | None = None) -> dict[str, Any]:
    vols = volumes if volumes is not None else [('C:\\', 100, 20), ('D:\\', 500, 50), ('E:\\data\\', 200, 100)]
    gb = 1024 ** 3
    return {'volumes': len(vols) + skipped + no_size, 'noMount': skipped, 'noSize': no_size, 'listed': len(vols) if listed is None else listed,
            'rows': [{'mount': m, 'fs': 'NTFS', 'size': s * gb, 'free': f * gb} for m, s, f in vols]}


def updates_data() -> dict[str, Any]:
    return {'total': 5, 'rows': [
        {'kb': 'KB5034441', 'installedOn': '2026-01-05', 'description': 'Security Update'},
        {'kb': 'KB5033118', 'installedOn': '2025-11-20', 'description': 'Update'},
        {'kb': 'KB5031111', 'installedOn': '2025-06-01', 'description': 'Hotfix'},
        {'kb': 'KB5030000', 'installedOn': '2025-12-20', 'description': 'Update'},
        {'kb': 'KB5029999', 'installedOn': '2026-01-09', 'description': 'Security Update'},
    ]}


def events_data(minutes_ago: list[int], level: int = 2, provider: str = 'Service Control Manager', eid: int = 7034, text: str = 'The service terminated unexpectedly.',
                found: bool = True, samples: int = 0) -> dict[str, Any]:
    ev = []
    for i, m in enumerate(minutes_ago):
        e = {'t': iso7(NOW - m * 60_000), 'l': level, 'id': eid, 'p': provider}
        if i < samples:
            e['m'] = text
        ev.append(e)
    return {'events': ev, 'providerFound': found}


DEFAULTS: dict[str, Callable[[], dict[str, Any]]] = {
    'uptime': lambda: uptime_data(), 'services': lambda: services_data(), 'disk': lambda: disk_data(), 'updates': lambda: updates_data(),
    'events': lambda: events_data([5, 30, 61]),
}


class FakeHosts:
    """Implements HostApi. `replies[(host, op)]` is a dict or a callable(params) returning one; `errors[host]` is raised; `delay[host]` seconds."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, str, dict[str, Any]]] = []
        self.replies: dict[tuple[str, str], Any] = {}
        self.defaults: dict[str, Any] = dict(DEFAULTS)
        self.errors: dict[str, Exception] = {}
        self.delay: dict[str, float] = {}
        self.active = 0   # calls running now, and the most there ever were at once
        self.peak = 0
        self._lock = threading.Lock()

    def run(self, host: str, op: str, params: dict[str, Any], deadline: float) -> dict[str, Any]:
        with self._lock:
            self.calls.append((host, op, copy.deepcopy(params)))
            self.active += 1
            self.peak = max(self.peak, self.active)
        try:
            if host in self.delay:
                time.sleep(self.delay[host])
            if host in self.errors:
                raise self.errors[host]
            r = self.replies.get((host, op), self.defaults[op])
            if callable(r):
                r = r(params) if r.__code__.co_argcount else r()
            return copy.deepcopy(r)
        finally:
            with self._lock:
                self.active -= 1

    def last_success_at(self) -> str | None:
        return None


def down(code: str = 'source_unreachable', msg: str = 'the host is not reachable') -> ToolError:
    return ToolError('failed', code, msg)
