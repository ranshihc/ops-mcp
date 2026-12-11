"""Fixed projections of what the endpoint sends: every field of an answer is chosen here, so nothing a host adds is passed on.

A reply that does not have the expected form is source_shape, never a guess. Text copied from a host (event messages) goes
only into sourceText fields, masked and cut, and only when the deployer left sourceText on.
"""

from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from ops_mcp_shared import ToolError, iso_ms, redact_text

_CONTROL = re.compile('[\x00-\x1f\x7f]')
SERVICE_NAME = re.compile(r'^[A-Za-z0-9_.@$-]{1,256}$')
KB = re.compile(r'^KB[0-9]{6,8}$')
DATE = re.compile(r'^[0-9]{4}-[0-9]{2}-[0-9]{2}$')
SERVICE_STATES = ('Running', 'Stopped', 'Start Pending', 'Stop Pending', 'Continue Pending', 'Pause Pending', 'Paused', 'Unknown')
# Win32_Service reports 'Unknown' for a few built-in services that have no start type (seen on a real Windows 11 host: LSM, NetSetupSvc)
START_MODES = ('Auto', 'Manual', 'Disabled', 'Boot', 'System', 'Unknown')
LEVELS = {1: 'critical', 2: 'error', 3: 'warning'}


def shape(what: str) -> ToolError:
    return ToolError('failed', 'source_shape', f"the endpoint's {what} reply was not in the expected form")


def clean(v: Any, limit: int) -> str:
    return _CONTROL.sub(' ', v if isinstance(v, str) else '').strip()[:limit]


def _int(v: Any, lo: int = 0, hi: int = 2**53) -> int | None:
    return v if isinstance(v, int) and not isinstance(v, bool) and lo <= v <= hi else None


def _num(v: Any) -> float | None:
    return float(v) if isinstance(v, (int, float)) and not isinstance(v, bool) else None


def _list(v: Any, what: str) -> list[Any]:
    if not isinstance(v, list):
        raise shape(what)
    return v


def parse_time_ms(v: Any) -> int | None:
    """An instant of the endpoint ('o' format, UTC, 7 fractional digits) in milliseconds, or None."""
    if not isinstance(v, str) or not re.fullmatch(r'\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,7})?Z', v):
        return None
    try:
        return round(datetime.fromisoformat(v).timestamp() * 1000)
    except ValueError:
        return None


_TICKS_PER_MS = 10_000
_TIME_RX = re.compile(r'^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d{1,7}))?Z$')


def parse_time_ticks(v: Any) -> int | None:
    """An instant of the endpoint ('o' format, UTC, up to 7 fractional digits) in ticks of 100 ns since 1970, exactly, or None."""
    m = _TIME_RX.fullmatch(v) if isinstance(v, str) else None
    if m is None:
        return None
    try:
        secs = int(datetime.fromisoformat(m.group(1) + '+00:00').timestamp())
    except ValueError:
        return None
    return secs * 10_000_000 + int((m.group(2) or '').ljust(7, '0'))


def project_uptime(d: dict[str, Any], started_ms: int, ended_ms: int) -> dict[str, Any]:
    """uptime: how long the host has been up, CPU and memory now, the OS, whether a restart is pending, its clock against ours."""
    now, boot = parse_time_ms(d.get('now')), parse_time_ms(d.get('boot'))
    cpus = _int(d.get('cpus'), 0, 100_000)
    total, free = _int(d.get('memTotalKb')), _int(d.get('memFreeKb'))
    load = d.get('cpuLoadPercent')
    reboot = d.get('rebootPending')
    if now is None or boot is None or cpus is None or total is None or free is None:
        raise shape('uptime')
    if load is not None and (_num(load) is None or not 0 <= float(load) <= 100):
        raise shape('uptime')
    if reboot is not None and not isinstance(reboot, bool):
        raise shape('uptime')
    out: dict[str, Any] = {
        'uptimeSeconds': max(0, round((now - boot) / 1000)),
        'bootedAt': iso_ms(boot),
        'cpus': cpus,
        'cpuLoadPercent': None if load is None else round(float(load), 1),
        'os': clean(d.get('os'), 100),
        'osVersion': clean(d.get('version'), 40),
        'osBuild': clean(d.get('build'), 20),
        'memory': {
            'totalBytes': total * 1024,
            'freeBytes': free * 1024,
            'usedPercent': round((total - free) / total * 100, 1) if total > 0 and free <= total else None,
        },
        'rebootPending': reboot,
        # the host clock minus ours at the middle of the exchange; whole seconds, as exact as the network delay allows
        'clockOffsetSeconds': round((now - (started_ms + ended_ms) / 2) / 1000),
    }
    return out


def project_services(d: dict[str, Any], max_rows: int) -> dict[str, Any]:
    """services: the counts, and the services of the asked state (those that match), at most max_rows of them."""
    total, running, stopped = _int(d.get('total')), _int(d.get('running')), _int(d.get('stopped'))
    auto_down, matching = _int(d.get('autoNotRunning')), _int(d.get('matching'))
    if None in (total, running, stopped, auto_down, matching):
        raise shape('services')
    rows: list[dict[str, Any]] = []
    unreadable = 0
    for r in _list(d.get('rows'), 'services'):
        if not isinstance(r, dict):
            unreadable += 1
            continue
        name, state, mode, code = r.get('name'), r.get('state'), r.get('startMode'), r.get('exitCode')
        if not (isinstance(name, str) and SERVICE_NAME.fullmatch(name)) or state not in SERVICE_STATES \
                or mode not in START_MODES or _int(code, -(2**31), 2**32) is None or not isinstance(r.get('delayed'), bool):
            unreadable += 1
            continue
        rows.append({'name': name, 'displayName': clean(r.get('displayName'), 120), 'state': state, 'startMode': mode,
                     'delayedStart': r['delayed'], 'exitCode': code})
    shown = rows[:max_rows]
    assert total is not None and running is not None and stopped is not None and auto_down is not None and matching is not None
    out: dict[str, Any] = {
        'counts': {'total': total, 'running': running, 'stopped': stopped, 'other': max(0, total - running - stopped),
                   'autoNotRunning': auto_down},
        'matching': matching,
        'services': shown,
        'servicesOmitted': max(0, matching - len(shown) - unreadable),
    }
    if unreadable:
        # these rows matched but could not be read: they are neither listed nor counted as omitted, so the list is short by them
        out['unreadableRows'] = unreadable
        out['notes'] = [f'{unreadable} matching service row{"" if unreadable == 1 else "s"} could not be read, so the list is short by that many']
    return out


def project_disk(d: dict[str, Any], min_used_percent: float, max_rows: int) -> dict[str, Any]:
    """disk_usage: local volumes with size, used and free bytes and percent used, fullest first.

    What the host sent is checked against what it says it has: `listed` is the rows it had before it sent the first 500, so a
    list that was cut is known (volumesMatching is then a lower bound), and a volume without size data is told apart from one
    that has no mount point."""
    volumes, no_mount, no_size, listed = _int(d.get('volumes')), _int(d.get('noMount')), _int(d.get('noSize')), _int(d.get('listed'))
    if volumes is None or no_mount is None or no_size is None or listed is None:
        raise shape('disk')
    rows: list[dict[str, Any]] = []
    for r in _list(d.get('rows'), 'disk'):
        size, free = (_int(r.get('size')), _int(r.get('free'))) if isinstance(r, dict) else (None, None)
        if size is None or free is None or free > size or not isinstance(r.get('mount'), str):
            raise shape('disk')
        used = size - free
        rows.append({'mount': clean(r['mount'], 260), 'fsType': clean(r.get('fs'), 20), 'sizeBytes': size, 'usedBytes': used,
                     'freeBytes': free, 'usedPercent': round(used / size * 100, 1) if size > 0 else None})
    pick = [x for x in rows if min_used_percent <= 0 or (x['usedPercent'] is not None and x['usedPercent'] >= min_used_percent)]
    pick.sort(key=lambda x: (-(x['usedPercent'] if x['usedPercent'] is not None else -1), x['mount']))
    shown = pick[:max_rows]
    out: dict[str, Any] = {'volumesListed': len(rows), 'volumesWithoutMountPoint': no_mount, 'volumesMatching': len(pick), 'volumes': shown,
                           'volumesOmitted': len(pick) - len(shown)}
    notes: list[str] = []
    if no_size:
        out['volumesWithoutSizeData'] = no_size
        notes.append(f'{no_size} mounted volume{"" if no_size == 1 else "s"} did not report a size or free space and {"is" if no_size == 1 else "are"} not listed')
    if listed > len(rows):
        out['sourceListCut'] = True
        notes.append(f'the host sent {len(rows)} of its {listed} volumes, so volumesMatching and the list may be short')
    if notes:
        out['notes'] = notes
    return out


def project_updates(d: dict[str, Any], kbs: list[str] | None, since_days: int, max_rows: int, today: datetime) -> dict[str, Any]:
    """installed_updates: for named KBs whether each is installed; otherwise the updates installed in the last since_days days.

    The host sends at most 3000 rows and says how many it has (`total`). When the list was cut or a row could not be read, a
    KB that is not in the rows is unknown (installed: null), not "not installed"; and in the recent list, an update without an
    install date cannot be placed in the period, so the count is a lower bound and the answer says so."""
    total = _int(d.get('total'))
    if total is None:
        raise shape('updates')
    found: dict[str, str | None] = {}
    rows: list[dict[str, Any]] = []
    unreadable = 0
    raw = _list(d.get('rows'), 'updates')
    for r in raw:
        kb, on = (r.get('kb'), r.get('installedOn')) if isinstance(r, dict) else (None, None)
        if not (isinstance(kb, str) and KB.fullmatch(kb)) or not (on is None or (isinstance(on, str) and DATE.fullmatch(on))):
            unreadable += 1
            continue
        rows.append({'kb': kb, 'installedOn': on, 'description': clean(r.get('description'), 40)})
        # a KB listed twice: the later date
        if kb not in found or (on or '') > (found[kb] or ''):
            found[kb] = on
    dated = [r['installedOn'] for r in rows if r['installedOn']]
    undated = sum(1 for r in rows if r['installedOn'] is None)
    cut = total > len(raw)
    out: dict[str, Any] = {
        'updatesOnHost': total,
        'newestInstalledOn': max(dated) if dated else None,
        'datesUnknown': undated,
    }
    notes: list[str] = []
    if unreadable:
        out['unreadableRows'] = unreadable
        notes.append(f'{unreadable} update row{"" if unreadable == 1 else "s"} could not be read')
    if cut:
        out['sourceListCut'] = True
        notes.append(f'the host sent {len(raw)} of its {total} updates')
    if kbs is not None:
        gap = cut or unreadable > 0
        out['updates'] = [{'kb': k, 'installed': True if k in found else (None if gap else False), 'installedOn': found.get(k)} for k in kbs]
        if gap and any(u['installed'] is None for u in out['updates']):
            notes.append('an update that is not in the rows received may be in the part that was not read, so its answer is unknown (installed: null)')
        if notes and gap:
            out['notes'] = notes
        return out
    cutoff = today.date().toordinal() - since_days
    recent = [r for r in rows if r['installedOn'] and datetime.strptime(r['installedOn'], '%Y-%m-%d').toordinal() >= cutoff]
    recent.sort(key=lambda r: (r['installedOn'], r['kb']), reverse=True)
    shown = recent[:max_rows]
    out.update({'sinceDays': since_days, 'updatesMatching': len(recent), 'updates': shown, 'updatesOmitted': len(recent) - len(shown)})
    if undated:
        notes.append(f'{undated} update{"" if undated == 1 else "s"} on the host ha{"s" if undated == 1 else "ve"} no install date, so whether '
                     f'{"it" if undated == 1 else "they"} fall{"s" if undated == 1 else ""} in the last {since_days} days is unknown')
    if notes:
        out['updatesMatchingIsLowerBound'] = True
        out['notes'] = notes
    return out


@dataclass(frozen=True)
class Event:
    t: int                       # the time in milliseconds, for display
    level: int
    id: int
    provider: str
    message: str | None = None   # None: the host gave no message for it (not asked for, or it could not read it: `mx`)
    ticks: int | None = None     # the exact time, 100 ns ticks; used for the window and the order when it is known

    @property
    def at(self) -> int:
        return self.ticks if self.ticks is not None else self.t * _TICKS_PER_MS


def parse_events(d: dict[str, Any], start_ms: int, end_ms: int) -> tuple[list[Event], int, int]:
    """The events of a reply inside [start, end), newest first; how many events the host sent, and how many could not be read.

    The window is compared at the precision the host gives (100 ns), not at milliseconds, so an event 0.1 ms before the start
    is outside and one 0.1 ms before the end is inside."""
    out: list[Event] = []
    unreadable = 0
    raw = _list(d.get('events'), 'events')
    lo, hi = start_ms * _TICKS_PER_MS, end_ms * _TICKS_PER_MS
    for e in raw:
        if not isinstance(e, dict):
            unreadable += 1
            continue
        ticks, lv, eid, prov = parse_time_ticks(e.get('t')), _int(e.get('l')), _int(e.get('id'), 0, 65535), e.get('p')
        if ticks is None or lv not in LEVELS or eid is None or not isinstance(prov, str):
            unreadable += 1
            continue
        if ticks < lo or ticks >= hi:
            continue
        m = e.get('m')
        out.append(Event(ticks // _TICKS_PER_MS, lv, eid, clean(prov, 100) or '(unknown)', m if isinstance(m, str) else None, ticks))
    out.sort(key=lambda x: -x.at)
    return out, len(raw), unreadable


def summarize_events(events: list[Event], *, sent: int, asked_max: int, unreadable: int, samples: int, text: bool,
                     max_bytes: int) -> dict[str, Any]:
    """Counts by level, provider and event id, the time range read, and (with sourceText) a few of the newest messages."""
    by_level = Counter(LEVELS[e.level] for e in events)
    by_provider = Counter(e.provider for e in events)
    by_event = Counter((e.provider, e.id) for e in events)
    # anything that may have hidden events makes the counts a lower bound: the limit of events read (counted on what the host
    # sent, before the window was applied here) and rows that could not be read
    lower = sent >= asked_max or unreadable > 0
    out: dict[str, Any] = {
        'eventsCounted': len(events),
        'entriesAreLowerBound': lower,
        'byLevel': {'critical': by_level['critical'], 'error': by_level['error'], 'warning': by_level['warning']},
        'topProviders': [{'provider': p, 'count': n} for p, n in sorted(by_provider.items(), key=lambda kv: (-kv[1], kv[0]))[:10]],
        'topEvents': [{'provider': p, 'eventId': i, 'count': n} for (p, i), n in sorted(by_event.items(), key=lambda kv: (-kv[1], kv[0]))[:10]],
    }
    if events:
        out['newest'] = iso_ms(events[0].t)
        out['oldestRead'] = iso_ms(events[-1].t)
    if text and samples > 0:
        picked = []
        missing = 0
        for e in events[:samples]:
            row: dict[str, Any] = {'time': iso_ms(e.t), 'level': LEVELS[e.level], 'provider': e.provider, 'eventId': e.id}
            if e.message is None:
                # not an empty message: the host gave none for this event
                row['message'] = None
                row['messageUnavailable'] = True
                missing += 1
            else:
                row['message'] = redact_text(e.message, max_bytes).text
            picked.append(row)
        if picked:
            out['sourceText'] = {'samples': picked}
        if missing:
            out['sampleMessagesMissing'] = missing
    return out
