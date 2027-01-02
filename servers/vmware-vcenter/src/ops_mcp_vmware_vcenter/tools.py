"""vmware-vcenter tools.

Current state (PropertyCollector snapshot) and history (event and task collectors) are separate tools and are judged
separately: a working inventory read says nothing about how far back vCenter keeps events. Where a VM was before now
is answered by vCenter events only as far as vCenter keeps them; the inventory history is inventory-sql's
location_history, which a model calls on its own.

Caller scope kind "clusters": cluster name patterns. "*" sees everything, including hosts outside any cluster; other
patterns see only objects in a matching cluster.
"""

from __future__ import annotations

import re
import time
from datetime import datetime
from typing import Any

import anyio

from ops_mcp_shared import (
    CURSOR_HELP,
    Caller,
    ToolContext,
    ToolDef,
    ToolError,
    base_result,
    error_result,
    exact_count,
    fit_page,
    is_ipv4,
    ParsedWindow,
    iso_ms,
    lower_bound_count,
    name_or_ip,
    now_ms,
    plain_text,
    redact_text,
    time_window,
)

from .config import VCenterConfig
from .source import MOVE_CREATED, MOVE_LANDING, MOVE_TYPES, HistoryKey, HistoryRead, Snapshot, Source, history_key

SCOPE = 'clusters'
SYSTEM = 'vcenter'
MOREF = {'vm': re.compile(r'vm-\d{1,12}'), 'host': re.compile(r'host-\d{1,12}')}
UUID = re.compile(r'[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}')
CANDIDATES = 20
DATASTORE_VMS_SHOWN = 200   # one datastore: at most this many VMs are named (rc.14)
CLUSTER_NAMES_SHOWN = 20    # a cluster name not found: at most this many visible cluster names are offered (rc.17)
# rc.17: added where a VM lookup finds nothing, so a model that asked with a datastore or cluster name goes to the tool
# that reads it instead of trying other VM tools
NOT_A_VM_HINT = 'only VMs are looked up here; datastores are read with datastore_usage and clusters with cluster_summary'
ROLE = {**{t.split('.')[-1]: 'landing' for t in MOVE_LANDING}, **{t: 'created' for t in MOVE_CREATED}}
TASK_STATES = ('success', 'error', 'running', 'queued')
POWER_STATES = ('poweredOn', 'poweredOff', 'suspended')
# migrations name the host the VM left: an event of these types without it cannot be placed on or off a host
SOURCE_HOST_TYPES = ('VmMigratedEvent', 'DrsVmMigratedEvent', 'VmRelocatedEvent')

WINDOW_SCHEMA = {
    'type': 'object', 'additionalProperties': False,
    'description': 'either {"last": "24h"} (30m, 24h, 7d ...) ending now, or {"start", "end"} as ISO 8601 with a zone',
    'properties': {'last': {'type': 'string', 'pattern': '^[0-9]{1,4}[mhd]$'},
                   'start': {'type': 'string', 'maxLength': 40}, 'end': {'type': 'string', 'maxLength': 40}},
}


def _str(desc: str, max_length: int = 253) -> dict[str, Any]:
    return {'type': 'string', 'minLength': 1, 'maxLength': max_length, 'description': desc}


def _obj(props: dict[str, Any], required: list[str]) -> dict[str, Any]:
    return {'type': 'object', 'properties': props, 'required': required, 'additionalProperties': False}


def _norm(s: Any) -> str:
    return str(s or '').strip().lower()


def _short(s: str) -> str:
    return s.split('.', 1)[0]


def _parse_ms(iso: str) -> int:
    return round(datetime.fromisoformat(iso).timestamp() * 1000)


def _pct(x: float) -> str:
    """A percent as written in the text: 80, 80.5 (no exponent, no trailing zeros)."""
    return f'{x:f}'.rstrip('0').rstrip('.')



class View:
    """The snapshot as one caller may see it: objects outside the caller's clusters are left out."""

    def __init__(self, snap: Snapshot, caller: Caller) -> None:
        self.snap = snap
        self.patterns = caller.scope_patterns(SCOPE)
        if self.patterns == []:
            raise ToolError('denied', 'scope_not_granted', 'this caller may not read any cluster')
        self.clusters = {c['id']: c for c in snap.clusters if self._cluster_ok(c.get('name'))}
        self.hosts = {h['id']: h for h in snap.hosts if self._host_ok(h)}
        self.vms = [v for v in snap.vms if v.get('hostId') in self.hosts]
        hidden_vms = sum(1 for v in snap.vms if v.get('hostId') is None)
        # a VM vCenter places on no host (orphaned, or inaccessible) is only shown to unrestricted callers
        if self.patterns is None:
            self.vms += [v for v in snap.vms if v.get('hostId') is None]
            hidden_vms = 0
        self.datastores = [d for d in snap.datastores if self.patterns is None or any(h in self.hosts for h in d.get('hostIds') or [])]
        self.restricted = self.patterns is not None
        self.hidden_vms = hidden_vms
        visible = {*(v['id'] for v in self.vms), *self.hosts, *self.clusters, *(d['id'] for d in self.datastores)}
        self.errors = [e for e in snap.errors if e.get('id') in visible]

    def _cluster_ok(self, name: Any) -> bool:
        if self.patterns is None:
            return True
        return isinstance(name, str) and any(_glob(p, name) for p in self.patterns)

    def _host_ok(self, h: dict[str, Any]) -> bool:
        if self.patterns is None:
            return True
        return h.get('clusterId') in {c['id'] for c in self.snap.clusters if self._cluster_ok(c.get('name'))}

    def cluster_name_ok(self, name: Any) -> bool:
        return self._cluster_ok(name)

    def host_of(self, vm: dict[str, Any]) -> dict[str, Any] | None:
        return self.hosts.get(vm.get('hostId'))

    def cluster_of_host(self, h: dict[str, Any] | None) -> dict[str, Any] | None:
        return self.clusters.get(h.get('clusterId')) if h else None

    def scope_notes(self) -> list[str]:
        notes = []
        if self.restricted:
            notes.append("only objects in the caller's clusters are included; hosts outside any cluster are not")
        return notes

    def error_notes(self, ids: set[str] | None = None) -> list[str]:
        errs = [e for e in self.errors if ids is None or e.get('id') in ids]
        if not errs:
            return []
        props = sorted({e.get('property', '?') for e in errs})[:5]
        return [f'vCenter did not return {len(errs)} propert{"y" if len(errs) == 1 else "ies"} of '
                f'{len({e.get("id") for e in errs})} object(s) ({", ".join(props)}); those fields are null']


def _glob(pattern: str, value: str) -> bool:
    from ops_mcp_shared import glob_match
    return glob_match(pattern, value)


def _no_cluster_message(view: View) -> str:
    """rc.17: a cluster name that is not found comes with the names this caller may see, so a model that guessed a name
    picks the right one instead of guessing again. Only names from the caller's own view: nothing outside its scope."""
    names = sorted({n for n in (c.get('name') for c in view.clusters.values()) if isinstance(n, str) and n},
                   key=lambda n: (_norm(n), n))
    if not names:
        return 'no cluster visible to this server has this name; this caller sees no cluster'
    more = len(names) - CLUSTER_NAMES_SHOWN
    return (f'no cluster visible to this server has this name; clusters visible to this caller: '
            f'{", ".join(names[:CLUSTER_NAMES_SHOWN])}' + (f' and {more} more' if more > 0 else ''))


# ---- shaping -------------------------------------------------------------------------------------------------------

def _vm_brief(view: View, v: dict[str, Any]) -> dict[str, Any]:
    h = view.host_of(v)
    c = view.cluster_of_host(h)
    return {'id': v['id'], 'name': v.get('name'), 'instanceUuid': v.get('instanceUuid'), 'template': v.get('template'),
            'powerState': v.get('powerState'), 'host': h.get('name') if h else None, 'cluster': c.get('name') if c else None,
            'guestHostName': v.get('guestHostName'), 'ipAddresses': v.get('ipAddresses') or []}


def _match_vm(view: View, raw: Any) -> tuple[list[tuple[dict[str, Any], str]], str]:
    """VMs matching a name, FQDN, guest host name, IPv4, moref (vm-123) or instance UUID; returns (vm, matchedBy)."""
    text = plain_text(raw, 'vm', 253)
    if MOREF['vm'].fullmatch(text):
        return [(v, 'id') for v in view.vms if v['id'] == text], text
    if UUID.fullmatch(text):
        return [(v, 'instanceUuid') for v in view.vms if _norm(v.get('instanceUuid')) == _norm(text)], text
    # VM names may hold any printable characters (spaces, brackets), so only addresses are checked for form
    value, kind = text, 'ip' if is_ipv4(text) else 'name'
    out: list[tuple[dict[str, Any], str]] = []
    want = _norm(value)
    for v in view.vms:
        if kind == 'ip':
            if value in (v.get('ipAddresses') or []):
                out.append((v, 'ipAddress'))
            continue
        n, g = _norm(v.get('name')), _norm(v.get('guestHostName'))
        if n == want:
            out.append((v, 'name'))
        elif '.' in want and n == _short(want):
            out.append((v, 'name (short form of the FQDN)'))
        elif g and (g == want or _short(g) == want or g == _short(want) or _short(g) == _short(want)):
            out.append((v, 'guestHostName'))
    # an exact name match wins over looser matches
    exact = [m for m in out if m[1] == 'name']
    return (exact or out), value


def _match_host(view: View, raw: Any) -> list[dict[str, Any]]:
    text = plain_text(raw, 'host', 253)
    if MOREF['host'].fullmatch(text):
        return [h for h in view.hosts.values() if h['id'] == text]
    value, kind = name_or_ip(text, 'host')
    want = _norm(value)
    exact = [h for h in view.hosts.values() if _norm(h.get('name')) == want]
    if exact or kind == 'ip':
        return exact
    return [h for h in view.hosts.values() if _short(_norm(h.get('name'))) == _short(want)]


class Tools:
    def __init__(self, cfg: VCenterConfig, source: Source) -> None:
        self.cfg = cfg
        self.source = source

    # ---- helpers -----------------------------------------------------------------------------------------------------

    def _init(self, ctx: ToolContext, api: str) -> dict[str, Any]:
        return base_result(ctx.request_id, SYSTEM, api)

    def _err(self, ctx: ToolContext, api: str, status: str, code: str, message: str, **extra: Any) -> dict[str, Any]:
        return error_result(ctx.request_id, SYSTEM, status, code, message, api=api, extra=extra or None)

    async def _snapshot(self, ctx: ToolContext, kinds: set[str]) -> View:
        deadline = time.monotonic() + ctx.remaining_ms() / 1000
        snap = await anyio.to_thread.run_sync(lambda: self.source.snapshot(frozenset(kinds), deadline), abandon_on_cancel=True)
        return View(snap, ctx.caller)

    def _snapshot_result(self, ctx: ToolContext, view: View, api: str) -> dict[str, Any]:
        r = self._init(ctx, api)
        r['time'] = {'kind': 'snapshot', 'observedAt': view.snap.observed_at}
        r['coverage']['source'] = 'full'
        r['limitations'] = view.scope_notes()
        return r

    def _with_errors(self, r: dict[str, Any], view: View, ids: set[str] | None) -> dict[str, Any]:
        notes = view.error_notes(ids)
        if notes:
            r['coverage']['source'] = 'partial'
            r['coverage']['reason'] = 'some object properties were not returned by vCenter'
            r['limitations'] += notes
        return r

    def _one_vm(self, ctx: ToolContext, view: View, raw: Any, api: str) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
        """The single VM an argument names, or the not_found / ambiguous result."""
        matches, value = _match_vm(view, raw)
        time_ = {'kind': 'snapshot', 'observedAt': view.snap.observed_at}
        if not matches:
            return None, self._err(ctx, api, 'not_found', 'not_in_inventory',
                                   f'no VM visible to this server matches "{value}"; this says nothing about VMs the '
                                   f'vCenter account or the caller cannot see; {NOT_A_VM_HINT}', time=time_,
                                   limitations=view.scope_notes())
        if len(matches) > 1:
            r = self._err(ctx, api, 'ambiguous', 'multiple_assets',
                          f'{len(matches)} VMs match "{value}"; ask which one is meant, then call again with its id',
                          time=time_, limitations=view.scope_notes())
            r['facts'] = [{**_vm_brief(view, v), 'matchedBy': by} for v, by in matches[:CANDIDATES]]
            if len(matches) > CANDIDATES:
                r['limitations'].append(f'only {CANDIDATES} of {len(matches)} candidates are listed')
            return None, r
        return matches[0][0], None

    def _page(self, ctx: ToolContext, tool: str, args: dict[str, Any], r: dict[str, Any], rows: list[dict[str, Any]],
              limit: int, complete: bool, population: str | None = None) -> dict[str, Any]:
        """One page of rows with a cursor that continues after the last row delivered."""
        offset = ctx.cursors.decode(args['cursor'], ctx.caller.name, tool, args, now_ms()) if args.get('cursor') else 0
        page = rows[offset:offset + limit]
        r['facts'] = page
        r['count'] = (exact_count(len(rows), 'rows', population) if complete
                      else lower_bound_count(len(rows), 'rows', population))
        rest = len(rows) - offset

        def cursor_for(k: int) -> str | None:
            return ctx.cursors.encode(ctx.caller.name, tool, args, offset + k, now_ms()) if k < rest else None

        if offset and offset >= len(rows) and rows:
            r['limitations'].append('the cursor is past the last row (the source changed since the first page)')
        return fit_page(r, ctx.max_response_bytes, cursor_for)

    def _limit(self, args: dict[str, Any]) -> int:
        v = args.get('limit', min(50, self.cfg.maxPageRows))
        if v > self.cfg.maxPageRows:
            raise ToolError('invalid_param', 'out_of_range', f'limit must be an integer from 1 to {self.cfg.maxPageRows}')
        return v

    # ---- current state ---------------------------------------------------------------------------------------------

    async def resolve_vm(self, args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
        api = 'PropertyCollector'
        view = await self._snapshot(ctx, {'vms'})
        matches, value = _match_vm(view, args['vm'])
        r = self._snapshot_result(ctx, view, api)
        if not matches:
            return self._err(ctx, api, 'not_found', 'not_in_inventory',
                             f'no VM visible to this server matches "{value}"; this says nothing about VMs the vCenter '
                             f'account or the caller cannot see; {NOT_A_VM_HINT}', time=r['time'], limitations=r['limitations'])
        facts = [{**_vm_brief(view, v), 'matchedBy': by} for v, by in matches[:CANDIDATES]]
        if len(matches) > 1:
            out = self._err(ctx, api, 'ambiguous', 'multiple_assets',
                            f'{len(matches)} VMs match "{value}"; ask which one is meant, then use its id',
                            time=r['time'], limitations=r['limitations'])
            out['facts'] = facts
            if len(matches) > CANDIDATES:
                out['limitations'].append(f'only {CANDIDATES} of {len(matches)} candidates are listed')
            return out
        r['facts'] = facts
        r['count'] = exact_count(1, 'VMs')
        return self._with_errors(r, view, {matches[0][0]['id']})

    async def vm_state(self, args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
        api = 'PropertyCollector'
        view = await self._snapshot(ctx, {'vms'})
        vm, refused = self._one_vm(ctx, view, args['vm'], api)
        if refused:
            return refused
        h = view.host_of(vm)
        c = view.cluster_of_host(h)
        r = self._snapshot_result(ctx, view, api)
        keys = ('id', 'name', 'instanceUuid', 'template', 'powerState', 'connectionState', 'overallStatus',
                'toolsRunningStatus', 'guestHostName', 'ipAddresses', 'numCpu', 'memoryMB', 'cpuUsageMHz',
                'guestMemoryUsageMB', 'uptimeSeconds', 'bootTime')
        r['facts'] = [{**{k: vm.get(k) for k in keys}, 'host': h.get('name') if h else None, 'cluster': c.get('name') if c else None}]
        r['count'] = exact_count(1, 'VMs')
        r['limitations'] += self._uptime_note(r['facts'][0], vm, view.snap.observed_at)
        if vm.get('powerState') != 'poweredOn':
            r['limitations'].append('usage figures of a VM that is not powered on are not meaningful')
        if vm.get('toolsRunningStatus') != 'guestToolsRunning':
            r['limitations'].append('VMware Tools is not running in the guest: guest host name and addresses may be missing or old')
        return self._with_errors(r, view, {vm['id']})

    @staticmethod
    def _uptime_note(fact: dict[str, Any], vm: dict[str, Any], observed_at: str) -> list[str]:
        """rc.20 (R20-3, r2 after Codex P1-03): the start the VM uptime gives, and a gap to bootTime said as a gap.

        uptimeSeconds is the VM uptime of summary.quickStats; bootTime (runtime) is when vCenter last recorded the VM
        powering on. On the Server (probe 34_, 2027-01-02) 31 of 44 powered-on VMs had the two more than a day apart, and
        a model given both answered "booted 18 days ago" and "up 165 days" about the same VM. upSince is the observation
        time minus uptimeSeconds, an estimate. A gap of more than a day is said as a number of days, with no cause: one
        snapshot holds no guest restart record and no earlier bootTime.
        """
        up = vm.get('uptimeSeconds')
        if vm.get('powerState') != 'poweredOn' or not isinstance(up, int) or isinstance(up, bool) or up <= 0:
            return []
        since_ms = _parse_ms(observed_at) - up * 1000
        fact['upSince'] = iso_ms(since_ms)
        boot = vm.get('bootTime')
        if not isinstance(boot, str):
            return []
        gap = _parse_ms(boot) - since_ms
        if abs(gap) <= 86_400_000:
            return []
        days = round(abs(gap) / 86_400_000, 1)
        order = 'later' if gap > 0 else 'earlier'
        # the sentence names the fields, not their times: a caller that shows times in another zone converts the fields
        return [f'bootTime is {days} days {order} than upSince (the observation time minus uptimeSeconds); vCenter records no '
                'restart of the guest system, so which of the two is its last start is not known: give both, each by its name']

    async def vm_location(self, args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
        api = 'PropertyCollector'
        view = await self._snapshot(ctx, {'vms', 'datastores'})
        vm, refused = self._one_vm(ctx, view, args['vm'], api)
        if refused:
            return refused
        h = view.host_of(vm)
        c = view.cluster_of_host(h)
        # only the datastores the caller may see (mounted on a host of its clusters), as in datastore_usage
        ds = {d['id']: d for d in view.datastores}
        ids = vm.get('datastoreIds') or []
        r = self._snapshot_result(ctx, view, api)
        r['facts'] = [{'id': vm['id'], 'name': vm.get('name'), 'powerState': vm.get('powerState'),
                       'host': h.get('name') if h else None, 'hostId': h['id'] if h else None,
                       'cluster': c.get('name') if c else None, 'clusterId': c['id'] if c else None,
                       'datastores': [ds[d].get('name') for d in ids if d in ds]}]
        if view.restricted:
            # the same words whether or not the VM uses other datastores, so the note tells nothing about them
            r['limitations'].append("only datastores mounted on a host of the caller's clusters are listed")
        elif any(d not in ds for d in ids):
            r['limitations'].append('vCenter did not return some datastores this VM uses; they are not named')
        r['count'] = exact_count(1, 'VMs')
        r['limitations'].append('this is where the VM is now; earlier placements are in recent_vm_moves (as far back as '
                                'vCenter keeps events) and in the inventory history (inventory-sql location_history)')
        if h is None:
            r['limitations'].append('vCenter places this VM on no host (it may be orphaned or inaccessible)')
        return self._with_errors(r, view, {vm['id']})

    async def host_state(self, args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
        api = 'PropertyCollector'
        view = await self._snapshot(ctx, {'vms'})
        hosts = _match_host(view, args['host'])
        r = self._snapshot_result(ctx, view, api)
        if not hosts:
            return self._err(ctx, api, 'not_found', 'not_in_inventory',
                             'no ESXi host visible to this server has this name; this says nothing about hosts the '
                             'vCenter account or the caller cannot see', time=r['time'], limitations=r['limitations'])
        if len(hosts) > 1:
            out = self._err(ctx, api, 'ambiguous', 'multiple_assets',
                            f'{len(hosts)} hosts match; ask which one is meant, then use its full name or id',
                            time=r['time'], limitations=r['limitations'])
            out['facts'] = [{'id': h['id'], 'name': h.get('name'), 'cluster': (view.cluster_of_host(h) or {}).get('name')}
                            for h in hosts[:CANDIDATES]]
            return out
        h = hosts[0]
        c = view.cluster_of_host(h)
        # templates are not running VMs; they are counted apart
        on_host = [v for v in view.snap.vms if v.get('hostId') == h['id']]
        vms = [v for v in on_host if not v.get('template')]
        keys = ('id', 'name', 'connectionState', 'powerState', 'inMaintenanceMode', 'overallStatus', 'numCpuCores',
                'numCpuThreads', 'cpuMhz', 'memoryMB', 'cpuUsageMHz', 'memoryUsageMB', 'uptimeSeconds', 'bootTime')
        r['facts'] = [{**{k: h.get(k) for k in keys}, 'cluster': c.get('name') if c else None, 'vmCount': len(vms),
                       'poweredOnVmCount': sum(1 for v in vms if v.get('powerState') == 'poweredOn'),
                       'templateCount': len(on_host) - len(vms)}]
        r['count'] = exact_count(1, 'hosts')
        if h.get('connectionState') != 'connected':
            r['limitations'].append('the host is not connected to vCenter: its state and usage figures are the last ones vCenter had')
        return self._with_errors(r, view, {h['id'], *(v['id'] for v in on_host)})

    async def host_vms(self, args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
        """The VMs on one ESXi host now. Templates are not running VMs and are counted apart, as host_state does."""
        api = 'PropertyCollector'
        limit = self._limit(args)
        want_power = args.get('powerState')
        if want_power is not None and want_power not in POWER_STATES:
            raise ToolError('invalid_param', 'invalid_enum', f'powerState must be one of: {", ".join(POWER_STATES)}')
        view = await self._snapshot(ctx, {'vms'})
        hosts = _match_host(view, args['host'])
        r = self._snapshot_result(ctx, view, api)
        if not hosts:
            return self._err(ctx, api, 'not_found', 'not_in_inventory',
                             'no ESXi host visible to this server has this name; this says nothing about hosts the '
                             'vCenter account or the caller cannot see', time=r['time'], limitations=r['limitations'])
        if len(hosts) > 1:
            out = self._err(ctx, api, 'ambiguous', 'multiple_assets',
                            f'{len(hosts)} hosts match; ask which one is meant, then use its full name or id',
                            time=r['time'], limitations=r['limitations'])
            out['facts'] = [{'id': h['id'], 'name': h.get('name'), 'cluster': (view.cluster_of_host(h) or {}).get('name')}
                            for h in hosts[:CANDIDATES]]
            return out
        h = hosts[0]
        on_host = [v for v in view.snap.vms if v.get('hostId') == h['id']]
        # a template flag vCenter did not return leaves it unknown whether the VM is a running one: it is not listed
        vms = [v for v in on_host if v.get('template') is False]
        templates = sum(1 for v in on_host if v.get('template') is True)
        unknown_kind = len(on_host) - len(vms) - templates
        # a VM whose power state is not one of the three vCenter defines may or may not be the kind asked for: not
        # listed, and the count is a lower bound
        unknown_power = 0
        if want_power is not None:
            known = [v for v in vms if v.get('powerState') in POWER_STATES]
            unknown_power = len(vms) - len(known)
            vms = [v for v in known if v['powerState'] == want_power]
        rows = [{'id': v['id'], 'name': v.get('name'), 'instanceUuid': v.get('instanceUuid'), 'powerState': v.get('powerState'),
                 'guestHostName': v.get('guestHostName'), 'ipAddresses': v.get('ipAddresses') or [],
                 'numCpu': v.get('numCpu'), 'memoryMB': v.get('memoryMB')} for v in vms]
        rows.sort(key=lambda x: (_norm(x['name']), x['id']))
        # a VM whose host vCenter did not return is on no host in the snapshot, but it may be on this one
        no_host = {e.get('id') for e in view.snap.errors if e.get('property') == 'runtime.host'}
        unplaced = sum(1 for v in view.snap.vms if v.get('hostId') is None and v['id'] in no_host)
        gaps: list[str] = []
        if view.restricted:
            # whatever vCenter returned for VMs outside the caller's clusters: a fixed note, so it tells nothing about them
            r['limitations'].append('a VM for which vCenter returns no host is not shown to this caller, so it is neither listed nor counted here')
        elif unplaced:
            gaps.append(f'vCenter did not return the host of {unplaced} VM(s); any of them may be on this host and is not listed')
        if unknown_kind:
            gaps.append(f'{unknown_kind} VM(s) on this host have a template flag that cannot be read, so it is not known whether they '
                        'are running VMs; they are not listed')
        if unknown_power:
            gaps.append(f'{unknown_power} VM(s) on this host have a power state that cannot be read, so it is not known whether they are '
                        f'{want_power}; they are not listed')
        r['limitations'].append(f'VMs on host {h.get("name")}; each page reads the inventory again, so a VM that moves between pages can be skipped or listed twice')
        if templates:
            r['limitations'].append(f'{templates} template(s) on this host are not listed (they are not running VMs; host_state counts them apart)')
        r['limitations'] += gaps
        if gaps:
            r['coverage']['source'] = 'partial'
            r['coverage']['reason'] = 'some VMs could not be placed on or off this host'
        r = self._with_errors(r, view, {h['id'], *(v['id'] for v in on_host)})
        return self._page(ctx, 'host_vms', args, r, rows, limit, not gaps)

    async def cluster_summary(self, args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
        api = 'PropertyCollector'
        view = await self._snapshot(ctx, {'vms'})
        r = self._snapshot_result(ctx, view, api)
        clusters = sorted(view.clusters.values(), key=lambda c: _norm(c.get('name')))
        if 'cluster' in args:
            want = _norm(plain_text(args['cluster'], 'cluster', 80))
            clusters = [c for c in clusters if _norm(c.get('name')) == want]
            if not clusters:
                return self._err(ctx, api, 'not_found', 'not_in_inventory', _no_cluster_message(view),
                                 time=r['time'], limitations=r['limitations'])
        facts = []
        ids: set[str] = set()
        for c in clusters:
            hosts = [h for h in view.hosts.values() if h.get('clusterId') == c['id']]
            hid = {h['id'] for h in hosts}
            vms = [v for v in view.vms if v.get('hostId') in hid]
            ids |= {c['id'], *hid}
            up = [h for h in hosts if h.get('connectionState') == 'connected' and not h.get('inMaintenanceMode')]
            facts.append({
                'id': c['id'], 'name': c.get('name'), 'drsEnabled': c.get('drsEnabled'), 'drsBehavior': c.get('drsBehavior'),
                'haEnabled': c.get('haEnabled'),
                'hosts': {'total': len(hosts), 'connected': sum(1 for h in hosts if h.get('connectionState') == 'connected'),
                          'inMaintenance': sum(1 for h in hosts if h.get('inMaintenanceMode')),
                          'notConnected': sum(1 for h in hosts if h.get('connectionState') != 'connected')},
                'vms': {'total': sum(1 for v in vms if not v.get('template')),
                        'poweredOn': sum(1 for v in vms if v.get('powerState') == 'poweredOn' and not v.get('template'))},
                'cpuMhzTotal': _sum(h.get('cpuMhz') * h.get('numCpuCores') if h.get('cpuMhz') is not None and h.get('numCpuCores') is not None else None for h in hosts),
                'cpuUsageMHz': _sum(h.get('cpuUsageMHz') for h in up),
                'memoryMBTotal': _sum(h.get('memoryMB') for h in hosts),
                'memoryUsageMB': _sum(h.get('memoryUsageMB') for h in up),
            })
        r['limitations'].append('usage sums count connected hosts that are not in maintenance; totals count every host in the cluster')
        r['coverage']['truncated']['byRows'] = len(facts) > self.cfg.maxPageRows
        r['facts'] = facts[:self.cfg.maxPageRows]
        r['count'] = exact_count(len(facts), 'clusters')
        if view.restricted is False and any(h.get('clusterId') is None for h in view.hosts.values()):
            r['limitations'].append(f'{sum(1 for h in view.hosts.values() if h.get("clusterId") is None)} hosts are in no cluster and are not summarized here')
        return self._with_errors(r, view, ids)

    async def datastore_usage(self, args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
        api = 'PropertyCollector'
        limit = self._limit(args)
        one = 'datastore' in args
        # one datastore: the VMs are read too, so the row can say which hosts mount it and which VMs use it
        view = await self._snapshot(ctx, {'datastores', 'vms'} if one else {'datastores'})
        r = self._snapshot_result(ctx, view, api)
        stores = view.datastores
        floor = args.get('minUsedPercent')
        # rc.17 r2 (Codex P1-02): datastores that may belong to the clusters asked but cannot be placed: vCenter did not return
        # which hosts mount them, or which cluster one of their hosts is in. They are not listed and make the answer partial
        # (a lower bound), so "none is above N %" is never said over them. An unrestricted caller sees how many; a restricted
        # caller cannot be told about objects outside its clusters, so it gets the same words whatever they are
        no_mounts = {e['id'] for e in view.snap.errors if e.get('kind') == 'datastore' and e.get('property') == 'host'}
        no_parent = {e['id'] for e in view.snap.errors if e.get('kind') == 'host' and e.get('property') == 'parent'}
        unplaced: set[str] = set()
        unplaced_hidden = bool(view.restricted and (no_mounts or no_parent))
        if 'cluster' in args:
            want = _norm(plain_text(args['cluster'], 'cluster', 80))
            # rc.17: the cluster is looked up by name first, so a cluster that exists but has no host now is an empty
            # answer, never a not_found that would list the very name asked for
            cids = {c['id'] for c in view.clusters.values() if _norm(c.get('name')) == want}
            if not cids:
                return self._err(ctx, api, 'not_found', 'not_in_inventory', _no_cluster_message(view),
                                 time=r['time'], limitations=r['limitations'])
            hid = {h['id'] for h in view.hosts.values() if h.get('clusterId') in cids}
            placed = [d for d in stores if hid & set(d.get('hostIds') or [])]
            kept = {d['id'] for d in placed}
            if not view.restricted:
                unplaced = {d['id'] for d in stores if d['id'] not in kept
                            and (d['id'] in no_mounts or no_parent & set(d.get('hostIds') or []))}
            stores = placed
        if 'datastore' in args:
            want = _norm(plain_text(args['datastore'], 'datastore', 200))
            stores = [d for d in stores if _norm(d.get('name')) == want]
            unplaced = {d['id'] for d in view.datastores if d['id'] in unplaced and _norm(d.get('name')) == want}
            if not stores and not unplaced and not unplaced_hidden:
                return self._err(ctx, api, 'not_found', 'not_in_inventory', 'no datastore visible to this server has this name',
                                 time=r['time'], limitations=r['limitations'])
        rows = []
        used_by: set[str] = set()   # one datastore: the VMs on it and the hosts that mount it, whose read errors count too
        mounted_on: set[str] = set()
        for d in stores:
            cap, free, unc = d.get('capacityBytes'), d.get('freeBytes'), d.get('uncommittedBytes')
            used = round(100 * (cap - free) / cap, 1) if cap and free is not None else None
            prov = round(100 * (cap - free + (unc or 0)) / cap, 1) if cap and free is not None else None
            rows.append({'id': d['id'], 'name': d.get('name'), 'type': d.get('type'), 'capacityBytes': cap, 'freeBytes': free,
                         'uncommittedBytes': unc, 'usedPercent': used, 'provisionedPercent': prov,
                         'accessible': d.get('accessible'), 'maintenanceMode': d.get('maintenanceMode'),
                         'hostCount': len([h for h in d.get('hostIds') or [] if view.patterns is None or h in view.hosts]),
                         'vmCount': d.get('vmCount')})
            if one:
                mounted_on |= {h for h in d.get('hostIds') or [] if h in view.hosts}
                hosts = sorted({view.hosts[h].get('name') or h for h in d.get('hostIds') or [] if h in view.hosts}, key=_norm)
                vms = sorted((v for v in view.vms if d['id'] in (v.get('datastoreIds') or [])), key=lambda v: (_norm(v.get('name')), v['id']))
                used_by |= {v['id'] for v in vms}
                rows[-1]['hosts'] = hosts
                rows[-1]['vms'] = [{'name': v.get('name'), 'powerState': v.get('powerState'), 'template': v.get('template'),
                                    'host': (view.host_of(v) or {}).get('name')} for v in vms[:DATASTORE_VMS_SHOWN]]
                rows[-1]['vmsListed'] = len(vms)
                if len(vms) > DATASTORE_VMS_SHOWN:
                    r['limitations'].append(f"{d.get('name')}: {len(vms)} VMs use this datastore; the first {DATASTORE_VMS_SHOWN} "
                                            'by name are listed in vms')
        # fullest first; unknown usage last; name breaks ties so pages are stable
        rows.sort(key=lambda x: (x['usedPercent'] is None, -(x['usedPercent'] or 0), _norm(x['name']), x['id']))
        population: str | None = None
        unknown_usage = 0
        if floor is not None:
            # rc.17: "which datastores are above N %" is answered in one call. The filter is applied before paging and is
            # bound in the cursor with the other arguments, so pages never mix two levels. A datastore whose used percent
            # is not known may or may not be at that level: it is not listed, and the count is a lower bound
            # rc.17 r2 (Codex P1-02): an inaccessible datastore shows the space vCenter saw last, not what it holds now, so
            # whether it is at the level now is not known either; r3: the same when whether it is accessible was not read
            # (only a datastore known to be accessible has a current used percent). One test, so the two lists never differ
            def current(x: dict[str, Any]) -> bool:
                return x['usedPercent'] is not None and x['accessible'] is True
            known = [x for x in rows if current(x)]
            unknown_ids = {x['id'] for x in rows if not current(x)}
            unknown_usage = len(unknown_ids)
            rows = [x for x in known if x['usedPercent'] >= floor]
            population = f'datastores at or above {_pct(floor)}% used'
            if unknown_usage:
                r['limitations'].append(f'{unknown_usage} datastore(s) whose used percent is not known now (no free space '
                                        'reported, or not known to be accessible: vCenter keeps the last value it saw) are not listed, so it '
                                        f'is not known whether they are at or above {_pct(floor)}%')
                r['coverage']['source'] = 'partial'
                r['coverage']['reason'] = 'the used percent of some datastores is not known'
            if not rows:
                # the fullest one seen grounds "none is above N %", so the model does not page through to check
                top = known[0] if known else None
                gap = unplaced or unplaced_hidden
                lead = ('no datastore with a known used percent' if unknown_usage else 'no datastore') \
                    + (' known to be in this cluster' if gap and 'cluster' in args else ' known to be in the caller\'s clusters' if gap else '')
                r['limitations'].append(f'{lead} is at or above {_pct(floor)}% used'
                                        + (f'; the fullest {"of those " if unknown_usage or gap else ""}is '
                                           f'{top["name"] or top["id"]} at {_pct(top["usedPercent"])}% used' if top else ''))
            # read errors count only for the datastores this answer is about (listed, or left out as unknown)
            about = {x['id'] for x in rows} | unknown_ids
            stores = [d for d in stores if d['id'] in about]
        if any(x['accessible'] is False for x in rows):
            r['limitations'].append('an inaccessible datastore reports the capacity and free space vCenter saw last')
        if unplaced:
            r['coverage']['source'] = 'partial'
            r['coverage']['reason'] = 'some datastores could not be placed in or out of the cluster asked'
            r['limitations'].append(f'{len(unplaced)} datastore(s) are not listed because vCenter did not return which hosts '
                                    'mount them, or which cluster one of their hosts is in, so whether they are in this cluster is '
                                    'not known')
        elif unplaced_hidden:
            r['coverage']['source'] = 'partial'
            r['coverage']['reason'] = 'some datastores could not be placed in or out of the caller\'s clusters'
            r['limitations'].append('vCenter did not say where some datastores or hosts belong, so datastores of the caller\'s '
                                    'clusters may be missing from this list')
        if view.restricted:
            r['limitations'].append('datastores mounted on a host of the caller\'s clusters are listed; hostCount counts those hosts only')
            if one:
                # the same words whether or not other hosts or VMs use it, so the note tells nothing about them
                r['limitations'].append("hosts and vms list only those in the caller's clusters; vmCount counts every VM vCenter sees on the datastore")
        elif one:
            r['limitations'].append('vms lists the VMs (and templates) that have files on this datastore, as vCenter sees them now; '
                                    'vmsListed counts them and can differ from vmCount when vCenter did not return some VMs')
        ids = {d['id'] for d in stores} | used_by | mounted_on | unplaced | {h for h in no_parent if h in view.hosts}
        if one:
            # a visible VM that did not return its datastores cannot be matched to this one: it may be missing from vms
            unmatched = {e['id'] for e in view.errors if e.get('kind') == 'vm' and e.get('property') == 'datastore'}
            ids |= unmatched
            if unmatched:
                r['limitations'].append(f'{len(unmatched)} VM(s) did not return which datastores they use: vms and vmsListed can '
                                        'miss VMs on this datastore')
        r = self._with_errors(r, view, ids)
        return self._page(ctx, 'datastore_usage', args, r, rows, limit, not unknown_usage and not unplaced and not unplaced_hidden,
                          population)

    # ---- history ---------------------------------------------------------------------------------------------------

    async def _kept_from(self, ctx: ToolContext, kind: str) -> str:
        """rc.17: the words added to a window_too_long refusal: from when vCenter keeps this kind of record ('events' or
        'tasks'), so a model asked for "since January" does not walk back month by month past what vCenter keeps.

        Read the same way as the coverage of a history page (the oldest record vCenter keeps, one read) and under the
        same rule: that record is read without the caller's scope and may be one a limited caller may not see, so a
        limited caller is not given its time (nothing is read for it). A failed or late read leaves the refusal as it
        was: a parameter error never becomes a source error. A refused login met here still ends the call as
        source_auth_rejected (_guard)."""
        if ctx.caller.scope_patterns(SCOPE) is not None:
            return ''
        deadline = time.monotonic() + ctx.remaining_ms() / 1000
        margin = max(0.5, min(2.0, ctx.remaining_ms() / 10_000))
        got: tuple[str | None, bool] | None = None
        try:
            with anyio.move_on_after(max(0.0, deadline - margin - time.monotonic())):
                got = await anyio.to_thread.run_sync(lambda: self.source.oldest_kept(kind, deadline - margin),
                                                     abandon_on_cancel=True)
        except Exception:  # noqa: BLE001 - any failure keeps the refusal as it was
            return ''
        if got is None or not got[1]:
            return ''
        oldest = got[0]
        if oldest is None:
            return f'; vCenter keeps no {kind} at all'
        # worded as on a history page ("keeps history only from"), so a reader that converts those times also converts this one
        return f'; vCenter keeps history only from {oldest}; {kind} before that are not known'

    async def _history_window(self, ctx: ToolContext, tool: str, args: dict[str, Any],
                              kind: str) -> tuple[ParsedWindow, dict[str, Any] | None]:
        """The window of a history call. A later page uses the window of the first page, kept in its cursor, so a
        relative window ({"last": ...}) does not move between pages."""
        now = now_ms()
        if not args.get('cursor'):
            try:
                return time_window(args['window'], self.cfg.events.maxWindowDays, now), None
            except ToolError as e:
                if e.code != 'window_too_long':
                    raise
                raise ToolError(e.status, e.code, e.message + await self._kept_from(ctx, kind)) from None
        _, state = ctx.cursors.decode_state(args['cursor'], ctx.caller.name, tool, args, now)
        try:
            s, e, req_end, clipped = state['w']  # type: ignore[index]
            b = state.get('b')  # type: ignore[union-attr]
            z = state.get('z', 0)  # type: ignore[union-attr]
            v = state.get('v')  # type: ignore[union-attr]
            lost = state.get('L')  # type: ignore[union-attr]
            hu = state.get('hu', 0)  # type: ignore[union-attr]
            hn = state.get('hn')  # type: ignore[union-attr]
            hg = state.get('hg')  # type: ignore[union-attr]
            ids = [state.get(k) for k in ('hi', 'vi', 'vn')]  # type: ignore[union-attr]
            tk = state.get('tk')  # type: ignore[union-attr]
            ta = state.get('ta')  # type: ignore[union-attr]
            d = state.get('d', 0)  # type: ignore[union-attr]
            ok = (v is None or isinstance(v, str)) and all(isinstance(x, int) and not isinstance(x, bool) for x in (s, e, req_end, z, hu, d)) and isinstance(clipped, bool) and 0 <= hu <= d \
                and (hn is None or isinstance(hn, str)) and (hg is None or isinstance(hg, bool)) and all(x is None or isinstance(x, str) for x in ids)                 and (ta is None or isinstance(ta, bool)) and (tk is None or (isinstance(tk, list) and len(tk) <= 4 and all(isinstance(x, str) for x in tk))) \
                and (b is None or (isinstance(b, list) and len(b) == 3 and isinstance(b[0], str) and isinstance(b[1], int))) \
                and (lost is None or (isinstance(lost, list) and len(lost) == 2 and all(isinstance(x, str) for x in lost)))
        except (TypeError, KeyError, ValueError):
            ok = False
        if not ok:
            raise ToolError('invalid_param', 'cursor_invalid', 'cursor is not valid; run the query again without a cursor')
        w = ParsedWindow({'start': iso_ms(s), 'end': iso_ms(req_end)}, {'start': iso_ms(s), 'end': iso_ms(e)}, s, e, clipped)
        return w, state

    def _history_result(self, ctx: ToolContext, api: str, w: ParsedWindow, oldest: str | None, oldest_read: bool,
                        what: str, restricted: bool) -> tuple[dict[str, Any], bool]:
        """The window and coverage of an event or task read; returns (result, coverage complete).

        The oldest record vCenter keeps is read without the caller's scope, so it may be one the caller may not see: a
        limited caller is told whether the window is covered, never that record's time."""
        r = self._init(ctx, api)
        r['time'] = {'kind': 'window', 'window': {'requested': w.requested, 'effective': w.effective, 'timezone': 'UTC'}}
        r['coverage']['source'] = 'full'
        complete = True
        if w.clipped:
            r['limitations'].append('the window ended in the future; it was read up to the time of the first page')
        if not oldest_read:
            complete = False
            r['coverage']['source'] = 'partial'
            r['coverage']['reason'] = 'how far back vCenter keeps history could not be checked'
            r['limitations'].append('how far back vCenter keeps history could not be checked in time')
        elif oldest is None:
            complete = False
            r['status'] = 'partial'
            r['coverage']['source'] = 'unknown'
            r['coverage']['reason'] = f'vCenter keeps no {what} at all'
            r['limitations'].append(f'vCenter returned no {what} at all, so whether it keeps history for this window is not known')
        elif oldest > w.requested['start']:
            complete = False
            r['coverage']['source'] = 'partial'
            if restricted:
                r['coverage']['reason'] = 'vCenter no longer keeps the history of the start of this window'
                r['limitations'].append(f'vCenter no longer keeps the {what} of the start of this window; '
                                        f'{what} of an early part of it are not known')
            else:
                r['coverage']['reason'] = f'vCenter keeps history only from {oldest}'
                r['limitations'].append(f'vCenter keeps history only from {oldest}; {what} before that are not known')
        r['time']['dataRange'] = {'first': None if restricted else oldest, 'last': None}
        return r, complete

    async def _history_page(self, ctx: ToolContext, tool: str, args: dict[str, Any], api: str, what: str, time_field: str,
                            w: ParsedWindow, state: dict[str, Any] | None, notes: list[str],
                            fetch: Any, keep: Any, finish: Any = None, carry: dict[str, Any] | None = None,
                            gaps: list[str] | None = None) -> dict[str, Any]:
        """One page of a history tool, oldest first.

        The collector is read oldest first (as vCenter keeps it) in batches of at most events.maxRead records, each
        batch starting right after the last record read. Each record is judged by `keep` (scope and filters; None =
        left out). Within one call, reading goes on batch after batch (also past batches whose records are all left out)
        until the page holds `limit` records, the window end is passed, the source has no more, or the time is nearly
        up. The cursor then holds the last record read (encrypted: it may be one the caller may not see), so the next
        page starts right after it: paging never skips or repeats a record. Three calls in a row that read nothing end
        the paging, with the part of the window not read named.
        """
        limit = self._limit(args)
        restricted = ctx.caller.scope_patterns(SCOPE) is not None
        after: HistoryKey | None = tuple(state['b']) if state and state.get('b') else None  # type: ignore[assignment]
        # a part of the window vCenter removed while earlier pages were read: [after the last record delivered, up to
        # the oldest record vCenter kept then]; kept to the last page
        lost: list[Any] | None = state.get('L') if state else None
        stalls = int(state.get('z', 0)) if state else 0
        # time of the last record delivered to the caller: the only position named in the text (the last record read
        # may be one the caller may not see)
        shown: str | None = state.get('v') if state else None
        deadline = time.monotonic() + ctx.remaining_ms() / 1000
        # a batch must end before the call does, so what was read is still delivered with a cursor
        margin = max(0.5, min(2.0, ctx.remaining_ms() / 10_000))
        start, end = w.effective['start'], w.effective['end']
        out: list[tuple[HistoryKey, dict[str, Any]]] = []
        last = after
        full = exhausted = False
        stopped: str | None = None
        oldest_now: str | None = None
        oldest_now_read = False
        first_batch = True
        while True:
            cur = last
            begin = _parse_ms(cur[0]) if cur else w.start_ms
            with_oldest = first_batch
            batch_deadline = deadline - margin
            left = batch_deadline - time.monotonic()
            got: HistoryRead | None = None
            if left > 0:
                try:
                    with anyio.move_on_after(left):
                        got = await anyio.to_thread.run_sync(
                            lambda: fetch(begin, w.end_ms, self.cfg.events.maxRead, batch_deadline, with_oldest, cur),
                            abandon_on_cancel=True)
                except ToolError as e:
                    if e.code != 'timeout':
                        raise
            if got is None:
                # the batch did not answer in time: the page ends with what was read before it
                stopped = 'deadline'
                break
            read = got
            if first_batch:
                oldest_now, oldest_now_read, first_batch = read.oldest, read.oldest_read, False
            for row in sorted(read.rows, key=lambda x: history_key(x, time_field)):
                k = history_key(row, time_field)
                if cur and k <= cur:
                    continue
                t = row.get(time_field)
                if isinstance(t, str) and t >= end:
                    exhausted = True
                    break
                if len(out) == limit:
                    full = True
                    break
                last = k
                if not isinstance(t, str) or t < start:
                    continue
                kept = keep(row)
                if kept is not None:
                    out.append((k, kept))
            stopped = read.stopped
            if full or exhausted:
                break
            if stopped is None:
                exhausted = True
                break
            if stopped == 'deadline' or last == cur or time.monotonic() > deadline - 1.5:
                break
        first_page = state is None
        oldest, oldest_read = (oldest_now, oldest_now_read) if first_page else (state.get('o'), bool(state.get('or')))
        r, complete = self._history_result(ctx, api, w, oldest, oldest_read, what, restricted)
        r['limitations'] = notes + r['limitations']
        # vCenter removed records while the pages were read: its oldest record moved past the last record delivered, or
        # it keeps none at all now although it kept some when the paging began (then all of the rest may be missing)
        removed_to = None
        if not first_page and oldest_now_read:
            if oldest_now is None and oldest is not None:
                removed_to = end
            elif oldest_now and oldest_now > (shown or start):
                removed_to = oldest_now
        if removed_to:
            # judged from the last record delivered, not the last one read, so this says nothing about records the
            # caller may not see (it may also be set when the removed ones had already been read)
            gap_from = lost[0] if lost else (shown or start)
            lost = [gap_from, max(removed_to, lost[1]) if lost else removed_to]
        if lost:
            complete = False
            r['coverage']['source'] = 'partial'
            r['coverage']['reason'] = f'vCenter removed old {what} while the pages were read'
            if restricted:
                r['limitations'].append(f'vCenter removed old {what} while the pages were read: {what} after {lost[0]} '
                                        'and before the oldest one vCenter still kept may be missing')
            else:
                r['limitations'].append(f'vCenter removed old {what} while the pages were read: {what} after {lost[0]} '
                                        f'and before {lost[1]} may be missing')
        if gaps:
            # a condition of the first page that no longer holds: what was read may be incomplete for the question asked
            complete = False
            r['coverage']['source'] = 'partial'
            r['coverage']['reason'] = 'the question changed while the pages were read'
            r['limitations'] += gaps
        more = not exhausted
        progressed = last != after
        give_up = False
        if more and not progressed:
            stalls += 1
            r['coverage']['truncated']['byTime'] = True
            gap = f'after {shown} up to {end}' if shown else f'from {start} up to {end}'
            if stalls >= 3:
                give_up = True
                r['limitations'].append(f'reading made no progress in {stalls} calls in a row, so paging ends here; '
                                        f'{what} {gap} may not all have been read')
            else:
                r['limitations'].append(f'no {what} could be read before the time limit; call again with nextCursor '
                                        f'({what} {gap} may not all have been read yet)')
        else:
            stalls = 0
        delivered = int(state.get('d', 0)) if state else 0
        times = [row.get(time_field) for _, row in out]
        total = delivered + len(out)
        # rows that may or may not belong to the question (hostUnknown): counted apart, and carried in the cursor for the
        # rows delivered, so the pages after this one count them once and never forget them
        unknown_before = int(state.get('hu', 0)) if state else 0
        flags = [bool(row.get('hostUnknown')) for _, row in out]
        unknown = unknown_before + sum(flags)
        r['facts'] = [row for _, row in out]
        r['count'] = (exact_count(total - unknown, 'rows') if complete and not more and not unknown
                      else lower_bound_count(total - unknown, 'rows'))
        if unknown:
            r['limitations'].append(f'{unknown} event(s) read so far name no host (or no source host on a migration), so it is not known '
                                    'whether they concern the host asked for; such an event carries hostUnknown: true where it is listed (on this '
                                    'page or a later one) and is not in the count, which is the '
                                    f'{total - unknown} event(s) read so far that are known to concern it')
            if r['coverage']['source'] == 'full':
                r['coverage']['source'] = 'partial'
                r['coverage']['reason'] = 'some events do not say which host they concern'
        if more and progressed and not full:
            # the page ended on the time limit, not on `limit`
            r['coverage']['truncated']['byTime'] = True
        if more and progressed:
            r['limitations'].append(f'more {what} may follow in this window: call again with nextCursor (the next page '
                                    f'starts right after the last {what[:-1]} read, so none is skipped or repeated)')
        if delivered:
            r['limitations'].append(f'this page continues an earlier one: {delivered} {what} were on earlier pages')
        if finish:
            finish(r)
        now = now_ms()

        def cursor_for(n: int) -> str | None:
            if n < len(out):
                b: HistoryKey | None = out[n - 1][0]
            elif more and not give_up:
                b = last
            else:
                return None
            st = {'w': [w.start_ms, w.end_ms, _parse_ms(w.requested['end']), w.clipped], 'b': list(b) if b else None,
                  'o': oldest, 'or': oldest_read, 'd': delivered + n, 'z': stalls if n == len(out) else 0,
                  'v': times[n - 1] if n else shown, 'L': lost, 'hu': unknown_before + sum(flags[:n]), **(carry or {})}
            return ctx.cursors.encode(ctx.caller.name, tool, args, 0, now, st)

        return fit_page(r, ctx.max_response_bytes, cursor_for)

    async def recent_vm_moves(self, args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
        api = 'EventManager'
        self._limit(args)
        w, state = await self._history_window(ctx, 'recent_vm_moves', args, 'events')
        vm_id: str | None = None
        by_name: str | None = None
        view: View | None = None
        notes: list[str] = []
        carry: dict[str, Any] = {}
        kept_vm = state.get('vi') if state else None
        kept_name = state.get('vn') if state else None
        if 'vm' in args and (kept_vm or kept_name):
            # a later page: the VM of the first page, never the one the text means now
            view = await self._snapshot(ctx, {'vms'})
            matches, value = _match_vm(view, args['vm'])
            vm_id, by_name = kept_vm, kept_name
            now_ids = [m[0]['id'] for m in matches]
            if kept_name:
                notes.append('no VM with this name was in vCenter when the paging began (or visible to the caller); events are matched by '
                             'the name the VM had at the time of each event')
                if now_ids:
                    notes.append('a VM with this name is in vCenter now; its events carry the same name, so they are listed with the others')
            elif now_ids and (len(now_ids) > 1 or now_ids[0] != kept_vm):
                notes.append(f'the VM text now refers to another VM (or to several); the events read are those of {kept_vm}, '
                             'the VM it meant on the first page')
            carry['vi'], carry['vn'] = vm_id, by_name
        elif 'vm' in args:
            view = await self._snapshot(ctx, {'vms'})
            matches, value = _match_vm(view, args['vm'])
            if len(matches) > 1:
                r = self._err(ctx, api, 'ambiguous', 'multiple_assets',
                              f'{len(matches)} VMs match "{value}"; ask which one is meant, then use its id',
                              limitations=view.scope_notes())
                r['facts'] = [{**_vm_brief(view, v), 'matchedBy': by} for v, by in matches[:CANDIDATES]]
                return r
            if matches:
                vm_id = matches[0][0]['id']
            elif MOREF['vm'].fullmatch(value.strip()):
                vm_id = value.strip()
                notes.append('this VM id is not in vCenter now (or not visible to the caller); its events are listed if vCenter still has them')
            else:
                by_name = _norm(value)
                notes.append('no VM with this name is in vCenter now (or visible to the caller); events are matched by '
                             'the name the VM had at the time of each event')
            carry['vi'], carry['vn'] = vm_id, by_name
        cluster = _norm(plain_text(args['cluster'], 'cluster', 80)) if 'cluster' in args else None
        if view is None:
            view = await self._snapshot(ctx, set())
        v = view
        # events name hosts by the name vCenter gave them: the host asked for is turned into that name. The name of the
        # first page is kept in the cursor, so a host renamed (or lost) while the pages are read does not change the
        # question: later pages match the name of the first page (and the current one), and say what changed
        host_names: set[str] = set()
        gaps: list[str] = []
        host_id: str | None = None
        taken: set[str] = set()
        all_taken = False
        if 'host' in args:
            first = state.get('hn') if state else None
            first_id = state.get('hi') if state else None
            hosts = _match_host(view, args['host'])
            htext = plain_text(args['host'], 'host', 253)
            if first:
                # a later page: the host (id and name) of the first page; only that host's current name is added, and what
                # the text asked for means now is never used
                host_names.add(first)
                problems: list[str] = []
                cur = view.hosts.get(first_id) if first_id else None
                cur_name = _norm(cur.get('name')) if cur else ''
                if first_id:
                    if cur is None:
                        problems.append('the host is no longer in the inventory (or no longer visible to the caller)')
                    elif not cur_name:
                        problems.append('the host now has no readable name')
                    elif cur_name != first:
                        host_names.add(cur_name)
                        problems.append('the host has another name')
                    if len(hosts) > 1:
                        problems.append('the text asked for now matches several hosts, which are not used')
                    elif hosts and hosts[0]['id'] != first_id:
                        problems.append('the text asked for now means another host, which is not used')
                elif hosts:
                    problems.append('the name asked for now matches a host in the inventory, which is not used')
                if problems or (state and state.get('hg')):
                    carry['hg'] = True
                    named = f' and its current name "{cur_name}"' if cur_name and cur_name != first else ''
                    gaps.append(f'the host asked for changed while the pages were read ({"; ".join(problems) or "as on an earlier page"}): '
                                f'events are matched by the name it had on the first page ("{first}"{named}); events that name it in '
                                'another way may be missing')
                carry['hn'], carry['hi'] = first, first_id
            else:
                now_name: str | None = None
                if len(hosts) > 1:
                    r = self._err(ctx, api, 'ambiguous', 'multiple_assets', f'{len(hosts)} hosts match; use the full name or id',
                                  limitations=view.scope_notes())
                    r['facts'] = [{'id': h['id'], 'name': h.get('name'), 'cluster': (view.cluster_of_host(h) or {}).get('name')}
                                  for h in hosts[:CANDIDATES]]
                    return r
                if hosts:
                    now_name = _norm(hosts[0].get('name'))
                    if not now_name:
                        # events name hosts by name only: without it nothing can be selected, and an unfiltered history is not an answer
                        return self._err(ctx, api, 'failed', 'host_name_unreadable',
                                         'vCenter did not return the name of this host, and events name hosts by name, so the events '
                                         'of this host cannot be selected', limitations=view.scope_notes())
                elif MOREF['host'].fullmatch(htext) or is_ipv4(htext):
                    return self._err(ctx, api, 'not_found', 'not_in_inventory',
                                     'no ESXi host visible to this server has this id or address; events name hosts, so a host that '
                                     'is gone is asked for by the name it had', limitations=view.scope_notes())
                else:
                    now_name = _norm(name_or_ip(htext, 'host')[0])
                if not hosts:
                    notes.append('no host with this name is in vCenter now (or visible to the caller); events are matched by the host '
                                 'name in each event')
                host_names.add(now_name or '')
                carry['hn'], carry['hi'] = now_name, hosts[0]['id'] if hosts else None
            host_names.discard('')
            host_id = carry['hi']
            if host_id:
                # names the other hosts of the inventory carry now: an event that names the host without an id and uses one of
                # them cannot be told from an event of that other host
                taken = {_norm(h.get('name')) for hid, h in view.hosts.items() if hid != host_id}
                # a name seen in use by another host stays in the cursor: when that host gives it up, the events of the time
                # it was in use are still not known to be this host's
                old_tk = set(state.get('tk') or []) if state else set()
                taken |= old_tk
                # every name seen in use by another host is kept (not only those the host has now), so a name the host gives up
                # and takes again later is still known; past four names, every hit by name alone stays unattributed
                seen = sorted(old_tk | (host_names & taken))
                all_taken = bool(state and state.get('ta')) or len(seen) > 4
                if seen or all_taken:
                    carry['hg'] = True
                    carry['tk'] = seen[:4]
                    if all_taken:
                        carry['ta'] = True
                    gaps.append('a name of the host asked for is, or was while the pages were read, used by another host of the '
                                'inventory, so an event that names the host without its id cannot be attributed and is marked '
                                'hostUnknown: true')

        def side(ref: Any, name: Any) -> str:
            """One end of an event against the host asked for: yes, no, maybe (the name is also another host's) or none."""
            if ref and host_id:
                return 'yes' if ref == host_id else 'no'
            n = _norm(name)
            if not n:
                return 'none'
            if n in host_names:
                return 'maybe' if n in taken or all_taken else 'yes'
            return 'no'

        def keep(e: dict[str, Any]) -> dict[str, Any] | None:
            # the caller sees an event when its cluster (or the cluster it left) is in scope
            if v.restricted and not (v.cluster_name_ok(e.get('cluster')) or v.cluster_name_ok(e.get('sourceCluster'))):
                return None
            if cluster and cluster not in (_norm(e.get('cluster')), _norm(e.get('sourceCluster'))):
                return None
            if by_name and by_name not in (_norm(e.get('vmName')), _norm(e.get('oldName')), _norm(e.get('newName'))):
                return None
            row = {**e, 'role': ROLE.get(e.get('type', ''), 'identity')}
            if host_names:
                dest, src = side(e.get('hostId'), e.get('host')), side(e.get('sourceHostId'), e.get('sourceHost'))
                if 'yes' in (dest, src):
                    pass
                elif dest in ('maybe', 'none') or src == 'maybe' or (src == 'none' and e.get('type') in SOURCE_HOST_TYPES):
                    # the event does not say where the VM was (or left), or only by a name another host uses now: it may
                    # concern the host, so it is listed and marked
                    row['hostUnknown'] = True
                else:
                    return None
            return row

        def fetch(begin: int, end: int, n: int, deadline: float, with_oldest: bool, after: HistoryKey | None) -> HistoryRead:
            return self.source.events(MOVE_TYPES, begin, end, vm_id, n, deadline, with_oldest, after)

        notes = view.scope_notes() + notes + [
            'oldest first. landing: the VM arrived at or was started on "host"; created: the VM was made on "host"; '
            'identity: removal or renaming']
        return await self._history_page(ctx, 'recent_vm_moves', args, api, 'events', 'time', w, state, notes, fetch, keep,
                                        carry=carry, gaps=gaps)

    async def recent_tasks(self, args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
        api = 'TaskManager'
        self._limit(args)
        w, wstate = await self._history_window(ctx, 'recent_tasks', args, 'tasks')
        if 'vm' in args and 'host' in args:
            raise ToolError('invalid_param', 'invalid_target', 'give vm or host, not both')
        state = args.get('state')
        # a limited caller needs the VMs of its clusters to see their tasks
        restricted = ctx.caller.scope_patterns(SCOPE) is not None
        view = await self._snapshot(ctx, {'vms'} if 'vm' in args or restricted else set())
        entity: tuple[str, str] | None = None
        if 'vm' in args:
            vm, refused = self._one_vm(ctx, view, args['vm'], api)
            if refused:
                return refused
            entity = ('vm', vm['id'])
        elif 'host' in args:
            hosts = _match_host(view, args['host'])
            if len(hosts) != 1:
                return self._err(ctx, api, 'not_found' if not hosts else 'ambiguous',
                                 'not_in_inventory' if not hosts else 'multiple_assets',
                                 'no ESXi host visible to this server has this name' if not hosts
                                 else f'{len(hosts)} hosts match; use the full name or id', limitations=view.scope_notes())
            entity = ('host', hosts[0]['id'])
        vm_cluster = {v['id']: (view.cluster_of_host(view.host_of(v)) or {}).get('name') for v in view.vms}
        counts = {'masked': 0, 'cut': 0}

        def keep(t: dict[str, Any]) -> dict[str, Any] | None:
            if state and t.get('state') != state:
                return None
            if view.restricted and not self._task_visible(view, t, vm_cluster):
                return None
            row = {k: v for k, v in t.items() if k != 'errorMessage'}
            if self.cfg.freeText.taskMessages and t.get('errorMessage'):
                red = redact_text(t['errorMessage'], self.cfg.freeText.maxBytes)
                row['errorMessage'] = red.text
                counts['masked'] += red.masked
                counts['cut'] += red.cut
            return row

        def fetch(begin: int, end: int, n: int, deadline: float, with_oldest: bool, after: HistoryKey | None) -> HistoryRead:
            return self.source.tasks(begin, end, entity, n, deadline, with_oldest, after)

        notes = view.scope_notes() + ['oldest first; "queued" is when vCenter accepted the task']
        if not self.cfg.freeText.taskMessages:
            notes.append('task error messages are switched off on this server; errorType is still given')
        def finish(r: dict[str, Any]) -> None:
            # added before the page is fitted to the byte limit, so the notes count in it
            if counts['masked']:
                r['limitations'].append('credential-looking text was masked in error messages on this page')
            if counts['cut']:
                r['limitations'].append(f'error messages longer than {self.cfg.freeText.maxBytes} bytes were cut')

        return await self._history_page(ctx, 'recent_tasks', args, api, 'tasks', 'queued', w, wstate, notes, fetch, keep,
                                        finish)

    @staticmethod
    def _task_visible(view: View, t: dict[str, Any], vm_cluster: dict[str, Any]) -> bool:
        eid, etype = t.get('entityId'), t.get('entityType')
        if etype == 'VirtualMachine':
            return eid in vm_cluster
        if etype == 'HostSystem':
            return eid in view.hosts
        if etype == 'ClusterComputeResource':
            return eid in view.clusters
        return False

    def _guard(self, fn: Any) -> Any:
        """The answer of a call that met a refused login, or that starts after one, is source_auth_rejected, whatever the
        tool made of the failed read: a refusal is never hidden in a partial or ok answer."""
        async def handler(args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
            def denied() -> dict[str, Any]:
                return error_result(ctx.request_id, SYSTEM, 'failed', 'source_auth_rejected',
                                    f'vCenter refused the login at {self.source.refused_at()}; no login is tried until the service is restarted')
            if self.source.refused_at():
                return denied()
            try:
                r = await fn(args, ctx)
            except Exception:
                if self.source.refused_at():
                    return denied()
                raise
            return denied() if self.source.refused_at() else r
        return handler

    # ---- definitions -----------------------------------------------------------------------------------------------

    def defs(self) -> list[ToolDef]:
        vm = _str('VM name, FQDN, guest host name, IPv4 address, VM id (vm-123) or instance UUID')
        limit = {'type': 'integer', 'minimum': 1, 'maximum': self.cfg.maxPageRows, 'description': 'rows per page'}
        cursor = _str(CURSOR_HELP, 1024)
        t = self.cfg.toolTimeoutMs
        mk = lambda name, title, desc, schema, fn: ToolDef(  # noqa: E731
            name=name, title=title, description=desc, input_schema=schema, system=SYSTEM, timeout_ms=t, handler=self._guard(fn))
        return [
            mk('resolve_vm', 'Find a VM in vCenter',
               'Find the VM a name, FQDN, guest host name, IPv4 address, VM id or instance UUID refers to, as vCenter sees it '
               'now. Several matches give status "ambiguous" with the candidates; none gives "not_found".',
               _obj({'vm': vm}, ['vm']), self.resolve_vm),
            mk('vm_state', 'Current state of one VM',
               'Power, connection and health state, VMware Tools, guest name and addresses, configured CPU and memory, '
               'current usage and uptime of one VM, with its host and cluster, as vCenter sees it now. uptimeSeconds is the VM '
               'uptime vCenter reports and upSince the observation time minus it (an estimate); bootTime is when vCenter last '
               'recorded the VM powering on. The two can be weeks apart, and neither is a record of a guest system restart.',
               _obj({'vm': vm}, ['vm']), self.vm_state),
            mk('vm_location', 'Where a VM runs now',
               'The host, cluster and datastores of one VM now. For earlier placements use recent_vm_moves (vCenter events) '
               'or the inventory history.', _obj({'vm': vm}, ['vm']), self.vm_location),
            mk('host_state', 'Current state of one ESXi host',
               'Connection, power, maintenance and health state, hardware size, current CPU and memory usage, uptime and VM '
               'counts of one ESXi host, as vCenter sees it now.',
               _obj({'host': _str('host name as registered in vCenter (FQDN, short name or IP) or host id (host-12)')}, ['host']),
               self.host_state),
            mk('host_vms', 'VMs on one ESXi host now',
               'The VMs registered on one ESXi host now (templates are counted apart), as vCenter sees it: name, power state, '
               'guest name and addresses, CPU and memory. Optionally only one power state. Paged, sorted by name.',
               _obj({'host': _str('host name as registered in vCenter (FQDN, short name or IP) or host id (host-12)'),
                     'powerState': {'type': 'string', 'enum': list(POWER_STATES)}, 'limit': limit, 'cursor': cursor}, ['host']),
               self.host_vms),
            mk('cluster_summary', 'Summary of clusters',
               'DRS and HA settings, host states, VM counts and CPU / memory totals and usage of one cluster or of every '
               'cluster the caller may see.', _obj({'cluster': _str('cluster name (exact, case-insensitive); omit for all', 80)}, []),
               self.cluster_summary),
            mk('datastore_usage', 'Datastore capacity and usage',
               'Capacity, free space, used and provisioned percent of datastores, fullest first; optionally one datastore or '
               'the datastores of one cluster. Give one datastore to also get the hosts that mount it and the VMs on it. '
               'To ask for datastores above a level, use minUsedPercent. Paged.',
               # rc.17: minUsedPercent (0-100) lists only datastores at least that full
               _obj({'datastore': _str('datastore name', 200), 'cluster': _str('cluster name', 80),
                     'minUsedPercent': {'type': 'number', 'minimum': 0, 'maximum': 100,
                                        # rc.18 (round 9 C11: the level was stepped down 70, 50, 30, 20, 10 after all 25 rows were in hand)
                                        'description': 'only datastores whose usedPercent is at least this (0-100). It only filters: every row '
                                                       'already carries its usedPercent, so to see the fullest or the spread, read the result '
                                                       'without it instead of trying lower levels'},
                     'limit': limit, 'cursor': cursor}, []), self.datastore_usage),
            mk('recent_vm_moves', 'VM moves and starts from vCenter events',
               'vCenter events that show where VMs went: migrations (manual, DRS, relocation), HA restarts, power-ons, '
               'registrations, creations, removals and renames, oldest first, for a window. Optionally one VM (also one '
               'that no longer exists, by the name it had), one cluster or one host (moves onto or off it). Only as far back as vCenter keeps events. Paged: '
               'for the latest event, follow nextCursor to the last page or ask for a short window.',
               _obj({'window': WINDOW_SCHEMA, 'vm': vm, 'cluster': _str('cluster name', 80),
                     'host': _str('host name as registered in vCenter (FQDN, short name or IP) or host id (host-12); a host that is gone: the name it had'),
                     'limit': limit, 'cursor': cursor}, ['window']), self.recent_vm_moves),
            mk('recent_tasks', 'Recent vCenter tasks',
               'vCenter tasks queued in a window, oldest first: what was done, to which object, by whom, state and error. '
               'Optionally one VM or one host, and one state. Paged: for the latest task, follow nextCursor to the last page '
               'or ask for a short window.',
               _obj({'window': WINDOW_SCHEMA, 'vm': vm, 'host': _str('host name or host id'),
                     'state': {'type': 'string', 'enum': list(TASK_STATES)}, 'limit': limit, 'cursor': cursor}, ['window']),
               self.recent_tasks),
        ]


def _sum(values: Any) -> int | None:
    """Sum of the known values; None when any is unknown (a partial sum would look complete)."""
    total = 0
    for v in values:
        if v is None:
            return None
        total += v
    return total
