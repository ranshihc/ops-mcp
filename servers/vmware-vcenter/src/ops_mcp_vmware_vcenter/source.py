"""What the tools need from vCenter, as plain values.

The tools only see this interface; `vim.py` implements it with pyVmomi, the tests with synthetic data. Every method is
synchronous (pyVmomi is blocking) and is called in a worker thread; `deadline` is a time.monotonic() value after which
the method should stop reading and report what it has.
"""

from __future__ import annotations

import re

from dataclasses import dataclass, field
from typing import Any, Protocol

# The event types read by recent_vm_moves. landing: the VM arrived at (or was started on) event.host; created: the VM
# was made on event.host; identity: removal and renaming, as clues to which VM a name belonged to.
MOVE_LANDING = ('VmMigratedEvent', 'DrsVmMigratedEvent', 'VmRelocatedEvent', 'com.vmware.vc.ha.VmRestartedByHAEvent',
                'VmRegisteredEvent', 'VmPoweredOnEvent', 'DrsVmPoweredOnEvent')
MOVE_CREATED = ('VmCreatedEvent', 'VmClonedEvent', 'VmDeployedEvent')
MOVE_IDENTITY = ('VmRemovedEvent', 'VmRenamedEvent')
MOVE_TYPES = MOVE_LANDING + MOVE_CREATED + MOVE_IDENTITY

INVENTORY_KINDS = frozenset({'vms', 'hosts', 'clusters', 'datastores'})


@dataclass
class Snapshot:
    """Current inventory. Rows are plain dicts (see vim.py for the fields); `errors` are properties vCenter did not
    return for an object ({"kind", "id", "property", "fault"})."""
    observed_at: str
    vms: list[dict[str, Any]] = field(default_factory=list)
    hosts: list[dict[str, Any]] = field(default_factory=list)
    clusters: list[dict[str, Any]] = field(default_factory=list)
    datastores: list[dict[str, Any]] = field(default_factory=list)
    errors: list[dict[str, Any]] = field(default_factory=list)


HistoryKey = tuple[str, int, str]


def history_key(row: dict[str, Any], time_field: str) -> HistoryKey:
    """Order of records in a history collector: time, then key (events: an increasing number; tasks: task-<number>)."""
    k = row.get('key')
    if isinstance(k, int) and not isinstance(k, bool):
        num = k
    else:
        m = re.search(r'(\d+)$', str(k or ''))
        num = int(m.group(1)) if m else -1
    t = row.get(time_field)
    return (t if isinstance(t, str) else '', num, str(k))


@dataclass
class HistoryRead:
    """Events or tasks read from a vCenter history collector, oldest first.

    stopped: None (everything in the asked range was read), 'limit' (maxRead reached) or 'deadline'.
    oldest: creation time of the oldest record vCenter still keeps (any type), None when it keeps none;
    oldest_read: False when the oldest record could not be looked up (no time left).
    """
    rows: list[dict[str, Any]]
    stopped: str | None
    oldest: str | None
    oldest_read: bool


class Source(Protocol):
    system: str

    def snapshot(self, kinds: frozenset[str], deadline: float) -> Snapshot: ...

    # Both read oldest first from begin_ms (inclusive) up to end_ms. Records at or before `after` (history_key order)
    # are passed over without counting; at most `limit` later records are returned. The oldest record vCenter keeps is
    # looked up only when with_oldest is true.
    def events(self, types: tuple[str, ...], begin_ms: int, end_ms: int, vm_id: str | None, limit: int,
               deadline: float, with_oldest: bool = True, after: HistoryKey | None = None) -> HistoryRead: ...

    def tasks(self, begin_ms: int, end_ms: int, entity: tuple[str, str] | None, limit: int,
              deadline: float, with_oldest: bool = True, after: HistoryKey | None = None) -> HistoryRead: ...

    # rc.17: only the oldest record vCenter keeps of one kind ('events' or 'tasks'), as HistoryRead.oldest /
    # oldest_read: (creation time or None when it keeps none, False when it could not be looked up in time)
    def oldest_kept(self, kind: str, deadline: float) -> tuple[str | None, bool]: ...

    def last_success_at(self) -> str | None: ...

    # when the source refused the account; from then on it sends nothing (None while it has not)
    def refused_at(self) -> str | None: ...
