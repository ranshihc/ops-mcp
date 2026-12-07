"""vmware-vcenter configuration.

One server instance reads one vCenter. The account (user name and password) lives in files; certificate checks are
always on (a private CA is given as a PEM file). Callers are limited by cluster name patterns (scope kind "clusters").
"""

from __future__ import annotations

from typing import Annotated
from urllib.parse import urlsplit

from pydantic import Field, field_validator

from ops_mcp_shared import CommonConfig, Strict, is_loopback_host


class VCenter(Strict):
    # https://<vcenter>[:port]; plain http only for a loopback host (a local test simulator)
    url: Annotated[str, Field(min_length=8, max_length=300)]
    # files holding the user name and the password of a read-only account
    userFile: Annotated[str, Field(min_length=1)]
    passwordFile: Annotated[str, Field(min_length=1)]
    # PEM file of the CA that signed the vCenter certificate, when it is not a public CA
    caFile: Annotated[str, Field(min_length=1)] | None = None
    # limit for every single socket operation towards vCenter
    timeoutMs: Annotated[int, Field(ge=500, le=120_000)] = 15_000
    # log out after this many seconds without a call (a new session is opened on the next call)
    idleLogoutSeconds: Annotated[int, Field(ge=30, le=3600)] = 600

    @field_validator('url')
    @classmethod
    def _url(cls, v: str) -> str:
        u = urlsplit(v)
        if u.scheme not in ('https', 'http') or not u.hostname or u.path not in ('', '/') or u.query or u.fragment \
                or u.username or u.password:
            raise ValueError('must be https://<host>[:port] with no path')
        if u.scheme == 'http' and not is_loopback_host(u.hostname):
            raise ValueError('use https; plain http is accepted only for a loopback host')
        return v


class Events(Strict):
    # longest window of recent_vm_moves and recent_tasks
    maxWindowDays: Annotated[int, Field(ge=1, le=400)] = 31
    # most events or tasks read from vCenter in one batch; one call reads batch after batch until its page is full,
    # the window is read or its time is nearly up (records before the resume point are passed over, not counted)
    maxRead: Annotated[int, Field(ge=10, le=20_000)] = 2000
    # events or tasks read per page from the history collector (vCenter allows up to 1000)
    pageSize: Annotated[int, Field(ge=10, le=1000)] = 500


class FreeText(Strict):
    # task error messages in recent_tasks (masked and capped); false = never returned
    taskMessages: bool = True
    maxBytes: Annotated[int, Field(ge=64, le=4096)] = 300


class VCenterConfig(Strict):
    common: CommonConfig
    vcenter: VCenter
    events: Events = Field(default_factory=Events)
    freeText: FreeText = Field(default_factory=FreeText)
    # most rows a listing tool returns in one page
    maxPageRows: Annotated[int, Field(ge=1, le=1000)] = 200
    toolTimeoutMs: Annotated[int, Field(ge=1000, le=180_000)] = 30_000
