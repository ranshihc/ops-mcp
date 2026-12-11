"""windows-host configuration.

Every host is registered by name with its address; callers and models name hosts only by these names (or by a group of
them), never by address. One dedicated account is used for every host and connects to one JEA endpoint (a restricted
PowerShell session of five read-only functions, remote/OpsMcpRead.psrc). The connection is always HTTPS and the
certificate of the host is always checked (a private CA is given as a PEM file).
"""

from __future__ import annotations

import re
from typing import Annotated, Literal, Self

from pydantic import Field, model_validator

from ops_mcp_shared import CommonConfig, Strict, is_ipv4

HOST_KEY = re.compile(r'^[A-Za-z0-9][A-Za-z0-9_.-]{0,62}$')
DNS_NAME = re.compile(r'^(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$')
ENDPOINT = re.compile(r'^[A-Za-z0-9._-]{1,64}$')


class WinRM(Strict):
    # the dedicated account: DOMAIN\user or user@REALM (a local account: HOST\user); a member of the reader group
    username: Annotated[str, Field(min_length=1, max_length=200, pattern=r'^[^\s:]+$')]
    # ntlm: NTLM over HTTPS (password). kerberos: Kerberos (password, or a keytab), the host is reached by its DNS name
    auth: Literal['ntlm', 'kerberos'] = 'ntlm'
    # file holding the password (ntlm; kerberos without a keytab); read again for every connection
    passwordFile: Annotated[str, Field(min_length=1)] | None = None
    # kerberos only: keytab of the account (the krb5.conf of the realm is the deployer's, KRB5_CONFIG or /etc/krb5.conf)
    keytabFile: Annotated[str, Field(min_length=1)] | None = None
    # PEM file of the CA that signed the certificates of the WinRM HTTPS listeners, when it is not a public CA
    caFile: Annotated[str, Field(min_length=1)] | None = None
    # the JEA endpoint (session configuration) on every host; it is sent with every call
    endpoint: Annotated[str, Field(pattern=ENDPOINT.pattern)] = 'opsmcp.readonly'
    connectTimeoutMs: Annotated[int, Field(ge=1000, le=60_000)] = 10_000
    # the longest one operation may take on a host after the connection is made
    commandTimeoutMs: Annotated[int, Field(ge=1000, le=120_000)] = 30_000

    @model_validator(mode='after')
    def _credentials(self) -> Self:
        if self.auth == 'ntlm' and (self.passwordFile is None or self.keytabFile is not None):
            raise ValueError('ntlm needs passwordFile (and no keytabFile)')
        if self.auth == 'kerberos' and (self.passwordFile is None) == (self.keytabFile is None):
            raise ValueError('kerberos needs passwordFile or keytabFile (one of them)')
        return self


class Host(Strict):
    # DNS name or IPv4 address; it must match the certificate of the host (and, for Kerberos, be the DNS name of its SPN)
    address: str
    port: Annotated[int, Field(ge=1, le=65535)] = 5986
    description: Annotated[str, Field(min_length=1, max_length=200)] | None = None

    @model_validator(mode='after')
    def _address(self) -> Self:
        if not (is_ipv4(self.address) or DNS_NAME.fullmatch(self.address)):
            raise ValueError('address must be a DNS name or an IPv4 address')
        return self


class WindowsHostConfig(Strict):
    common: CommonConfig
    winrm: WinRM
    hosts: dict[Annotated[str, Field(pattern=HOST_KEY.pattern)], Host]
    # named lists of hosts for the tools
    groups: dict[Annotated[str, Field(pattern=HOST_KEY.pattern)], Annotated[list[Annotated[str, Field(pattern=HOST_KEY.pattern)]], Field(min_length=1, max_length=2000)]] = Field(default_factory=dict)
    # most hosts one call reads; the rest are read by nextCursor
    maxBatchTargets: Annotated[int, Field(ge=1, le=200)] = 20
    # hosts read at the same time by one call (every one is a separate WinRM session)
    concurrency: Annotated[int, Field(ge=1, le=100)] = 10
    # most services, volumes or updates listed per host (the counts still cover all of them)
    maxRows: Annotated[int, Field(ge=1, le=1000)] = 100
    # event_log_summary: the longest window, and the most events read per host (newest first; the endpoint allows 2000)
    eventsMaxDays: Annotated[int, Field(ge=1, le=30)] = 7
    eventsMaxEvents: Annotated[int, Field(ge=10, le=2000)] = 1000
    # event_log_summary: messages copied into one host's answer; 0 or sourceText false = counts only
    eventsSamples: Annotated[int, Field(ge=0, le=50)] = 5
    # false: answers carry counts and structured fields only, no text copied from the hosts (event messages)
    sourceText: bool = True
    # byte cap of one event message after masking
    messageBytes: Annotated[int, Field(ge=50, le=2000)] = 300
    toolTimeoutMs: Annotated[int, Field(ge=1000, le=180_000)] = 60_000

    @model_validator(mode='after')
    def _references(self) -> Self:
        if not self.hosts:
            raise ValueError('at least one host')
        for g, names in self.groups.items():
            for n in names:
                if n not in self.hosts:
                    raise ValueError(f'group {g} has an unknown host')
        if self.winrm.auth == 'kerberos':
            for h in self.hosts.values():
                if is_ipv4(h.address):
                    raise ValueError('Kerberos needs the DNS name of every host (its SPN), not an IPv4 address')
        return self
