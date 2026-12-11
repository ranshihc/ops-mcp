"""The windows-host configuration: the example, the credential rules, hosts and groups, and what a typo does."""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError

from ops_mcp_windows_host.config import WindowsHostConfig

EXAMPLE = json.loads((Path(__file__).resolve().parents[1] / 'config.example.json').read_text(encoding='utf-8'))


def variant(**changes: Any) -> dict[str, Any]:
    raw = copy.deepcopy(EXAMPLE)
    for path, value in changes.items():
        node = raw
        keys = path.split('__')
        for k in keys[:-1]:
            node = node[k]
        if value is ... :
            node.pop(keys[-1], None)
        else:
            node[keys[-1]] = value
    return raw


def test_the_example_is_valid_and_ntlm_over_https() -> None:
    cfg = WindowsHostConfig.model_validate(EXAMPLE)
    assert cfg.winrm.auth == 'ntlm' and cfg.winrm.endpoint == 'opsmcp.readonly' and cfg.hosts['win-app-01'].port == 5986
    assert cfg.common.callers[1].scopes == {'hosts': ['win-app-*']}


@pytest.mark.parametrize('raw', [
    variant(winrm__passwordFile=...),                                              # ntlm needs a password
    variant(winrm__keytabFile='/k'),                                               # ntlm with a keytab
    variant(winrm__auth='kerberos', winrm__passwordFile=...),                      # kerberos needs a password or a keytab
    variant(winrm__auth='kerberos', winrm__keytabFile='/k'),                       # ... but not both
    variant(winrm__auth='basic'),                                                  # only ntlm and kerberos
    variant(winrm__username='has space'),
    variant(winrm__endpoint='Microsoft.PowerShell; calc'),
    variant(winrm__endpoint=''),
    variant(winrm__ssl=False),                                                     # there is no setting to switch HTTPS or the certificate check off
    variant(winrm__verify=False),
    variant(winrm__certValidation=False),
    variant(hosts__bad=({'address': 'not a name'})),
    variant(hosts__bad=({'address': 'ok.example.local', 'port': 0})),
    variant(hosts__bad=({'address': 'ok.example.local', 'user': 'x'})),             # a per-host account is not a thing
    variant(groups__app=['win-app-01', 'ghost']),
    variant(hosts=({})),
    variant(maxBatchTargets=0), variant(concurrency=1000), variant(eventsMaxEvents=5000), variant(eventsMaxDays=90),
    variant(typo=1),
])
def test_what_is_not_allowed_is_refused(raw: dict[str, Any]) -> None:
    with pytest.raises(ValidationError):
        WindowsHostConfig.model_validate(raw)


def test_kerberos_needs_dns_names_not_addresses_and_accepts_a_keytab_or_a_password() -> None:
    kerb = variant(winrm__auth='kerberos', winrm__passwordFile=...)
    kerb['winrm']['keytabFile'] = '/run/secrets/opsmcp.keytab'
    assert WindowsHostConfig.model_validate(kerb).winrm.auth == 'kerberos'
    with_password = variant(winrm__auth='kerberos')
    assert WindowsHostConfig.model_validate(with_password).winrm.keytabFile is None
    ip = copy.deepcopy(kerb)
    ip['hosts']['win-app-01']['address'] = '192.0.2.21'
    with pytest.raises(ValidationError):
        WindowsHostConfig.model_validate(ip)
    # NTLM may use an address (the certificate must then name it)
    ntlm_ip = variant()
    ntlm_ip['hosts']['win-app-01']['address'] = '192.0.2.21'
    assert WindowsHostConfig.model_validate(ntlm_ip).hosts['win-app-01'].address == '192.0.2.21'
