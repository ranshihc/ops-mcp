"""remote/: the JEA role capability, the session file example and the registration script.

Static checks run everywhere: the role shows exactly five functions and no cmdlet, every function takes only validated parameters,
nothing in a function writes or changes anything, the Security log cannot be asked for, and the registration script and the
session file example agree. On Windows (skipped elsewhere) the functions are also run for real, in a normal PowerShell process
of the test user, and their output goes through the same projections the server uses; the PowerShell parser and
Test-PSSessionConfigurationFile check the files. Nothing is registered and no JEA session is opened by any test.
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from ops_mcp_windows_host.project import (
    parse_events,
    parse_time_ticks,
    project_disk,
    project_services,
    project_uptime,
    project_updates,
    summarize_events,
)

REMOTE = Path(__file__).resolve().parents[1] / 'remote'
PSRC = (REMOTE / 'OpsMcpRead.psrc').read_text(encoding='utf-8')
REGISTER = (REMOTE / 'Register-OpsMcpEndpoint.ps1').read_text(encoding='utf-8')
PSSC = (REMOTE / 'OpsMcpEndpoint.pssc.example').read_text(encoding='utf-8')
FUNCTIONS = ['Get-OpsMcpUptime', 'Get-OpsMcpServices', 'Get-OpsMcpDisk', 'Get-OpsMcpUpdates', 'Get-OpsMcpEvents']
# the only cmdlets the function bodies use (all read-only)
ALLOWED = {'Get-CimInstance', 'Get-WinEvent', 'Test-Path', 'Get-Date', 'Where-Object', 'Select-Object', 'Sort-Object', 'ForEach-Object',
           'Measure-Object', 'ConvertTo-Json'}


def code_of(text: str) -> str:
    """The text without comments: <# block #> comments, and a # to the end of the line."""
    text = re.sub(r'<#.*?#>', '', text, flags=re.S)
    return '\n'.join(re.sub(r'(^|\s)#.*$', '', line) for line in text.splitlines())


# ---- the role capability ----------------------------------------------------------------------------------------------

def test_the_role_shows_exactly_the_five_functions_and_no_cmdlet_command_or_provider() -> None:
    code = code_of(PSRC)
    visible = re.search(r'VisibleFunctions\s*=\s*@\((.*?)\)', code, re.S)
    assert visible is not None and re.findall(r"'(Get-OpsMcp\w+)'", visible.group(1)) == FUNCTIONS
    assert re.findall(r"Name\s*=\s*'(Get-OpsMcp\w+)'", code) == FUNCTIONS
    for key in ('VisibleCmdlets', 'VisibleExternalCommands', 'VisibleProviders', 'ModulesToImport', 'ScriptsToProcess', 'AliasDefinitions',
                'VariableDefinitions', 'EnvironmentVariables', 'AssembliesToLoad', 'TypesToProcess', 'FormatsToProcess'):
        assert key not in code, key


def test_the_function_bodies_use_only_read_only_cmdlets() -> None:
    code = code_of(PSRC)
    used = set(re.findall(r'\b([A-Z][a-z]+-[A-Z][A-Za-z]+)\b', code)) - set(FUNCTIONS)
    assert used <= ALLOWED, used - ALLOWED
    # no verb that changes something, no process, no file, no registry write, no network, no invocation of text
    assert not re.search(r'\b(Set|New|Remove|Start|Stop|Restart|Invoke|Add|Clear|Enable|Disable|Install|Uninstall|Register|Unregister|Write|Export|Import|Copy|Move|Rename|Out|Send|Update|Grant|Revoke|Push)-', code)
    for word in ('Invoke-Expression', 'iex ', 'Start-Process', '[System.IO', 'Net.WebClient', 'Add-Type', '.Invoke(', '& $', 'cmd.exe', 'powershell'):
        assert word not in code, word


def test_every_function_takes_only_validated_parameters() -> None:
    code = code_of(PSRC)
    no_params = {'Get-OpsMcpUptime', 'Get-OpsMcpDisk', 'Get-OpsMcpUpdates'}
    for fn in FUNCTIONS:
        body = code[code.index(f"Name        = '{fn}'"):]
        m = re.search(r'param\(\s*\)|param\((.*?)\n {16}\)\n', body, re.S)
        assert m is not None, fn
        lines = [ln.strip() for ln in (m.group(1) or '').splitlines() if ln.strip()]
        assert (fn in no_params) == (not lines), fn
        for ln in lines:
            # a parameter with no validation attribute would take any text
            assert re.search(r'\[Validate(Set|Pattern|Range)\(', ln) and re.search(r'\]\[(string|int|long)\]\$\w+', ln), (fn, ln)


def test_the_security_log_cannot_be_asked_for_and_nothing_else_than_system_and_application() -> None:
    code = code_of(PSRC)
    assert "[ValidateSet('System', 'Application')][string]$Log" in code
    assert 'Security' not in code
    assert code.count('Get-WinEvent') == 1 and 'LogName = $Log' in code


def test_the_function_that_reads_events_distinguishes_no_events_from_a_failure() -> None:
    assert "NoMatchingEventsFound*" in PSRC and "NoMatchingProvidersFound*" in PSRC and 'else { throw }' in PSRC
    assert "providerFound = $providerFound" in PSRC


def test_a_service_name_is_matched_as_a_wildcard_never_run_or_expanded() -> None:
    assert "$_.Name -like $Name" in PSRC and '[ValidatePattern(\'^[A-Za-z0-9_.@$*-]{1,100}$\')][string]$Name' in PSRC


# ---- the session file and the registration script ---------------------------------------------------------------------

def test_the_session_file_example_is_restricted_nolanguage_and_not_an_administrator() -> None:
    code = code_of(PSSC)
    assert "SessionType               = 'RestrictedRemoteServer'" in code and "LanguageMode              = 'NoLanguage'" in code
    assert "RunAsVirtualAccount       = $true" in code and "RunAsVirtualAccountGroups = 'Event Log Readers'" in code
    assert 'Administrators' not in code and "RoleCapabilities = 'OpsMcpRead'" in code and 'Administrators' in PSSC   # the comment says why not


def test_the_registration_script_writes_the_same_settings_as_the_example() -> None:
    code = code_of(REGISTER)
    for setting in ("SessionType               = 'RestrictedRemoteServer'", "LanguageMode              = 'NoLanguage'", "ExecutionPolicy           = 'Restricted'",
                    'RunAsVirtualAccount       = $true', "RunAsVirtualAccountGroups = @('Event Log Readers')",
                    "RoleDefinitions           = @{ $ReaderGroup = @{ RoleCapabilities = 'OpsMcpRead' } }"):
        assert setting in code, setting
    assert 'Administrators' not in code and 'RunAsVirtualAccountGroups' in code


def test_the_registration_script_asks_before_it_changes_anything_and_checks_the_group_and_the_file() -> None:
    code = code_of(REGISTER)
    assert '#Requires -RunAsAdministrator' in REGISTER and 'SupportsShouldProcess = $true' in code
    # every state-changing call is behind ShouldProcess
    for call in ('Register-PSSessionConfiguration', 'Unregister-PSSessionConfiguration', 'Copy-Item', 'New-ModuleManifest'):
        i = code.index(call)
        assert 'ShouldProcess' in code[max(0, i - 700):i], call
    assert 'Test-PSSessionConfigurationFile' in code and 'Translate([System.Security.Principal.SecurityIdentifier])' in code
    assert 'Get-FileHash' in code and 'sha256' in code
    assert 'Invoke-' not in code and 'DownloadString' not in code and 'Invoke-WebRequest' not in code


# ---- on Windows: the functions for real, and the PowerShell checks ------------------------------------------------------

POWERSHELL = shutil.which('powershell.exe') if sys.platform == 'win32' else None
needs_windows = pytest.mark.skipif(POWERSHELL is None, reason='needs Windows PowerShell')


def run_powershell(script: str, tmp_path: Path) -> str:
    f = tmp_path / 'run.ps1'
    f.write_text('[Console]::OutputEncoding = [Text.Encoding]::UTF8\n$ErrorActionPreference = "Stop"\n' + script, encoding='utf-8-sig')
    p = subprocess.run([POWERSHELL, '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', str(f)],  # type: ignore[list-item]
                       capture_output=True, encoding='utf-8', timeout=240, check=False)
    assert p.returncode == 0, p.stderr[:600]
    return p.stdout


@needs_windows
def test_the_psrc_and_the_scripts_parse_and_the_session_file_passes_the_powershell_check(tmp_path: Path) -> None:
    shutil.copy(REMOTE / 'OpsMcpEndpoint.pssc.example', tmp_path / 'check.pssc')
    out = run_powershell(f'''
foreach ($f in 'OpsMcpRead.psrc', 'Register-OpsMcpEndpoint.ps1', 'OpsMcpEndpoint.pssc.example') {{
  $t = $null; $e = $null
  [void][System.Management.Automation.Language.Parser]::ParseFile((Join-Path "{REMOTE}" $f), [ref]$t, [ref]$e)
  "parse $f $($e.Count)"
}}
"pssc " + (Test-PSSessionConfigurationFile -Path "{tmp_path / 'check.pssc'}" -Verbose:$false)
''', tmp_path)
    assert re.findall(r'parse (\S+) (\d+)', out) == [('OpsMcpRead.psrc', '0'), ('Register-OpsMcpEndpoint.ps1', '0'), ('OpsMcpEndpoint.pssc.example', '0')]
    assert 'pssc True' in out


@needs_windows
def test_the_functions_run_on_this_windows_and_their_output_goes_through_the_projections(tmp_path: Path) -> None:
    now = datetime.now(tz=UTC)
    start, end = (now - timedelta(hours=48)).strftime('%Y-%m-%dT%H:%M:%S'), (now + timedelta(seconds=1)).strftime('%Y-%m-%dT%H:%M:%S')
    out = run_powershell(f'''
$def = & ([scriptblock]::Create((Get-Content -LiteralPath "{REMOTE / 'OpsMcpRead.psrc'}" -Raw)))
foreach ($f in $def.FunctionDefinitions) {{ Set-Item -Path ("function:global:" + $f.Name) -Value $f.ScriptBlock }}
"uptime`t" + (Get-OpsMcpUptime)
"services`t" + (Get-OpsMcpServices -State all)
"disk`t" + (Get-OpsMcpDisk)
"updates`t" + (Get-OpsMcpUpdates)
"events`t" + (Get-OpsMcpEvents -Log System -Level warning -StartUtc "{start}" -EndUtc "{end}" -Max 200 -Samples 3)
"none`t" + (Get-OpsMcpEvents -Log Application -Level critical -StartUtc "{end}" -EndUtc "{end}" -Max 10)
"noprovider`t" + (Get-OpsMcpEvents -Log System -Level error -StartUtc "{start}" -EndUtc "{end}" -Provider "No Such Provider Here" -Max 10)
''', tmp_path)
    got = {k: json.loads(v) for k, v in (line.split('\t', 1) for line in out.splitlines() if '\t' in line)}
    t0 = int(now.timestamp() * 1000)
    up = project_uptime(got['uptime'], t0, t0)
    assert up['uptimeSeconds'] > 0 and up['cpus'] >= 1 and up['memory']['totalBytes'] > 0 and isinstance(up['rebootPending'], (bool, type(None)))
    assert abs(up['clockOffsetSeconds']) < 120
    sv = project_services(got['services'], 1000)
    assert sv['counts']['total'] > 10 and sv['counts']['running'] > 0 and sv['servicesOmitted'] == 0 and 'unreadableRows' not in sv
    dk = project_disk(got['disk'], 0, 100)
    assert dk['volumesListed'] >= 1 and all(0 <= v['usedPercent'] <= 100 for v in dk['volumes'])
    d = got['disk']
    # what the host says it has adds up: every local volume is listed, has no mount point, or has no size data
    assert d['volumes'] == d['listed'] + d['noMount'] + d['noSize'] and d['listed'] == len(d['rows']) <= 500 and 'sourceListCut' not in dk
    up2 = project_updates(got['updates'], None, 3650, 100, now)
    assert up2['updatesOnHost'] >= 0 and 'unreadableRows' not in up2
    ev, sent, unreadable = parse_events(got['events'], int((now - timedelta(hours=48)).timestamp() * 1000) - 1000, t0 + 5000)
    assert unreadable == 0 and sent == len(got['events']['events']) <= 200
    summary = summarize_events(ev, sent=sent, asked_max=200, unreadable=unreadable, samples=3, text=True, max_bytes=300)
    assert summary['eventsCounted'] == len(ev)
    assert got['none']['events'] == [] and got['none']['providerFound'] is True
    assert got['noprovider']['events'] == [] and got['noprovider']['providerFound'] is False


@needs_windows
def test_the_functions_refuse_what_is_not_a_fixed_form_on_this_windows(tmp_path: Path) -> None:
    out = run_powershell(f'''
$def = & ([scriptblock]::Create((Get-Content -LiteralPath "{REMOTE / 'OpsMcpRead.psrc'}" -Raw)))
foreach ($f in $def.FunctionDefinitions) {{ Set-Item -Path ("function:global:" + $f.Name) -Value $f.ScriptBlock }}
$s = "2026-01-10T00:00:00"; $e = "2026-01-10T01:00:00"
$bad = @(
  {{ Get-OpsMcpEvents -Log Security -Level error -StartUtc $s -EndUtc $e }},
  {{ Get-OpsMcpEvents -Log System -Level info -StartUtc $s -EndUtc $e }},
  {{ Get-OpsMcpEvents -Log System -Level error -StartUtc "x" -EndUtc $e }},
  {{ Get-OpsMcpEvents -Log System -Level error -StartUtc $s -EndUtc $e -Max 5 }},
  {{ Get-OpsMcpEvents -Log System -Level error -StartUtc $s -EndUtc $e -Provider "a*b" }},
  {{ Get-OpsMcpEvents -Log System -Level error -StartUtc $s }},
  {{ Get-OpsMcpServices -State foo }},
  {{ Get-OpsMcpServices -Name "a b;calc" }},
  {{ Get-OpsMcpUptime -Extra 1 }},
  {{ Get-OpsMcpDisk -Path C:\\ }}
)
foreach ($b in $bad) {{ try {{ & $b | Out-Null; "NOT REFUSED" }} catch {{ "refused" }} }}
''', tmp_path)
    assert out.split() == ['refused'] * 10


@needs_windows
def test_the_message_slots_go_to_the_events_inside_the_exact_window_on_this_windows(tmp_path: Path) -> None:
    now = datetime.now(tz=UTC)
    start, end = (now - timedelta(days=30)).strftime('%Y-%m-%dT%H:%M:%S'), (now + timedelta(seconds=1)).strftime('%Y-%m-%dT%H:%M:%S')
    prelude = f'''
$def = & ([scriptblock]::Create((Get-Content -LiteralPath "{REMOTE / 'OpsMcpRead.psrc'}" -Raw)))
foreach ($f in $def.FunctionDefinitions) {{ Set-Item -Path ("function:global:" + $f.Name) -Value $f.ScriptBlock }}
'''
    first = json.loads(run_powershell(prelude + f'Get-OpsMcpEvents -Log System -Level warning -StartUtc "{start}" -EndUtc "{end}" -Max 50', tmp_path).strip())
    ticks = [parse_time_ticks(e['t']) for e in first['events']]
    if len(ticks) < 3:
        pytest.skip('this machine has too few System warnings or errors in the last 30 days')
    to_ms = ticks[0] // 10_000          # the exact window ends where the newest event is: that event is outside it
    got = json.loads(run_powershell(prelude + f'Get-OpsMcpEvents -Log System -Level warning -StartUtc "{start}" -EndUtc "{end}" -Max 50 -Samples 1 -FromMs 0 -ToMs {to_ms}',
                                    tmp_path).strip())
    with_message = [e for e in got['events'] if 'm' in e or e.get('mx')]
    inside = [e for e in got['events'] if parse_time_ticks(e['t']) < to_ms * 10_000]
    assert len(with_message) == 1 and with_message[0] == inside[0]           # the newest event inside the window, not the newest one read
    assert all('m' not in e and 'mx' not in e for e in got['events'] if parse_time_ticks(e['t']) >= to_ms * 10_000)


def test_the_two_kinds_of_volume_that_are_not_listed_are_counted_apart_and_an_unreadable_message_is_marked() -> None:
    """What the machine of the author cannot produce (a volume with no mount point or no size, a message that cannot be read) is read from the text."""
    code = code_of(PSRC)
    assert re.search(r"StartsWith\('\\\\\?\\'\)\) \{ \$noMount\+\+; continue \}", code)
    assert re.search(r'\$null -eq \$v\.Capacity -or \$null -eq \$v\.FreeSpace\) \{ \$noSize\+\+; continue \}', code)
    assert 'catch { $r.mx = $true }' in code and "$r.m = ''" not in code


@needs_windows
def test_a_millisecond_time_since_1970_is_read_by_powershell_only_when_it_is_tagged_as_64_bits(tmp_path: Path) -> None:
    import xml.etree.ElementTree as ET

    from pypsrp.serializer import Serializer, TaggedValue
    ser = Serializer()

    def clixml(v: object) -> str:
        return ('<Objs Version="1.1.0.1" xmlns="http://schemas.microsoft.com/powershell/2004/04">'
                + ET.tostring(ser.serialize(v), encoding='unicode') + '</Objs>')

    def read(v: object) -> str:
        return run_powershell(f'''
try {{ $o = [System.Management.Automation.PSSerializer]::Deserialize(@'
{clixml(v)}
'@); $o.GetType().FullName }} catch {{ "error " + $_.Exception.GetType().Name }}
''', tmp_path).strip()

    assert read(TaggedValue('I64', 1_768_042_800_100)) == 'System.Int64'
    assert read(1_768_042_800_100).startswith('error')          # what the library does with a plain int: the call would fail on the host
