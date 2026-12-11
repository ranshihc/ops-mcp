<#
.SYNOPSIS
    Registers (or removes) the JEA endpoint "opsmcp.readonly" that the ops-mcp windows-host server connects to.

.DESCRIPTION
    Run once per host, in an elevated PowerShell, by a local administrator. Nothing is installed from the internet.
    What it does:
      1. checks that the reader group exists;
      2. puts the role capability OpsMcpRead.psrc (next to this script) into a small module under
         $env:ProgramFiles\WindowsPowerShell\Modules\OpsMcp\RoleCapabilities, and prints its SHA-256;
      3. writes a session configuration file: RestrictedRemoteServer, NoLanguage, a virtual account that is a member of
         "Event Log Readers" only (not of Administrators), and the role OpsMcpRead for the reader group only;
      4. checks that file (Test-PSSessionConfigurationFile) and registers the endpoint.
    Registering an endpoint restarts the WinRM service (existing remote sessions are dropped for a moment); -NoServiceRestart
    leaves that to you. -WhatIf shows what would be done and changes nothing. -Unregister removes the endpoint again.

.PARAMETER ReaderGroup
    The group whose members may use the endpoint, as DOMAIN\group or a local group. Put only the account ops-mcp logs in
    with into it. Members of this group get the five read-only functions, and nothing else.

.PARAMETER EndpointName
    The name the ops-mcp service is configured with (windows.endpoint in its config). Default opsmcp.readonly.

.PARAMETER TranscriptDirectory
    Optional: a folder where PowerShell writes a transcript of every session of this endpoint (an audit trail of what was asked).
#>
#Requires -RunAsAdministrator
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory = $true)][ValidatePattern('^[^\\/:*?"<>|]+(\\[^\\/:*?"<>|]+)?$')][string]$ReaderGroup,
    [ValidatePattern('^[A-Za-z0-9._-]{1,64}$')][string]$EndpointName = 'opsmcp.readonly',
    [string]$TranscriptDirectory,
    [switch]$NoServiceRestart,
    [switch]$Unregister
)
$ErrorActionPreference = 'Stop'

if ($Unregister) {
    if ($PSCmdlet.ShouldProcess($EndpointName, 'Unregister-PSSessionConfiguration')) {
        $args2 = @{ Name = $EndpointName; Force = $true }
        if ($NoServiceRestart) { $args2.NoServiceRestart = $true }
        Unregister-PSSessionConfiguration @args2
    }
    return
}

$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$psrc = Join-Path $here 'OpsMcpRead.psrc'
if (-not (Test-Path -LiteralPath $psrc)) { throw "OpsMcpRead.psrc must be next to this script ($here)" }

# 1. the group must exist (a typo here would register an endpoint nobody can use)
try {
    [void](New-Object System.Security.Principal.NTAccount($ReaderGroup)).Translate([System.Security.Principal.SecurityIdentifier])
} catch {
    throw "the group '$ReaderGroup' cannot be resolved on this host"
}

# 2. the role capability, in a module folder (PowerShell finds role capabilities only inside a module)
$module = Join-Path $env:ProgramFiles 'WindowsPowerShell\Modules\OpsMcp'
$roles = Join-Path $module 'RoleCapabilities'
$hash = (Get-FileHash -LiteralPath $psrc -Algorithm SHA256).Hash.ToLowerInvariant()
Write-Output "role capability OpsMcpRead.psrc sha256: $hash"
if ($PSCmdlet.ShouldProcess($roles, 'copy OpsMcpRead.psrc and create the module manifest')) {
    New-Item -ItemType Directory -Force -Path $roles | Out-Null
    Copy-Item -LiteralPath $psrc -Destination (Join-Path $roles 'OpsMcpRead.psrc') -Force
    $psd1 = Join-Path $module 'OpsMcp.psd1'
    if (-not (Test-Path -LiteralPath $psd1)) { New-ModuleManifest -Path $psd1 -ModuleVersion '1.0.0' -Author 'ops-mcp' -Description 'role capability of ops-mcp windows-host' }
}

# 3. the session configuration file
$sessionFile = Join-Path ([System.IO.Path]::GetTempPath()) ("OpsMcpEndpoint-" + [guid]::NewGuid().ToString('N') + '.pssc')
$cfg = @{
    Path                      = $sessionFile
    SessionType               = 'RestrictedRemoteServer'
    LanguageMode              = 'NoLanguage'
    ExecutionPolicy           = 'Restricted'
    RunAsVirtualAccount       = $true
    RunAsVirtualAccountGroups = @('Event Log Readers')
    RoleDefinitions           = @{ $ReaderGroup = @{ RoleCapabilities = 'OpsMcpRead' } }
    Description               = 'ops-mcp windows-host: read-only'
}
if ($TranscriptDirectory) { $cfg.TranscriptDirectory = $TranscriptDirectory }
try {
    New-PSSessionConfigurationFile @cfg
    # 4. check it, then register
    if (-not (Test-PSSessionConfigurationFile -Path $sessionFile -Verbose:$false)) { throw 'the session configuration file did not pass Test-PSSessionConfigurationFile' }
    if ($PSCmdlet.ShouldProcess($EndpointName, 'Register-PSSessionConfiguration (restarts WinRM unless -NoServiceRestart)')) {
        $reg = @{ Name = $EndpointName; Path = $sessionFile; Force = $true }
        if ($NoServiceRestart) { $reg.NoServiceRestart = $true }
        Register-PSSessionConfiguration @reg | Out-Null
        Write-Output "registered the endpoint '$EndpointName' for the group '$ReaderGroup'"
    }
} finally {
    Remove-Item -LiteralPath $sessionFile -Force -ErrorAction SilentlyContinue
}
