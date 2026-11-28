<#
.SYNOPSIS
  Developer install of the helper from a source checkout (Windows).

.DESCRIPTION
  Registers the helper built in rust-helper\ and points the browser at the
  repository's extension\ folder, so extension edits only need a reload.
  It runs release\windows\install.ps1 with -HelperPath and -ExtensionDir;
  -Yes, -Browsers, -NoOpen and -NoWait are passed on.
  The helper is taken from the output of rust-helper\build-release.sh
  (dist\host\ or dist\<target>\) if present, else from target\release\.
  Build first:  cd rust-helper; ./build-release.sh   (or cargo build --release)
  Uninstall:    powershell -ExecutionPolicy Bypass -File release\windows\uninstall.ps1 [-Purge]
#>
[CmdletBinding()]
param(
    [switch]$Yes,
    [string]$Browsers,
    [switch]$NoOpen,
    [switch]$NoWait,
    [switch]$NoPause
)

$ErrorActionPreference = 'Stop'
$Root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
$RustHelper = Join-Path $Root 'rust-helper'
$Arch = 'x86_64'
if ($env:PROCESSOR_ARCHITECTURE -eq 'ARM64') { $Arch = 'aarch64' }
$Candidates = @(
    (Join-Path $RustHelper 'dist\host\mullvad-browser-host.exe'),
    (Join-Path $RustHelper "dist\$Arch-pc-windows-msvc\mullvad-browser-host.exe"),
    (Join-Path $RustHelper 'target\release\mullvad-browser-host.exe')
)
$Helper = $Candidates | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
if (-not $Helper) {
    Write-Host 'error: no helper build found in rust-helper\dist\ or rust-helper\target\release\.' -ForegroundColor Red
    Write-Host 'Build it first: cd rust-helper; ./build-release.sh (Git Bash) or cargo build --release'
    exit 1
}
Write-Host "Helper: $Helper"
$Options = @{
    HelperPath   = $Helper
    ExtensionDir = (Join-Path $Root 'extension')
    Yes          = $Yes
    NoOpen       = $NoOpen
    NoWait       = $NoWait
    NoPause      = $NoPause
}
if ($Browsers) { $Options.Browsers = $Browsers }
& (Join-Path $Root 'release\windows\install.ps1') @Options
exit $LASTEXITCODE
