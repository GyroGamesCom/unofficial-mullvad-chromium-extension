<#
.SYNOPSIS
  Per-user uninstaller for the Windows release.

.DESCRIPTION
  Removes the helper, the installed extension copy and every registry key
  install.ps1 created (listed in %LOCALAPPDATA%\MullvadBrowserVPN\registry-keys.txt,
  plus the host key under every browser key it can use).

  With -Purge it also removes the account state, the device keys and the
  Windows Credential Manager entries (through the helper's
  --purge-credentials).

.PARAMETER Purge
  Also remove account state, device keys and stored credentials.

.PARAMETER Yes
  Do not ask for confirmation (also when not run from a console).

.PARAMETER NoPause
  Do not wait for Enter at the end.
#>
[CmdletBinding()]
param(
    [switch]$Purge,
    [switch]$Yes,
    [switch]$NoPause
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$HostName = 'net.mullvad.browser_vpn'
$InstallRoot = Join-Path $env:LOCALAPPDATA 'MullvadBrowserVPN'
$InstallDir = Join-Path $InstallRoot 'native'
$KeyLog = Join-Path $InstallRoot 'registry-keys.txt'
$Helper = Join-Path $InstallDir 'mullvad-browser-host.exe'

# Host keys under every vendor key install.ps1 may have used (also covers
# an install whose key log was lost). The BraveSoftware keys are no longer
# written (Brave reads the Chromium key) but older installers created them.
$VendorKeys = @(
    'Software\Google\Chrome',
    'Software\Google\Chrome SxS',
    'Software\Chromium',
    'Software\BraveSoftware\Brave-Browser',
    'Software\BraveSoftware\Brave-Browser-Beta',
    'Software\BraveSoftware\Brave-Browser-Nightly',
    'Software\Microsoft\Edge',
    'Software\Vivaldi'
)
$Keys = New-Object System.Collections.Generic.List[string]
if (Test-Path -LiteralPath $KeyLog) {
    foreach ($Line in Get-Content -LiteralPath $KeyLog) { if ($Line) { $Keys.Add($Line) } }
}
foreach ($VendorKey in $VendorKeys) {
    $HostKey = "HKCU:\$VendorKey\NativeMessagingHosts\$HostName"
    if (-not $Keys.Contains($HostKey)) { $Keys.Add($HostKey) }
}

$Interactive = [Environment]::UserInteractive -and -not [Console]::IsInputRedirected -and -not [Console]::IsOutputRedirected
function Pause-BeforeExit {
    if (-not $NoPause -and $Interactive) {
        Write-Host ''
        Read-Host 'Press Enter to close this window' | Out-Null
    }
}

# What is registered now (the browsers reading each key).
$KeyNames = @{
    'Software\Google\Chrome'                       = 'Google Chrome (also Beta, Dev and Opera)'
    'Software\Google\Chrome SxS'                   = 'Google Chrome Canary'
    'Software\Chromium'                            = 'Chromium and Brave (also Beta and Nightly)'
    'Software\BraveSoftware\Brave-Browser'         = 'Brave (key written by installers up to 0.17.0; Brave does not read it)'
    'Software\BraveSoftware\Brave-Browser-Beta'    = 'Brave Beta (key written by installers up to 0.17.0)'
    'Software\BraveSoftware\Brave-Browser-Nightly' = 'Brave Nightly (key written by installers up to 0.17.0)'
    'Software\Microsoft\Edge'                      = 'Microsoft Edge (also Beta and Dev)'
    'Software\Vivaldi'                             = 'Vivaldi'
}
Write-Host 'Unofficial Mullvad Chromium Extension - uninstaller for Windows'
Write-Host ''
$Registered = @($VendorKeys | Where-Object { Test-Path -LiteralPath "HKCU:\$_\NativeMessagingHosts\$HostName" })
if ($Registered.Count -gt 0) {
    Write-Host 'The helper is registered for:'
    foreach ($VendorKey in $Registered) { Write-Host "    - $($KeyNames[$VendorKey])" }
} else {
    Write-Host 'The helper is not registered for any browser.'
}
if (Test-Path -LiteralPath $InstallDir) { Write-Host "Installed in: $InstallRoot" }
Write-Host ''
if ($Purge) {
    Write-Host 'This removes the helper, the installed extension, the registry entries, your'
    Write-Host 'login and the device keys (files and Credential Manager entries).'
} else {
    Write-Host 'This removes the helper, the installed extension and the registry entries.'
    Write-Host 'Your login and device keys are kept (uninstall.cmd /purge removes them too).'
}
if ($Interactive -and -not $Yes) {
    $Answer = Read-Host 'Continue? Type y and press Enter'
    if ($Answer -notmatch '^(y|yes)$') {
        Write-Host 'Cancelled. Nothing was changed.'
        Pause-BeforeExit
        exit 0
    }
}

# Host keys first; then the parents install.ps1 created, deepest first, and
# only while they are empty (another program may have added to them since).
foreach ($Key in $Keys) {
    if ($Key.EndsWith("\NativeMessagingHosts\$HostName") -and (Test-Path -LiteralPath $Key)) {
        Remove-Item -LiteralPath $Key -Recurse -Force
    }
}
$Parents = @($Keys | Where-Object { -not $_.EndsWith("\NativeMessagingHosts\$HostName") } |
    Sort-Object -Property Length -Descending)
foreach ($Key in $Parents) {
    if (-not (Test-Path -LiteralPath $Key)) { continue }
    $Item = Get-Item -LiteralPath $Key
    if ($Item.SubKeyCount -eq 0 -and $Item.ValueCount -eq 0) {
        Remove-Item -LiteralPath $Key -Force
    }
}

if ($Purge -and (Test-Path -LiteralPath $Helper)) {
    # Delete the Credential Manager entries before the helper is removed.
    $Previous = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    & $Helper --purge-credentials
    if ($LASTEXITCODE -ne 0) {
        Write-Host 'The helper could not remove its Credential Manager entries. Remove the "MullvadBrowserVPN/..." entries in Credential Manager (Windows Credentials) by hand.'
    }
    $ErrorActionPreference = $Previous
}

$Failed = $false
foreach ($Dir in @($InstallDir, (Join-Path $InstallRoot 'extension'))) {
    if (Test-Path -LiteralPath $Dir) {
        try { Remove-Item -LiteralPath $Dir -Recurse -Force }
        catch { $Failed = $true; Write-Host "Could not remove $Dir. Close every browser window (the running helper keeps it open) and run the uninstaller again." }
    }
}
if (Test-Path -LiteralPath $KeyLog) { Remove-Item -LiteralPath $KeyLog -Force }
# Written by the helper when the extension started it.
foreach ($Marker in @('extension-seen', 'extension-seen.tmp')) {
    Remove-Item -LiteralPath (Join-Path $InstallRoot $Marker) -Force -ErrorAction SilentlyContinue
}
Write-Host ''

if ($Purge) {
    if (Test-Path -LiteralPath $InstallRoot) {
        try { Remove-Item -LiteralPath $InstallRoot -Recurse -Force } catch { $Failed = $true; Write-Host "Could not remove $InstallRoot." }
    }
    Write-Host 'Removed the helper, extension copy, registry entries, account state and device keys.'
    Write-Host 'A device created by the extension may still be listed in your Mullvad account.'
} else {
    if ((Test-Path -LiteralPath $InstallRoot) -and -not (Get-ChildItem -LiteralPath $InstallRoot -Force)) {
        Remove-Item -LiteralPath $InstallRoot -Force
    }
    Write-Host 'Removed the helper, the installed extension copy and the registry entries.'
    Write-Host "Your local account state and device keys were kept in $InstallRoot"
    Write-Host 'and in Credential Manager. Run uninstall.cmd /purge (or uninstall.ps1 -Purge) to remove them too.'
}
Write-Host ''
Write-Host 'Finally, remove the extension from your browser''s extensions page if it is still listed.'

Pause-BeforeExit
if ($Failed) { exit 1 }
