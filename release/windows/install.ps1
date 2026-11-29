<#
.SYNOPSIS
  Per-user installer for the Windows release (no administrator rights).

.DESCRIPTION
  Copies the helper and the extension into %LOCALAPPDATA%\MullvadBrowserVPN\
  and registers the native messaging host for the chosen Chromium browsers,
  under HKEY_CURRENT_USER only. The registry keys this script creates are
  recorded in %LOCALAPPDATA%\MullvadBrowserVPN\registry-keys.txt so that
  uninstall.ps1 removes exactly those.

  Then it copies the extension folder path to the clipboard, shows the
  folder in Explorer, starts the browser, prints the remaining clicks and
  waits until the loaded extension has started the helper. Running it again
  updates an existing install and keeps the account state.

  Without an interactive console (redirected input or output) it behaves as
  with -Yes -NoOpen -NoWait.

  The release bundle is expected to contain:
    install.cmd  install.ps1  uninstall.cmd  uninstall.ps1
    extension\
    native\mullvad-browser-host.exe

  Developer use from a source checkout (native\install.ps1 does this):
    install.ps1 -HelperPath <exe> -ExtensionDir <repo>\extension
  uses that helper and points the browser at that extension folder instead
  of copying the extension.

  Native messaging host registration: see "Native messaging host locations"
  in the repository README (Chrome and Microsoft Edge documentation).

.PARAMETER Yes
  Ask no questions: set up every browser found.

.PARAMETER Browsers
  Only these browsers, comma-separated keys: chrome, chrome-beta,
  chrome-dev, chrome-canary, chromium, brave, brave-beta, brave-nightly,
  edge, edge-beta, edge-dev, vivaldi, opera.

.PARAMETER NoOpen
  Do not start a browser or Explorer and do not use the clipboard.

.PARAMETER NoWait
  Do not wait for the extension to reach the helper.

.PARAMETER HelperPath
  Helper executable to install (default: native\mullvad-browser-host.exe
  next to this script).

.PARAMETER ExtensionDir
  Use this extension folder as is instead of copying the bundled one.

.PARAMETER NoPause
  Do not wait for Enter at the end (install.cmd waits itself).
#>
[CmdletBinding()]
param(
    [switch]$Yes,
    [string]$Browsers,
    [switch]$NoOpen,
    [switch]$NoWait,
    [string]$HelperPath,
    [string]$ExtensionDir,
    [switch]$NoPause
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$HostName = 'net.mullvad.browser_vpn'
$Bundle = Split-Path -Parent $MyInvocation.MyCommand.Path
$InstallRoot = Join-Path $env:LOCALAPPDATA 'MullvadBrowserVPN'
$InstallDir = Join-Path $InstallRoot 'native'
$KeyLog = Join-Path $InstallRoot 'registry-keys.txt'
$ManifestPath = Join-Path $InstallDir "$HostName.json"
# Written by the helper when the browser starts it for the extension.
$SeenMarker = Join-Path $InstallRoot 'extension-seen'
$WaitSeconds = 300

$Interactive = [Environment]::UserInteractive -and -not [Console]::IsInputRedirected -and -not [Console]::IsOutputRedirected
if (-not $Interactive) {
    # Not started from a console: never ask, open or wait.
    $Yes = $true; $NoOpen = $true; $NoWait = $true
}
$Ask = $Interactive -and -not $Yes

function Pause-BeforeExit {
    if (-not $NoPause -and $Interactive) {
        Write-Host ''
        Read-Host 'Press Enter to close this window' | Out-Null
    }
}

function Fail([string]$Message) {
    Write-Host "error: $Message" -ForegroundColor Red
    Pause-BeforeExit
    exit 1
}

function Write-Heading([string]$Text, [string]$Color = 'White') {
    Write-Host ''
    Write-Host $Text -ForegroundColor $Color
}

if (-not $HelperPath) { $HelperPath = Join-Path $Bundle 'native\mullvad-browser-host.exe' }
$CopyExtension = $true
if ($ExtensionDir) {
    $ExtensionSource = (Resolve-Path -LiteralPath $ExtensionDir).Path
    $ExtensionTarget = $ExtensionSource
    $CopyExtension = $false
} else {
    $ExtensionSource = Join-Path $Bundle 'extension'
    $ExtensionTarget = Join-Path $InstallRoot 'extension'
}

if (-not $env:LOCALAPPDATA) { Fail 'LOCALAPPDATA is not set. Run this installer as a normal signed-in user.' }
if (-not (Test-Path -LiteralPath (Join-Path $ExtensionSource 'manifest.json'))) {
    Fail 'extension\manifest.json is missing (incomplete download?).'
}
if (-not (Test-Path -LiteralPath $HelperPath)) { Fail "The helper $HelperPath is missing (incomplete download?)." }

$ManifestText = Get-Content -LiteralPath (Join-Path $ExtensionSource 'manifest.json') -Raw
$VersionMatch = [regex]::Match($ManifestText, '"version"\s*:\s*"([^"]+)"')
Write-Host "Unofficial Mullvad Chromium Extension $($VersionMatch.Groups[1].Value) - installer for Windows"
Write-Host '(Not an official Mullvad product.)'

# Browsers: detection folder (user data), the HKCU key whose
# NativeMessagingHosts subkey the browser reads, the program name to start
# it (looked up under App Paths, then in the usual folders) and its
# extensions page. Chrome and Edge keys are documented; Edge also falls back
# to the Chromium and Chrome keys. Brave is registered under the Chromium
# key: Brave 158 does not read Software\BraveSoftware\Brave-Browser (it
# answered "Specified native messaging host not found" with only that key)
# and found the helper under the Chromium key; Brave Beta and Nightly are
# assumed to behave the same (unverified). The Vivaldi key follows
# Chromium's per-product registry path; Opera is registered under the Chrome
# key it falls back to (both unverified).
$Local = $env:LOCALAPPDATA
$Roaming = $env:APPDATA
$Programs = @($env:ProgramFiles, ${env:ProgramFiles(x86)}, $Local) | Where-Object { $_ }
$BrowserTable = @(
    @{ Key = 'chrome';        Name = 'Google Chrome';        Dir = "$Local\Google\Chrome\User Data";                    Reg = 'Software\Google\Chrome';                      Exe = 'chrome.exe';  Paths = @('Google\Chrome\Application\chrome.exe');                     Page = 'chrome://extensions' },
    @{ Key = 'chrome-beta';   Name = 'Google Chrome Beta';   Dir = "$Local\Google\Chrome Beta\User Data";               Reg = 'Software\Google\Chrome';                      Exe = '';            Paths = @('Google\Chrome Beta\Application\chrome.exe');                Page = 'chrome://extensions' },
    @{ Key = 'chrome-dev';    Name = 'Google Chrome Dev';    Dir = "$Local\Google\Chrome Dev\User Data";                Reg = 'Software\Google\Chrome';                      Exe = '';            Paths = @('Google\Chrome Dev\Application\chrome.exe');                 Page = 'chrome://extensions' },
    @{ Key = 'chrome-canary'; Name = 'Google Chrome Canary'; Dir = "$Local\Google\Chrome SxS\User Data";                Reg = 'Software\Google\Chrome SxS';                  Exe = '';            Paths = @('Google\Chrome SxS\Application\chrome.exe');                 Page = 'chrome://extensions' },
    @{ Key = 'chromium';      Name = 'Chromium';             Dir = "$Local\Chromium\User Data";                         Reg = 'Software\Chromium';                           Exe = '';            Paths = @('Chromium\Application\chrome.exe');                          Page = 'chrome://extensions' },
    @{ Key = 'brave';         Name = 'Brave';                Dir = "$Local\BraveSoftware\Brave-Browser\User Data";      Reg = 'Software\Chromium';                           Exe = 'brave.exe';   Paths = @('BraveSoftware\Brave-Browser\Application\brave.exe');         Page = 'brave://extensions' },
    @{ Key = 'brave-beta';    Name = 'Brave Beta';           Dir = "$Local\BraveSoftware\Brave-Browser-Beta\User Data"; Reg = 'Software\Chromium';                           Exe = '';            Paths = @('BraveSoftware\Brave-Browser-Beta\Application\brave.exe');    Page = 'brave://extensions' },
    @{ Key = 'brave-nightly'; Name = 'Brave Nightly';        Dir = "$Local\BraveSoftware\Brave-Browser-Nightly\User Data"; Reg = 'Software\Chromium';                           Exe = '';            Paths = @('BraveSoftware\Brave-Browser-Nightly\Application\brave.exe'); Page = 'brave://extensions' },
    @{ Key = 'edge';          Name = 'Microsoft Edge';       Dir = "$Local\Microsoft\Edge\User Data";                   Reg = 'Software\Microsoft\Edge';                     Exe = 'msedge.exe';  Paths = @('Microsoft\Edge\Application\msedge.exe');                    Page = 'edge://extensions' },
    @{ Key = 'edge-beta';     Name = 'Microsoft Edge Beta';  Dir = "$Local\Microsoft\Edge Beta\User Data";              Reg = 'Software\Microsoft\Edge';                     Exe = '';            Paths = @('Microsoft\Edge Beta\Application\msedge.exe');               Page = 'edge://extensions' },
    @{ Key = 'edge-dev';      Name = 'Microsoft Edge Dev';   Dir = "$Local\Microsoft\Edge Dev\User Data";               Reg = 'Software\Microsoft\Edge';                     Exe = '';            Paths = @('Microsoft\Edge Dev\Application\msedge.exe');                Page = 'edge://extensions' },
    @{ Key = 'vivaldi';       Name = 'Vivaldi';              Dir = "$Local\Vivaldi\User Data";                          Reg = 'Software\Vivaldi';                            Exe = 'vivaldi.exe'; Paths = @('Vivaldi\Application\vivaldi.exe');                          Page = 'vivaldi://extensions' },
    @{ Key = 'opera';         Name = 'Opera';                Dir = "$Roaming\Opera Software\Opera Stable";              Reg = 'Software\Google\Chrome';                      Exe = 'opera.exe';   Paths = @('Programs\Opera\launcher.exe', 'Opera\launcher.exe');         Page = 'opera://extensions' }
)
$Found = @($BrowserTable | Where-Object { Test-Path -LiteralPath $_.Dir })

Write-Heading 'Browsers found'
if ($Found.Count -eq 0) {
    Write-Host 'No supported browser was found for your user. Install Brave, Chrome, Edge,'
    Write-Host 'Chromium, Vivaldi or Opera, open it once, then run this installer again.'
    Pause-BeforeExit
    exit 1
}
for ($i = 0; $i -lt $Found.Count; $i++) { Write-Host ("  {0}) {1}" -f ($i + 1), $Found[$i].Name) }

# Parse "1 3" or "1,3" into indexes, or $null when invalid.
function ConvertTo-Indexes([string]$Text, [int]$Count) {
    $Result = New-Object System.Collections.Generic.List[int]
    foreach ($Part in ($Text -split '[\s,]+' | Where-Object { $_ })) {
        $Number = 0
        if (-not [int]::TryParse($Part, [ref]$Number) -or $Number -lt 1 -or $Number -gt $Count) { return $null }
        if (-not $Result.Contains($Number - 1)) { $Result.Add($Number - 1) }
    }
    if ($Result.Count -eq 0) { return $null }
    return , $Result.ToArray()
}

$Chosen = @()
if ($Browsers) {
    foreach ($Wanted in ($Browsers -split '[\s,]+' | Where-Object { $_ })) {
        $Match = @($Found | Where-Object { $_.Key -eq $Wanted })
        if ($Match.Count -eq 0) {
            Fail ("-Browsers: '$Wanted' was not found. Found: " + (($Found | ForEach-Object { $_.Key }) -join ', '))
        }
        $Chosen += $Match[0]
    }
} elseif ($Ask -and $Found.Count -gt 1) {
    while ($true) {
        Write-Host ''
        Write-Host 'Set up which browsers? Type their numbers (for example: 1 3),'
        $Answer = Read-Host 'or just press Enter for all of them'
        if (-not $Answer.Trim()) { $Chosen = $Found; break }
        $Indexes = ConvertTo-Indexes $Answer $Found.Count
        if ($null -ne $Indexes) { $Chosen = @($Indexes | ForEach-Object { $Found[$_] }); break }
        Write-Host "Please type numbers from 1 to $($Found.Count), separated by spaces."
    }
} elseif ($Ask) {
    Write-Host ''
    $Answer = Read-Host "Set up $($Found[0].Name)? Press Enter to continue, or type n to cancel"
    if ($Answer -match '^(n|no)$') {
        Write-Host 'Cancelled. Nothing was changed.'
        Pause-BeforeExit
        exit 0
    }
    $Chosen = $Found
} else {
    $Chosen = $Found
}
$Chosen = @($Chosen)

# The extension ID is fixed by the public key in manifest.json: the first
# 16 bytes of SHA-256(DER key), hex digits mapped 0-f -> a-p.
$KeyMatch = [regex]::Match($ManifestText, '"key"\s*:\s*"([^"]+)"')
if (-not $KeyMatch.Success) { Fail 'manifest.json has no key field.' }
$KeyBytes = [Convert]::FromBase64String($KeyMatch.Groups[1].Value)
$Sha = [System.Security.Cryptography.SHA256]::Create()
try { $Digest = $Sha.ComputeHash($KeyBytes) } finally { $Sha.Dispose() }
$Hex = -join ($Digest[0..15] | ForEach-Object { $_.ToString('x2') })
$ExtensionId = -join ($Hex.ToCharArray() | ForEach-Object { [char]([int][char]'a' + [Convert]::ToInt32([string]$_, 16)) })

# Install the files. %LOCALAPPDATA% is per user: its inherited ACL lets only
# this user, SYSTEM and Administrators in.
$HelperTarget = Join-Path $InstallDir 'mullvad-browser-host.exe'
$Update = Test-Path -LiteralPath $HelperTarget
New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
# The helper writes this marker when the extension starts it; remove the old
# one so the wait below only sees a start after this install.
Remove-Item -LiteralPath $SeenMarker -Force -ErrorAction SilentlyContinue
if ($CopyExtension) {
    if (Test-Path -LiteralPath $ExtensionTarget) { Remove-Item -LiteralPath $ExtensionTarget -Recurse -Force }
    Copy-Item -LiteralPath $ExtensionSource -Destination $ExtensionTarget -Recurse
}
# Replace the helper without overwriting it in place: Windows does not let a
# running program's file be overwritten, but it can be renamed. Copy the new
# file next to it, move a running old one aside, then rename the new one.
$HelperNew = "$HelperTarget.new"
$HelperOld = "$HelperTarget.old"
Remove-Item -LiteralPath $HelperOld -Force -ErrorAction SilentlyContinue
try {
    Copy-Item -LiteralPath $HelperPath -Destination $HelperNew -Force
    if (Test-Path -LiteralPath $HelperTarget) {
        try { Remove-Item -LiteralPath $HelperTarget -Force } catch { Move-Item -LiteralPath $HelperTarget -Destination $HelperOld -Force }
    }
    Move-Item -LiteralPath $HelperNew -Destination $HelperTarget -Force
} catch {
    Fail "Could not replace $HelperTarget. Close every browser window (the running helper keeps the file open) and run the installer again."
}
# Downloaded files carry the "mark of the web"; the installed copies do not
# need it.
Get-ChildItem -LiteralPath $InstallRoot -Recurse -File | Unblock-File -ErrorAction SilentlyContinue

# The helper must run on this computer (architecture).
$Version = $null
$Previous = $ErrorActionPreference
$ErrorActionPreference = 'Continue'
try { $Version = & $HelperTarget --version 2>$null } catch { $Version = $null }
$ErrorActionPreference = $Previous
# -not $Version first: $LASTEXITCODE is unset (an error under StrictMode)
# when the helper could not be started at all.
if (-not $Version -or $LASTEXITCODE -ne 0) {
    Fail "The helper does not run on this computer ($env:PROCESSOR_ARCHITECTURE). Download the release for your architecture (x86_64 or arm64)."
}

# Host manifest next to the helper. On Windows "path" may be relative to
# the manifest's folder.
$Manifest = [ordered]@{
    name            = $HostName
    description     = 'Unofficial Mullvad Chromium Extension native helper'
    path            = 'mullvad-browser-host.exe'
    type            = 'stdio'
    allowed_origins = @("chrome-extension://$ExtensionId/")
}
$Json = $Manifest | ConvertTo-Json
[System.IO.File]::WriteAllText($ManifestPath, $Json, (New-Object System.Text.UTF8Encoding($false)))

# Registry: HKCU\<vendor key>\NativeMessagingHosts\<host> = manifest path.
# Record every key that did not exist before, deepest last, so the
# uninstaller removes exactly what was created here.
$Created = New-Object System.Collections.Generic.List[string]
if (Test-Path -LiteralPath $KeyLog) {
    foreach ($Line in Get-Content -LiteralPath $KeyLog) { if ($Line) { $Created.Add($Line) } }
}
$VendorKeys = @($Chosen | ForEach-Object { $_.Reg } | Select-Object -Unique)
foreach ($VendorKey in $VendorKeys) {
    $Path = 'HKCU:'
    foreach ($Part in ("$VendorKey\NativeMessagingHosts\$HostName" -split '\\')) {
        $Path = "$Path\$Part"
        if (-not (Test-Path -LiteralPath $Path)) {
            New-Item -Path $Path -Force | Out-Null
            if (-not $Created.Contains($Path)) { $Created.Add($Path) }
        }
    }
    Set-Item -LiteralPath $Path -Value $ManifestPath
}
# Always record the host keys themselves, even if they already existed.
foreach ($VendorKey in $VendorKeys) {
    $HostKey = "HKCU:\$VendorKey\NativeMessagingHosts\$HostName"
    if (-not $Created.Contains($HostKey)) { $Created.Add($HostKey) }
}
[System.IO.File]::WriteAllLines($KeyLog, $Created.ToArray())

if ($Update) { Write-Heading 'Updated' 'Green' } else { Write-Heading 'Installed' 'Green' }
Write-Host "  helper:       $HelperTarget"
Write-Host "  extension:    $ExtensionTarget"
Write-Host "  extension ID: $ExtensionId"
Write-Host ("  set up for:   " + (($Chosen | ForEach-Object { $_.Name }) -join ', '))

# ---------------------------------------------------------------------------
# Help with "Load unpacked"
# ---------------------------------------------------------------------------
$OpenBrowser = $Chosen[0]
if ($Ask -and -not $NoOpen -and $Chosen.Count -gt 1) {
    Write-Heading 'Which browser do you want to add the extension to first?'
    for ($i = 0; $i -lt $Chosen.Count; $i++) { Write-Host ("  {0}) {1}" -f ($i + 1), $Chosen[$i].Name) }
    while ($true) {
        $Answer = Read-Host 'Number (Enter for 1)'
        if (-not $Answer.Trim()) { $Answer = '1' }
        $Indexes = ConvertTo-Indexes $Answer $Chosen.Count
        if ($null -ne $Indexes -and $Indexes.Count -eq 1) { $OpenBrowser = $Chosen[$Indexes[0]]; break }
        Write-Host "Please type a number from 1 to $($Chosen.Count)."
    }
}

# The browser's program: App Paths (per user, then per machine), then the
# usual install folders.
function Find-BrowserExe($Browser) {
    if ($Browser.Exe) {
        foreach ($Root in @('HKCU:', 'HKLM:')) {
            $Key = "$Root\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\$($Browser.Exe)"
            $Item = Get-ItemProperty -LiteralPath $Key -ErrorAction SilentlyContinue
            if ($Item -and $Item.PSObject.Properties['(default)'] -and (Test-Path -LiteralPath $Item.'(default)')) {
                return $Item.'(default)'
            }
        }
    }
    foreach ($Base in $Programs) {
        foreach ($Relative in $Browser.Paths) {
            $Candidate = Join-Path $Base $Relative
            if (Test-Path -LiteralPath $Candidate) { return $Candidate }
        }
    }
    return $null
}

$Copied = $false
$Started = $false
if (-not $NoOpen) {
    try { Set-Clipboard -Value $ExtensionTarget; $Copied = $true } catch { $Copied = $false }
    try { Start-Process -FilePath 'explorer.exe' -ArgumentList "/select,`"$ExtensionTarget`"" } catch { }
    # Chromium ignores internal pages such as edge://extensions given on the
    # command line, so the browser opens normally and the guide below says
    # what to type.
    $Exe = Find-BrowserExe $OpenBrowser
    if ($Exe) {
        try { Start-Process -FilePath $Exe; $Started = $true } catch { $Started = $false }
    }
    if ($Started) { Write-Host ''; Write-Host "Starting $($OpenBrowser.Name)..." }
}

Write-Heading "Now add the extension to $($OpenBrowser.Name)"
$Step = 1
if ($Started) {
    Write-Host "  $Step. In the $($OpenBrowser.Name) window, click the address bar, type"
} else {
    Write-Host "  $Step. Open $($OpenBrowser.Name), click the address bar, type"
}
Write-Host "     $($OpenBrowser.Page) and press Enter."
$Step++
if ($Update) {
    Write-Host "  $Step. If ""Unofficial Mullvad Chromium Extension"" is already listed, click its"
    Write-Host "     reload button (the round arrow) and go on with step $($Step + 4)."
    $Step++
}
if ($OpenBrowser.Key -like 'edge*') {
    Write-Host "  $Step. Turn on ""Developer mode"" (in the menu on the left)."
} else {
    Write-Host "  $Step. Turn on ""Developer mode"" (top right)."
}
$Step++
Write-Host "  $Step. Click ""Load unpacked""."
$Step++
if ($Copied) {
    Write-Host "  $Step. In the window that opens, press Alt+D, then Ctrl+V to paste the folder"
    Write-Host "     (it is already copied), press Enter and click ""Select Folder""."
} else {
    Write-Host "  $Step. In the window that opens, press Alt+D, type the folder below, press"
    Write-Host "     Enter and click ""Select Folder"":"
}
Write-Host "       $ExtensionTarget"
$Step++
Write-Host "  $Step. Click the puzzle-piece icon in the toolbar, pin the extension, and click"
Write-Host '     its icon once. That starts the helper.'
if ($Chosen.Count -gt 1) {
    Write-Host ''
    Write-Host '  For your other browsers, do the same on their extensions page:'
    foreach ($Browser in $Chosen) {
        if ($Browser.Key -ne $OpenBrowser.Key) { Write-Host "    $($Browser.Name): $($Browser.Page)" }
    }
}

# ---------------------------------------------------------------------------
# Confirm that the extension reached the helper
# ---------------------------------------------------------------------------
# Best effort: name the browser that started the helper from the helper
# process's parent (Chromium starts it through cmd.exe); otherwise the only
# chosen browser.
function Get-HelperBrowser {
    try {
        $Helper = Get-CimInstance Win32_Process -Filter "Name = 'mullvad-browser-host.exe'" -ErrorAction Stop |
            Sort-Object CreationDate -Descending | Select-Object -First 1
        $Parent = $null
        if ($Helper) { $Parent = Get-CimInstance Win32_Process -Filter "ProcessId = $($Helper.ParentProcessId)" -ErrorAction Stop }
        if ($Parent -and $Parent.Name -eq 'cmd.exe') {
            $Parent = Get-CimInstance Win32_Process -Filter "ProcessId = $($Parent.ParentProcessId)" -ErrorAction Stop
        }
        if ($Parent -and $Parent.ExecutablePath) {
            foreach ($Browser in $Chosen) {
                foreach ($Relative in $Browser.Paths) {
                    if ($Parent.ExecutablePath.EndsWith($Relative, [StringComparison]::OrdinalIgnoreCase)) { return $Browser.Name }
                }
            }
            $Family = @{ 'brave.exe' = 'brave'; 'msedge.exe' = 'edge'; 'vivaldi.exe' = 'vivaldi'; 'opera.exe' = 'opera'; 'chrome.exe' = 'chrome' }
            $Key = $Family[$Parent.Name.ToLowerInvariant()]
            if ($Key) {
                $Match = @($Chosen | Where-Object { $_.Key -like "$Key*" })
                if ($Match.Count -gt 0) { return $Match[0].Name }
            }
        }
    } catch { }
    if ($Chosen.Count -eq 1) { return $Chosen[0].Name }
    return $null
}

function Wait-ForExtension {
    Write-Host ''
    Write-Host 'Waiting for the extension to start the helper. Press Enter to skip.'
    $Spin = '|/-\'
    $Deadline = (Get-Date).AddSeconds($WaitSeconds)
    $N = 0
    while ((Get-Date) -lt $Deadline) {
        if (Test-Path -LiteralPath $SeenMarker) {
            Write-Host ("`r" + (' ' * 60) + "`r") -NoNewline
            $Origin = ''
            try { $Origin = ([System.IO.File]::ReadAllText($SeenMarker)).Trim() } catch { }
            if ($Origin -ne "chrome-extension://$ExtensionId/") {
                Write-Host "The helper was started by another extension ($Origin)." -ForegroundColor Red
                Write-Host 'Remove that copy on the extensions page and load the folder above.'
                return
            }
            $Name = Get-HelperBrowser
            $Where = ''
            if ($Name) { $Where = " in $Name" }
            Write-Host 'Success:' -ForegroundColor Green -NoNewline
            Write-Host " the extension reached the helper$Where."
            Write-Host 'Click the extension''s icon, log in with your Mullvad account number and'
            Write-Host 'click "Turn on VPN".'
            return
        }
        $Left = [int][Math]::Ceiling(($Deadline - (Get-Date)).TotalSeconds)
        Write-Host ("`r  {0}  waiting... {1}:{2:00} left " -f $Spin[$N % 4], [int][Math]::Floor($Left / 60), ($Left % 60)) -NoNewline
        $Until = (Get-Date).AddSeconds(1)
        while ((Get-Date) -lt $Until) {
            if ([Console]::KeyAvailable) {
                $Key = [Console]::ReadKey($true)
                if ($Key.Key -eq 'Enter') {
                    Write-Host ("`r" + (' ' * 60) + "`r") -NoNewline
                    Write-Host 'Skipped.'
                    return
                }
            }
            Start-Sleep -Milliseconds 100
        }
        $N++
    }
    Write-Host ("`r" + (' ' * 60) + "`r") -NoNewline
    Write-Host 'The extension has not started the helper yet. If it is loaded:'
    Write-Host '  - quit the browser completely (also from the system tray next to the'
    Write-Host '    clock), start it again and click the icon;'
    Write-Host "  - check that the extensions page shows the ID $ExtensionId."
}

if (-not $NoWait) { Wait-ForExtension }

Write-Heading 'Good to know'
Write-Host '  - Your account number and keys are stored in the Windows Credential Manager'
Write-Host '    (one "MullvadBrowserVPN/<profile>" entry per browser profile).'
Write-Host '  - For DNS content blockers, turn off the browser''s Secure DNS.'
Write-Host '  - Run install.cmd again to update; uninstall.cmd removes it'
Write-Host '    (uninstall.cmd /purge also removes account state and keys).'

Pause-BeforeExit
exit 0
