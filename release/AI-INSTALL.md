# Install guide for assistants

Step-by-step instructions for an AI assistant or agent with terminal access
that installs the Unofficial Mullvad Chromium Extension for a person on
macOS, Linux or Windows. Follow the steps in order. If a step fails, stop and
report the exact error; do not improvise workarounds.

The project is unofficial, unsigned and unaudited, and not affiliated with
Mullvad VPN AB. It has two parts that must both be installed: a browser
extension and a native helper program that runs the WireGuard tunnel.

## Rules

- Do not ask for, read, print or transmit the person's Mullvad account
  number.
- Do not read or copy `device.json`, `app-device.json`, `state.json` or any
  private key, and do not read the Keychain, Secret Service or Credential
  Manager entries named `MullvadBrowserVPN`.
- Never use `sudo`, `pkexec` or an elevated (administrator) shell. Every
  installer works per user.
- Do not modify browser profile files or preferences, and do not enable
  Developer mode by editing files.
- Do not disable operating-system security features globally (Gatekeeper,
  SmartScreen, the machine's PowerShell execution policy, antivirus).
- Do not connect the Mullvad desktop app.
- Do not install anything from the Chrome Web Store; there is no listing.

## 1. Check the preconditions

Stop with a clear message if any of these fails.

1. Platform and architecture, and the `<arch>` value to use below:
   - macOS 12 or newer; `uname -m` is `arm64` or `x86_64` (one asset for
     both).
   - Linux; `uname -m` is `x86_64` or `aarch64` (`<arch>` is that value);
     `ldd --version` shows glibc 2.35 or newer.
   - Windows 10 or 11; `$env:PROCESSOR_ARCHITECTURE` is `AMD64` (`<arch>` is
     `x86_64`) or `ARM64` (`<arch>` is `arm64`, only if that asset exists in
     the release).
2. At least one of Brave, Chrome, Chromium, Edge, Vivaldi or Opera (or Arc on
   macOS) is installed and has been started once. On Linux, check
   `flatpak list` and `snap list`: a browser installed as Flatpak or Snap
   cannot start the helper. If that is the only browser, say so and stop.
3. The person confirms they have an active Mullvad account (do not ask for
   the number).

## 2. Download and verify

Find the latest version: read `tag_name` from
`https://api.github.com/repos/GyroGamesCom/unofficial-mullvad-chromium-extension/releases/latest`
and drop the leading `v`. That is `<version>` below.

Download the asset and its `.sha256` file from
`https://github.com/GyroGamesCom/unofficial-mullvad-chromium-extension/releases/download/v<version>/<file>`
into the person's Downloads folder:

| Platform | Asset |
|---|---|
| macOS | `MullvadBrowserVPN-<version>-macos.zip` |
| Linux | `MullvadBrowserVPN-<version>-linux-<arch>.tar.gz` |
| Windows | `MullvadBrowserVPN-<version>-windows-<arch>.zip` |

Verify the checksum before unpacking. Stop if it does not match.

```bash
# macOS
cd "$HOME/Downloads" && shasum -a 256 -c MullvadBrowserVPN-<version>-macos.zip.sha256
# Linux
cd "$HOME/Downloads" && sha256sum -c MullvadBrowserVPN-<version>-linux-<arch>.tar.gz.sha256
```

```powershell
# Windows: the two values must be equal
(Get-FileHash "$HOME\Downloads\MullvadBrowserVPN-<version>-windows-<arch>.zip" -Algorithm SHA256).Hash.ToLower()
(Get-Content "$HOME\Downloads\MullvadBrowserVPN-<version>-windows-<arch>.zip.sha256").Split(' ')[0]
```

## 3. Unpack

```bash
# macOS
mkdir -p "$HOME/Downloads/mullvad-release"
ditto -x -k "$HOME/Downloads/MullvadBrowserVPN-<version>-macos.zip" "$HOME/Downloads/mullvad-release"
# Linux
mkdir -p "$HOME/Downloads/mullvad-release"
tar -xzf "$HOME/Downloads/MullvadBrowserVPN-<version>-linux-<arch>.tar.gz" -C "$HOME/Downloads/mullvad-release"
```

```powershell
# Windows
Expand-Archive "$HOME\Downloads\MullvadBrowserVPN-<version>-windows-<arch>.zip" "$HOME\Downloads\mullvad-release"
```

## 4. Run the installer

Run it non-interactively: `--yes` sets up every browser found without
asking, `--no-open` starts no browser or file manager and leaves the
clipboard alone, `--no-wait` does not wait for the extension. To set up only
some browsers, add `--browsers brave,edge` (Windows: `-Browsers brave,edge`);
`--help` lists the keys.

Optional, macOS and Linux only: `--utc-launcher` also adds a launcher per
chosen browser that starts it with the time zone UTC (`TZ=UTC`), so websites
see UTC. Add it only if the person asks for it; with `--yes` and without
this option no launcher is created (launchers that already exist are
updated). On macOS it is `~/Applications/<browser> (UTC).app`, on Linux a
`mullvad-browser-vpn-utc-<key>.desktop` entry in
`~/.local/share/applications` plus a script in the helper folder. It only
works when the browser is not already running. The uninstallers remove the
launchers. There is no launcher for Windows.

```bash
# macOS
bash "$HOME/Downloads/mullvad-release/MullvadBrowserVPN-<version>-macos/install.command" --yes --no-open --no-wait
# Linux
sh "$HOME/Downloads/mullvad-release/MullvadBrowserVPN-<version>-linux-<arch>/install.sh" --yes --no-open --no-wait
```

```powershell
# Windows (-ExecutionPolicy Bypass applies to this one process; do not change
# the machine's execution policy)
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "$HOME\Downloads\mullvad-release\MullvadBrowserVPN-<version>-windows-<arch>\install.ps1" -Yes -NoOpen -NoWait -NoPause
```

The installer prints `Installed` (or `Updated`), the helper, the extension
folder, the extension ID, the browsers it set up and the steps left. Keep
that output for the report. What it writes:

| | Helper and extension | Native messaging registration |
|---|---|---|
| macOS | `~/Library/Application Support/MullvadBrowserVPN/{native,extension}` | `<browser data dir>/NativeMessagingHosts/net.mullvad.browser_vpn.json` |
| Linux | `~/.local/share/MullvadBrowserVPN/{native,extension}` | `~/.config/<browser>/NativeMessagingHosts/net.mullvad.browser_vpn.json` |
| Windows | `%LOCALAPPDATA%\MullvadBrowserVPN\{native,extension}` | `HKCU\Software\<browser>\NativeMessagingHosts\net.mullvad.browser_vpn`, pointing to `%LOCALAPPDATA%\MullvadBrowserVPN\native\net.mullvad.browser_vpn.json` |

On macOS the installer also removes the quarantine flag and signs the helper
ad hoc; this is expected for an unsigned release.

## 5. Verify the installation

The helper must print its version, and at least one registration must exist:

```bash
# macOS
"$HOME/Library/Application Support/MullvadBrowserVPN/native/mullvad-browser-host" --version
ls "$HOME/Library/Application Support"/*/NativeMessagingHosts/net.mullvad.browser_vpn.json \
   "$HOME/Library/Application Support"/*/*/NativeMessagingHosts/net.mullvad.browser_vpn.json 2>/dev/null
# Linux
"$HOME/.local/share/MullvadBrowserVPN/native/mullvad-browser-host" --version
ls "$HOME"/.config/*/NativeMessagingHosts/net.mullvad.browser_vpn.json \
   "$HOME"/.config/*/*/NativeMessagingHosts/net.mullvad.browser_vpn.json 2>/dev/null
```

```powershell
# Windows
& "$env:LOCALAPPDATA\MullvadBrowserVPN\native\mullvad-browser-host.exe" --version
Get-Item 'HKCU:\Software\*\NativeMessagingHosts\net.mullvad.browser_vpn', 'HKCU:\Software\*\*\NativeMessagingHosts\net.mullvad.browser_vpn' -ErrorAction SilentlyContinue
```

Read one registration file and confirm its `path` points at the installed
helper (`native/run_host.sh` on macOS). Do not edit it.

If the macOS helper does not run, remove the quarantine flag and run the
installer again:

```bash
xattr -dr com.apple.quarantine "$HOME/Downloads/mullvad-release"
bash "$HOME/Downloads/mullvad-release/MullvadBrowserVPN-<version>-macos/install.command"
```

## 6. Load the extension

This is a browser UI action. If you can operate the browser, open its
extensions page (`brave://extensions`, `chrome://extensions`,
`edge://extensions`, `vivaldi://extensions` or `opera://extensions`), turn on
**Developer mode**, click **Load unpacked**, select the extension folder the
installer printed, and click the extension's icon once:

```text
macOS:   /Users/<name>/Library/Application Support/MullvadBrowserVPN/extension
Linux:   /home/<name>/.local/share/MullvadBrowserVPN/extension
Windows: C:\Users\<name>\AppData\Local\MullvadBrowserVPN\extension
```

Otherwise ask the person to do exactly this, give them the exact folder path,
and wait for confirmation.

Confirm that the extension reached the helper: the file `extension-seen` in
the install folder (`~/Library/Application Support/MullvadBrowserVPN/`,
`~/.local/share/MullvadBrowserVPN/` or `%LOCALAPPDATA%\MullvadBrowserVPN\`)
appears when the extension starts the helper and contains only
`chrome-extension://<extension ID>/`. The installer deletes it, so its
presence after step 4 is the confirmation. If it does not appear, tell the
person to quit the browser completely (on Windows also from the system tray),
open it again and click the extension's icon.

## 7. Report

Tell the person:

- the installed helper path and extension folder;
- which browsers the helper was registered for, and on Linux which Flatpak or
  Snap browsers were skipped;
- the steps left for them: load the extension if they have not, click the
  extension icon, log in with their account number and click
  **Turn on VPN**;
- if they want DNS content blockers: turn off the browser's own secure DNS
  (in Brave: `brave://settings/security`);
- any error output.

For problems after installation, the helper logs to standard error, which the
browser receives: start the browser from a terminal (macOS, Linux) or with
`--enable-logging --v=1` (Windows) to see it.
