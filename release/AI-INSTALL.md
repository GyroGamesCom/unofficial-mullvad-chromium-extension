# AI install guide

This file is for a coding agent or terminal-capable AI assistant that is helping
a person install the unsigned release on macOS. Follow it exactly. Do not ask for
the person's Mullvad account number and do not handle their account, device key
or app-device key.

## What you are installing

- A Chromium extension that controls `chrome.proxy`.
- A native messaging helper that runs a userspace WireGuard tunnel.
- Both must be installed. The extension alone cannot create a VPN tunnel.

## Preconditions

Check these first and stop with a clear message if one is missing:

1. macOS 12 or newer.
2. Architecture is `arm64` or `x86_64` (`uname -m`).
3. Brave, Chrome, Edge, Chromium, Vivaldi, Opera or Arc is installed.
4. The person has an active Mullvad account.

## Download

Use the latest GitHub release:

```text
https://github.com/GyroGamesCom/unofficial-mullvad-chromium-extension/releases/latest
```

Download the asset named `MullvadBrowserVPN-*-macos.zip` and the matching
`*.zip.sha256` file. Verify the SHA-256 checksum before unpacking.

Unpack into a temporary folder under the person's home directory, for example:

```bash
mkdir -p "$HOME/Downloads/mullvad-release"
ditto -x -k "$HOME/Downloads/MullvadBrowserVPN-__VERSION__-macos.zip" "$HOME/Downloads/mullvad-release"
```

The extracted folder should contain:

```text
install.command
uninstall.command
extension/
native/mullvad-browser-host
native/import_app_device.sh
README.txt
```

## Install the helper

Run the installer from Terminal:

```bash
bash "$HOME/Downloads/mullvad-release/MullvadBrowserVPN-__VERSION__-macos/install.command"
```

Do not run it with `sudo`. It installs per user. It writes:

- `~/Library/Application Support/MullvadBrowserVPN/native/mullvad-browser-host`
- `~/Library/Application Support/MullvadBrowserVPN/extension/`
- `~/Library/Application Support/BraveSoftware/Brave-Browser/NativeMessagingHosts/net.mullvad.browser_vpn.json`

It also removes the quarantine flag and applies an ad-hoc signature to the
helper. This is expected for an unsigned release.

## Verify

Check these files exist:

```bash
test -x "$HOME/Library/Application Support/MullvadBrowserVPN/native/mullvad-browser-host"
test -f "$HOME/Library/Application Support/BraveSoftware/Brave-Browser/NativeMessagingHosts/net.mullvad.browser_vpn.json"
test -f "$HOME/Library/Application Support/MullvadBrowserVPN/extension/manifest.json"
```

Read the native messaging manifest and confirm its `path` points at
`run_host.sh` in the same install directory. Do not edit it.

## Load the extension

The remaining step is a browser UI action. If browser automation is available,
open `brave://extensions`, enable Developer mode, click **Load unpacked**, and
select:

```text
/Users/<name>/Library/Application Support/MullvadBrowserVPN/extension
```

If browser automation is not available, ask the person to do exactly that and
wait for confirmation. Do not modify Brave profile files directly and do not
enable Developer mode by editing preferences.

After loading, tell the person to fully quit and reopen Brave.

## What not to do

- Do not ask for, read, print or transmit the Mullvad account number.
- Do not read or copy `~/Library/Application Support/MullvadBrowserVPN/device.json`,
  `app-device.json`, `state.json` or any private key.
- Do not connect the Mullvad desktop app while the extension is connected.
- Do not enable Brave Secure DNS if the person wants DNS content blockers.
- Do not install a Chrome Web Store version; there is none.
- Do not disable macOS security features globally.

## Finish

Report:

- The installed helper path.
- The installed extension path.
- Whether the native messaging manifest was registered.
- The exact next manual step, if any.
- Any error output and the relevant log path.

If the helper fails to start, check:

```text
~/Library/Logs/MullvadBrowserVPN/host.log
```

and re-run the installer after removing quarantine:

```bash
xattr -dr com.apple.quarantine "$HOME/Downloads/mullvad-release"
bash "$HOME/Downloads/mullvad-release/MullvadBrowserVPN-__VERSION__-macos/install.command"
```
