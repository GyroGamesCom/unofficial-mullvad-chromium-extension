# Unofficial Mullvad Chromium Extension

A browser-only Mullvad VPN for Brave and other Chromium browsers on macOS.

It sends **one browser profile** through Mullvad WireGuard and leaves the rest of
your Mac direct. Safari, Finder, Terminal and other applications are not routed
through the tunnel.

> **This is not an official Mullvad product.** It is an independent, unsigned,
> unaudited personal project. It is not affiliated with, endorsed by, or
> supported by Mullvad VPN AB. Use it at your own risk.

**Version:** extension `0.15.0`, native helper `0.8.0-rs`  
**Platform:** macOS 12+ on Apple Silicon and Intel  
**Distribution:** unsigned ZIP from GitHub Releases, loaded as an unpacked
extension. There is no Chrome Web Store listing.

---

## About

Most VPN apps route the whole computer. This project does the opposite: it gives
one Chromium profile its own WireGuard tunnel.

That is useful when you want a separate browser identity, a browser that always
uses a Mullvad exit IP, or a work/personal browser profile that is isolated from
the rest of the machine. Other apps keep using your normal connection.

A browser extension cannot open raw UDP sockets or run WireGuard by itself. This
project therefore has two parts:

1. **The extension** — the popup, settings, proxy/PAC rules, split tunneling and
   browser integration.
2. **A native macOS helper** — a small Rust program that runs userspace
   WireGuard, exposes a local SOCKS5 proxy and talks to the Mullvad API.

You install the helper once, then load the extension unpacked in Brave.

---

## Screenshots

![Brave with the extension connected](docs/screenshots/browser.png)

*Brave with the extension connected. The exit IP in this screenshot is a documentation address, not a real one.*

<details>
<summary><strong>See the full popup and settings</strong></summary>

<img src="docs/screenshots/popup.png" alt="Full extension popup and settings" width="360">

</details>

The screenshots use example values. They do not show a real account number, device name, private key or browsing history.

---

## What it can do

### Browser-only VPN

- Routes the whole browser profile through Mullvad WireGuard.
- Other Mac applications stay on the normal connection.
- No root, no `utun` interface and no system-wide VPN configuration.
- Uses a local SOCKS5 proxy on `127.0.0.1`.

### Mullvad account and device handling

- Log in with your own Mullvad account number.
- Fill the account number from the Mullvad desktop app.
- Create and revoke devices from the extension.
- Use **app-device mode**: share the Mullvad desktop app's device key without
  consuming another device slot. The app must stay logged in and disconnected,
  and only one browser profile can use the key at a time.
- Normal account mode creates a separate device per browser profile, subject to
  Mullvad's 5-device account limit.

### Server selection

- Choose a country and city.
- **Automatic** picks a nearby relay, optionally preferring your own country.
- Shows relay name, latency and connection state.
- Changing server, multihop, PSK or obfuscation settings reconnects automatically
  without turning the VPN off and on again.

### Connection safety

- **Kill switch** — blocks browser traffic if the tunnel drops or errors.
- **Lockdown mode** — blocks all browser traffic whenever the VPN is not
  connected, including LAN access.
- **Auto-reconnect** after a drop or browser restart, with backoff.
- **Connect on browser start** is optional.
- Restores your previous proxy settings when the VPN is turned off.

### Multihop, post-quantum PSK and obfuscation

- **Multihop** — entry relay plus exit relay, each with its own WireGuard session.
- **Quantum-resistant tunnel** — each hop negotiates a post-quantum pre-shared
  key through Mullvad's config service.
- **Anti-censorship** — `Automatic` tries direct WireGuard first, then falls back
  to a Shadowsocks bridge. You can force `Off` or `Shadowsocks`.
- Shadowsocks works for both single-hop and multihop connections.

### DNS content blockers

Optional Mullvad DNS filtering categories:

- Ads
- Trackers
- Malware
- Adult content
- Gambling
- Social media

DNS requests made through the tunnel use Mullvad's filtered DNS resolver. This
only affects the browser; other apps use their own DNS.

> Brave Secure DNS must be turned off at `brave://settings/security`, otherwise
> Brave may use its own DNS-over-HTTPS and bypass Mullvad's filtering.

### Split tunneling

Three proxy scopes:

- **Whole browser** — everything through the VPN.
- **Only selected sites** — only the list goes through the VPN.
- **All sites except selected** — the list bypasses the VPN.

Rules support:

- Domains and subdomains: `example.com`
- Leading wildcard: `*.example.com`
- General wildcard: `ads*.example.net`
- Exact IPv4: `192.168.1.10`
- IPv4 CIDR: `192.168.1.0/24`
- Comments: lines starting with `#`
- Text import and export

LAN bypass is on by default and covers localhost, `*.local`, private IPv4 ranges
and link-local addresses. Lockdown mode overrides LAN bypass and blocks
everything.

### Incognito

- Optionally applies the proxy, split rules and WebRTC privacy policy to
  incognito windows.
- Saves and restores your previous incognito proxy setting.
- Requires **Allow in incognito** in `brave://extensions` → Details.

### Multiple Brave profiles

- Each browser profile has its own state, local port, split list and tunnel.
- In normal account mode, profiles can run independently and create their own
  devices.
- In app-device mode, a cross-profile lock prevents two profiles from using the
  same shared key simultaneously.

### Current-site controls

- Shows the current site's domain and whether it is inside or outside the VPN.
- One context action: **Route via VPN** or **Keep outside VPN**.
- Same action available from the right-click context menu.

---

## What it does not do

- **It is not a system-wide VPN.** Only the browser profile is routed.
- **It does not work without the native helper.** The extension is only the UI.
- **macOS only.** There is no Windows or Linux helper in this release.
- **IPv6 is not supported.** The userspace network stack is IPv4-only. The
  Device IP version setting is effectively Automatic/IPv4.
- **Only Shadowsocks obfuscation is implemented.** QUIC, LWO and UDP-over-TCP
  (`udp2tcp`) are not available.
- **No QUIC through the proxy.** Chrome uses TCP for proxied connections.
- **SOCKS5 is TCP-only.** UDP ASSOCIATE is not implemented.
- **Split rules are hostname/IP based.** HTTPS paths and query strings are not
  visible to the browser's proxy layer.
- **WebRTC is not fully blocked in every mode.** Whole-browser and
  except-selected modes use `disable_non_proxied_udp`. In only-selected mode,
  non-proxied pages can still use WebRTC, so they may reveal the real IP.
- **App-device mode is exclusive.** One browser profile at a time, and the
  Mullvad desktop app must not be connected at the same time.
- **The local SOCKS5 proxy has no authentication.** It listens on loopback only,
  but any local process can use it while the tunnel is up.
- **The release is unsigned.** It is ad-hoc signed, not notarized by Apple, so
  macOS may show a Gatekeeper warning.
- **It is not audited.** Treat it as a personal prototype, not a hardened
  commercial VPN client.

---

## Install

### 1. Download

Download the latest release ZIP:

<https://github.com/GyroGamesCom/unofficial-mullvad-chromium-extension/releases/latest>

Unzip it somewhere you can find again, for example `~/Downloads`.

You should see:

```text
install.command
uninstall.command
extension/
native/mullvad-browser-host
README.txt
```

### 2. Run the installer

Either right-click `install.command` and choose **Open**, or open Terminal and
run:

```bash
bash "$HOME/Downloads/MullvadBrowserVPN-0.15.0-macos/install.command"
```

The installer:

- copies the helper and extension into
  `~/Library/Application Support/MullvadBrowserVPN/`,
- registers the native messaging host for installed Chromium browsers,
- removes the quarantine flag and applies an ad-hoc signature,
- prints the exact extension folder to load.

Do **not** use `sudo`. The install is per user.

### 3. Load the extension in Brave

1. Open `brave://extensions`.
2. Turn on **Developer mode**.
3. Click **Load unpacked**.
4. Select:

```text
~/Library/Application Support/MullvadBrowserVPN/extension
```

5. Quit Brave completely and open it again.

### 4. Connect

1. Click the extension icon.
2. Log in with your own Mullvad account number.
3. Choose a country/city, or leave **Automatic** selected.
4. Click **Turn on VPN**.
5. Check your IP at <https://am.i.mullvad.net/>. It should show a Mullvad exit
   address.

### 5. Optional settings

- **DNS blockers:** turn off Brave Secure DNS at `brave://settings/security`.
- **Incognito:** `brave://extensions` → Details → **Allow in incognito**.
- **App-device mode:** keep the Mullvad desktop app logged in and disconnected.
- **Split tunneling:** choose a proxy scope in the extension settings.

### If macOS blocks the installer or helper

The release is not notarized. If macOS refuses to open it:

1. Open **System Settings → Privacy & Security** and click **Open Anyway** for
   the installer, or
2. Remove the quarantine flag in Terminal:

```bash
xattr -dr com.apple.quarantine "$HOME/Downloads/MullvadBrowserVPN-0.15.0-macos"
bash "$HOME/Downloads/MullvadBrowserVPN-0.15.0-macos/install.command"
```

Then fully quit and reopen Brave.

---

## Let an AI agent install it

If you use a terminal-capable coding agent, you can let it do the download,
checksum verification and helper installation. The browser's **Load unpacked**
step may still require your click, unless the agent has browser automation.

Paste this into your agent:

```text
Install the unsigned macOS release of the Unofficial Mullvad Chromium Extension
on this Mac.

Read and follow:
https://raw.githubusercontent.com/GyroGamesCom/unofficial-mullvad-chromium-extension/main/release/AI-INSTALL.md

Rules:
- Do not ask for, read, print or transmit my Mullvad account number.
- Do not read or copy device.json, app-device.json, state.json or any private key.
- Do not connect the Mullvad desktop app.
- Do not modify Brave profile files directly.
- Verify the release SHA-256 before running the installer.
- Run the installer without sudo.
- If you cannot click through brave://extensions, stop and tell me the exact
  path to select under "Load unpacked".
- Report what you changed, what passed, and what I still need to do manually.
```

The full agent checklist is in [`release/AI-INSTALL.md`](release/AI-INSTALL.md).

---

## How it works

```text
Brave / Chromium profile
   |
   |  chrome.proxy = SOCKS5 127.0.0.1:<port>
   |  or PAC: FindProxyForURL(host) -> SOCKS5 / DIRECT
   v
Native Rust helper
   |
   |  userspace WireGuard (gotatun + smoltcp)
   |  local SOCKS5, DNS over TCP
   v
Mullvad relay (single-hop or entry -> exit)
   |
   v
Internet
```

The helper:

- logs in to the Mullvad API,
- creates or imports a WireGuard device,
- downloads the relay list,
- negotiates a post-quantum PSK when enabled,
- runs a userspace TCP/IP stack and a local SOCKS5 server,
- sends DNS through Mullvad's resolver inside the tunnel.

The extension never sees page content. It uses `tabs` only to read the current
tab's URL for the "this site" action.

A Python + `wireproxy` fallback exists in the repository for development. It
does not support multihop, PSK, obfuscation, DNS blockers or the newer split and
incognito features. The release uses the Rust helper.

---

## Privacy and security

- The Mullvad account number, access token, WireGuard private key and generated
  configuration are stored in:

```text
~/Library/Application Support/MullvadBrowserVPN/
```

- Files are created with `0600` permissions where applicable.
- The account number is sent only to `api.mullvad.net`, the same endpoint used
  by Mullvad's own clients.
- In app-device mode, a copy of the desktop app's private key is stored in
  `app-device.json` with `0600` permissions. The account number is not copied.
- `Log out` revokes the device created by the extension when possible.
- `uninstall.command --purge` removes local state, keys and logs.
- The local SOCKS5 proxy is unauthenticated and loopback-only.
- The project does not include analytics or telemetry.
- The release is unsigned and unaudited. Read the source before trusting it with
  an account.

Logs:

```text
~/Library/Logs/MullvadBrowserVPN/host.log
```

---

## Troubleshooting

### `Native helper disconnected` or `Specified native messaging host not found`

- Re-run `install.command`.
- Fully quit and reopen Brave.
- Check that this file exists:

```text
~/Library/Application Support/BraveSoftware/Brave-Browser/NativeMessagingHosts/net.mullvad.browser_vpn.json
```

- Check `~/Library/Logs/MullvadBrowserVPN/host.log`.

### `All 5 device slots are in use`

Revoke an unused device in the extension's **Devices** section or in the Mullvad
app, then retry.

### `Traffic blocked` / kill switch

This is intentional. The tunnel dropped and the kill switch is blocking the
browser. Click **Unblock traffic** to turn the VPN off, or **Retry VPN**.

### Split tunneling does not match

Use a hostname, not a URL with a path:

```text
example.com          good
https://example.com  wrong
```

Subdomains are included automatically. IPv6 rules are not supported.

### DNS blockers do nothing

Turn off Brave Secure DNS at `brave://settings/security`, then reconnect.

### App-device mode fails

- The Mullvad desktop app must be logged in.
- The app must be disconnected.
- Only one browser profile can use app-device mode at a time.
- If the automatic key import fails, run:

```bash
bash "$HOME/Library/Application Support/MullvadBrowserVPN/native/import_app_device.sh"
```

### The helper still will not start

```bash
xattr -dr com.apple.quarantine "$HOME/Downloads/MullvadBrowserVPN-0.15.0-macos"
bash "$HOME/Downloads/MullvadBrowserVPN-0.15.0-macos/install.command"
```

Then restart Brave.

---

## Uninstall

Remove the helper and the installed extension copy:

```bash
bash uninstall.command
```

Remove local account state, device keys and logs as well:

```bash
bash uninstall.command --purge
```

Then remove the extension from `brave://extensions` if it is still listed. A
device created by the extension may remain in your Mullvad account; revoke it in
the Mullvad app or on the Mullvad website.

---

## Build from source

Requirements:

- macOS with Xcode command line tools
- `rustup`
- `protoc` (the Mullvad PSK client generates gRPC types during the build)

The repository pins Rust `1.100.0` and both Apple targets in
`rust-helper/rust-toolchain.toml`.

```bash
cd rust-helper
PROTOC=/path/to/protoc ./build-universal.sh
cd ..
bash scripts/package-release.sh
```

To publish the ZIP as a GitHub Release, authenticate `gh` as the repository
owner and run:

```bash
gh auth login --hostname github.com --git-protocol https --web
bash scripts/publish-release.sh
```

`build-universal.sh` detects the host architecture, builds both `arm64` and
`x86_64`, uses `Cargo.lock` with `--locked`, and produces a universal helper. It
also remaps the builder's home and repository paths so the published binary does
not embed a local username.

If Homebrew `protobuf` is broken, download protoc 29.3:

```bash
# Apple Silicon: protoc-29.3-osx-aarch_64.zip
# Intel:         protoc-29.3-osx-x86_64.zip
curl -fsSL https://github.com/protocolbuffers/protobuf/releases/download/v29.3/protoc-29.3-osx-aarch_64.zip -o /tmp/protoc.zip
unzip -q /tmp/protoc.zip -d /tmp/protoc29
PROTOC=/tmp/protoc29/bin/protoc ./build-universal.sh
```

The build needs internet access for crates.io and the pinned Mullvad Git
dependency.

For local development, `bash native/install.sh --rust` installs the helper from
the repository and points you at `extension/`. The release installer is the
standalone version under `release/`.

---

## Repository layout

```text
extension/                  Manifest V3 extension
  manifest.json             Pinned extension key and permissions
  background.js             Proxy/PAC, native port, reconnect, split rules
  popup.html/css/js         Popup UI and settings

native/
  host.py                   Python fallback host (development only)
  install.sh                Developer install from the repository
  uninstall.sh              Developer uninstall
  import_app_device.sh      Optional app-device key import fallback

rust-helper/                Rust native helper (used by the release)
  src/tunnel.rs             WireGuard tunnel and DNS
  src/multihop.rs           Entry/exit relay relay
  src/obfuscation.rs        Shadowsocks bridge
  src/psk.rs                Post-quantum PSK exchange
  src/state.rs              Per-profile state and app-device lock
  build-universal.sh        Universal macOS build

release/                    Standalone release installer and docs
scripts/package-release.sh  Builds the GitHub Release ZIP
```

---

## License

The extension and the rest of the repository are MIT licensed, except
`rust-helper/`, which is **GPL-3.0-only** because it links against GPL-3.0
components from the Mullvad VPN repository and `wireguard-netstack`.

The release includes both license texts. Corresponding source is this repository.

Mullvad is a trademark of Mullvad VPN AB. This project is not affiliated with or
endorsed by Mullvad.

---

## Disclaimer

This software is provided as-is, without warranty. It is not audited, not
notarized, and not supported by Mullvad. You are responsible for complying with
Mullvad's terms of service and with the laws that apply to you.
