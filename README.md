# Unofficial Mullvad Chromium Extension

A Mullvad VPN for one browser profile in Brave and other Chromium browsers on
macOS, Linux and Windows. The profile goes through Mullvad WireGuard; every
other application on the computer keeps using the normal connection.

> **This is not an official Mullvad product.** It is an independent,
> unsigned and unaudited project. It is not affiliated with, endorsed by or
> supported by Mullvad VPN AB. Use it at your own risk.

You need your own Mullvad account. The project is distributed only as
unsigned archives on
[GitHub Releases](https://github.com/GyroGamesCom/unofficial-mullvad-chromium-extension/releases/latest),
loaded as an unpacked extension; there is no Chrome Web Store listing.

<img src="docs/screenshots/popup-connected.png" alt="Extension popup, connected" width="360">

<details>
<summary><strong>The popup with its settings open</strong></summary>

<img src="docs/screenshots/popup-settings.png" alt="Extension popup with the settings open" width="360">

</details>

The screenshots show the real popup with fictional example data.

---

## Is this for you?

A browser extension cannot run WireGuard by itself, so the project has two
parts that are installed together:

- **the extension**: the popup, the settings, the browser's proxy rules and
  split tunneling;
- **the helper**: a small native program that runs WireGuard in user space,
  offers the browser a local SOCKS5 proxy on `127.0.0.1` and talks to the
  Mullvad API.

What you get:

- One browser profile behind a Mullvad exit IP, without administrator rights,
  a tunnel network interface or any system-wide VPN configuration. Each
  profile has its own tunnel, settings and split-tunneling list.
- Kill switch, lockdown mode, multihop, a quantum-resistant tunnel,
  anti-censorship methods, Mullvad's DNS content blockers, split tunneling
  by domain or IP address and an experimental fingerprint protection (see
  [Settings](#settings)).
- **App-device mode** (macOS and Linux) to share the Mullvad desktop app's
  device instead of using another of your account's device slots.

What it is not: a system-wide VPN (other browsers and applications are not
protected), or a hardened, audited product (see
[Limitations](#limitations)).

## Requirements

- macOS 12 or newer (Apple Silicon or Intel), Linux on x86_64 or aarch64
  with glibc 2.35 or newer (Ubuntu 22.04, Debian 12, Fedora 36 or later), or
  Windows 10 or 11 on x86_64 (an arm64 build is attached when it builds).
- Brave, Chrome, Chromium, Edge, Vivaldi or Opera; Arc on macOS. On Linux the
  browser must not be a Flatpak or Snap package: their sandbox cannot start
  the helper. Use the vendor's `.deb`/`.rpm` package or tarball.
- An active Mullvad account.
- Optional, for app-device mode: the Mullvad desktop app (macOS and Linux).

---

## Install

Download the asset for your platform from the
[latest release](https://github.com/GyroGamesCom/unofficial-mullvad-chromium-extension/releases/latest):

| Platform | Asset | Installer |
|---|---|---|
| macOS | `MullvadBrowserVPN-<version>-macos.zip` | `install.command` |
| Linux | `MullvadBrowserVPN-<version>-linux-<arch>.tar.gz` (`x86_64`, `aarch64`) | `install.sh` |
| Windows | `MullvadBrowserVPN-<version>-windows-<arch>.zip` (`x86_64`, `arm64`) | `install.cmd` |

Each asset has a `.sha256` file next to it, and `SHA256SUMS` in the release
covers all of them. Every installer works per user: do **not** use `sudo` or
an administrator prompt.

Every installer lists the supported browsers it finds (on Linux it also
names Flatpak and Snap builds it cannot use) and asks which to set up;
Enter means all. It installs the helper and the extension, registers the
helper with those browsers, copies the extension folder's path to the
clipboard, shows the folder in the file manager, opens the browser and
prints the remaining clicks for [loading the extension](#load-the-extension-and-connect).
Then it waits until the extension has started the helper and says so.
Running it again updates an existing install and keeps your login.

Options, for scripts and assistants (without a terminal on standard input
the installers behave as with all three of `--yes --no-open --no-wait`):

| macOS, Linux | Windows | |
|---|---|---|
| `--yes` | `-Yes` | no questions; every browser found |
| `--browsers brave,edge` | `-Browsers brave,edge` | only these browsers (keys in `--help` / `Get-Help`) |
| `--no-open` | `-NoOpen` | no browser, file manager or clipboard |
| `--no-wait` | `-NoWait` | do not wait for the extension |
| `--utc-launcher` | — | also add the [UTC time zone launcher](#utc-time-zone-launcher) for each chosen browser |

### macOS

1. Unzip the release somewhere you can find again, for example Downloads.
2. Right-click `install.command` and choose **Open**, or run
   `bash /path/to/MullvadBrowserVPN-<version>-macos/install.command`.

The installer copies the helper and the extension to
`~/Library/Application Support/MullvadBrowserVPN/`, removes the download
quarantine flag and signs the helper ad hoc. It opens the extensions page
through the browser's AppleScript support, so macOS may ask once whether
Terminal may control the browser (Opera: it opens the browser only). The
folder to load is `~/Library/Application Support/MullvadBrowserVPN/extension`.

The build is not notarized. If macOS refuses to open the installer, open
**System Settings → Privacy & Security** and click **Open Anyway**. If the
browser later cannot start the helper, remove the quarantine flag and run the
installer again:

```bash
xattr -dr com.apple.quarantine /path/to/MullvadBrowserVPN-<version>-macos
bash /path/to/MullvadBrowserVPN-<version>-macos/install.command
```

### Linux

```bash
tar -xzf MullvadBrowserVPN-<version>-linux-<arch>.tar.gz
sh MullvadBrowserVPN-<version>-linux-<arch>/install.sh
```

The installer copies the helper and the extension to
`~/.local/share/MullvadBrowserVPN/` (`$XDG_DATA_HOME` if set), checks that the
helper runs on this machine and registers it with the chosen browsers under
`~/.config/`. It copies the folder path with `wl-copy`, `xclip` or `xsel` when
one is installed. The folder to load is
`~/.local/share/MullvadBrowserVPN/extension`.

### Windows

1. Extract the ZIP (right-click → **Extract All**).
2. Double-click `install.cmd`.

`install.cmd` runs `install.ps1` with `-ExecutionPolicy Bypass` for that one
PowerShell process, so an unsigned script can run without changing the
machine's execution policy. Where Group Policy forbids scripts altogether, the
installer cannot run.

The installer copies the helper and the extension to
`%LOCALAPPDATA%\MullvadBrowserVPN\` and registers the helper under
`HKEY_CURRENT_USER` for the chosen browsers. The folder to load is
`%LOCALAPPDATA%\MullvadBrowserVPN\extension`. The helper is not
code-signed, so SmartScreen or antivirus software may warn about it.

### Load the extension and connect

Browsers only load an extension from outside their store through
**Load unpacked**, which no installer can click for you. Chromium also
refuses to open its internal pages from the command line, so on Linux and
Windows the installer opens the browser and you type the address.

1. Open the browser's extensions page (`brave://extensions`,
   `chrome://extensions`, `edge://extensions`, `vivaldi://extensions` or
   `opera://extensions`).
2. Turn on **Developer mode**, click **Load unpacked** and paste the folder
   the installer copied: **Cmd+Shift+G**, **Cmd+V** on macOS; **Ctrl+L**,
   **Ctrl+V** on Linux; **Alt+D**, **Ctrl+V** on Windows. Select it.
3. Pin the extension from the puzzle-piece menu and click its icon once.
   The installer reports success when the extension has started the
   helper. If it does not, quit the browser completely (on Windows also
   from the system tray), open it again and click the icon.
4. Log in with your Mullvad account number, choose a country and city or
   leave **Automatic**, and click **Turn on VPN**.
5. Check <https://am.i.mullvad.net/>: it should show a Mullvad exit address.

After an update, click the reload button on the extension's card instead.

### Install with an assistant

[`release/AI-INSTALL.md`](release/AI-INSTALL.md) is a step-by-step guide
written so that an AI assistant or agent with terminal access can follow it:
download, checksum verification and the helper installation. **Load
unpacked** usually still needs your click. You can give it these
instructions:

```text
Install the unsigned release of the Unofficial Mullvad Chromium Extension on
this computer by following:
https://raw.githubusercontent.com/GyroGamesCom/unofficial-mullvad-chromium-extension/main/release/AI-INSTALL.md

Do not ask for, read, print or transmit my Mullvad account number. Do not read
or copy device.json, app-device.json, state.json or any private key. Verify
the SHA-256 checksum before running the installer, and run it without sudo or
administrator rights. If you cannot use the browser's extensions page, tell
me the exact folder to select under "Load unpacked". Report what you changed
and what I still need to do.
```

---

## Settings

All settings are in the popup. Changes that affect the tunnel (server,
multihop, anti-censorship, quantum-resistant tunnel, device IP version, DNS
content blockers) reconnect automatically.

### Connection safety

- **Kill switch** (on by default): if the tunnel drops or fails, browser
  traffic is blocked until you reconnect (**Retry VPN**) or click **Unblock
  traffic**. This also holds after a browser restart or update while you were
  connected.
- **Lockdown mode** (off): browser traffic is blocked whenever the VPN is not
  connected, local network included.
- **Auto-reconnect** (on): retries after a drop or a browser restart, with
  increasing delays.
- **Connect on browser start** (on).
- **Notifications** (on): a system notification on connect, reconnect and
  errors.

When the VPN is turned off, the browser's previous proxy settings come back,
including a local SOCKS proxy of your own such as an SSH tunnel.

### Server

- **Country** and **City**, or **Automatic** (a nearby relay).
- **Prefer my country** (on): **Automatic** picks a relay in your own country
  when there is one.
- **Multihop** (off): traffic enters through one relay (**Entry country**,
  **Entry city**) and leaves through another (**Country**, **City**).
- **Quantum-resistant tunnel** (on): each hop negotiates a post-quantum
  pre-shared key with the relay.

### Anti-censorship

How the browser reaches the first relay on networks that block or slow down
VPN traffic:

- **Automatic** (default): plain WireGuard first. If that is blocked, every
  method the relay offers is tried at once on another relay and the first that
  works is kept, as in the Mullvad app. This can take up to a minute; the
  popup shows the progress and **Cancel** stops it.
- **Off (plain WireGuard)**: fastest on open networks.
- **Shadowsocks**: WireGuard inside Shadowsocks, served by the relay; for
  networks that recognise and block WireGuard.
- **UDP-over-TCP**: WireGuard over TCP port 80, 443 or 5001; for networks that
  block UDP. Slower on lossy connections.
- **QUIC**: looks like HTTP/3 web traffic on UDP port 443; for networks that
  allow little more than web browsing.
- **LWO (lightweight)**: scrambles WireGuard's headers with almost no
  overhead; for simple WireGuard detection. Not every location offers it.

The status line names the method in use (`· SS`, `· TCP`, `· QUIC`, `· LWO`)
and says when **Automatic** had to leave plain WireGuard. If no relay in the
chosen location offers a method, the error says so and auto-reconnect stops;
choose another location or method. The kill switch and lockdown stay in force
while an attempt runs and after it is cancelled.

### Device IP version

**Automatic**, **IPv4** or **IPv6** chooses only how this computer reaches the
relay. **Automatic** uses IPv4 unless only IPv6 can reach it; **IPv6** fails
with a clear error on a network without IPv6. Sites are reached over IPv6
inside the tunnel whenever your Mullvad device has an IPv6 tunnel address,
whatever this is set to. The **IP versions** row in the account box shows
what the current tunnel uses.

### Split tunneling

**Proxy scope**:

- **Whole browser**: everything goes through the VPN.
- **Only selected domains**: only the listed rules go through the VPN.
- **Whole browser except selected domains**: the listed rules bypass the VPN.

One rule per line; lines starting with `#` are comments. **Export** and
**Import** read and write the list as text.

| Rule | Example |
|---|---|
| Domain, subdomains included | `example.com` |
| Wildcards | `*.example.com`, `ads*.example.net` |
| IPv4 address or range | `192.168.1.10`, `192.168.1.0/24` |
| IPv6 address or range | `2001:db8::1` (or `[2001:db8::1]`), `2001:db8::/32` |

Rules match host names and IP addresses only, never paths. An IP rule
matches pages opened by that address, not host names that resolve to it. An
IPv4-mapped IPv6 address (`::ffff:192.0.2.1`) counts as the IPv4 address.
Invalid rules are not dropped silently: saving or importing is refused and the
error names them, for example `192.0.2.0/33`, `fe80::1%en0` or a name without
a domain such as `localhost`.

**Bypass local network** (on) sends `localhost`, `*.local`, single-label
names, private and link-local IPv4 ranges and IPv6 loopback, link-local and
unique local addresses directly. Lockdown mode overrides it.

**This site** in the popup shows whether the current site uses the VPN and
offers **Route via VPN** or **Keep outside VPN**, as does the page's
right-click menu. Only a rule for exactly this host is added or removed; if a
broader rule covers the site, the popup names it so you can edit it yourself. In whole-browser mode,
**Keep outside VPN** switches the scope to "except selected" — unless a list
left over from another mode would then also bypass the VPN; in that case
review the list and change the scope yourself.

**Protect incognito windows** (off) applies the VPN and split tunneling to
incognito windows. It also needs **Allow in incognito** in the extension's
Details on the extensions page.

### DNS content blockers

**Ads**, **Trackers**, **Malware**, **Gambling**, **Adult content** and
**Social media** use Mullvad's filtering DNS resolvers inside the tunnel, for
this browser profile only. Turn off the browser's own secure DNS (in Brave:
`brave://settings/security`), or it may bypass them.

### Fingerprint protection

**Fingerprint protection (experimental)** (off) changes some of what websites
can read about the browser through JavaScript and request headers, so that
they learn less about where you are and have a harder time recognising the
browser again:

- **Language**: pages see English (`en-US`, `en`), and requests send
  `Accept-Language: en-US,en;q=0.9`.
- **Time zone**: pages see UTC, as in Mullvad Browser.
- **Screen and hardware**: the screen is reported as the smallest common size
  that fits the window. The processor count is reported as a value between
  half the real count and the real count (never more than 8) that changes on
  every page load, and memory is capped at 8.
- **Canvas, WebGL and audio**: readings get slight noise that changes on
  every page load, so they cannot be used to recognise the browser again.
  The graphics card's name is hidden.

What you will notice:

- Websites show times in UTC and may serve English pages.
- Some bot checks (Cloudflare Turnstile, reCAPTCHA) may ask you to prove you
  are human more often.
- Open tabs keep the old values until you reload them after switching it on
  or off.
- Switching it on asks for access to all sites. The extension asks only then,
  and gives the access back when you switch it off. Where access is missing
  (refused, or granted for some sites only), nothing is changed on those
  sites; the popup says so and offers **Allow site access**.
- It applies to every site whenever it is on, whether or not the VPN is
  connected, including sites that bypass the VPN in the split tunneling
  modes. In incognito windows it applies whenever **Allow in incognito** is
  on for the extension, whatever **Protect incognito windows** says.

While connected with fingerprint protection off, the popup shows a hint when
the computer's time zone is not one of the exit country's, or the browser
sends more than one language: websites can see both, whatever the exit IP
address. It does not cover everything; see [Limitations](#limitations).

### Account and devices

- **Fill from Mullvad app** reads the account number from the Mullvad desktop
  app's command-line tool.
- Logging in creates a new WireGuard device on your account. **Devices**
  lists your devices and can revoke them; **Log out and revoke device**
  removes this profile's device and keys.
- **Use Mullvad desktop app device (experimental)** (app-device mode, macOS
  and Linux): shares the desktop app's device key, so no extra device slot is
  used. Reading the key needs your administrator password (macOS) or polkit
  approval (Linux). Keep the app logged in and **disconnected**; only one
  browser profile can use the key at a time. Not available on Windows, where
  the Mullvad service keeps its device file locked.
- **Keys stored in** shows where the helper keeps your secrets (see
  [Privacy and security](#privacy-and-security)).
- **Diagnostics** shows the helper's state; **Copy diagnostics** copies it
  for a bug report.

### Send this device to another computer

Use the same Mullvad account and WireGuard device on a second computer
without typing the account number there. Both computers need this extension
and a helper that supports it, and both must be on the same local network.

1. On the second computer, open the popup (logged out) and click
   **Receive from another computer**. It shows the name it is visible as.
2. On the computer that is logged in, click **Send this device to another
   computer** (in the account box), read what it means, click **Find the
   other computer** and pick the second computer from the list.
3. Both popups show the same six-digit code. Check that they match and
   click **Codes match** on both computers.

The two helpers then move the account number and the device record (its
id, name, WireGuard key pair and tunnel addresses) directly between
themselves, encrypted end to end; the access token is never sent (the
second computer gets its own from the account number), nothing goes through
a server, and the extension itself never sees the secrets. The code makes
sure the two computers talk to each other and not to another device on the
network that stepped in between. A session ends after five minutes. The
popup may close while you walk between the computers; open it again and it
picks up where it was. The browser keeps the transfer going with the popup
closed, so the second computer finishes even if nobody looks.

Afterwards both computers use **one** Mullvad device (see
[Limitations](#limitations)). The account box says so on both. On the
computer the device came from, **Log out and revoke device** revokes it for
both computers. On the computer that received it, the button is just **Log
out** and removes the device from that computer only; the other computer
keeps using it. A logged-in profile that has not connected yet creates its
device first, which needs a free device slot.

In app-device mode (macOS and Linux) the popup sends the Mullvad desktop
app's device: the account number the app is logged in with (read from the
app's command-line tool) and the app's device as this browser profile holds
it. The helper first asks the app whether that copy is still the app's
current key; if the app replaced its key since, it refuses and asks you to
connect once in the browser (which copies the new key, with the usual
password or polkit prompt), so a stale key is never sent. The other computer
receives it as an ordinary received device, on any platform, and needs no
desktop app. The desktop app, this browser and the other computer then share
one device: keep only one of the three connected to the same server at a
time. The desktop app replaces its device key on its own every so often;
from then on the other computer cannot connect and says that the device
must be sent again. **Stop using app device** on the sending computer still
never revokes the app's device.

### UTC time zone launcher

Websites can read your computer's time zone, and the VPN does not change it.
The optional UTC launcher starts the browser with the environment variable
`TZ=UTC`, so the whole browser process reports UTC: pages, Web Workers,
shared workers and service workers. It is a launcher and not a switch in the
popup, because an extension cannot change what workers see.

Answer `y` when the installer asks, or pass `--utc-launcher`; running the
installer again adds or updates it. You get one launcher per chosen browser:

- **macOS:** `~/Applications/<Browser> (UTC).app`, for example
  `Brave (UTC).app`. Open it from Finder or Spotlight, or drag it to the Dock.
- **Linux:** a `<Browser> (UTC)` entry in the application menu
  (`~/.local/share/applications/mullvad-browser-vpn-utc-<key>.desktop`), which
  runs `~/.local/share/MullvadBrowserVPN/native/launch-utc-<key>.sh`.
- **Windows:** no launcher. Chromium takes the zone from ICU, and ICU's
  Windows code reads the Windows time zone setting and never looks at `TZ`.

**It only works when the browser is not already running.** A running browser
keeps the zone it was started with, and starting it again only opens a window
in that same process. The launcher therefore checks the browser's profile
lock first; if the browser is running it says so and does nothing. Quit the
browser completely (macOS: Cmd+Q; Linux: also from the system tray if it
keeps running in the background) and open the launcher again. Whenever the
browser is started some other way (its normal icon, a link opened from
another program, a login item), it is back on the system's zone.

To check, open **Settings** in the popup: the last line reads **Browser time
zone: UTC**, or names the zone followed by "(not UTC)". With UTC, websites
show dates and times in UTC as well. The uninstallers remove the launchers.

What was measured, always with a throwaway profile in headless mode, reading
the zone in a page, a Worker, a SharedWorker and a service worker:

| Platform | Browser | Started with | Result |
|---|---|---|---|
| macOS (Apple silicon) | Brave 158 | `TZ=UTC` on the browser binary, and the installed launcher (its script, and the `.app` opened as an application) | UTC in all four |
| macOS (Apple silicon) | Microsoft Edge 158 | `TZ=UTC` on the browser binary | UTC in all four |
| Linux (Debian 12 in a container, aarch64) | Chromium 156 | `TZ=UTC` on the browser binary, and the installed launcher | UTC in all four |
| Linux (Debian 12 in a container, aarch64) | Brave 158 | `TZ=UTC` on the browser binary | UTC in all four |
| Linux (Debian 12 in a container, x86_64) | Google Chrome 158, Microsoft Edge 158 | `TZ=UTC` on the browser binary | UTC in all four |

The same runs without `TZ` reported the system's zone in all four. The
limitation was measured too: on Linux, Chromium started normally and then
started again with `TZ=UTC` kept the system's zone; and both installed
launchers (Brave on macOS, Chromium on Linux) refused to start while that
browser was running, and started again over the lock a killed browser left
behind.

Not measured: Chrome, Chromium, Vivaldi, Opera and Arc on macOS; Vivaldi and
Opera on Linux (the Vivaldi run did not finish in headless mode); any browser
with a visible window, or on a Linux desktop outside a container; macOS
versions other than the current one; Windows. The launchers are offered for
every browser the installer supports on macOS and Linux, since they share
Chromium's time zone code; use the popup line to see what your browser
reports.

---

## Limitations

- **WebRTC can leak in "Only selected domains" mode.** Whole-browser and
  except-selected modes (and lockdown) set Chromium's
  `disable_non_proxied_udp` WebRTC policy, which hides your real IPv4 and IPv6
  addresses. With **Only selected domains** and lockdown off, the browser's
  default policy applies and any page, including one routed through the VPN,
  can learn your real public address over WebRTC.
- **TCP only.** The local SOCKS5 proxy does not relay UDP, so the browser
  uses TCP for everything it proxies (no HTTP/3).
- **Same-user programs can use the proxy.** The SOCKS5 proxy listens on
  loopback only and refuses other operating-system users' programs (unless
  its start-up check fails; `diagnose` then shows `proxy_access.mode`
  `unrestricted`), but any program running as your user can use it while
  the tunnel is up.
- **IPv6 needs a device with an IPv6 tunnel address.** Some older devices and
  app-device imports have none; they stay IPv4-only and IPv6-only sites do not
  load. Log out and in again to create a new device.
- **Little of it is tested against real relays.** The helper's tunnel and
  every anti-censorship method have offline (loopback) tests, but the
  anti-censorship methods, IPv6 and the current tunnel code have not been
  checked against real Mullvad relays; earlier hand checks covered an older
  macOS build. The Linux and Windows builds are built and tested in CI but
  have not been used with a real browser and real relays. Details:
  [`rust-helper/README.md`](rust-helper/README.md#what-has-and-has-not-been-verified).
- **Fingerprint protection is partial.** It does not make the browser look
  identical to other users the way Mullvad Browser does; it reports common
  values and adds noise, and each page load can still look unique. It does
  not reach Web Workers and service workers, which see the real values;
  frames reached through `window[0]` and windows opened with `window.open()`
  may see them too. CSS media queries still reveal the real screen size, and
  installed fonts, the user agent and client hints are unchanged. A page can
  average the noise out across several frames of the same site, and can
  detect that values were altered. It applies in incognito windows whenever
  the browser's **Allow in incognito** is on for the extension.
- **A device sent to another computer is shared, not copied.** After
  [Send this device to another computer](#send-this-device-to-another-computer)
  both computers use the same WireGuard key. If both connect to the same
  Mullvad server at the same time, the connections interrupt each other;
  choose different locations. Logging out on the computer the device came
  from, or revoking the device in the device list on either computer, cuts
  off the other one too; logging out on the computer that received it only
  removes it there.
- **A received desktop app device ends with the app's next key.** When the
  device came from app-device mode, the Mullvad desktop app on the sending
  computer replaces its key on its own every so often. The receiving
  computer never changes the device itself: it stops with a message that the
  device must be sent again (no retry loop), and keeps it untouched until
  you log out there (which only removes it locally) and receive it again.
  The same happens with any received device whose key was replaced on the
  computer it came from. A received device that was removed from the account
  is forgotten instead, and the next connect creates the computer's own
  device.
- **Receiving needs an incoming connection.** The receiving computer's
  firewall (the macOS application firewall, Windows Defender Firewall) may
  ask whether to allow the helper to accept incoming connections; the
  transfer only works when it is allowed. It works only between computers
  on the same local network: the receiving helper accepts connections only
  from local (private, link-local or loopback) addresses, and its
  announcements do not cross routers.
- **Unsigned and unaudited.** The macOS helper is ad-hoc signed, not
  notarized; the Windows helper is not code-signed. Nobody has audited the
  code. Read it before trusting it with your account.

---

## Privacy and security

- **Secrets** — the account number, access token and WireGuard private keys
  (including the copy of the desktop app's key in app-device mode) — are kept
  in the system credential store, one entry per browser profile under the
  name `MullvadBrowserVPN`: the macOS Keychain, the Windows Credential
  Manager (local to this computer, never roaming) or the Secret Service
  keyring on Linux (GNOME Keyring, KWallet, KeePassXC and others).
- If the credential store cannot be used (access denied, locked, no answer,
  or no Secret Service, as on headless Linux systems), the secrets stay in
  protected files instead and **Keys stored in** shows
  **protected file (fallback)** with the reason.
- **Other state** (settings, relay cache, device name, ports) is kept in a
  per-user folder that only you (and administrators) can read:
  `~/Library/Application Support/MullvadBrowserVPN/`,
  `~/.local/share/MullvadBrowserVPN/` or
  `%LOCALAPPDATA%\MullvadBrowserVPN\`. The extension's own storage holds the
  settings and a masked account number only.
- **Network:** the account number is sent only to `api.mullvad.net`, which the
  helper reaches over HTTPS pinned to the root certificate Mullvad's own app
  pins. With **Prefer my country** and an automatic location, the helper
  also asks `am.i.mullvad.net` for your country. There is no analytics or
  telemetry.
- **Local network:** only while a computer is in **Receive from another
  computer** mode (at most five minutes), its helper announces it on the local
  network with small UDP multicast and broadcast messages under a short name
  such as "Brave on macOS · 4F2A" (the browser, the system and a random tag;
  never the host or user name) and listens on a TCP port for local
  addresses only. The sending computer only listens for these announcements.
  After both codes are confirmed, the sender's helper sends the account
  number and the device record (id, name, WireGuard key pair, tunnel
  addresses; never the access token) to the receiver's helper, encrypted end
  to end. Nothing is announced or accepted outside such a session. Details:
  [`rust-helper/README.md`](rust-helper/README.md).
- The extension does not read page content. It reads the current tab's
  address only for **This site**. With **Fingerprint protection** on, its
  page script runs inside every page and changes the values the page reads
  (see [Fingerprint protection](#fingerprint-protection)); it collects
  nothing from the page, stores nothing and sends nothing.
- **Log out and revoke device** revokes the device the extension created and
  deletes the profile's credential-store entry. A device that was sent to
  another computer stops working there too. On a computer that received its
  device from another one, **Log out** only deletes the local copy. The uninstaller's purge option
  removes everything (see [Uninstall](#uninstall)).
- The helper logs to standard error, which the browser receives; no log file
  is written. Start the browser from a terminal (macOS, Linux) or with
  `--enable-logging --v=1` (Windows) to see it.

---

## Troubleshooting

### "Native helper disconnected" or "Specified native messaging host not found"

- Run the installer again, then quit the browser completely and reopen it.
- Check that the helper runs: `mullvad-browser-host --version` in the
  `native` folder of the install location.
- Check that the registration exists, for Brave for example:

  ```text
  macOS:   ~/Library/Application Support/BraveSoftware/Brave-Browser/NativeMessagingHosts/net.mullvad.browser_vpn.json
  Linux:   ~/.config/BraveSoftware/Brave-Browser/NativeMessagingHosts/net.mullvad.browser_vpn.json
  Windows: HKCU\Software\Chromium\NativeMessagingHosts\net.mullvad.browser_vpn
  ```

- macOS: remove the quarantine flag and reinstall (see [macOS](#macos)).
- Linux: a Flatpak or Snap browser cannot start the helper. The installer
  also refuses a helper that does not run on the machine (wrong architecture,
  or glibc older than 2.35).
- Windows: check that antivirus software did not quarantine
  `mullvad-browser-host.exe`.

### "All device slots are in use"

Mullvad allows five devices per account. Revoke an unused one under
**Devices** in the popup or in the Mullvad app, then try again.

### "Traffic blocked"

This is the kill switch: the tunnel dropped and browser traffic is blocked.
Click **Retry VPN**, or **Unblock traffic** to turn the VPN off.

### A credential-store prompt, or "Allow access in the … prompt, then retry"

The helper is only ad-hoc signed, so after every update macOS asks once
whether `mullvad-browser-host` may use its `MullvadBrowserVPN` Keychain entry.
Enter your login password and choose **Always Allow**. On Linux a locked
GNOME Keyring or KWallet asks to be unlocked in the same way.

The prompt may be hidden behind other windows. Until you answer it,
connecting fails with this message and the kill switch and lockdown keep
blocking; auto-reconnect does not retry, so the prompt does not reappear in a
loop. Answer it and click **Retry** (after a denial the helper waits 30
seconds before asking again). To start over, delete the `MullvadBrowserVPN`
entries (macOS: Keychain Access; Linux:
`secret-tool clear service MullvadBrowserVPN`) and log in again.

### Split tunneling does not match

Use a host name, not a URL: `example.com`, not `https://example.com/page`.

### DNS content blockers do nothing

Turn off the browser's secure DNS (see
[DNS content blockers](#dns-content-blockers)) and reconnect.

### App-device mode fails

- The Mullvad desktop app must be logged in and disconnected, and no other
  browser profile may be using app-device mode.
- If the automatic key import fails, click **Copy command** in the
  app-device section and run the copied command in a terminal. It runs
  `native/import_app_device.sh` from the install location with this profile's
  `--profile` id and asks for your password through `sudo`.
- Linux asks through polkit (`pkexec`), which needs a running polkit
  authentication agent; every major desktop has one.

---

## Uninstall

Run the uninstaller from the unpacked release folder. It shows where the
helper is registered and asks for confirmation (`--yes` / `/yes` skips it):

| | Remove the helper, the installed extension, the registrations and the UTC launchers | Also remove account state, keys and credential-store entries |
|---|---|---|
| macOS | `bash uninstall.command` | `bash uninstall.command --purge` |
| Linux | `sh uninstall.sh` | `sh uninstall.sh --purge` |
| Windows | `uninstall.cmd` | `uninstall.cmd /purge` (or `uninstall.ps1 -Purge`) |

Then remove the extension from the browser's extensions page if it is still
listed. A device the extension created may remain on your Mullvad account;
revoke it in the Mullvad app or on the Mullvad website.

---

## For contributors

### How it works

```text
Browser profile --(SOCKS5 127.0.0.1:<port>, or PAC for split tunneling)-->
Helper: SOCKS5 server, userspace TCP/IP and WireGuard, DNS through the tunnel
  --(WireGuard, optionally obfuscated)--> Mullvad relay(s) --> Internet
```

The extension starts the helper through Chromium's native messaging and
sends it JSON commands (`login`, `connect`, `status`, `diagnose`, ...). The
helper logs in to the Mullvad API, creates or imports a WireGuard device,
downloads the relay list, negotiates the post-quantum key, runs the tunnel
and serves the SOCKS5 proxy. Split-tunneling PAC scripts are marked
mandatory, so a script that cannot be evaluated blocks traffic instead of
falling back to a direct connection.

Developer documentation:

- [`rust-helper/README.md`](rust-helper/README.md): the helper — build,
  platforms, credential storage, protocol, security.
- [`docs/obfuscation.md`](docs/obfuscation.md): anti-censorship methods.
- [`docs/ipv6.md`](docs/ipv6.md): IPv6 inside the tunnel and to the relay.
- [`docs/multihop-spike.md`](docs/multihop-spike.md): multihop and the
  quantum-resistant key exchange.
- [`tests/preview/README.md`](tests/preview/README.md): popup preview for
  screenshots.

### Build from source

Build requirements, release builds and packaging are described in
[`rust-helper/README.md`](rust-helper/README.md#build). For development,
build the helper with `./build-release.sh` (Linux, Windows),
`./build-universal.sh` (macOS) or `cargo build --release` in `rust-helper/`,
then run:

```bash
bash native/install.sh                                        # macOS, Linux
powershell -ExecutionPolicy Bypass -File native\install.ps1   # Windows
```

This takes the helper from `rust-helper/dist/` (the build scripts' output)
or else `rust-helper/target/release/`, registers it and points you at the
repository's `extension/` folder, so extension changes only need **Reload**
on the extensions page. On Linux and Windows it runs the release installer
and accepts its options. Remove it with the release uninstaller
(`bash release/macos/uninstall.command`, `sh release/linux/uninstall.sh`,
`release\windows\uninstall.ps1`; add `--purge` / `-Purge` to delete state).

For a quick test in a throwaway profile, Brave, Edge and unbranded
Chromium still accept `--load-extension=<repo>/extension` together with
`--user-data-dir=<temporary folder>` (checked with Brave and Edge 158 on
macOS). Google Chrome ignores the switch since version 137. It lasts for
that one launch only; the installers do not use it.

### Tests

```bash
node --test tests/extension/ tests/preview/   # extension, plain Node, no dependencies
cd rust-helper && cargo test                  # helper, offline
```

### CI and releases

`.github/workflows/ci.yml` runs on every push and pull request: the Rust
checks and tests on macOS, Linux and Windows, `shellcheck` and a PowerShell
parse check for the scripts, a run of the Linux installer, and the Node tests.

The release version is the one in `extension/manifest.json`; the helper's own
version is `HOST_VERSION` in `rust-helper/src/bin/mullvad-browser-host.rs`.
To release, run `scripts/publish-release.sh` on a clean `main` whose version
is not tagged yet. It builds nothing: it tags the commit `v<version>` and
pushes `main` and the tag. The tag starts
`.github/workflows/release.yml`, which builds every platform, packages each
with `package-release.sh` and attaches the archives and a combined
`SHA256SUMS` to a **draft** release. It refuses a tag that does not match the
extension version and never publishes: review the draft and publish it by
hand (`gh release edit v<version> --draft=false`).

### Repository layout

```text
extension/          Manifest V3 extension: background/ (service worker),
                    popup/, shared/ (code used by both), content/ (the
                    fingerprint protection page script)
rust-helper/        The helper (GPL-3.0-only)
native/             Developer install scripts; app-device import scripts
release/            Shipped docs and the macos/, linux/, windows/ installers
scripts/            package-release.sh, publish-release.sh, ci/
tests/              extension/ (Node tests), preview/ (popup preview)
docs/               Design notes and screenshots
.github/workflows/  ci.yml, release.yml
```

### Native messaging host locations

The host name is `net.mullvad.browser_vpn`. Sources: the Chrome
documentation (["Native messaging"](https://developer.chrome.com/docs/extensions/develop/concepts/native-messaging),
host location section) and the Microsoft Edge documentation
(["Native messaging"](https://learn.microsoft.com/en-us/microsoft-edge/extensions/developer-guide/native-messaging),
step 3). The Brave, Vivaldi and Opera locations follow Chromium's
per-product user data directory and registry path; those vendors do not
document them.

- **macOS and Linux:** a file
  `<user data dir>/NativeMessagingHosts/net.mullvad.browser_vpn.json` whose
  `path` is absolute. On macOS it points at `native/run_host.sh`. Linux user
  data dirs: `~/.config/google-chrome` (and `-beta`, `-unstable`),
  `~/.config/chromium`, `~/.config/BraveSoftware/Brave-Browser` (and `-Beta`,
  `-Nightly`), `~/.config/microsoft-edge` (and `-beta`, `-dev`),
  `~/.config/vivaldi`, `~/.config/opera`.
- **Windows:** the manifest sits next to the helper; a key
  `HKCU\Software\<product>\NativeMessagingHosts\net.mullvad.browser_vpn`
  holds its full path, and `path` inside it is relative to the manifest's
  folder. Keys written: `Google\Chrome` (Chrome, Beta and Dev; also for
  Opera, on the unverified assumption that it reads that key),
  `Google\Chrome SxS` (Canary), `Chromium` (Chromium, and Brave with its
  Beta and Nightly channels), `Microsoft\Edge` (Edge, Beta and Dev; Edge
  also falls back to the Chromium and Chrome keys) and `Vivaldi`. Brave on
  Windows does not read a `BraveSoftware\Brave-Browser` key: Brave 158 found
  the helper under the Chromium key (and under the Chrome key) and not under
  that one; Beta and Nightly were not checked. The keys created are listed in
  `%LOCALAPPDATA%\MullvadBrowserVPN\registry-keys.txt` so the uninstaller
  removes exactly those.

---

## License

The extension and the rest of the repository are MIT licensed, except
`rust-helper/`, which is **GPL-3.0-only** because it links GPL-3.0 components
from the Mullvad VPN app repository and `wireguard-netstack`. The release
includes both licence texts and [`release/NOTICE.txt`](release/NOTICE.txt);
the corresponding source is this repository.

Mullvad is a trademark of Mullvad VPN AB. This software is provided as is,
without warranty. You are responsible for complying with Mullvad's terms of
service and the laws that apply to you.
