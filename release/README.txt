Unofficial Mullvad Chromium Extension
Version __VERSION__ / helper __HOST_VERSION__
Unsigned macOS build (Apple Silicon + Intel)

WHAT THIS IS
------------
This is a browser-only VPN for Brave and other Chromium browsers. It sends one
browser profile through Mullvad WireGuard and leaves the rest of macOS direct.
It is not an official Mullvad product and it is not a system-wide VPN.

SCREENSHOTS
-----------
Open these files in the release folder:

  screenshots/browser.png   Brave with the extension connected
  screenshots/popup.png     Full popup and settings

The screenshots use example values and contain no real account or device data.

REQUIREMENTS
------------
- macOS 12 or newer (Apple Silicon or Intel)
- Brave, Chrome, Edge, Chromium, Vivaldi, Opera or Arc
- Your own active Mullvad account
- Optional: Mullvad desktop app, logged in and disconnected, for app-device mode

INSTALL
-------
1. Unzip this folder. Keep it somewhere you can find again, such as Downloads.

2. Run the installer. Either:
   - Right-click "install.command" and choose Open, or
   - Open Terminal and run:
       bash "/path/to/this/folder/install.command"

   If macOS says the installer cannot be opened because it is from an
   unidentified developer, open System Settings > Privacy & Security and click
   "Open Anyway", then try again.

3. In Brave, open:
       brave://extensions

4. Turn on "Developer mode" (top right).

5. Click "Load unpacked" and select the folder printed by the installer:
       /Users/YOUR_NAME/Library/Application Support/MullvadBrowserVPN/extension

6. Quit Brave completely, then open it again. This lets Brave read the native
   messaging registration.

7. Click the extension icon. Log in with your own Mullvad account number, choose
   a country/city or leave Automatic selected, then click "Turn on VPN".

8. Check your IP at https://am.i.mullvad.net/ - it should show a Mullvad exit
   address, not your home address.

OPTIONAL SETTINGS
-----------------
- DNS content blockers: turn off Brave Secure DNS at
  brave://settings/security. Otherwise Brave may use its own DNS-over-HTTPS and
  bypass Mullvad's filtered DNS.
- Incognito: open brave://extensions > Details > Allow in incognito.
- App-device mode: keep the Mullvad desktop app logged in but disconnected. It
  shares the app's device key and does not consume another device slot. Only one
  browser profile can use it at a time.
- Split tunneling: choose "Only selected sites" or "All sites except selected"
  in Settings. Domains, wildcards, IPv4 addresses and IPv4 CIDR ranges are
  supported. Local network bypass is on by default.

IF macOS BLOCKS THE HELPER
--------------------------
The helper is ad-hoc signed, not notarized by Apple. The installer removes the
quarantine flag for installed files. If the browser still reports that the
native helper cannot be started, run:

  xattr -dr com.apple.quarantine "/path/to/this/folder"
  bash "/path/to/this/folder/install.command"

Then fully quit and reopen Brave.

UNINSTALL
---------
Run:

  bash "/path/to/this/folder/uninstall.command"

To remove local account state, device keys and logs as well:

  bash "/path/to/this/folder/uninstall.command" --purge

Then remove the extension from brave://extensions if it is still listed. A
device created by the extension may remain in your Mullvad account; revoke it in
the Mullvad app or on the Mullvad website.

PRIVACY AND LIMITS
------------------
- The account number, access token, WireGuard private key and configuration are
  stored locally in ~/Library/Application Support/MullvadBrowserVPN/ with 0600
  permissions. They are not stored in chrome.storage and are not sent anywhere
  except api.mullvad.net.
- The local SOCKS5 proxy listens on 127.0.0.1 only and has no authentication.
  Any local process can use it while the tunnel is connected.
- IPv6 is not supported end-to-end. This build is IPv4-only.
- QUIC, LWO and udp2tcp obfuscators are not implemented; anti-censorship uses
  Shadowsocks over UDP.
- Only browser traffic is routed. Safari, Finder, Terminal and other apps stay
  direct.
- This is an unsigned, unaudited personal project. Use it at your own risk.

MORE INFORMATION
----------------
https://github.com/GyroGamesCom/unofficial-mullvad-chromium-extension

This release includes GPL-3.0 code. See LICENSE-GPL-3.0 and NOTICE.txt.
The extension and the rest of the repository are MIT licensed.
