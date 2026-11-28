Unofficial Mullvad Chromium Extension
Version __VERSION__ / helper __HOST_VERSION__
__PLATFORM_LABEL__

This is NOT an official Mullvad product. It is an independent, unsigned and
unaudited project, not affiliated with or supported by Mullvad VPN AB. Use it
at your own risk.


WHAT THIS IS
------------
A Mullvad VPN for one browser profile in Brave and other Chromium browsers.
That browser profile goes through Mullvad; every other program on your
computer keeps using your normal connection.

It has two parts, and the installer sets up both:
- the browser extension (the button and settings in your browser), and
- a small helper program that makes the actual VPN connection.

The screenshots folder shows what the extension looks like (with made-up
example data).


WHAT YOU NEED
-------------
- macOS 12 or newer, Linux (64-bit, Ubuntu 22.04 / Debian 12 / Fedora 36 or
  newer), or Windows 10 or 11.
- Brave, Chrome, Edge, Chromium, Vivaldi or Opera (on a Mac also Arc).
  On Linux the browser must not be installed as a Flatpak or Snap package:
  those cannot start the helper.
- Your own Mullvad account.


STEP 1 - RUN THE INSTALLER
--------------------------
Do not run the installer as administrator or with sudo. It installs for
your user only.

On a Mac:
  1. Unzip the download and keep the folder, for example in Downloads.
  2. Right-click "install.command" and choose Open.
     If macOS says it cannot be opened, open System Settings > Privacy &
     Security, click "Open Anyway", and try again.
  This build is not notarized by Apple. If the browser later says the
  helper cannot be started, open Terminal and run these two lines
  (replace the path with this folder's):
       xattr -dr com.apple.quarantine "/path/to/this/folder"
       bash "/path/to/this/folder/install.command"

On Linux:
  1. Extract the download:
       tar -xzf MullvadBrowserVPN-__VERSION__-linux-<arch>.tar.gz
  2. Run, as your normal user:
       sh MullvadBrowserVPN-__VERSION__-linux-<arch>/install.sh

On Windows:
  1. Right-click the ZIP and choose Extract All.
  2. Double-click "install.cmd".
     Windows SmartScreen or your antivirus may warn you, because the helper
     is not signed. SHA256SUMS in this folder lists every file's checksum.
     If your organisation blocks PowerShell scripts, the installer cannot
     run; ask your administrator.

The installer lists the browsers it found. Type the numbers of the ones
you want, or just press Enter for all of them. It then installs the
helper, copies the extension folder's path, shows the folder and opens
your browser (on a Mac, on its extensions page; macOS may ask once whether
Terminal may control the browser). Keep the installer
window open for step 2.

The extension folder is:
  Mac:     /Users/YOUR_NAME/Library/Application Support/MullvadBrowserVPN/extension
  Linux:   /home/YOUR_NAME/.local/share/MullvadBrowserVPN/extension
  Windows: C:\Users\YOUR_NAME\AppData\Local\MullvadBrowserVPN\extension


STEP 2 - ADD THE EXTENSION TO YOUR BROWSER
------------------------------------------
The installer window shows these steps too.
1. Open your browser's extensions page, if the installer has not, by
   typing one of these in the address bar: brave://extensions,
   chrome://extensions, edge://extensions, vivaldi://extensions or
   opera://extensions
2. Turn on "Developer mode".
3. Click "Load unpacked". In the folder window, paste the extension folder
   (the installer copies it; on Linux only if wl-copy, xclip or xsel is
   installed, otherwise type it) and choose it:
     Mac:     press Cmd+Shift+G, then Cmd+V, Return, and click Select.
     Linux:   press Ctrl+L, then Ctrl+V, Enter, and click Select or Open.
     Windows: press Alt+D, then Ctrl+V, Enter, and click Select Folder.
4. Click the puzzle-piece icon in the toolbar, pin the extension, and click
   its icon once.
5. The installer window says "Success" when the extension has reached the
   helper. If it does not, quit the browser completely and open it again
   (on Windows, also quit it from the system tray next to the clock), then
   click the icon again.

STEP 3 - CONNECT
----------------
1. Click the extension's icon.
2. Log in with your Mullvad account number.
3. Choose a country and city, or leave "Automatic".
4. Click "Turn on VPN".
5. Visit https://am.i.mullvad.net/ - it should say you are using Mullvad.


GOOD TO KNOW
------------
- Kill switch (on by default): if the VPN connection drops, the browser is
  blocked until you click "Retry VPN" or "Unblock traffic". This is on
  purpose, so nothing leaks.
- DNS content blockers (ads, trackers and more): turn off the browser's own
  "secure DNS" setting (in Brave: brave://settings/security), or they will
  not work.
- Incognito windows: turn on "Protect incognito windows" in the extension's
  settings, and "Allow in incognito" on the extensions page (Details).
- Mac only: after installing or updating, macOS asks once whether
  "mullvad-browser-host" may use its Keychain entry. Enter your password and
  choose "Always Allow".
- The extension uses one of your Mullvad account's device slots. On a Mac
  or Linux you can instead share the Mullvad app's device ("Use Mullvad
  desktop app device"); the Mullvad app must then stay logged in and
  disconnected.
- Only this browser is protected. Other browsers and programs are not.
- More settings, explanations and troubleshooting:
  https://github.com/GyroGamesCom/unofficial-mullvad-chromium-extension


OPTIONAL: UTC TIME ZONE LAUNCHER
--------------------------------
Websites can read your computer's time zone, even through the VPN. The
installer can add a launcher that starts your browser with the time zone
UTC, so websites see UTC instead. To get it, answer y when the installer
asks, or run it with --utc-launcher. It is added for each browser you set
up, named after it, for example "Brave (UTC)":
  Mac:     in the Applications folder in your home folder. You can drag it
           to the Dock.
  Linux:   in your application menu.
There is no launcher for Windows.

It only works when the browser is not already running: quit the browser
completely first (Mac: Cmd+Q; Linux: also from the system tray, if it keeps
running in the background), then start it with the launcher. If the browser
is still running, the launcher says so and does nothing. To check the
result, open the extension's settings: the "Browser time zone" line should
show UTC. Running the installer again updates the launcher.
Checked with Brave and Edge on a Mac and with Chromium, Brave, Chrome and
Edge on Linux. Other browsers use the same Chromium code but were not
checked, so look at the "Browser time zone" line.


PRIVACY
-------
- Your account number and keys are kept in your system's password store
  (macOS Keychain, Windows Credential Manager, or the Linux keyring), or, if
  that is not available, in files only your user account can read.
- Your account number is sent only to Mullvad (api.mullvad.net). There is no
  tracking or analytics.
- Other programs running under your user account could also use the
  browser's VPN connection while it is on.
- The anti-censorship methods, IPv6, and the Linux and Windows versions
  have not yet been tested against real Mullvad servers.


UNINSTALL
---------
Run the uninstaller in this folder. It shows what is installed and asks
before removing anything:
  Mac:      bash uninstall.command
  Linux:    sh uninstall.sh
  Windows:  double-click uninstall.cmd

This removes the helper, the installed extension, its browser registration
and the UTC launchers, but keeps your login. To remove your login and keys
as well:
  Mac:      bash uninstall.command --purge
  Linux:    sh uninstall.sh --purge
  Windows:  uninstall.cmd /purge

Then remove the extension on the browser's extensions page. The device the
extension created may remain on your Mullvad account; you can remove it in
the Mullvad app or on the Mullvad website.

To update, download the new release and run its installer: your login is
kept. Then click the reload button on the extension's card on the
extensions page.


LICENCES
--------
The extension is MIT licensed (LICENSE-MIT). The helper is GPL-3.0 licensed
(LICENSE-GPL-3.0) and uses third-party components listed in NOTICE.txt.
Source code: https://github.com/GyroGamesCom/unofficial-mullvad-chromium-extension
