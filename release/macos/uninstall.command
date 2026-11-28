#!/bin/bash
# Standalone uninstaller for the unsigned macOS release.
#
#   uninstall.command [--purge] [--yes]
#
#   (default)  remove the helper, the extension copy, every native
#              messaging registration and the UTC launchers in
#              ~/Applications; keep account state and device keys
#   --purge    also remove account state and device keys (files and
#              Keychain entries)
#   --yes      do not ask for confirmation (also when not run from a
#              terminal)
set -euo pipefail

INSTALL_ROOT="$HOME/Library/Application Support/MullvadBrowserVPN"
HOST_NAME="net.mullvad.browser_vpn"
# install.command --utc-launcher: ~/Applications/<name> (UTC).app, marked by
# this bundle identifier prefix.
LAUNCHER_DIR="$HOME/Applications"
LAUNCHER_ID_PREFIX="$HOST_NAME.utc-launcher."
KEYCHAIN_SERVICE="MullvadBrowserVPN"
PURGE=0
ASSUME_YES=0

say() { printf '%s\n' "$*"; }
INTERACTIVE=0
pause_before_exit() {
  if [ "$INTERACTIVE" -eq 1 ]; then
    printf '\nPress Enter to close this window...'
    read -r _ || true
  fi
}

for arg in "$@"; do
  case "$arg" in
    --purge) PURGE=1 ;;
    -y|--yes) ASSUME_YES=1 ;;
    -h|--help) sed -n '2,12p' "$0"; exit 0 ;;
    *) printf 'error: unknown option: %s (see --help)\n' "$arg" >&2; exit 1 ;;
  esac
done
if [ -t 0 ] && [ -t 1 ] && [ "$ASSUME_YES" -eq 0 ]; then INTERACTIVE=1; fi

# Every location install.command may have written to: name|directory.
AS="$HOME/Library/Application Support"
browser_table() {
  cat <<EOF
Google Chrome|$AS/Google/Chrome
Google Chrome Beta|$AS/Google/Chrome Beta
Google Chrome Dev|$AS/Google/Chrome Dev
Google Chrome Canary|$AS/Google/Chrome Canary
Chromium|$AS/Chromium
Brave|$AS/BraveSoftware/Brave-Browser
Microsoft Edge|$AS/Microsoft Edge
Microsoft Edge Beta|$AS/Microsoft Edge Beta
Vivaldi|$AS/Vivaldi
Opera|$AS/com.operasoftware.Opera
Arc|$AS/Arc/User Data
EOF
}

say "Unofficial Mullvad Chromium Extension - uninstaller for macOS"
say ""
registered=""
while IFS='|' read -r name dir; do
  [ -f "$dir/NativeMessagingHosts/$HOST_NAME.json" ] && registered="$registered    - $name"$'\n'
done < <(browser_table)
if [ -n "$registered" ]; then
  say "The helper is registered for:"
  printf '%s' "$registered"
else
  say "The helper is not registered for any browser."
fi
[ -d "$INSTALL_ROOT/native" ] && say "Installed in: $INSTALL_ROOT"

# True when $1 is a UTC launcher bundle written by install.command.
is_our_launcher() {
  [ -d "$1" ] && [ ! -L "$1" ] && [ -f "$1/Contents/Info.plist" ] \
    && grep -qF "<string>$LAUNCHER_ID_PREFIX" "$1/Contents/Info.plist"
}
launchers=""
foreign=""
while IFS='|' read -r name _; do
  launcher="$LAUNCHER_DIR/$name (UTC).app"
  if is_our_launcher "$launcher"; then
    launchers="$launchers    - $launcher"$'\n'
  elif [ -e "$launcher" ] || [ -L "$launcher" ]; then
    foreign="$foreign    - $launcher"$'\n'
  fi
done < <(browser_table)
if [ -n "$launchers" ]; then
  say "UTC launchers:"
  printf '%s' "$launchers"
fi
if [ -n "$foreign" ]; then
  say "Left alone (same name, but not created by the installer):"
  printf '%s' "$foreign"
fi
say ""
if [ "$PURGE" -eq 1 ]; then
  say "This removes the helper, the installed extension, the registrations, the"
  say "UTC launchers, your login and the device keys (files and Keychain entries)."
else
  say "This removes the helper, the installed extension, the registrations and the"
  say "UTC launchers. Your login and device keys are kept (add --purge to remove"
  say "them too)."
fi
if [ "$INTERACTIVE" -eq 1 ]; then
  printf 'Continue? Type y and press Enter: '
  read -r answer || answer=""
  case "$answer" in
    y|Y|yes|Yes|YES) ;;
    *) say "Cancelled. Nothing was changed."; pause_before_exit; exit 0 ;;
  esac
fi

while IFS='|' read -r _ dir; do
  rm -f "$dir/NativeMessagingHosts/$HOST_NAME.json"
  # Remove the directory only if this left it empty.
  rmdir "$dir/NativeMessagingHosts" 2>/dev/null || true
done < <(browser_table)

# Only bundles written by install.command; ~/Applications itself stays.
while IFS='|' read -r name _; do
  launcher="$LAUNCHER_DIR/$name (UTC).app"
  if is_our_launcher "$launcher"; then
    rm -rf "$launcher"
  fi
done < <(browser_table)

# The account number, access token and WireGuard keys are kept in the macOS
# Keychain (service "$KEYCHAIN_SERVICE", one entry per browser profile). Remove
# them before the helper itself is deleted: the helper that created the
# entries can delete them without a Keychain prompt.
purge_credentials() {
  local helper="$INSTALL_ROOT/native/mullvad-browser-host"
  if [ -x "$helper" ]; then
    # </dev/null: an older helper without this flag would otherwise wait
    # for native messages on the terminal.
    "$helper" --purge-credentials </dev/null || say "The helper could not remove its Keychain entries; trying the security tool."
  fi
  # Fallback (older helper, or the helper failed): delete every remaining
  # entry of the service. macOS may ask for permission.
  if command -v security >/dev/null 2>&1; then
    local i=0
    while [ "$i" -lt 50 ] && security delete-generic-password -s "$KEYCHAIN_SERVICE" >/dev/null 2>&1; do
      i=$((i + 1))
    done
  fi
}

if [ "$PURGE" -eq 1 ]; then
  purge_credentials
fi

rm -rf "$INSTALL_ROOT/native" "$INSTALL_ROOT/extension"
# Written by the helper when the extension started it.
rm -f "$INSTALL_ROOT/extension-seen" "$INSTALL_ROOT/extension-seen.tmp"

say ""
if [ "$PURGE" -eq 1 ]; then
  rm -rf "$INSTALL_ROOT"
  # The Rust helper logs to standard error only. This folder was written by
  # the old Python helper (before 0.15.0); remove it if an upgrade left it.
  rm -rf "$HOME/Library/Logs/MullvadBrowserVPN"
  say "Removed the helper, extension copy, account state and device keys (files and Keychain entries)."
  say "A device created by the extension may still be listed in your Mullvad account."
else
  say "Removed the native helper and the installed extension copy."
  say "Your local account state and device keys (files and Keychain entries) were kept."
  say "Run 'bash uninstall.command --purge' to remove them too."
  # Only when nothing is left in it (no state was ever written).
  rmdir "$INSTALL_ROOT" 2>/dev/null || true
fi

say ""
say "Finally, remove the extension on your browser's Extensions page if it is still listed."

pause_before_exit
