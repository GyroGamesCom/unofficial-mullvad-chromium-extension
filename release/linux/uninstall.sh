#!/bin/sh
# Per-user uninstaller for the Linux release (POSIX sh, no root).
#
#   uninstall.sh          remove the helper, the extension copy, every
#                         native messaging registration and the UTC
#                         launchers
#   uninstall.sh --purge  also remove account state, device keys (files and
#                         Secret Service entries)
#   --yes                 do not ask for confirmation (also when not run
#                         from a terminal)
set -eu

HOST_NAME="net.mullvad.browser_vpn"
DATA_HOME="${XDG_DATA_HOME:-$HOME/.local/share}"
case "$DATA_HOME" in /*) ;; *) DATA_HOME="$HOME/.local/share" ;; esac
CONFIG_HOME="${XDG_CONFIG_HOME:-$HOME/.config}"
case "$CONFIG_HOME" in /*) ;; *) CONFIG_HOME="$HOME/.config" ;; esac
INSTALL_ROOT="$DATA_HOME/MullvadBrowserVPN"
# install.sh --utc-launcher: a desktop entry per browser key (the wrapper
# scripts are in $INSTALL_ROOT/native).
APPLICATIONS_DIR="$DATA_HOME/applications"
PURGE=0
ASSUME_YES=0

say() { printf '%s\n' "$*"; }

for arg in "$@"; do
  case "$arg" in
    --purge) PURGE=1 ;;
    -y|--yes) ASSUME_YES=1 ;;
    -h|--help) sed -n '2,10p' "$0"; exit 0 ;;
    *) printf 'error: unknown option: %s (see --help)\n' "$arg" >&2; exit 1 ;;
  esac
done
INTERACTIVE=0
if [ -t 0 ] && [ -t 1 ] && [ "$ASSUME_YES" -eq 0 ]; then INTERACTIVE=1; fi

# Every location install.sh may have written to (the same list), as
# "key|name|directory".
browser_list() {
  cat <<EOF
chrome|Google Chrome|$CONFIG_HOME/google-chrome
chrome-beta|Google Chrome Beta|$CONFIG_HOME/google-chrome-beta
chrome-dev|Google Chrome Dev|$CONFIG_HOME/google-chrome-unstable
chromium|Chromium|$CONFIG_HOME/chromium
brave|Brave|$CONFIG_HOME/BraveSoftware/Brave-Browser
brave-beta|Brave Beta|$CONFIG_HOME/BraveSoftware/Brave-Browser-Beta
brave-nightly|Brave Nightly|$CONFIG_HOME/BraveSoftware/Brave-Browser-Nightly
edge|Microsoft Edge|$CONFIG_HOME/microsoft-edge
edge-beta|Microsoft Edge Beta|$CONFIG_HOME/microsoft-edge-beta
edge-dev|Microsoft Edge Dev|$CONFIG_HOME/microsoft-edge-dev
vivaldi|Vivaldi|$CONFIG_HOME/vivaldi
opera|Opera|$CONFIG_HOME/opera
EOF
}

say "Unofficial Mullvad Chromium Extension - uninstaller for Linux"
say ""
registered=""
launchers=""
while IFS='|' read -r key name dir; do
  if [ -f "$dir/NativeMessagingHosts/$HOST_NAME.json" ]; then
    registered="$registered    - $name
"
  fi
  if [ -f "$APPLICATIONS_DIR/mullvad-browser-vpn-utc-$key.desktop" ]; then
    launchers="$launchers    - $name (UTC)
"
  fi
done <<EOF
$(browser_list)
EOF
if [ -n "$registered" ]; then
  say "The helper is registered for:"
  printf '%s' "$registered"
else
  say "The helper is not registered for any browser."
fi
if [ -n "$launchers" ]; then
  say "UTC launchers in the application menu:"
  printf '%s' "$launchers"
fi
if [ -d "$INSTALL_ROOT/native" ]; then say "Installed in: $INSTALL_ROOT"; fi
say ""
if [ "$PURGE" -eq 1 ]; then
  say "This removes the helper, the installed extension, the registrations, the"
  say "UTC launchers, your login and the device keys (files and Secret Service"
  say "entries)."
else
  say "This removes the helper, the installed extension, the registrations and the"
  say "UTC launchers. Your login and device keys are kept (add --purge to remove"
  say "them too)."
fi
if [ "$INTERACTIVE" -eq 1 ]; then
  printf 'Continue? Type y and press Enter: '
  answer=""
  IFS= read -r answer || answer=""
  case "$answer" in
    y|Y|yes|Yes|YES) ;;
    *) say "Cancelled. Nothing was changed."; exit 0 ;;
  esac
fi

while IFS='|' read -r key _ dir; do
  rm -f "$dir/NativeMessagingHosts/$HOST_NAME.json"
  # Remove the directory only if this left it empty.
  rmdir "$dir/NativeMessagingHosts" 2>/dev/null || true
  # The applications directory itself stays.
  rm -f "$APPLICATIONS_DIR/mullvad-browser-vpn-utc-$key.desktop"
done <<EOF
$(browser_list)
EOF

if [ "$PURGE" -eq 1 ]; then
  # Delete the Secret Service entries before the helper itself is removed.
  helper="$INSTALL_ROOT/native/mullvad-browser-host"
  if [ -x "$helper" ]; then
    "$helper" --purge-credentials </dev/null || say "The helper could not remove its Secret Service entries (keyring locked or unavailable)."
  fi
  # Fallback (helper already removed, or it failed): libsecret's tool, when
  # installed, clears every item of the service.
  if command -v secret-tool >/dev/null 2>&1; then
    secret-tool clear service MullvadBrowserVPN </dev/null 2>/dev/null || true
  fi
fi

rm -rf "$INSTALL_ROOT/native" "$INSTALL_ROOT/extension"
# Written by the helper when the extension started it.
rm -f "$INSTALL_ROOT/extension-seen" "$INSTALL_ROOT/extension-seen.tmp"

say ""
if [ "$PURGE" -eq 1 ]; then
  rm -rf "$INSTALL_ROOT"
  say "Removed the helper, extension copy, native messaging registrations, account state and device keys."
  say "A device created by the extension may still be listed in your Mullvad account."
else
  rmdir "$INSTALL_ROOT" 2>/dev/null || true
  say "Removed the helper, the installed extension copy and the native messaging registrations."
  say "Your local account state and device keys were kept in $INSTALL_ROOT"
  say "and in the Secret Service keyring. Run 'sh uninstall.sh --purge' to remove them too."
fi
say ""
say "Finally, remove the extension from your browser's extensions page if it is still listed."
