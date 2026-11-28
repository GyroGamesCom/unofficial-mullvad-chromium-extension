#!/bin/sh
# Per-user uninstaller for the Linux release (POSIX sh, no root).
#
#   uninstall.sh          remove the helper, the extension copy and every
#                         native messaging registration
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
PURGE=0
ASSUME_YES=0

say() { printf '%s\n' "$*"; }

for arg in "$@"; do
  case "$arg" in
    --purge) PURGE=1 ;;
    -y|--yes) ASSUME_YES=1 ;;
    -h|--help) sed -n '2,9p' "$0"; exit 0 ;;
    *) printf 'error: unknown option: %s (see --help)\n' "$arg" >&2; exit 1 ;;
  esac
done
INTERACTIVE=0
if [ -t 0 ] && [ -t 1 ] && [ "$ASSUME_YES" -eq 0 ]; then INTERACTIVE=1; fi

# Every location install.sh may have written to (the same list), as
# "name|directory".
browser_list() {
  cat <<EOF
Google Chrome|$CONFIG_HOME/google-chrome
Google Chrome Beta|$CONFIG_HOME/google-chrome-beta
Google Chrome Dev|$CONFIG_HOME/google-chrome-unstable
Chromium|$CONFIG_HOME/chromium
Brave|$CONFIG_HOME/BraveSoftware/Brave-Browser
Brave Beta|$CONFIG_HOME/BraveSoftware/Brave-Browser-Beta
Brave Nightly|$CONFIG_HOME/BraveSoftware/Brave-Browser-Nightly
Microsoft Edge|$CONFIG_HOME/microsoft-edge
Microsoft Edge Beta|$CONFIG_HOME/microsoft-edge-beta
Microsoft Edge Dev|$CONFIG_HOME/microsoft-edge-dev
Vivaldi|$CONFIG_HOME/vivaldi
Opera|$CONFIG_HOME/opera
EOF
}

say "Unofficial Mullvad Chromium Extension - uninstaller for Linux"
say ""
registered=""
while IFS='|' read -r name dir; do
  if [ -f "$dir/NativeMessagingHosts/$HOST_NAME.json" ]; then
    registered="$registered    - $name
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
if [ -d "$INSTALL_ROOT/native" ]; then say "Installed in: $INSTALL_ROOT"; fi
say ""
if [ "$PURGE" -eq 1 ]; then
  say "This removes the helper, the installed extension, the registrations, your"
  say "login and the device keys (files and Secret Service entries)."
else
  say "This removes the helper, the installed extension and the registrations."
  say "Your login and device keys are kept (add --purge to remove them too)."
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

while IFS='|' read -r _ dir; do
  rm -f "$dir/NativeMessagingHosts/$HOST_NAME.json"
  # Remove the directory only if this left it empty.
  rmdir "$dir/NativeMessagingHosts" 2>/dev/null || true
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
