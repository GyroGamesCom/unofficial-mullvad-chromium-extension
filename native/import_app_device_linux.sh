#!/bin/sh
# Import the WireGuard identity used by the Mullvad desktop app (Linux).
#
# Shipped in the Linux release as native/import_app_device.sh. Use it when
# the extension cannot ask for authorization itself (no polkit agent, for
# example on a minimal window manager or over SSH).
#
# The Mullvad daemon keeps its device in /etc/mullvad-vpn/device.json,
# readable by root only, so this script reads that single file with sudo and
# pipes it into the helper, which keeps the private key and the tunnel
# addresses (not the account number) in the extension's state directory.
#
#   import_app_device.sh [--profile <browser-profile-id>]
set -eu

if [ "$(id -u)" = "0" ]; then
  echo "Run this script as your normal user, not with sudo. It calls sudo itself." >&2
  exit 1
fi

DATA_HOME="${XDG_DATA_HOME:-$HOME/.local/share}"
case "$DATA_HOME" in /*) ;; *) DATA_HOME="$HOME/.local/share" ;; esac
HELPER="$(cd "$(dirname "$0")" && pwd)/mullvad-browser-host"
[ -x "$HELPER" ] || HELPER="$DATA_HOME/MullvadBrowserVPN/native/mullvad-browser-host"
[ -x "$HELPER" ] || { echo "The helper is not installed. Run install.sh first." >&2; exit 1; }

SOURCE="${MULLVAD_APP_DEVICE_FILE:-/etc/mullvad-vpn/device.json}"

if [ "$SOURCE" = "/etc/mullvad-vpn/device.json" ]; then
  command -v sudo >/dev/null 2>&1 || { echo "sudo is required to read the Mullvad app's root-only device file." >&2; exit 1; }
  echo "Reading the Mullvad app device file (sudo may ask for your password)..."
  # No pipefail in POSIX sh: read first, so a refused sudo is reported as
  # such instead of as a parse error of empty input.
  dev="$(sudo cat "$SOURCE")" || { echo "Could not read $SOURCE with sudo." >&2; exit 1; }
  printf '%s\n' "$dev" | "$HELPER" --import-app-device "$@"
else
  "$HELPER" --import-app-device "$@" < "$SOURCE"
fi

echo "In the extension login screen choose: Use Mullvad app device (experimental)."
echo "Do not connect the Mullvad app and the extension at the same time."
