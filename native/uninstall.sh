#!/bin/bash
# Remove the native messaging registration. Add --purge to delete the local
# account state, device key and logs as well.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
HOST_NAME="net.mullvad.browser_vpn"
INSTALL_DIR="$HOME/Library/Application Support/MullvadBrowserVPN/native"
PURGE=0
[ "${1:-}" = "--purge" ] && PURGE=1

# Stop a tunnel started by the helper, if any.
STATE="$HOME/Library/Application Support/MullvadBrowserVPN/state.json"
if [ -f "$STATE" ]; then
  PID="$(/usr/bin/python3 - "$STATE" <<'PY' 2>/dev/null || true
import json, sys
try:
    state = json.load(open(sys.argv[1], encoding="utf-8"))
    print((state.get("connection") or {}).get("pid") or "")
except Exception:
    pass
PY
)"
  if [ -n "${PID:-}" ]; then
    COMMAND="$(ps -p "$PID" -o command= 2>/dev/null || true)"
    case "$COMMAND" in
      *wireproxy*) kill "$PID" 2>/dev/null || true ;;
    esac
  fi
fi

BROWSERS=(
  "$HOME/Library/Application Support/Google/Chrome"
  "$HOME/Library/Application Support/Google/Chrome Beta"
  "$HOME/Library/Application Support/Google/Chrome Dev"
  "$HOME/Library/Application Support/Google/Chrome Canary"
  "$HOME/Library/Application Support/Chromium"
  "$HOME/Library/Application Support/BraveSoftware/Brave-Browser"
  "$HOME/Library/Application Support/Microsoft Edge"
  "$HOME/Library/Application Support/Microsoft Edge Beta"
  "$HOME/Library/Application Support/Vivaldi"
  "$HOME/Library/Application Support/com.operasoftware.Opera"
  "$HOME/Library/Application Support/Arc/User Data"
)

for browser_dir in "${BROWSERS[@]}"; do
  rm -f "$browser_dir/NativeMessagingHosts/$HOST_NAME.json"
done

rm -f "$ROOT/native/run_host.sh"
rm -rf "$INSTALL_DIR"

if [ "$PURGE" = "1" ]; then
  rm -rf "$HOME/Library/Application Support/MullvadBrowserVPN"
  rm -rf "$HOME/Library/Logs/MullvadBrowserVPN"
  echo "Removed local state, device key and logs."
  echo "The Mullvad device created by the extension may still be listed in the"
  echo "Mullvad app. Revoke it there if you want to free the slot."
else
  echo "Removed native messaging registration and helper binaries."
  echo "Local account state was kept. Run with --purge to delete it."
fi
