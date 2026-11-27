#!/bin/bash
# Standalone uninstaller for the unsigned macOS release.
set -euo pipefail

INSTALL_ROOT="$HOME/Library/Application Support/MullvadBrowserVPN"
HOST_NAME="net.mullvad.browser_vpn"
PURGE=0
if [ "${1:-}" = "--purge" ]; then
  PURGE=1
fi

say() { printf '%s\n' "$*"; }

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

rm -rf "$INSTALL_ROOT/native" "$INSTALL_ROOT/extension"

if [ "$PURGE" -eq 1 ]; then
  rm -rf "$INSTALL_ROOT"
  rm -rf "$HOME/Library/Logs/MullvadBrowserVPN"
  say "Removed the helper, extension copy, account state, device key and logs."
  say "A device created by the extension may still be listed in your Mullvad account."
else
  say "Removed the native helper and the installed extension copy."
  say "Your local account state and device key were kept."
  say "Run 'bash uninstall.command --purge' to remove them too."
fi

say ""
say "Finally, remove the extension from brave://extensions if it is still listed."

if [ -t 0 ]; then
  printf '\nPress Enter to close this window...'
  read -r _ || true
fi
