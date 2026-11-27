#!/bin/bash
# Standalone installer for the unsigned macOS release.
#
# The release bundle is expected to contain:
#   install.command
#   extension/
#   native/mullvad-browser-host
#   native/import_app_device.sh
#
# It installs the helper and a copy of the extension into
# ~/Library/Application Support/MullvadBrowserVPN/ and registers the native
# messaging host for every Chromium browser it finds.
set -euo pipefail

BUNDLE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
INSTALL_ROOT="$HOME/Library/Application Support/MullvadBrowserVPN"
INSTALL_DIR="$INSTALL_ROOT/native"
EXT_DIR="$INSTALL_ROOT/extension"
HOST_NAME="net.mullvad.browser_vpn"
HOST_SRC="$BUNDLE/native/mullvad-browser-host"
IMPORT_SRC="$BUNDLE/native/import_app_device.sh"
EXT_SRC="$BUNDLE/extension"

say() { printf '%s\n' "$*"; }
fail() { printf 'error: %s\n' "$*" >&2; exit 1; }

[ "$(uname -s)" = "Darwin" ] || fail "This release is for macOS only."
case "$(uname -m)" in
  arm64|x86_64) ;;
  *) fail "Unsupported Mac architecture: $(uname -m)" ;;
esac

[ -f "$EXT_SRC/manifest.json" ] || fail "The release bundle is incomplete: extension/manifest.json is missing."
[ -x "$HOST_SRC" ] || fail "The release bundle is incomplete: native/mullvad-browser-host is missing or not executable."
[ -f "$IMPORT_SRC" ] || fail "The release bundle is incomplete: native/import_app_device.sh is missing."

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

found_browser=0
for browser_dir in "${BROWSERS[@]}"; do
  if [ -d "$browser_dir" ]; then
    found_browser=1
    break
  fi
done
[ "$found_browser" -eq 1 ] || fail "No supported Chromium browser was found. Install Brave, Chrome, Edge or Chromium first."

mkdir -p "$INSTALL_ROOT" "$INSTALL_DIR"

# Keep the extension in Application Support. Brave can read it there, and the
# user can delete the downloaded release folder afterwards.
rm -rf "$EXT_DIR"
ditto "$EXT_SRC" "$EXT_DIR"

cp "$HOST_SRC" "$INSTALL_DIR/mullvad-browser-host"
cp "$IMPORT_SRC" "$INSTALL_DIR/import_app_device.sh"
chmod +x "$INSTALL_DIR/mullvad-browser-host" "$INSTALL_DIR/import_app_device.sh"

# A downloaded unsigned binary carries com.apple.quarantine. Remove it and
# re-apply an ad-hoc signature after copying so macOS can execute the helper.
xattr -dr com.apple.quarantine "$BUNDLE" 2>/dev/null || true
xattr -dr com.apple.quarantine "$INSTALL_ROOT" 2>/dev/null || true
if command -v codesign >/dev/null 2>&1; then
  codesign --force --sign - "$INSTALL_DIR/mullvad-browser-host" >/dev/null 2>&1 || true
fi

cat > "$INSTALL_DIR/run_host.sh" <<EOF
#!/bin/sh
exec "$INSTALL_DIR/mullvad-browser-host" "\$@"
EOF
chmod +x "$INSTALL_DIR/run_host.sh"

# Derive the fixed extension ID from the public key in manifest.json.
MANIFEST_KEY="$(sed -nE 's/.*"key"[[:space:]]*:[[:space:]]*"([^"]+)".*/\1/p' "$EXT_DIR/manifest.json" | head -1)"
[ -n "$MANIFEST_KEY" ] || fail "manifest.json has no key field."
EXT_ID_HEX="$(printf '%s' "$MANIFEST_KEY" | openssl base64 -d -A 2>/dev/null | shasum -a 256 | awk '{print substr($1,1,32)}')"
[ ${#EXT_ID_HEX} -eq 32 ] || fail "Could not derive the extension ID."
EXT_ID="$(printf '%s' "$EXT_ID_HEX" | tr '0123456789abcdef' 'abcdefghijklmnop')"

installed=()
for browser_dir in "${BROWSERS[@]}"; do
  if [ -d "$browser_dir" ]; then
    target_dir="$browser_dir/NativeMessagingHosts"
    mkdir -p "$target_dir"
    cat > "$target_dir/$HOST_NAME.json" <<EOF
{
  "name": "$HOST_NAME",
  "description": "Unofficial Mullvad Chromium Extension native helper",
  "path": "$INSTALL_DIR/run_host.sh",
  "type": "stdio",
  "allowed_origins": ["chrome-extension://$EXT_ID/"]
}
EOF
    installed+=("$browser_dir")
  fi
done

[ ${#installed[@]} -gt 0 ] || fail "The native messaging host could not be registered."

say ""
say "Installed:"
say "  helper:    $INSTALL_DIR/mullvad-browser-host"
say "  extension: $EXT_DIR"
say "  extension ID: $EXT_ID"
say ""
say "Registered for:"
for browser_dir in "${installed[@]}"; do
  say "  - $browser_dir"
done

# Open Brave's extensions page when Brave is installed. This is only a
# convenience; the user still has to enable Developer mode and click
# "Load unpacked".
if [ -d "/Applications/Brave Browser.app" ] && [ "${MULLVAD_NO_OPEN:-0}" != "1" ]; then
  open -a "Brave Browser" "brave://extensions" >/dev/null 2>&1 || true
fi

say ""
say "Next steps:"
say "  1. In Brave, open brave://extensions and enable Developer mode."
say "  2. Click 'Load unpacked' and select:"
say "       $EXT_DIR"
say "  3. Quit Brave completely and open it again."
say "  4. Open the extension, log in with your own Mullvad account, and connect."
say ""
say "Optional:"
say "  - For DNS content blockers, turn off Brave Secure DNS (brave://settings/security)."
say "  - For incognito protection, enable 'Allow in incognito' for the extension."
say "  - For app-device mode, keep the Mullvad desktop app logged in and disconnected."
say ""
say "Uninstall with uninstall.command in the same release folder."
say "The extension stays in Application Support, so you can delete the download."

if [ -t 0 ]; then
  printf '\nPress Enter to close this window...'
  read -r _ || true
fi
