#!/bin/bash
# Developer install of the Rust native helper from a source checkout
# (macOS and Linux; on Windows use native/install.ps1).
#
# This registers the helper built in rust-helper/ and points the browser at the
# repository's extension/ folder, so extension edits only need a reload.
# End users should use the standalone installer in the release ZIP
# (release/macos/install.command, release/linux/install.sh,
# release/windows/install.ps1), which also copy the extension.
#
# The helper is copied into ~/Library/Application Support because browsers on
# macOS are usually not allowed to execute files inside Documents/Desktop
# (TCC "Operation not permitted").
#
# On Linux this runs release/linux/install.sh with the repository's helper
# and extension folder; its options (--yes, --browsers, --no-open,
# --no-wait) are passed on.
#
# Uninstall with: bash release/macos/uninstall.command [--purge]
#             or: sh release/linux/uninstall.sh [--purge]
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
NATIVE="$ROOT/native"
EXTENSION="$ROOT/extension"
INSTALL_DIR="$HOME/Library/Application Support/MullvadBrowserVPN/native"
HOST_NAME="net.mullvad.browser_vpn"

say() { printf '%s\n' "$*"; }
fail() { printf 'error: %s\n' "$*" >&2; exit 1; }

# The helper, looked for in the dist/ output of the release build scripts
# first, then in target/release/ ("cargo build --release"). $1 names the
# build command for the error message, the rest are the dist/ candidates.
find_helper() {
  local build="$1" candidate
  shift
  for candidate in "$@" "$ROOT/rust-helper/target/release/mullvad-browser-host"; do
    if [ -x "$candidate" ]; then
      printf '%s' "$candidate"
      return 0
    fi
  done
  fail "No helper build found in rust-helper/dist/ or rust-helper/target/release/. Build it first: cd rust-helper && $build (or cargo build --release)"
}

if [ "$(uname -s)" = "Linux" ]; then
  # Options (--yes, --browsers, --no-open, --no-wait) go to the installer.
  RUST_BIN="$(find_helper ./build-release.sh \
    "$ROOT/rust-helper/dist/host/mullvad-browser-host" \
    "$ROOT/rust-helper/dist/$(uname -m)-unknown-linux-gnu/mullvad-browser-host")"
  say "Helper: $RUST_BIN"
  exec sh "$ROOT/release/linux/install.sh" \
    --helper "$RUST_BIN" \
    --extension-dir "$EXTENSION" \
    --import-script "$NATIVE/import_app_device_linux.sh" "$@"
fi
[ $# -eq 0 ] || fail "Unknown option: $1 (options are only passed on to the Linux installer)"
[ "$(uname -s)" = "Darwin" ] || fail "Use native/install.ps1 on Windows."

# --------------------------------------------------------------------------
# Helper binary + wrapper
# --------------------------------------------------------------------------
RUST_BIN="$(find_helper ./build-universal.sh "$ROOT/rust-helper/dist/mullvad-browser-host")"
mkdir -p "$INSTALL_DIR"
# Replacing a linker-signed universal binary in place can leave a stale
# ad-hoc signature that macOS kills with SIGKILL on first launch. Copy to a
# new file, re-sign that, then rename it over the old one.
cp "$RUST_BIN" "$INSTALL_DIR/mullvad-browser-host.new"
chmod 755 "$INSTALL_DIR/mullvad-browser-host.new"
if command -v codesign >/dev/null 2>&1; then
  codesign --force --sign - "$INSTALL_DIR/mullvad-browser-host.new" >/dev/null 2>&1 || true
fi
mv -f "$INSTALL_DIR/mullvad-browser-host.new" "$INSTALL_DIR/mullvad-browser-host"
cp "$NATIVE/import_app_device.sh" "$INSTALL_DIR/import_app_device.sh"
chmod +x "$INSTALL_DIR/import_app_device.sh"

cat > "$INSTALL_DIR/run_host.sh" <<EOF
#!/bin/sh
exec "$INSTALL_DIR/mullvad-browser-host" "\$@"
EOF
chmod +x "$INSTALL_DIR/run_host.sh"
say "Rust host: $INSTALL_DIR/mullvad-browser-host"

# --------------------------------------------------------------------------
# Extension ID
# --------------------------------------------------------------------------
MANIFEST_KEY="$(sed -nE 's/.*"key"[[:space:]]*:[[:space:]]*"([^"]+)".*/\1/p' "$EXTENSION/manifest.json" | head -1)"
[ -n "$MANIFEST_KEY" ] || fail "manifest.json has no 'key' field"
EXT_ID_HEX="$(printf '%s' "$MANIFEST_KEY" | openssl base64 -d -A | shasum -a 256 | awk '{print substr($1,1,32)}')"
[ ${#EXT_ID_HEX} -eq 32 ] || fail "Could not derive the extension ID."
EXT_ID="$(printf '%s' "$EXT_ID_HEX" | tr '0123456789abcdef' 'abcdefghijklmnop')"
say "Extension ID: $EXT_ID"

# --------------------------------------------------------------------------
# Native messaging manifests
# --------------------------------------------------------------------------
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

installed=()
for browser_dir in "${BROWSERS[@]}"; do
  if [ -d "$browser_dir" ]; then
    target_dir="$browser_dir/NativeMessagingHosts"
    mkdir -p "$target_dir"
    cat > "$target_dir/$HOST_NAME.json" <<EOF
{
  "name": "$HOST_NAME",
  "description": "Unofficial Mullvad Browser VPN native helper",
  "path": "$INSTALL_DIR/run_host.sh",
  "type": "stdio",
  "allowed_origins": ["chrome-extension://$EXT_ID/"]
}
EOF
    installed+=("$browser_dir")
  fi
done

if [ ${#installed[@]} -eq 0 ]; then
  fail "No Chromium browser profile directory was found. Install Chrome, Brave or Edge first."
fi

say ""
say "Native helper installed for:"
for browser_dir in "${installed[@]}"; do
  say "  - $browser_dir"
done

say ""
say "Next steps:"
say "  1. Open your browser's extensions page (chrome://extensions or brave://extensions)."
say "  2. Enable Developer mode."
say "  3. Click 'Load unpacked' and select: $EXTENSION"
say "  4. Restart the browser once so it picks up the native messaging manifest."
say "  5. Open the extension, log in or choose 'Use Mullvad app device', and connect."
say ""
say "Credentials are kept in the macOS Keychain. The helper is only ad-hoc signed,"
say "so after installing a new build macOS asks once whether it may use the saved"
say "entry; choose 'Always Allow'."
