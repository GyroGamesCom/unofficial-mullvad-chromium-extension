#!/bin/bash
# Install the native messaging helper for the Unofficial Mullvad Browser VPN extension.
#
# The helper is copied into ~/Library/Application Support because browsers on
# macOS are usually not allowed to execute files inside Documents/Desktop
# (TCC "Operation not permitted").
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
NATIVE="$ROOT/native"
EXTENSION="$ROOT/extension"
INSTALL_DIR="$HOME/Library/Application Support/MullvadBrowserVPN/native"
HOST_NAME="net.mullvad.browser_vpn"
WIREPROXY_VERSION="1.1.3"
USE_RUST=0
if [ "${1:-}" = "--rust" ]; then
  USE_RUST=1
fi

say() { printf '%s\n' "$*"; }
fail() { printf 'error: %s\n' "$*" >&2; exit 1; }

find_python() {
  for candidate in /usr/bin/python3 "$(command -v python3 2>/dev/null || true)"; do
    if [ -n "$candidate" ] && [ -x "$candidate" ]; then
      if "$candidate" -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 8) else 1)' 2>/dev/null; then
        printf '%s\n' "$candidate"
        return 0
      fi
    fi
  done
  return 1
}

mkdir -p "$INSTALL_DIR/bin"

# --------------------------------------------------------------------------
# wireproxy (Python helper only)
# --------------------------------------------------------------------------
if [ "$USE_RUST" -eq 0 ]; then
BIN="$INSTALL_DIR/bin/wireproxy"
if [ ! -x "$BIN" ]; then
  ARCH="$(uname -m)"
  case "$ARCH" in
    arm64) WP_ARCH="arm64"; WP_SHA="28d34342c48c309b628d9c06ab4efc05b82fba49821f360605c02139c02547a5" ;;
    x86_64) WP_ARCH="amd64"; WP_SHA="5d89742a0f381d9508d3ad828a0d300dceee24fa49015427eaff42a23f7a50bd" ;;
    *) fail "Unsupported architecture: $ARCH (this helper supports Apple Silicon and Intel Macs)." ;;
  esac

  TMP="$(mktemp -d)"
  trap 'rm -rf "$TMP"' EXIT
  URL="https://github.com/pufferffish/wireproxy/releases/download/v${WIREPROXY_VERSION}/wireproxy_darwin_${WP_ARCH}.tar.gz"
  say "Downloading wireproxy ${WIREPROXY_VERSION} (${WP_ARCH})…"
  curl -fsSL "$URL" -o "$TMP/wireproxy.tar.gz"
  printf '%s  %s\n' "$WP_SHA" "$TMP/wireproxy.tar.gz" | shasum -a 256 -c - >/dev/null
  tar -xzf "$TMP/wireproxy.tar.gz" -C "$INSTALL_DIR/bin" wireproxy
  chmod +x "$BIN"
fi
say "wireproxy: $BIN"
fi

# --------------------------------------------------------------------------
# Host files + wrapper
# --------------------------------------------------------------------------
cp "$NATIVE/host.py" "$INSTALL_DIR/host.py"
chmod +x "$INSTALL_DIR/host.py"
cp "$NATIVE/import_app_device.sh" "$INSTALL_DIR/import_app_device.sh"
chmod +x "$INSTALL_DIR/import_app_device.sh"

if [ "$USE_RUST" -eq 1 ]; then
  RUST_BIN="$ROOT/rust-helper/dist/mullvad-browser-host"
  if [ ! -x "$RUST_BIN" ]; then
    RUST_BIN="$ROOT/rust-helper/target/release/mullvad-browser-host"
  fi
  [ -x "$RUST_BIN" ] || fail "Rust host not built. Run: cd rust-helper && ./build-universal.sh"
  cp "$RUST_BIN" "$INSTALL_DIR/mullvad-browser-host"
  chmod +x "$INSTALL_DIR/mullvad-browser-host"
  # Replacing a linker-signed universal binary can leave a stale ad-hoc
  # signature that macOS kills with SIGKILL on first launch. Re-sign it in
  # place after copying.
  if command -v codesign >/dev/null 2>&1; then
    codesign --force --sign - "$INSTALL_DIR/mullvad-browser-host" >/dev/null 2>&1 || true
  fi
  cat > "$INSTALL_DIR/run_host.sh" <<EOF
#!/bin/sh
exec "$INSTALL_DIR/mullvad-browser-host" "\$@"
EOF
  say "Rust host: $INSTALL_DIR/mullvad-browser-host"
else
  PYTHON="$(find_python || true)"
  [ -n "$PYTHON" ] || fail "Python 3.8+ is required for the Python fallback. Install the Xcode command line tools (xcode-select --install) or use --rust."
  say "Python: $PYTHON"
  cat > "$INSTALL_DIR/run_host.sh" <<EOF
#!/bin/sh
exec "$PYTHON" "$INSTALL_DIR/host.py" "\$@"
EOF
  say "Python host: $INSTALL_DIR/host.py"
fi
chmod +x "$INSTALL_DIR/run_host.sh"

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
