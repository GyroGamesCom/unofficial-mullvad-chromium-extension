#!/bin/bash
# Import the WireGuard identity used by the Mullvad desktop app.
#
# The daemon stores it in /etc/mullvad-vpn/device.json with root-only
# permissions, so this script asks for sudo to read that single file. It then
# writes a minimal copy (private key + assigned addresses) to the browser
# extension's state directory. The account number and other app data are not
# copied.
set -euo pipefail

if [ "$(id -u)" = "0" ]; then
  echo "Run this script as your normal user, not with sudo. It calls sudo itself."
  exit 1
fi
if ! command -v sudo >/dev/null 2>&1; then
  echo "sudo is required to read the Mullvad app's root-only device file."
  exit 1
fi

SOURCE="${MULLVAD_APP_DEVICE_FILE:-/etc/mullvad-vpn/device.json}"
STATE_DIR="${MULLVAD_BRIDGE_STATE_DIR:-$HOME/Library/Application Support/MullvadBrowserVPN}"
TARGET="$STATE_DIR/app-device.json"
PYTHON="/usr/bin/python3"
[ -x "$PYTHON" ] || PYTHON="$(command -v python3)"

mkdir -p "$STATE_DIR"
chmod 700 "$STATE_DIR" 2>/dev/null || true

TMP="$(mktemp)"
trap 'rm -f "$TMP"' EXIT
chmod 600 "$TMP"

if [ "$SOURCE" = "/etc/mullvad-vpn/device.json" ]; then
  echo "Reading the Mullvad app device file (sudo may ask for your password)…"
  sudo cat "$SOURCE" > "$TMP"
else
  cat "$SOURCE" > "$TMP"
fi

"$PYTHON" - "$TMP" "$TARGET" "$SOURCE" <<'PY'
import base64
import json
import os
import sys

source, target, source_path = sys.argv[1], sys.argv[2], sys.argv[3]
try:
    raw = json.load(open(source, encoding="utf-8"))
except Exception as exc:
    raise SystemExit("Could not parse the device file: %s" % exc)

if raw in ("logged_out", "revoked"):
    raise SystemExit(
        "The Mullvad app is logged out. Log in to the app, keep it disconnected, "
        "then run this import again."
    )
if not isinstance(raw, dict):
    raise SystemExit("The device file has an unexpected format.")

data = raw.get("logged_in", raw)
if not isinstance(data, dict):
    raise SystemExit("The device file has an unexpected format.")

device = data.get("device", data)
if not isinstance(device, dict):
    raise SystemExit("The device file has no device object.")

wg = device.get("wg_data") or device.get("wireguard") or device
if not isinstance(wg, dict):
    raise SystemExit("The device file has no WireGuard data.")
addresses = wg.get("addresses") if isinstance(wg.get("addresses"), dict) else {}

private_key = (
    wg.get("private_key")
    or wg.get("privateKey")
    or device.get("private_key")
)
ipv4 = (
    addresses.get("ipv4_address")
    or addresses.get("ipv4")
    or device.get("ipv4_address")
)
ipv6 = (
    addresses.get("ipv6_address")
    or addresses.get("ipv6")
    or device.get("ipv6_address")
)

if not private_key:
    raise SystemExit(
        "No WireGuard private key found. Known fields: %s"
        % ", ".join(sorted(device.keys()))
    )
try:
    decoded = base64.b64decode(str(private_key), validate=True)
except Exception:
    raise SystemExit("The WireGuard private key is not valid base64.")
if len(decoded) != 32:
    raise SystemExit("The WireGuard private key has an invalid length.")

if not ipv4:
    raise SystemExit("No IPv4 address found for the app device.")

payload = {
    "private_key": private_key,
    "ipv4_address": str(ipv4),
    "ipv6_address": str(ipv6) if ipv6 else None,
    "id": device.get("id"),
    "name": device.get("name") or "Mullvad app device",
    "created": device.get("created") or wg.get("created"),
}
try:
    payload["source_mtime"] = os.stat(source_path).st_mtime
except OSError:
    payload["source_mtime"] = None

with open(target, "w", encoding="utf-8") as fh:
    json.dump(payload, fh, indent=2)
    fh.write("\n")
os.chmod(target, 0o600)
print("Imported Mullvad app device: %s" % payload["name"])
PY

echo "Saved to: $TARGET"
echo "In the extension login screen choose: Use Mullvad app device (experimental)."
echo "Do not connect the Mullvad app and the extension at the same time."
