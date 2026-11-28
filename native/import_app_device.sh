#!/bin/bash
# Import the WireGuard identity used by the Mullvad desktop app.
#
# The daemon stores it in /etc/mullvad-vpn/device.json with root-only
# permissions, so this script asks for sudo to read that single file. It then
# writes a minimal copy (private key + assigned addresses) to the browser
# extension's state directory. The account number and other app data are not
# copied.
#
# The JSON is parsed with macOS's built-in JavaScript for Automation
# (osascript -l JavaScript), so no extra runtime has to be installed.
set -euo pipefail

if [ "$(id -u)" = "0" ]; then
  echo "Run this script as your normal user, not with sudo. It calls sudo itself."
  exit 1
fi
if ! command -v sudo >/dev/null 2>&1; then
  echo "sudo is required to read the Mullvad app's root-only device file."
  exit 1
fi

# --profile <id>: the browser profile to import for (the extension shows its
# id). Without it the "default" profile gets the device, like the helper's
# own --import-app-device.
PROFILE="default"
while [ "$#" -gt 0 ]; do
  case "$1" in
    --profile)
      [ "$#" -ge 2 ] || { echo "--profile needs a browser profile id."; exit 2; }
      PROFILE="$2"
      shift 2
      ;;
    *)
      echo "Unknown option: $1 (usage: import_app_device.sh [--profile <id>])"
      exit 2
      ;;
  esac
done
# The same alphabet the helper accepts for a profile directory name.
if ! [[ "$PROFILE" =~ ^[A-Za-z0-9_-]{1,64}$ ]]; then
  echo "Invalid browser profile id."
  exit 2
fi

SOURCE="${MULLVAD_APP_DEVICE_FILE:-/etc/mullvad-vpn/device.json}"
BASE_DIR="${MULLVAD_BRIDGE_STATE_DIR:-$HOME/Library/Application Support/MullvadBrowserVPN}"
if [ "$PROFILE" = "default" ]; then
  STATE_DIR="$BASE_DIR"
else
  STATE_DIR="$BASE_DIR/profiles/$PROFILE"
fi
TARGET="$STATE_DIR/app-device.json"

mkdir -p "$STATE_DIR"
chmod 700 "$BASE_DIR" "$STATE_DIR" 2>/dev/null || true

umask 077
TMP="$(mktemp)"
trap 'rm -f "$TMP"' EXIT
chmod 600 "$TMP"

if [ "$SOURCE" = "/etc/mullvad-vpn/device.json" ]; then
  echo "Reading the Mullvad app device file (sudo may ask for your password)…"
  # The file is read as root; the copy is deliberately written as the user.
  # shellcheck disable=SC2024
  sudo cat "$SOURCE" > "$TMP"
else
  cat "$SOURCE" > "$TMP"
fi

# Prints the device name on stdout on success. Errors go to stderr with a
# non-zero exit status.
NAME="$(/usr/bin/osascript -l JavaScript - "$TMP" "$TARGET" "$SOURCE" <<'JS'
ObjC.import("Foundation");
ObjC.import("stdlib");

function fail(message) {
  console.log(message);
  $.exit(1);
}

function isObject(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

// Truthiness where empty strings, arrays and objects also count as missing,
// so a lookup falls through to the next candidate field.
function truthy(value) {
  if (value === null || value === undefined || value === false || value === 0 || value === "") {
    return false;
  }
  if (Array.isArray(value)) {
    return value.length > 0;
  }
  if (isObject(value)) {
    return Object.keys(value).length > 0;
  }
  return true;
}

function first() {
  for (var i = 0; i < arguments.length; i++) {
    if (truthy(arguments[i])) {
      return arguments[i];
    }
  }
  return arguments.length ? arguments[arguments.length - 1] : undefined;
}

function orNull(value) {
  return value === undefined ? null : value;
}

function readText(path) {
  var text = $.NSString.stringWithContentsOfFileEncodingError(path, $.NSUTF8StringEncoding, null);
  if (text.isNil()) {
    fail("Could not read the device file.");
  }
  return ObjC.unwrap(text);
}

function sourceMtime(path) {
  var attributes = $.NSFileManager.defaultManager.attributesOfItemAtPathError(path, null);
  if (attributes.isNil()) {
    return null;
  }
  var date = attributes.objectForKey($.NSFileModificationDate);
  if (date.isNil()) {
    return null;
  }
  return date.timeIntervalSince1970;
}

function run(argv) {
  var source = argv[0], target = argv[1], sourcePath = argv[2];
  var raw;
  try {
    raw = JSON.parse(readText(source));
  } catch (error) {
    fail("Could not parse the device file: " + error);
  }

  if (raw === "logged_out" || raw === "revoked") {
    fail(
      "The Mullvad app is logged out. Log in to the app, keep it disconnected, " +
        "then run this import again."
    );
  }
  if (!isObject(raw)) {
    fail("The device file has an unexpected format.");
  }

  var data = "logged_in" in raw ? raw.logged_in : raw;
  if (!isObject(data)) {
    fail("The device file has an unexpected format.");
  }
  var device = "device" in data ? data.device : data;
  if (!isObject(device)) {
    fail("The device file has no device object.");
  }
  var wg = first(device.wg_data, device.wireguard, device);
  if (!isObject(wg)) {
    fail("The device file has no WireGuard data.");
  }
  var addresses = isObject(wg.addresses) ? wg.addresses : {};

  var privateKey = first(wg.private_key, wg.privateKey, device.private_key);
  var ipv4 = first(addresses.ipv4_address, addresses.ipv4, device.ipv4_address);
  var ipv6 = first(addresses.ipv6_address, addresses.ipv6, device.ipv6_address);

  if (!truthy(privateKey)) {
    fail("No WireGuard private key found. Known fields: " + Object.keys(device).sort().join(", "));
  }
  var decoded = $.NSData.alloc.initWithBase64EncodedStringOptions(String(privateKey), 0);
  if (decoded.isNil()) {
    fail("The WireGuard private key is not valid base64.");
  }
  if (Number(decoded.length) !== 32) {
    fail("The WireGuard private key has an invalid length.");
  }
  if (!truthy(ipv4)) {
    fail("No IPv4 address found for the app device.");
  }

  var payload = {
    private_key: privateKey,
    ipv4_address: String(ipv4),
    ipv6_address: truthy(ipv6) ? String(ipv6) : null,
    id: orNull(device.id),
    name: first(device.name, "Mullvad app device"),
    created: orNull(first(device.created, wg.created)),
    source_mtime: sourceMtime(sourcePath),
  };

  var text = $(JSON.stringify(payload, null, 2) + "\n");
  if (!text.writeToFileAtomicallyEncodingError(target, true, $.NSUTF8StringEncoding, null)) {
    fail("Could not write " + target);
  }
  return String(payload.name);
}
JS
)"
chmod 600 "$TARGET"

echo "Imported Mullvad app device: $NAME"
echo "Saved to: $TARGET"
echo "In the extension login screen choose: Use Mullvad app device (experimental)."
echo "Do not connect the Mullvad app and the extension at the same time."
