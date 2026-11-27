#!/usr/bin/env python3
"""
Native messaging host for the Unofficial Mullvad Browser VPN extension.

It talks to the Mullvad public API on behalf of the extension, keeps a
WireGuard device registered on the user's account, and runs a userspace
WireGuard tunnel (wireproxy) that exposes a local SOCKS5 proxy. Chrome is
pointed at that proxy, so only browser traffic goes through Mullvad.

This process is started and stopped by the browser through native messaging.
No root privileges are needed.
"""

import atexit
import base64
import concurrent.futures
import datetime
import json
import logging
import math
import os
import random
import re
import secrets
import shlex
import shutil
import signal
import socket
import struct
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

APP_NAME = "MullvadBrowserVPN"
HOST_VERSION = "0.6.0"
API_BASE = "https://api.mullvad.net"
USER_AGENT = "mullvad-browser-bridge/" + HOST_VERSION
MAX_DEVICES = 5
RELAY_CACHE_TTL = 6 * 60 * 60

HOME = Path.home()
STATE_DIR = Path(
    os.environ.get("MULLVAD_BRIDGE_STATE_DIR")
    or (HOME / "Library" / "Application Support" / APP_NAME)
)
STATE_FILE = STATE_DIR / "state.json"
RELAY_CACHE_FILE = STATE_DIR / "relays.json"
LATENCY_CACHE_FILE = STATE_DIR / "latency.json"
GEO_CACHE_FILE = STATE_DIR / "geo.json"
LOG_DIR = Path(
    os.environ.get("MULLVAD_BRIDGE_LOG_DIR")
    or (HOME / "Library" / "Logs" / APP_NAME)
)
LOG_FILE = LOG_DIR / "host.log"
WIREPROXY_LOG = STATE_DIR / "wireproxy.log"
WIREPROXY_CONF = STATE_DIR / "wireproxy.conf"
APP_DEVICE_FILE = STATE_DIR / "app-device.json"
APP_DEVICE_SOURCE = Path("/etc/mullvad-vpn/device.json")
BASE_DIR = Path(__file__).resolve().parent
WIREPROXY_BIN = BASE_DIR / "bin" / "wireproxy"

log = logging.getLogger("mullvad-bridge")


# --------------------------------------------------------------------------
# Errors
# --------------------------------------------------------------------------


class HostError(Exception):
    def __init__(self, message, code="ERROR"):
        super().__init__(message)
        self.code = code


# --------------------------------------------------------------------------
# Small utilities
# --------------------------------------------------------------------------


def setup_logging():
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    try:
        if LOG_FILE.exists() and LOG_FILE.stat().st_size > 1_000_000:
            os.replace(LOG_FILE, LOG_FILE.with_suffix(".log.1"))
    except OSError:
        pass
    logging.basicConfig(
        filename=str(LOG_FILE),
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(message)s",
    )


def load_state():
    try:
        with open(STATE_FILE, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        return data if isinstance(data, dict) else {}
    except FileNotFoundError:
        return {}
    except (OSError, ValueError):
        log.exception("could not read state file")
        return {}


def save_state(state):
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(STATE_DIR, 0o700)
    except OSError:
        pass
    tmp = STATE_FILE.with_suffix(".tmp")
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(state, fh, indent=2)
        fh.write("\n")
    os.chmod(tmp, 0o600)
    os.replace(tmp, STATE_FILE)


def normalize_account(value):
    account = re.sub(r"[\s-]+", "", str(value or ""))
    if not re.fullmatch(r"\d{9,20}", account):
        raise HostError(
            "Enter the account number from the Mullvad app (9-20 digits).",
            "INVALID_ACCOUNT_INPUT",
        )
    return account


def mask_account(account):
    account = str(account or "")
    return "**** " + account[-4:] if len(account) >= 4 else "****"


def parse_expiry(value):
    if value is None:
        return None
    if isinstance(value, (int, float)):
        return datetime.datetime.fromtimestamp(value, datetime.timezone.utc)
    text = str(value).strip()
    if re.fullmatch(r"\d{10,13}", text):
        stamp = int(text)
        if len(text) > 10:
            stamp = stamp / 1000.0
        return datetime.datetime.fromtimestamp(stamp, datetime.timezone.utc)
    text = text.replace("Z", "+00:00")
    # Python 3.9 only accepts up to six fractional digits.
    text = re.sub(r"(\.\d{6})\d+", r"\1", text)
    try:
        return datetime.datetime.fromisoformat(text)
    except ValueError:
        return None


def expiry_iso(value):
    parsed = parse_expiry(value)
    if parsed is None:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=datetime.timezone.utc)
    return parsed.astimezone(datetime.timezone.utc).isoformat()


def token_is_valid(state):
    expiry = parse_expiry(state.get("token_expiry"))
    if not expiry or not state.get("access_token"):
        return False
    now = datetime.datetime.now(datetime.timezone.utc)
    return expiry - now > datetime.timedelta(seconds=60)


# --------------------------------------------------------------------------
# HTTP / Mullvad API
# --------------------------------------------------------------------------


def http_json(method, path, body=None, token=None, timeout=25):
    url = path if path.startswith("http") else API_BASE + path
    data = None
    headers = {
        "Accept": "application/json",
        "User-Agent": USER_AGENT,
    }
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        headers["Content-Type"] = "application/json"
    if token:
        headers["Authorization"] = "Bearer " + token

    request = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            raw = response.read(10 * 1024 * 1024 + 1)
            if len(raw) > 10 * 1024 * 1024:
                raise HostError("Mullvad API response was too large.", "API_ERROR")
            if not raw:
                return response.status, None
            return response.status, json.loads(raw.decode("utf-8"))
    except urllib.error.HTTPError as exc:
        raw = exc.read(2000)
        try:
            payload = json.loads(raw.decode("utf-8"))
        except Exception:
            payload = {"code": "HTTP_" + str(exc.code), "error": raw.decode("utf-8", "replace")}
        return exc.code, payload
    except urllib.error.URLError as exc:
        log.warning("API connection failed: %s", exc)
        raise HostError(
            "Cannot reach api.mullvad.net. Check your internet connection and try again.",
            "NETWORK_ERROR",
        )
    except socket.timeout:
        raise HostError("The Mullvad API timed out. Try again.", "NETWORK_TIMEOUT")


def api_error_message(status, payload):
    payload = payload or {}
    code = payload.get("code") or payload.get("type") or "HTTP_" + str(status)
    detail = payload.get("detail") or payload.get("error") or payload.get("message")

    special = {
        "INVALID_ACCOUNT": "Mullvad rejected that account number. Check it in the Mullvad app.",
        "INVALID_ACCOUNT_INPUT": "Enter a valid Mullvad account number.",
        "MAX_DEVICES_REACHED": (
            "All %d device slots are in use. Revoke a device in the Mullvad app "
            "(Account -> Devices) and try again." % MAX_DEVICES
        ),
        "DEVICE_NOT_FOUND": "The extension's device no longer exists on your account.",
        "INVALID_ACCESS_TOKEN": "The Mullvad session expired. Log in again.",
        "PUBKEY_IN_USE": "That WireGuard key is already registered. Retrying with a new key.",
    }
    message = special.get(code)
    if not message:
        if detail:
            message = str(detail)
        else:
            message = "Mullvad API error (%s, HTTP %s)." % (code, status)
    return code, message


def api_call(method, path, body=None, auth=True, retry=True, timeout=25):
    state = load_state()
    token = None
    if auth:
        token = ensure_token(state)

    status, payload = http_json(method, path, body=body, token=token, timeout=timeout)
    if 200 <= status < 300:
        return payload

    code, message = api_error_message(status, payload)
    if auth and retry and status == 401:
        log.info("access token rejected, refreshing")
        state["access_token"] = None
        state["token_expiry"] = None
        save_state(state)
        return api_call(method, path, body=body, auth=True, retry=False, timeout=timeout)
    raise HostError(message, code)


def ensure_token(state=None, force=False):
    state = state if state is not None else load_state()
    if not force and token_is_valid(state):
        return state["access_token"]

    account = state.get("account_number")
    if not account:
        raise HostError("Log in with your Mullvad account first.", "NOT_LOGGED_IN")

    log.info("requesting access token for %s", mask_account(account))
    status, payload = http_json(
        "POST", "/auth/v1/token", body={"account_number": account}, timeout=25
    )
    if status not in (200, 201):
        code, message = api_error_message(status, payload)
        raise HostError(message, code)

    state["access_token"] = payload.get("access_token")
    state["token_expiry"] = payload.get("expiry")
    save_state(state)
    if not state["access_token"]:
        raise HostError("Mullvad returned an empty access token.", "API_ERROR")
    return state["access_token"]


def get_devices(state=None):
    payload = api_call("GET", "/accounts/v1/devices", auth=True)
    if not isinstance(payload, list):
        raise HostError("Unexpected device list from Mullvad.", "API_ERROR")
    return payload


# --------------------------------------------------------------------------
# X25519 (RFC 7748), so the host has no Python package dependencies
# --------------------------------------------------------------------------

P = 2**255 - 19
A24 = 121665
BASE_POINT = b"\x09" + b"\x00" * 31


def _clamp(scalar):
    value = bytearray(scalar)
    value[0] &= 248
    value[31] &= 127
    value[31] |= 64
    return int.from_bytes(value, "little")


def x25519(private_key, public_key):
    k = _clamp(private_key)
    u = int.from_bytes(public_key, "little") & ((1 << 255) - 1)
    x1 = u
    x2, z2 = 1, 0
    x3, z3 = u, 1
    swap = 0
    for bit_index in range(254, -1, -1):
        bit = (k >> bit_index) & 1
        swap ^= bit
        if swap:
            x2, x3 = x3, x2
            z2, z3 = z3, z2
        swap = bit
        a = (x2 + z2) % P
        aa = a * a % P
        b = (x2 - z2) % P
        bb = b * b % P
        e = (aa - bb) % P
        c = (x3 + z3) % P
        d = (x3 - z3) % P
        da = d * a % P
        cb = c * b % P
        x3 = pow(da + cb, 2, P)
        z3 = x1 * pow(da - cb, 2, P) % P
        x2 = aa * bb % P
        z2 = e * (aa + A24 * e) % P
    if swap:
        x2, x3 = x3, x2
        z2, z3 = z3, z2
    return (x2 * pow(z2, P - 2, P) % P).to_bytes(32, "little")


def generate_wireguard_keypair():
    private_raw = secrets.token_bytes(32)
    public_raw = x25519(private_raw, BASE_POINT)
    return (
        base64.b64encode(private_raw).decode("ascii"),
        base64.b64encode(public_raw).decode("ascii"),
    )


# --------------------------------------------------------------------------
# Devices
# --------------------------------------------------------------------------


def ensure_device(state, token):
    device = state.get("device")
    if (
        isinstance(device, dict)
        and device.get("private_key")
        and device.get("public_key")
        and device.get("ipv4_address")
    ):
        return device

    # Check the slot limit before asking the API to create a device. This gives
    # a clearer error than the API's MAX_DEVICES_REACHED response.
    devices = get_devices(state)
    if len(devices) >= MAX_DEVICES:
        raise HostError(
            "All %d device slots are in use. Revoke a device in the Mullvad app "
            "(Account -> Devices) and try again." % MAX_DEVICES,
            "MAX_DEVICES_REACHED",
        )

    log.info("registering a new WireGuard device on the account")
    for attempt in (1, 2):
        private_key, public_key = generate_wireguard_keypair()
        status, payload = http_json(
            "POST",
            "/accounts/v1/devices",
            body={"pubkey": public_key, "hijack_dns": False},
            token=token,
        )
        if status in (200, 201):
            device = {
                "id": payload.get("id"),
                "name": payload.get("name"),
                "private_key": private_key,
                "public_key": public_key,
                "ipv4_address": payload.get("ipv4_address"),
                "ipv6_address": payload.get("ipv6_address"),
                "hijack_dns": bool(payload.get("hijack_dns")),
                "created": payload.get("created"),
            }
            state["device"] = device
            save_state(state)
            log.info("registered device %s (%s)", device.get("name"), device.get("id"))
            return device

        code, message = api_error_message(status, payload)
        if code == "PUBKEY_IN_USE" and attempt == 1:
            log.info("public key collision, generating another key")
            continue
        raise HostError(message, code)

    raise HostError("Could not register a WireGuard device.", "DEVICE_ERROR")


def device_summary(state, devices):
    device = state.get("device") or {}
    device_ids = {d.get("id") for d in devices if isinstance(d, dict)}
    present = bool(device.get("id") and device.get("id") in device_ids)
    return {
        "device_name": device.get("name") if present else None,
        "device_count": len(devices),
        "max_devices": MAX_DEVICES,
        "has_extension_device": present,
    }


def find_mullvad_cli():
    candidates = [
        "/usr/local/bin/mullvad",
        "/opt/homebrew/bin/mullvad",
        str(shutil.which("mullvad") or ""),
    ]
    return next((path for path in candidates if path and Path(path).exists()), None)


def mullvad_status_text():
    cli = find_mullvad_cli()
    if not cli:
        return None
    try:
        result = subprocess.run(
            [cli, "status"],
            capture_output=True,
            text=True,
            timeout=10,
        )
        return (result.stdout or "") + (result.stderr or "")
    except Exception:
        return None


def app_is_connected():
    text = mullvad_status_text()
    if not text:
        return False
    first = text.strip().splitlines()[0] if text.strip() else ""
    return first.startswith("Connected") or first.startswith("Connecting")


def app_is_logged_out():
    cli = find_mullvad_cli()
    if not cli:
        return False
    try:
        result = subprocess.run(
            [cli, "account", "get"],
            capture_output=True,
            text=True,
            timeout=10,
        )
        text = (result.stdout or "") + (result.stderr or "")
        return "Not logged in" in text
    except Exception:
        return False


def load_app_device():
    try:
        with open(APP_DEVICE_FILE, "r", encoding="utf-8") as fh:
            data = json.load(fh)
    except FileNotFoundError:
        raise HostError(
            "No imported Mullvad app device. Run native/import_app_device.sh first.",
            "APP_DEVICE_MISSING",
        )
    except (OSError, ValueError) as exc:
        raise HostError("Could not read the imported app device: " + str(exc), "APP_DEVICE_INVALID")

    if not isinstance(data, dict):
        raise HostError("The imported app device has an invalid format.", "APP_DEVICE_INVALID")
    private_key = data.get("private_key")
    try:
        raw_private = base64.b64decode(str(private_key), validate=True)
    except Exception:
        raise HostError("The imported app device has an invalid private key.", "APP_DEVICE_INVALID")
    if len(raw_private) != 32:
        raise HostError("The imported app device has an invalid private key.", "APP_DEVICE_INVALID")

    ipv4 = data.get("ipv4_address") or ""
    ipv6 = data.get("ipv6_address") or ""
    if ipv4 and "/" not in str(ipv4):
        ipv4 = str(ipv4) + "/32"
    if ipv6 and "/" not in str(ipv6):
        ipv6 = str(ipv6) + "/128"
    if not ipv4:
        raise HostError("The imported app device has no IPv4 address.", "APP_DEVICE_INVALID")

    public_key = data.get("public_key")
    if not public_key:
        public_key = base64.b64encode(x25519(raw_private, BASE_POINT)).decode("ascii")

    return {
        "id": data.get("id"),
        "name": data.get("name") or "Mullvad app device",
        "private_key": private_key,
        "public_key": public_key,
        "ipv4_address": ipv4,
        "ipv6_address": ipv6 or None,
        "created": data.get("created"),
        "source": "mullvad-app",
    }


def app_device_source_mtime():
    try:
        return os.stat(APP_DEVICE_SOURCE).st_mtime
    except OSError:
        return None


def app_public_key_from_cli():
    cli = find_mullvad_cli()
    if not cli:
        return None
    try:
        result = subprocess.run(
            [cli, "tunnel", "get"],
            capture_output=True,
            text=True,
            timeout=10,
        )
    except Exception:
        return None
    text = (result.stdout or "") + (result.stderr or "")
    match = re.search(r"Public key:\s+([A-Za-z0-9+/=]+)", text)
    return match.group(1) if match else None


def app_device_imported_public_key():
    try:
        with open(APP_DEVICE_FILE, "r", encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict):
        return None
    public_key = data.get("public_key")
    if public_key:
        return public_key
    try:
        raw_private = base64.b64decode(str(data.get("private_key")), validate=True)
        if len(raw_private) != 32:
            return None
        return base64.b64encode(x25519(raw_private, BASE_POINT)).decode("ascii")
    except Exception:
        return None


def app_device_is_stale():
    if not APP_DEVICE_FILE.exists():
        return True
    imported_public = app_device_imported_public_key()
    current_public = app_public_key_from_cli()
    if imported_public and current_public:
        return imported_public != current_public
    try:
        with open(APP_DEVICE_FILE, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        imported_mtime = float(data.get("source_mtime") or 0)
    except (OSError, ValueError, TypeError):
        return True
    source_mtime = app_device_source_mtime()
    if source_mtime is not None:
        return source_mtime > imported_mtime + 2
    return False


def parse_app_device_raw(raw_text):
    try:
        raw = json.loads(raw_text)
    except ValueError as exc:
        raise HostError(
            "Could not parse the Mullvad app device file: " + str(exc),
            "APP_DEVICE_INVALID",
        )
    if raw in ("logged_out", "revoked"):
        raise HostError(
            "The Mullvad app is logged out. Log in to the app, keep it "
            "disconnected, and try again.",
            "APP_LOGGED_OUT",
        )
    if not isinstance(raw, dict):
        raise HostError("The Mullvad app device file has an unexpected format.", "APP_DEVICE_INVALID")
    data = raw.get("logged_in", raw)
    if not isinstance(data, dict):
        raise HostError("The Mullvad app device file has an unexpected format.", "APP_DEVICE_INVALID")
    device = data.get("device", data)
    if not isinstance(device, dict):
        raise HostError("The Mullvad app device file has no device object.", "APP_DEVICE_INVALID")
    wg = device.get("wg_data") or device.get("wireguard") or device
    if not isinstance(wg, dict):
        raise HostError("The Mullvad app device file has no WireGuard data.", "APP_DEVICE_INVALID")
    addresses = wg.get("addresses") if isinstance(wg.get("addresses"), dict) else {}

    private_key = wg.get("private_key") or wg.get("privateKey") or device.get("private_key")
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
    if not private_key or not ipv4:
        raise HostError(
            "The Mullvad app device file is missing the private key or IPv4 address.",
            "APP_DEVICE_INVALID",
        )
    try:
        decoded = base64.b64decode(str(private_key), validate=True)
    except Exception:
        raise HostError("The Mullvad app device key is not valid base64.", "APP_DEVICE_INVALID")
    if len(decoded) != 32:
        raise HostError("The Mullvad app device key has an invalid length.", "APP_DEVICE_INVALID")

    return {
        "private_key": private_key,
        "ipv4_address": str(ipv4),
        "ipv6_address": str(ipv6) if ipv6 else None,
        "id": device.get("id"),
        "name": device.get("name") or "Mullvad app device",
        "created": device.get("created") or wg.get("created"),
    }


def write_app_device(payload):
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(STATE_DIR, 0o700)
    except OSError:
        pass
    tmp = APP_DEVICE_FILE.with_suffix(".tmp")
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(payload, fh, indent=2)
        fh.write("\n")
    os.chmod(tmp, 0o600)
    os.replace(tmp, APP_DEVICE_FILE)


def read_app_device_with_admin_auth():
    """Run a fixed `cat` of the root-only app device file via macOS auth."""
    command = "/bin/cat " + shlex.quote(str(APP_DEVICE_SOURCE))
    try:
        result = subprocess.run(
            [
                "/usr/bin/osascript",
                "-e",
                "on run argv",
                "-e",
                "do shell script (item 1 of argv) with administrator privileges",
                "-e",
                "end run",
                "--",
                command,
            ],
            capture_output=True,
            text=True,
            timeout=150,
        )
    except subprocess.TimeoutExpired:
        raise HostError(
            "macOS authorization timed out. Run native/import_app_device.sh manually.",
            "APP_AUTH_FAILED",
        )
    except Exception as exc:
        raise HostError(
            "Could not ask macOS for authorization: " + str(exc),
            "APP_AUTH_FAILED",
        )
    if result.returncode != 0 or not result.stdout.strip():
        detail = (result.stderr or "").strip()
        raise HostError(
            "macOS authorization was cancelled or failed."
            + (" " + detail if detail else "")
            + " You can run native/import_app_device.sh manually.",
            "APP_AUTH_FAILED",
        )
    return result.stdout


def ensure_app_device_fresh():
    if not app_device_is_stale():
        return load_app_device()
    if app_is_logged_out():
        raise HostError(
            "The Mullvad app is logged out. Log in to the app, keep it "
            "disconnected, and try again.",
            "APP_LOGGED_OUT",
        )
    raw = read_app_device_with_admin_auth()
    payload = parse_app_device_raw(raw)
    payload["source_mtime"] = app_device_source_mtime() or time.time()
    write_app_device(payload)
    log.info("refreshed imported Mullvad app device %s", payload.get("name"))
    return load_app_device()


def app_device_account_payload(state):
    device = state.get("device") or {}
    return {
        "logged_in": True,
        "masked_account": "Mullvad app device",
        "account_expiry": None,
        "token_expiry": None,
        "device_name": device.get("name"),
        "device_count": 1,
        "max_devices": 1,
        "has_extension_device": True,
        "source": "mullvad-app",
        "experimental": True,
        "app_connected": app_is_connected(),
    }


def account_payload(state, devices=None):
    if state.get("device_source") == "mullvad-app":
        return app_device_account_payload(state)
    if devices is None:
        devices = get_devices(state)

    # If the extension's device was revoked elsewhere, forget it and create a
    # fresh one on the next connect.
    device = state.get("device")
    device_ids = {d.get("id") for d in devices if isinstance(d, dict)}
    if device and device.get("id") not in device_ids:
        log.info("stored device is no longer on the account, clearing it")
        state.pop("device", None)
        save_state(state)

    account_expiry = None
    try:
        data = api_call("GET", "/accounts/v1/accounts/me", auth=True)
        if isinstance(data, dict):
            account_expiry = expiry_iso(data.get("expiry"))
    except HostError as exc:
        log.warning("could not fetch account expiry: %s", exc)

    payload = {
        "logged_in": bool(state.get("account_number")),
        "masked_account": mask_account(state.get("account_number")),
        "token_expiry": expiry_iso(state.get("token_expiry")),
        "account_expiry": account_expiry,
    }
    payload.update(device_summary(state, devices))
    return payload


# --------------------------------------------------------------------------
# Relay list and selection
# --------------------------------------------------------------------------


def fetch_relay_list(force=False):
    if not force and RELAY_CACHE_FILE.exists():
        try:
            age = time.time() - RELAY_CACHE_FILE.stat().st_mtime
            if age < RELAY_CACHE_TTL:
                with open(RELAY_CACHE_FILE, "r", encoding="utf-8") as fh:
                    return json.load(fh)
        except (OSError, ValueError):
            pass

    log.info("downloading relay list")
    status, payload = http_json("GET", "/app/v1/relays", timeout=30)
    if status != 200 or not isinstance(payload, dict):
        code, message = api_error_message(status, payload)
        raise HostError(message, code)
    if "wireguard" not in payload or "locations" not in payload:
        raise HostError("The Mullvad relay list had an unexpected format.", "API_ERROR")

    STATE_DIR.mkdir(parents=True, exist_ok=True)
    tmp = RELAY_CACHE_FILE.with_suffix(".tmp")
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(payload, fh)
    os.chmod(tmp, 0o600)
    os.replace(tmp, RELAY_CACHE_FILE)
    return payload


def active_relays(relay_list):
    relays = relay_list.get("wireguard", {}).get("relays", [])
    return [r for r in relays if r.get("active") and r.get("public_key") and r.get("ipv4_addr_in")]


def servers_payload(relay_list):
    locations = relay_list.get("locations", {})
    counts = {}
    for relay in active_relays(relay_list):
        location = str(relay.get("location", "")).lower()
        counts[location] = counts.get(location, 0) + 1

    countries = {}
    for code, info in locations.items():
        if not isinstance(info, dict) or "-" not in code:
            continue
        country_code, city_code = code.split("-", 1)
        count = counts.get(code, 0)
        if count == 0:
            continue
        country = countries.setdefault(
            country_code,
            {
                "code": country_code,
                "name": info.get("country", country_code.upper()),
                "cities": [],
            },
        )
        country["cities"].append(
            {
                "code": city_code,
                "name": info.get("city", city_code.upper()),
                "relay_count": count,
            }
        )

    result = []
    for country in countries.values():
        country["cities"].sort(key=lambda c: c["name"].lower())
        country["relay_count"] = sum(c["relay_count"] for c in country["cities"])
        result.append(country)
    result.sort(key=lambda c: c["name"].lower())

    return {
        "countries": result,
        "relay_count": sum(c["relay_count"] for c in result),
        "updated_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
    }


def pick_relay(relay_list, country, city):
    country = (country or "auto").lower()
    city = (city or "auto").lower()
    relays = active_relays(relay_list)

    if country != "auto":
        relays = [
            r
            for r in relays
            if str(r.get("location", "")).lower().split("-")[0] == country
        ]
    if city != "auto":
        wanted = country + "-" + city
        relays = [r for r in relays if str(r.get("location", "")).lower() == wanted]

    if not relays:
        raise HostError(
            "No active Mullvad relays match that location. Pick another country or city.",
            "NO_RELAYS",
        )

    weights = []
    for relay in relays:
        try:
            weights.append(max(1, int(relay.get("weight", 100))))
        except (TypeError, ValueError):
            weights.append(100)
    return random.choices(relays, weights=weights, k=1)[0]


# --------------------------------------------------------------------------
# Automatic relay selection: nearest relays by latency / geography
# --------------------------------------------------------------------------


def _load_json_cache(path, ttl):
    try:
        if path.exists() and time.time() - path.stat().st_mtime < ttl:
            with open(path, "r", encoding="utf-8") as fh:
                data = json.load(fh)
            return data if isinstance(data, dict) else None
    except (OSError, ValueError):
        pass
    return None


def _save_json_cache(path, payload):
    try:
        STATE_DIR.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(".tmp")
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(payload, fh)
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    except OSError:
        log.exception("could not write cache %s", path)


def _haversine_km(lat1, lon1, lat2, lon2):
    radius = 6371.0
    phi1, phi2 = math.radians(lat1), math.radians(lat2)
    dphi = math.radians(lat2 - lat1)
    dlambda = math.radians(lon2 - lon1)
    a = (
        math.sin(dphi / 2) ** 2
        + math.cos(phi1) * math.cos(phi2) * math.sin(dlambda / 2) ** 2
    )
    return 2 * radius * math.asin(min(1.0, math.sqrt(a)))


def user_geo():
    """Approximate location from Mullvad's own am.i.mullvad.net endpoint."""
    cached = _load_json_cache(GEO_CACHE_FILE, 60 * 60)
    if cached and cached.get("latitude") is not None:
        return cached
    try:
        status, payload = http_json(
            "GET", "https://am.i.mullvad.net/json", timeout=10
        )
        if status == 200 and isinstance(payload, dict) and payload.get("latitude") is not None:
            geo = {
                "latitude": float(payload["latitude"]),
                "longitude": float(payload["longitude"]),
                "country": payload.get("country"),
                "city": payload.get("city"),
            }
            _save_json_cache(GEO_CACHE_FILE, geo)
            return geo
    except Exception as exc:  # noqa: BLE001 - auto selection must degrade gracefully
        log.info("could not determine approximate location: %s", exc)
    return None


def _ping_ms(ip, wait_ms=700):
    try:
        result = subprocess.run(
            [
                "ping",
                "-c",
                "1",
                "-W",
                str(wait_ms),
                "-t",
                "1",
                str(ip),
            ],
            capture_output=True,
            text=True,
            timeout=(wait_ms / 1000.0) + 2.0,
        )
        match = re.search(r"time=([\d.]+)\s*ms", result.stdout)
        return float(match.group(1)) if match else None
    except Exception:
        return None


def _relay_distance(relay, geo, locations):
    if not geo:
        return float("inf")
    info = locations.get(str(relay.get("location", "")).lower())
    if not isinstance(info, dict) or "latitude" not in info:
        return float("inf")
    try:
        return _haversine_km(
            geo["latitude"],
            geo["longitude"],
            float(info["latitude"]),
            float(info["longitude"]),
        )
    except (TypeError, ValueError):
        return float("inf")


def _local_country_code(relay_list, geo):
    if not geo or not geo.get("country"):
        return None
    target = str(geo["country"]).strip().lower()
    for code, info in relay_list.get("locations", {}).items():
        if isinstance(info, dict) and str(info.get("country", "")).strip().lower() == target:
            return str(code).split("-")[0]
    return None


def _measure_relays(candidates, results):
    todo = [relay for relay in candidates if results.get(relay.get("hostname")) is None]
    if not todo:
        return results
    log.info("measuring latency for %d relays", len(todo))
    with concurrent.futures.ThreadPoolExecutor(max_workers=min(16, len(todo))) as pool:
        futures = {
            pool.submit(_ping_ms, relay.get("ipv4_addr_in")): relay.get("hostname")
            for relay in todo
        }
        for future in concurrent.futures.as_completed(futures):
            hostname = futures[future]
            try:
                latency = future.result()
            except Exception:
                latency = None
            if latency is not None:
                results[hostname] = round(latency, 1)
    return results


def _best_candidate(candidates, results):
    best_relay = None
    best_latency = None
    for relay in candidates:
        latency = results.get(relay.get("hostname"))
        if latency is None:
            continue
        if best_latency is None or latency < best_latency:
            best_relay = relay
            best_latency = latency
    return best_relay, best_latency


def _store_latency_results(relays, results):
    active_hosts = {relay.get("hostname") for relay in relays}
    filtered = {key: value for key, value in results.items() if key in active_hosts}
    _save_json_cache(
        LATENCY_CACHE_FILE,
        {"results": filtered, "updated_at": time.time()},
    )
    return filtered


def pick_fast_relay(relay_list, prefer_local=True):
    """Pick a nearby relay, measuring ICMP latency for a small candidate set.

    With prefer_local, relays in the person's country are tried first. If none
    answer, it falls back to the nearest countries by geography.
    Returns (relay, latency_ms).
    """
    relays = active_relays(relay_list)
    if not relays:
        raise HostError("The relay list is empty. Refresh it and try again.", "NO_RELAYS")

    locations = relay_list.get("locations", {})
    geo = user_geo()
    cache = _load_json_cache(LATENCY_CACHE_FILE, 10 * 60) or {"results": {}}
    results = cache.get("results") if isinstance(cache.get("results"), dict) else {}

    if prefer_local:
        local_code = _local_country_code(relay_list, geo)
        if local_code:
            local_relays = [
                relay
                for relay in relays
                if str(relay.get("location", "")).lower().split("-")[0] == local_code
            ]
            if local_relays:
                local_relays.sort(
                    key=lambda relay: _relay_distance(relay, geo, locations)
                )
                local_candidates = local_relays[:16]
                _measure_relays(local_candidates, results)
                best_relay, best_latency = _best_candidate(local_candidates, results)
                if best_relay is not None:
                    results = _store_latency_results(relays, results)
                    log.info(
                        "local automatic relay: %s (%s ms, country %s)",
                        best_relay.get("hostname"),
                        best_latency,
                        local_code,
                    )
                    return best_relay, best_latency
                log.info(
                    "no local relay in %s replied, falling back to nearby countries",
                    local_code,
                )

    # One relay per country, preferring the closest city when we know where we are.
    per_country = {}
    for relay in relays:
        country = str(relay.get("location", "")).lower().split("-")[0]
        distance = _relay_distance(relay, geo, locations)
        current = per_country.get(country)
        if current is None or distance < current[0]:
            per_country[country] = (distance, relay)

    candidates = [item[1] for item in per_country.values()]
    if geo:
        candidates.sort(key=lambda relay: _relay_distance(relay, geo, locations))
        candidates = candidates[:16]
    else:
        random.shuffle(candidates)

    _measure_relays(candidates, results)
    best_relay, best_latency = _best_candidate(candidates, results)

    if best_relay is None:
        # No ICMP replies: use the geographically closest relay, or random.
        best_relay = candidates[0] if candidates else pick_relay(relay_list, "auto", "auto")
        log.info("no ping replies, falling back to %s", best_relay.get("hostname"))

    results = _store_latency_results(relays, results)
    log.info(
        "automatic relay: %s (%s ms)",
        best_relay.get("hostname"),
        "?" if best_latency is None else best_latency,
    )
    return best_relay, best_latency


def relay_port(relay_list):
    ranges = relay_list.get("wireguard", {}).get("port_ranges") or [[51820, 51820]]
    valid = []
    for pair in ranges:
        try:
            low, high = int(pair[0]), int(pair[1])
        except (TypeError, ValueError, IndexError):
            continue
        if 1 <= low <= high <= 65535:
            valid.append((low, high))
    if not valid:
        return 51820
    low, high = random.choices(valid, weights=[h - l + 1 for l, h in valid], k=1)[0]
    return random.randint(low, high)


def relay_description(relay_list, relay, latency_ms=None):
    locations = relay_list.get("locations", {})
    location = str(relay.get("location", "")).lower()
    info = locations.get(location, {})
    description = {
        "hostname": relay.get("hostname"),
        "country": info.get("country"),
        "city": info.get("city"),
        "location": location,
        "ipv4": relay.get("ipv4_addr_in"),
        "public_key": relay.get("public_key"),
    }
    if latency_ms is not None:
        description["latency_ms"] = latency_ms
    return description


# --------------------------------------------------------------------------
# Tunnel process
# --------------------------------------------------------------------------


def find_free_port():
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]
    finally:
        sock.close()


def _process_matches(pid, needle):
    try:
        output = subprocess.check_output(
            ["ps", "-p", str(pid), "-o", "command="],
            stderr=subprocess.DEVNULL,
            timeout=3,
        ).decode("utf-8", "replace")
        return needle in output
    except Exception:
        return False


def _alive(pid):
    if not pid:
        return False
    try:
        os.kill(int(pid), 0)
    except (OSError, ValueError):
        return False
    return True


def stop_tunnel(state, save=True):
    connection = state.get("connection") if isinstance(state, dict) else None
    if isinstance(connection, dict):
        pid = connection.get("pid")
        if pid and _alive(pid):
            # Only kill a process that is actually our wireproxy instance.
            if _process_matches(pid, "wireproxy"):
                try:
                    os.killpg(int(pid), signal.SIGTERM)
                except OSError:
                    try:
                        os.kill(int(pid), signal.SIGTERM)
                    except OSError:
                        pass
                deadline = time.time() + 5
                while time.time() < deadline and _alive(pid):
                    time.sleep(0.1)
                if _alive(pid):
                    try:
                        os.killpg(int(pid), signal.SIGKILL)
                    except OSError:
                        pass
            else:
                log.warning("pid %s is no longer wireproxy, not killing it", pid)
        if state is not None:
            state.pop("connection", None)
            if save:
                save_state(state)

    try:
        if WIREPROXY_CONF.exists():
            WIREPROXY_CONF.unlink()
    except OSError:
        log.exception("could not remove wireproxy config")


def cleanup_stale_tunnel():
    """If a previous host was killed without cleanup, do not leave a tunnel up."""
    state = load_state()
    if state.get("connection"):
        log.info("cleaning up a tunnel left by an earlier helper process")
        stop_tunnel(state)


def write_config(state, relay_list, relay, proxy_port):
    device = state.get("device") or {}
    endpoint = "%s:%d" % (relay["ipv4_addr_in"], relay_port(relay_list))
    addresses = [device.get("ipv4_address")]
    if device.get("ipv6_address"):
        addresses.append(device.get("ipv6_address"))
    if not addresses[0]:
        raise HostError("The registered device has no WireGuard address.", "DEVICE_ERROR")

    lines = [
        "[Interface]",
    ]
    for address in addresses:
        lines.append("Address = " + str(address))
    lines += [
        "PrivateKey = " + device["private_key"],
        "DNS = 10.64.0.1",
        "MTU = 1380",
        "",
        "[Peer]",
        "PublicKey = " + relay["public_key"],
        "Endpoint = " + endpoint,
        "AllowedIPs = 0.0.0.0/0" + (", ::/0" if device.get("ipv6_address") else ""),
        "PersistentKeepalive = 25",
        "",
        "[Socks5]",
        "BindAddress = 127.0.0.1:%d" % proxy_port,
        "",
    ]

    STATE_DIR.mkdir(parents=True, exist_ok=True)
    with open(WIREPROXY_CONF, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines))
    os.chmod(WIREPROXY_CONF, 0o600)
    return endpoint


def _health_probe(proxy_port, timeout=12):
    """Open a TCP connection through the SOCKS5 proxy and fetch a tiny page."""
    deadline = time.time() + timeout
    last_error = None
    targets = [("1.1.1.1", 80, "one.one.one.one"), ("8.8.8.8", 80, "dns.google")]
    for host, port, host_header in targets:
        try:
            sock = socket.create_connection(("127.0.0.1", proxy_port), timeout=4)
            sock.settimeout(max(2, min(6, deadline - time.time())))
            try:
                sock.sendall(b"\x05\x01\x00")
                reply = sock.recv(2)
                if reply != b"\x05\x00":
                    raise OSError("SOCKS5 greeting failed")
                sock.sendall(
                    b"\x05\x01\x00\x01" + socket.inet_aton(host) + struct.pack(">H", port)
                )
                reply = sock.recv(4)
                if len(reply) < 4 or reply[1] != 0:
                    raise OSError("SOCKS5 connect failed")
                atyp = reply[3]
                if atyp == 1:
                    sock.recv(4 + 2)
                elif atyp == 4:
                    sock.recv(16 + 2)
                elif atyp == 3:
                    length = sock.recv(1)
                    sock.recv(length[0] + 2)
                request = (
                    "HEAD / HTTP/1.0\r\nHost: %s\r\nUser-Agent: mullvad-bridge\r\n\r\n"
                    % host_header
                )
                sock.sendall(request.encode("ascii"))
                data = sock.recv(64)
                if data.startswith(b"HTTP/"):
                    return True
                raise OSError("no HTTP response through tunnel")
            finally:
                sock.close()
        except Exception as exc:  # noqa: BLE001 - probe tries several targets
            last_error = exc
            continue
    log.warning("tunnel health probe failed: %s", last_error)
    return False


def start_wireproxy(replay_log=True):
    if not WIREPROXY_BIN.exists():
        raise HostError(
            "The wireproxy helper is missing. Run native/install.sh again.",
            "MISSING_WIREPROXY",
        )
    if not os.access(str(WIREPROXY_BIN), os.X_OK):
        raise HostError(
            "The wireproxy helper is not executable. Run: chmod +x native/bin/wireproxy",
            "MISSING_WIREPROXY",
        )

    log_fh = open(WIREPROXY_LOG, "w", encoding="utf-8") if replay_log else open(
        WIREPROXY_LOG, "a", encoding="utf-8"
    )
    try:
        process = subprocess.Popen(
            [str(WIREPROXY_BIN), "-c", str(WIREPROXY_CONF)],
            stdin=subprocess.DEVNULL,
            stdout=log_fh,
            stderr=subprocess.STDOUT,
            start_new_session=True,
            close_fds=True,
        )
    finally:
        log_fh.close()
    return process


def wireproxy_log_tail(limit=900):
    try:
        text = WIREPROXY_LOG.read_text(encoding="utf-8", errors="replace")
        return text[-limit:].strip()
    except OSError:
        return ""


def wireproxy_error_summary(limit=320):
    """Turn wireproxy's debug spam into one short, useful line."""
    text = wireproxy_log_tail(8000)
    lines = []
    for raw in text.splitlines():
        line = re.sub(
            r"^DEBUG: \d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2} ", "", raw.strip()
        )
        if line:
            lines.append(line)
    interesting = [
        line
        for line in lines
        if any(
            key in line.lower()
            for key in ("handshake did not complete", "failed", "error", "refused", "timeout")
        )
    ]
    chosen = interesting[-2:] if interesting else lines[-2:]
    return " | ".join(chosen)[:limit]


def cmd_connect(args):
    state = load_state()
    source = state.get("device_source")
    if source == "mullvad-app":
        if app_is_connected():
            raise HostError(
                "The Mullvad desktop app is connected. Disconnect it in the app first; "
                "the extension and the app cannot use the same device at the same time.",
                "APP_CONNECTED",
            )
        if app_is_logged_out():
            raise HostError(
                "The Mullvad app is logged out, so its device was removed. Log in to "
                "the app and run the import script again.",
                "APP_LOGGED_OUT",
            )
    elif not state.get("account_number"):
        raise HostError("Log in with your Mullvad account first.", "NOT_LOGGED_IN")

    country = str(args.get("country") or "auto").lower()
    city = str(args.get("city") or "auto").lower()

    # Drop any existing tunnel before starting a new one.
    stop_tunnel(state)

    if source == "mullvad-app":
        device = ensure_app_device_fresh()
        state["device"] = device
        save_state(state)
        log.info("starting with imported Mullvad app device %s", device.get("name"))
    else:
        token = ensure_token(state)
        device = ensure_device(state, token)
    relay_list = fetch_relay_list(force=bool(args.get("refresh")))
    latency_ms = None
    if country == "auto" and city == "auto":
        relay, latency_ms = pick_fast_relay(
            relay_list, prefer_local=bool(args.get("prefer_local", True))
        )
    else:
        relay = pick_relay(relay_list, country, city)
    proxy_port = find_free_port()
    endpoint = write_config(state, relay_list, relay, proxy_port)

    log.info(
        "starting tunnel to %s via %s, local SOCKS5 port %d",
        relay.get("hostname"),
        endpoint,
        proxy_port,
    )
    process = start_wireproxy()

    # Wait for the SOCKS listener, then prove that traffic actually flows.
    deadline = time.time() + 8
    while time.time() < deadline:
        if process.poll() is not None:
            summary = wireproxy_error_summary()
            raise HostError(
                "wireproxy exited while starting. "
                + (summary or "Run the installer again and check the helper log."),
                "TUNNEL_FAILED",
            )
        try:
            probe = socket.create_connection(("127.0.0.1", proxy_port), timeout=0.5)
            probe.close()
            break
        except OSError:
            time.sleep(0.15)

    if not _health_probe(proxy_port):
        summary = wireproxy_error_summary()
        try:
            os.killpg(process.pid, signal.SIGTERM)
        except OSError:
            pass
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except OSError:
                pass
        raise HostError(
            "The WireGuard tunnel did not come up. Try another relay or check your "
            "network."
            + (" Last helper log: " + summary if summary else ""),
            "TUNNEL_FAILED",
        )

    description = relay_description(relay_list, relay, latency_ms)
    connection = {
        "pid": process.pid,
        "proxy_port": proxy_port,
        "relay": description,
        "endpoint": endpoint,
        "started_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
    }
    state["connection"] = connection
    state["last_location"] = {"country": country, "city": city}
    state["last_error"] = None
    save_state(state)

    return {
        "connected": True,
        "relay": description,
        "proxy": {"host": "127.0.0.1", "port": proxy_port},
        "device_name": device.get("name"),
    }


def cmd_disconnect(_args):
    state = load_state()
    stop_tunnel(state)
    state["last_error"] = None
    save_state(state)
    return {"connected": False}


def cmd_status(_args):
    state = load_state()
    app_mode = state.get("device_source") == "mullvad-app"
    logged_in = bool(state.get("account_number")) or app_mode
    connection = state.get("connection")
    if not isinstance(connection, dict):
        return {
            "status": "disconnected",
            "logged_in": logged_in,
            "device_source": state.get("device_source"),
            "app_connected": app_is_connected() if app_mode else False,
        }

    pid = connection.get("pid")
    if not _alive(pid) or not _process_matches(pid, "wireproxy"):
        summary = wireproxy_error_summary()
        relay = connection.get("relay")
        error = state.get("last_error") or (
            "The tunnel process stopped unexpectedly."
            + (" Last helper log: " + summary if summary else "")
        )
        stop_tunnel(state, save=False)
        state["last_error"] = error
        state["last_connection"] = {
            "relay": relay,
            "ended_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        }
        save_state(state)
        return {
            "status": "error",
            "logged_in": logged_in,
            "error": error,
            "relay": relay,
            "device_source": state.get("device_source"),
        }

    return {
        "status": "connected",
        "logged_in": logged_in,
        "relay": connection.get("relay"),
        "proxy": {"host": "127.0.0.1", "port": connection.get("proxy_port")},
        "since": connection.get("started_at"),
        "device_source": state.get("device_source"),
        "app_connected": app_is_connected() if app_mode else False,
    }


# --------------------------------------------------------------------------
# Commands
# --------------------------------------------------------------------------


def cmd_ping(_args):
    state = load_state()
    return {
        "version": HOST_VERSION,
        "logged_in": bool(state.get("account_number"))
        or state.get("device_source") == "mullvad-app",
        "wireproxy": WIREPROXY_BIN.exists(),
        "device_source": state.get("device_source"),
        "app_device_present": APP_DEVICE_FILE.exists(),
    }


def cmd_use_app_device(_args):
    if app_is_logged_out():
        raise HostError(
            "The Mullvad app is logged out. Log in to the app and leave it "
            "disconnected, then try again.",
            "APP_LOGGED_OUT",
        )
    device = ensure_app_device_fresh()
    state = load_state()
    stop_tunnel(state)
    last_location = state.get("last_location") or {"country": "auto", "city": "auto"}
    state = {
        "device_source": "mullvad-app",
        "device": device,
        "last_location": last_location,
        "app_device_imported_at": datetime.datetime.now(
            datetime.timezone.utc
        ).isoformat(),
    }
    save_state(state)
    log.info("activated imported Mullvad app device %s", device.get("name"))
    return app_device_account_payload(state)


def cmd_login(args):
    account = normalize_account(args.get("account_number"))
    previous = load_state()
    if previous.get("device_source") == "mullvad-app":
        # Switching from the shared desktop key to a normal extension device.
        stop_tunnel(previous)
        preserved_location = previous.get("last_location")
        previous = {"last_location": preserved_location} if preserved_location else {}
    switching = bool(previous.get("account_number")) and previous["account_number"] != account

    if switching:
        log.info("switching account, stopping old tunnel")
        stop_tunnel(previous)
        # Best effort: free the slot used by the previous account's device.
        old_device = previous.get("device")
        old_token = previous.get("access_token")
        if old_device and old_token:
            try:
                status, payload = http_json(
                    "DELETE",
                    "/accounts/v1/devices/" + str(old_device.get("id")),
                    token=old_token,
                )
                if status not in (200, 204):
                    code, message = api_error_message(status, payload)
                    log.warning("could not revoke old device: %s", message)
            except Exception:
                log.exception("could not revoke device from previous account")
        state = {"account_number": account}
    else:
        state = dict(previous)
        state["account_number"] = account
        state["last_error"] = None

    # Only persist the new account after Mullvad accepts it. Otherwise a typo
    # would leave the UI looking "logged in" without a working token.
    try:
        token = ensure_token(state, force=True)
    except Exception:
        save_state(previous if not switching else {})
        raise

    devices = get_devices(state)
    log.info("logged in as %s, %d/%d devices", mask_account(account), len(devices), MAX_DEVICES)
    del token
    return account_payload(state, devices)


def cmd_account(_args):
    state = load_state()
    if state.get("device_source") == "mullvad-app":
        return app_device_account_payload(state)
    if not state.get("account_number"):
        raise HostError("Not logged in.", "NOT_LOGGED_IN")
    return account_payload(state)


def cmd_logout(_args):
    state = load_state()
    if state.get("device_source") == "mullvad-app":
        stop_tunnel(state, save=False)
        save_state({})
        return {
            "logged_out": True,
            "warning": "Stopped using the Mullvad app device. The app's device stays registered.",
        }
    warning = None
    device = state.get("device")
    if device and device.get("id"):
        try:
            token = ensure_token(state)
            status, payload = http_json(
                "DELETE",
                "/accounts/v1/devices/" + str(device.get("id")),
                token=token,
            )
            if status not in (200, 204):
                code, message = api_error_message(status, payload)
                if code != "DEVICE_NOT_FOUND":
                    warning = "Device could not be revoked: " + message
        except HostError as exc:
            warning = "Device could not be revoked: " + str(exc)
        except Exception as exc:  # noqa: BLE001 - logout should still clear local state
            log.exception("device revoke failed")
            warning = "Device could not be revoked: " + str(exc)

    stop_tunnel(state, save=False)
    save_state({})
    return {"logged_out": True, "warning": warning}


def cmd_servers(args):
    relay_list = fetch_relay_list(force=bool(args.get("refresh")))
    return servers_payload(relay_list)


def cmd_detect_account(_args):
    """Return the account number already known to this Mac (user-initiated)."""
    state = load_state()
    if state.get("account_number"):
        return {
            "account_number": state["account_number"],
            "masked_account": mask_account(state["account_number"]),
            "source": "extension",
        }

    candidates = [
        "/usr/local/bin/mullvad",
        "/opt/homebrew/bin/mullvad",
        str(shutil.which("mullvad") or ""),
    ]
    cli = next((path for path in candidates if path and Path(path).exists()), None)
    if not cli:
        raise HostError(
            "The Mullvad CLI was not found. Install the Mullvad VPN app first.",
            "DETECT_FAILED",
        )
    try:
        result = subprocess.run(
            [cli, "account", "get"],
            capture_output=True,
            text=True,
            timeout=10,
        )
    except Exception as exc:  # noqa: BLE001
        raise HostError("Could not run the Mullvad CLI: " + str(exc), "DETECT_FAILED")
    match = re.search(r"Mullvad account:\s+(\d{9,20})", result.stdout)
    if not match:
        raise HostError(
            "The Mullvad app is not logged in, or its daemon is not running.",
            "DETECT_FAILED",
        )
    account = match.group(1)
    return {
        "account_number": account,
        "masked_account": mask_account(account),
        "source": "mullvad-app",
    }


def cmd_devices(_args):
    state = load_state()
    if state.get("device_source") == "mullvad-app":
        raise HostError(
            "This device is managed by the Mullvad desktop app. Use the app to manage it.",
            "APP_DEVICE_MODE",
        )
    if not state.get("account_number"):
        raise HostError("Not logged in.", "NOT_LOGGED_IN")
    devices = get_devices(state)
    own_id = (state.get("device") or {}).get("id")
    result = []
    for device in devices:
        result.append(
            {
                "id": device.get("id"),
                "name": device.get("name"),
                "created": expiry_iso(device.get("created")),
                "is_extension_device": device.get("id") == own_id,
            }
        )
    result.sort(key=lambda item: item.get("created") or "", reverse=True)
    return {"devices": result, "max_devices": MAX_DEVICES}


def cmd_revoke_device(args):
    device_id = str(args.get("id") or "").strip()
    if not device_id:
        raise HostError("Missing device id.", "INVALID_INPUT")
    state = load_state()
    if state.get("device_source") == "mullvad-app":
        raise HostError(
            "This device is managed by the Mullvad desktop app. Use the app to manage it.",
            "APP_DEVICE_MODE",
        )
    if not state.get("account_number"):
        raise HostError("Not logged in.", "NOT_LOGGED_IN")
    token = ensure_token(state)
    status, payload = http_json(
        "DELETE",
        "/accounts/v1/devices/" + device_id,
        token=token,
    )
    if status not in (200, 204):
        code, message = api_error_message(status, payload)
        if code != "DEVICE_NOT_FOUND":
            raise HostError(message, code)

    was_extension_device = (state.get("device") or {}).get("id") == device_id
    if was_extension_device:
        stop_tunnel(state)
        state.pop("device", None)
        save_state(state)
    log.info(
        "revoked device %s (extension device: %s)", device_id, was_extension_device
    )
    return {"revoked": True, "was_extension_device": was_extension_device}


def cmd_diagnose(_args):
    state = load_state()
    status = cmd_status({})
    return {
        "host_version": HOST_VERSION,
        "state_dir": str(STATE_DIR),
        "wireproxy": str(WIREPROXY_BIN),
        "wireproxy_exists": WIREPROXY_BIN.exists(),
        "logged_in": bool(state.get("account_number"))
        or state.get("device_source") == "mullvad-app",
        "device": {
            "name": (state.get("device") or {}).get("name"),
            "id": (state.get("device") or {}).get("id"),
        },
        "device_source": state.get("device_source"),
        "app_device_present": APP_DEVICE_FILE.exists(),
        "app_connected": app_is_connected()
        if state.get("device_source") == "mullvad-app"
        else False,
        "status": status,
        "wireproxy_log_tail": wireproxy_log_tail(1200),
    }


COMMANDS = {
    "ping": cmd_ping,
    "login": cmd_login,
    "logout": cmd_logout,
    "account": cmd_account,
    "servers": cmd_servers,
    "detect_account": cmd_detect_account,
    "use_app_device": cmd_use_app_device,
    "devices": cmd_devices,
    "revoke_device": cmd_revoke_device,
    "connect": cmd_connect,
    "disconnect": cmd_disconnect,
    "status": cmd_status,
    "diagnose": cmd_diagnose,
}


# --------------------------------------------------------------------------
# Native messaging protocol
# --------------------------------------------------------------------------


def read_message():
    header = sys.stdin.buffer.read(4)
    if len(header) != 4:
        return None
    length = struct.unpack("<I", header)[0]
    if length > 16 * 1024 * 1024:
        raise HostError("Native message too large.", "PROTOCOL_ERROR")
    body = sys.stdin.buffer.read(length)
    if len(body) != length:
        return None
    return json.loads(body.decode("utf-8"))


def write_message(message):
    body = json.dumps(message, ensure_ascii=False).encode("utf-8")
    sys.stdout.buffer.write(struct.pack("<I", len(body)))
    sys.stdout.buffer.write(body)
    sys.stdout.buffer.flush()


def cleanup():
    state = load_state()
    if state.get("connection"):
        log.info("host exiting, stopping tunnel")
        stop_tunnel(state)


def main():
    setup_logging()
    log.info("native host started (version %s)", HOST_VERSION)
    cleanup_stale_tunnel()
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    atexit.register(cleanup)
    try:
        while True:
            try:
                message = read_message()
            except Exception:
                log.exception("failed to read native message")
                break
            if message is None:
                break
            request_id = message.get("id")
            command = message.get("cmd")
            args = message.get("args") or {}
            try:
                handler = COMMANDS.get(command)
                if handler is None:
                    raise HostError("Unknown command: " + str(command), "UNKNOWN_COMMAND")
                result = handler(args)
                write_message({"id": request_id, "ok": True, "result": result})
            except HostError as exc:
                log.warning("command %s failed: %s (%s)", command, exc, exc.code)
                write_message(
                    {
                        "id": request_id,
                        "ok": False,
                        "error": {"code": exc.code, "message": str(exc)},
                    }
                )
            except Exception as exc:  # noqa: BLE001 - never crash the host
                log.exception("command %s crashed", command)
                write_message(
                    {
                        "id": request_id,
                        "ok": False,
                        "error": {
                            "code": "INTERNAL",
                            "message": "Internal helper error: " + str(exc),
                        },
                    }
                )
    finally:
        log.info("native host stopped")


# --------------------------------------------------------------------------
# Self test (run: python3 host.py --selftest)
# --------------------------------------------------------------------------


def selftest():
    # RFC 7748 section 6.1 test vector (Alice).
    private_key = bytes.fromhex(
        "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a"
    )
    expected_public = bytes.fromhex(
        "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"
    )
    actual = x25519(private_key, BASE_POINT)
    assert actual == expected_public, "x25519 test vector failed"

    private_b64, public_b64 = generate_wireguard_keypair()
    assert len(base64.b64decode(private_b64)) == 32
    assert len(base64.b64decode(public_b64)) == 32

    relay_list = fetch_relay_list()
    servers = servers_payload(relay_list)
    assert servers["relay_count"] > 0
    relay = pick_relay(relay_list, "auto", "auto")
    assert relay["hostname"]
    print("selftest ok:", servers["relay_count"], "relays,", len(servers["countries"]), "countries")
    print("sample relay:", relay["hostname"], relay_port(relay_list))


if __name__ == "__main__":
    if "--selftest" in sys.argv:
        selftest()
    else:
        main()
