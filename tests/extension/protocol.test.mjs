// Pins the native messaging command names the extension sends, and checks
// each one against the helper's dispatch table (read from the Rust source,
// when it is present). "revokeDevice" is camelCase for historical reasons;
// the helper accepts it next to "revoke_device".

import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../..");
const EXT = path.join(ROOT, "extension");
const HOST_SOURCE = path.join(ROOT, "rust-helper/src/bin/mullvad-browser-host.rs");

/** Every command name the extension sends, sorted. Change deliberately. */
const SENT_COMMANDS = [
  "account",
  "connect",
  "detect_account",
  "devices",
  "diagnose",
  "disconnect",
  "login",
  "logout",
  "ping",
  "revokeDevice",
  "servers",
  "status",
  "transfer_cancel",
  "transfer_confirm",
  "transfer_pick",
  "transfer_receive",
  "transfer_send",
  "transfer_status",
  "use_app_device",
];

function jsFiles(dir) {
  const out = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) out.push(...jsFiles(full));
    else if (entry.name.endsWith(".js")) out.push(full);
  }
  return out;
}

function sentCommands() {
  const names = new Set();
  let calls = 0;
  for (const file of jsFiles(EXT)) {
    const source = fs.readFileSync(file, "utf8");
    calls += (source.match(/\bnativeRequest\(/g) || []).length;
    for (const match of source.matchAll(/\bnativeRequest\(\s*"([^"]+)"/g)) {
      names.add(match[1]);
      calls -= 1;
    }
  }
  return { names: [...names].sort(), nonLiteral: calls };
}

test("the extension sends exactly the pinned command names", () => {
  const { names, nonLiteral } = sentCommands();
  assert.deepEqual(names, SENT_COMMANDS);
  // Only the definition `nativeRequest(cmd, ...)` may use a non-literal name.
  assert.equal(nonLiteral, 1, "every nativeRequest call names its command literally");
});

test("every command the extension sends is dispatched by the helper", (t) => {
  if (!fs.existsSync(HOST_SOURCE)) {
    t.skip("rust-helper source not present");
    return;
  }
  const source = fs.readFileSync(HOST_SOURCE, "utf8");
  const start = source.indexOf("async fn handle(");
  assert.ok(start !== -1, "helper dispatch not found");
  const body = source.slice(start, source.indexOf("UNKNOWN_COMMAND", start));
  const dispatched = new Set();
  for (const arm of body.matchAll(/^\s*((?:"[A-Za-z_]+"\s*\|?\s*)+)=>/gm)) {
    for (const name of arm[1].matchAll(/"([A-Za-z_]+)"/g)) dispatched.add(name[1]);
  }
  const missing = SENT_COMMANDS.filter((name) => !dispatched.has(name));
  assert.deepEqual(missing, [], "sent but not dispatched by the helper");
});

// ---------------------------------------------------------------------------
// Error codes and enum values both sides must agree on. The helper side is
// read from the Rust source (skipped when it is not present), so renaming a
// code or a value on one side only fails here.
// ---------------------------------------------------------------------------

import { OBFUSCATION_METHODS, OBFUSCATION_MODES } from "../../extension/shared/obfuscation.js";
import { PLATFORMS, INSTALLERS } from "../../extension/shared/platform.js";
import { DEVICE_IP_VERSIONS, IP_FAMILIES } from "../../extension/background/settings.js";
import { ipVersionErrorDetail } from "../../extension/background/vpn-state.js";
import { credentialStoreName, credentialStorageText } from "../../extension/shared/credentials.js";

const RUST_DIR = path.join(ROOT, "rust-helper/src");

function rustSource() {
  const out = [];
  const walk = (dir) => {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) walk(full);
      else if (entry.name.endsWith(".rs") && entry.name !== "main.rs") {
        // Drop `#[cfg(test)] mod tests { ... }` (always the file's tail) so
        // codes that only appear in assertions do not count as sent.
        const text = fs.readFileSync(full, "utf8");
        const cut = text.search(/^#\[cfg\(test\)\]\s*\nmod tests\b/m);
        out.push(cut === -1 ? text : text.slice(0, cut));
      }
    }
  };
  walk(RUST_DIR);
  return out.join("\n");
}

/** Error codes the helper can put in `error.code`. */
function helperErrorCodes(source) {
  const codes = new Set();
  const patterns = [
    /HostError::new\(\s*"([A-Z][A-Z0-9_]+)"/g,
    /\bcode:\s*"([A-Z][A-Z0-9_]+)"/g,
    /"code":\s*"([A-Z][A-Z0-9_]+)"/g,
    /ApiError::\w+(?:\s*\{[^}]*\}|\([^)]*\))?\s*=>\s*"([A-Z][A-Z0-9_]+)"/g, // ApiError::code()
    /\bSelf::new\(\s*"([A-Z][A-Z0-9_]+)"/g,
    /pub const UNSUPPORTED_CODE: &str = "([A-Z][A-Z0-9_]+)"/g,
    // transfer.rs names its failure codes as constants (Failure::new(TIMEOUT, ..)).
    /\bconst [A-Z_]+: &str = "(TRANSFER_[A-Z0-9_]+)"/g,
  ];
  for (const pattern of patterns) {
    for (const match of source.matchAll(pattern)) codes.add(match[1]);
  }
  return codes;
}

/** Codes the extension compares an error against. */
function extensionComparedCodes() {
  const codes = new Set();
  for (const file of jsFiles(EXT)) {
    const source = fs.readFileSync(file, "utf8");
    for (const match of source.matchAll(/\bcode\s*[!=]==?\s*"([A-Z][A-Z0-9_]+)"/g)) {
      codes.add(match[1]);
    }
  }
  return codes;
}

/** Codes only the extension creates (never sent by the helper). */
const EXTENSION_ONLY_CODES = [
  "CANCELLED",
  "HELPER_MISSING",
  "OBFUSCATION_UNSUPPORTED",
  "TIMEOUT",
  "TRANSFER_UNSUPPORTED",
];

/** Helper codes the extension reacts to by code (not only by message). */
const SHARED_CODES = [
  "CREDENTIALS_LOCKED",
  "INVALID_INPUT",
  "IP_VERSION_UNAVAILABLE",
  "OBFUSCATION_UNAVAILABLE",
  "SHARED_DEVICE_CHANGED",
  "TRANSFER_INVALID_STATE",
  "TRANSFER_PEER_GONE",
  "TUNNEL_FAILED",
  "UNKNOWN_COMMAND",
  "UNKNOWN_OBFUSCATION",
  "UNSUPPORTED_IP_VERSION",
];

function withHelper(t, body) {
  if (!fs.existsSync(HOST_SOURCE)) {
    t.skip("rust-helper source not present");
    return;
  }
  body(rustSource());
}

test("every helper error code the extension checks is sent by the helper", (t) =>
  withHelper(t, (source) => {
    const sent = helperErrorCodes(source);
    for (const code of SHARED_CODES) assert.ok(sent.has(code), `helper no longer sends ${code}`);
    const compared = [...extensionComparedCodes()].sort();
    const unknown = compared.filter(
      (code) => !sent.has(code) && !EXTENSION_ONLY_CODES.includes(code)
    );
    assert.deepEqual(unknown, [], "extension checks codes nobody sends");
    // Everything the extension compares is pinned above, so a new check is
    // a deliberate protocol change.
    assert.deepEqual(
      compared,
      [...SHARED_CODES, ...EXTENSION_ONLY_CODES].filter((code) => compared.includes(code)).sort()
    );
    for (const code of SHARED_CODES) assert.ok(compared.includes(code), `${code} no longer checked`);
  }));

test("extension-only error codes never come from the helper", (t) =>
  withHelper(t, (source) => {
    const sent = helperErrorCodes(source);
    for (const code of EXTENSION_ONLY_CODES) assert.ok(!sent.has(code), code);
  }));

test("the helper's error set is pinned", (t) =>
  withHelper(t, (source) => {
    assert.deepEqual([...helperErrorCodes(source)].sort(), [
      "API_ERROR",
      "APP_CONNECTED",
      "APP_DEVICE_IN_USE",
      "APP_DEVICE_MODE",
      "APP_DEVICE_UNSUPPORTED",
      "APP_LOGGED_OUT",
      "CREDENTIALS_LOCKED",
      "DETECT_FAILED",
      "DEVICE_ERROR",
      "ERROR",
      "INVALID_ACCOUNT_INPUT",
      "INVALID_INPUT",
      "INVALID_MESSAGE",
      "IP_VERSION_UNAVAILABLE",
      "MAX_DEVICES_REACHED",
      "MESSAGE_TOO_LARGE",
      "MULTIHOP_SAME_RELAY",
      "NETWORK_ERROR",
      "NOT_LOGGED_IN",
      "NO_RELAYS",
      "OBFUSCATION_UNAVAILABLE",
      "PORT_ERROR",
      "PROFILE_ERROR",
      "RESPONSE_TOO_LARGE",
      "SHARED_DEVICE_CHANGED",
      // Internal to the helper ("this side cancelled"); never reaches the
      // extension, since the session is idle then.
      "TRANSFER_CANCELLED",
      "TRANSFER_IMPORT_FAILED",
      "TRANSFER_INVALID_STATE",
      "TRANSFER_LOGGED_IN",
      "TRANSFER_NETWORK",
      "TRANSFER_NOT_AVAILABLE",
      "TRANSFER_PEER_GONE",
      "TRANSFER_PROTOCOL",
      "TRANSFER_REJECTED",
      "TRANSFER_TIMEOUT",
      "TUNNEL_FAILED",
      "UNKNOWN_COMMAND",
      "UNKNOWN_OBFUSCATION",
      "UNSUPPORTED_IP_VERSION",
    ]);
  }));

test("CREDENTIALS_LOCKED carries retry_after_ms on both sides", (t) =>
  withHelper(t, (source) => {
    assert.match(source, /HostError::new\("CREDENTIALS_LOCKED", message\)\.with\("retry_after_ms", retry\)/);
    const native = fs.readFileSync(path.join(EXT, "background/native.js"), "utf8");
    assert.match(native, /detail\.retry_after_ms/);
  }));

test("IP_VERSION_UNAVAILABLE fields: family, reason, target", (t) =>
  withHelper(t, (source) => {
    const body = source.slice(source.indexOf("fn ip_version_error("));
    assert.match(body, /\.with\("family", family\.as_str\(\)\)/);
    assert.match(body, /\.with\("reason", reason\)/);
    assert.match(body, /error\.with\("target", target\)/);
    // Every reason / target the helper passes is one the extension reads.
    const reasons = new Set();
    for (const m of source.matchAll(/=> \(family, "([a-z_]+)"\)/g)) reasons.add(m[1]);
    for (const m of source.matchAll(/ip_version_error\(\s*[^,]+,\s*"([a-z_]+)",\s*(?:Some\("([a-z_]+)"\)|None)/g)) {
      reasons.add(m[1]);
      if (m[2]) assert.ok(["relay", "bridge"].includes(m[2]), `unknown target ${m[2]}`);
    }
    assert.deepEqual([...reasons].sort(), ["address", "route"]);
    assert.equal(ipVersionErrorDetail({ family: "ipv6", reason: "route" }, "").reason, "no_route");
    assert.equal(ipVersionErrorDetail({ family: "ipv4", reason: "address" }, "").reason, "no_address");
    assert.equal(ipVersionErrorDetail({ family: "ipv6", reason: "address", target: "bridge" }, "").target, "bridge");
    assert.equal(ipVersionErrorDetail({ family: "ipv6" }, "").family, "IPv6");
  }));

test("enum values shared with the helper", (t) =>
  withHelper(t, (source) => {
    const settingArms = source.slice(source.indexOf("impl Setting"));
    for (const mode of OBFUSCATION_MODES) {
      assert.match(settingArms, new RegExp(`Self::\\w+ => "${mode}"`), `obfuscation mode ${mode}`);
    }
    const all = source.match(/pub const ALL: \[Setting; (\d+)\]/);
    assert.equal(Number(all[1]), OBFUSCATION_MODES.length, "Setting::ALL size");
    const methodArms = source.slice(source.indexOf("impl Method"));
    for (const method of OBFUSCATION_METHODS) {
      assert.match(methodArms, new RegExp(`Self::\\w+ => "${method}"`), `method ${method}`);
    }
    // Device IP version setting and families.
    for (const value of DEVICE_IP_VERSIONS) assert.match(source, new RegExp(`"${value}" => Some\\(Self::`));
    for (const family of IP_FAMILIES) assert.match(source, new RegExp(`Self::V[46] => "${family}"`));
    // Platforms: what `ping` reports, and an installer for each.
    const platformConst = source.slice(source.indexOf("const PLATFORM: &str"), source.indexOf("#[derive(Debug)]\nstruct HostError"));
    assert.deepEqual(
      [...platformConst.matchAll(/^\s*"([a-z]+)"\s*$/gm)].map((m) => m[1]).sort(),
      [...PLATFORMS].sort()
    );
    for (const platform of PLATFORMS) assert.ok(INSTALLERS[platform], platform);
    // Features listed in `ping`.
    const features = source.slice(source.indexOf("fn features()"), source.indexOf("fn credential_storage("));
    assert.deepEqual([...features.matchAll(/"([a-z_]+)"/g)].map((m) => m[1]).sort(), ["app_device", "detect_account", "transfer"]);
  }));

test("credential backend ids and states shared with the helper", (t) =>
  withHelper(t, (source) => {
    const backends = new Set(
      [...source.matchAll(/fn backend\(&self\) -> &'static str \{\s*"([a-z-]+)"/g)].map((m) => m[1])
    );
    backends.delete("memory"); // test store only
    assert.deepEqual([...backends].sort(), [
      "linux-secret-service",
      "macos-keychain",
      "windows-credential-manager",
    ]);
    for (const id of backends) {
      assert.notEqual(credentialStoreName(id), credentialStoreName("unknown"), `${id} has a name`);
    }
    // `file` is the fallback id on both sides.
    assert.match(source, /chain\(\["file"\]\)/);
    assert.equal(credentialStorageText({ backend: "file" }).label, "protected file (fallback)");
    // States of `credential_storage.state`.
    // Several modules have a `status()`; the credential one maps `Health`.
    const status = source.slice(source.lastIndexOf("pub fn status(&self) -> Value", source.indexOf("Health::Ok => (")));
    const states = [...status.slice(0, status.indexOf("json!(")).matchAll(/=> \("([a-z]+)"/g)].map((m) => m[1]);
    assert.deepEqual(states.sort(), ["disabled", "ok", "pending", "unavailable"]);
    for (const field of ["backend", "preferred", "state", "locked", "detail", "warning"]) {
      assert.match(status, new RegExp(`"${field}":`), field);
    }
    assert.equal(credentialStorageText({ backend: "file", state: "unavailable", preferred: "linux-secret-service" }).note,
      "Secret Service keyring not available");
    assert.equal(credentialStorageText({ backend: "macos-keychain", state: "pending" }).note, "waiting for access");
  }));

// "Send this device to another computer": the status fields and error
// codes the extension reads (shared/transfer.js). Checked once the helper
// dispatches the transfer commands.
import {
  PHASES,
  ROLES,
  SHARED_DEVICE_CHANGED_TEXT,
  TRANSFER_PROTOCOL,
  transferErrorText,
} from "../../extension/shared/transfer.js";

const TRANSFER_STATUS_FIELDS = ["role", "phase", "name", "peers", "peer", "code", "confirmed", "expires_in_ms", "error", "account"];
const TRANSFER_ERROR_CODES = [
  "TRANSFER_IMPORT_FAILED",
  "TRANSFER_INVALID_STATE",
  "TRANSFER_LOGGED_IN",
  "TRANSFER_NETWORK",
  "TRANSFER_NOT_AVAILABLE",
  "TRANSFER_PEER_GONE",
  "TRANSFER_PROTOCOL",
  "TRANSFER_REJECTED",
  "TRANSFER_TIMEOUT",
];

/** Transfer codes shown with the helper's own message (it names the reason). */
const HELPER_WORDED_TRANSFER_CODES = ["TRANSFER_NOT_AVAILABLE"];

test("SHARED_DEVICE_CHANGED has the same text on both sides", (t) =>
  withHelper(t, (source) => {
    assert.ok(source.includes(`"${SHARED_DEVICE_CHANGED_TEXT}"`), "helper message differs from the extension's text");
    assert.match(source, /HostError::new\(\s*"SHARED_DEVICE_CHANGED",\s*SHARED_DEVICE_CHANGED_MESSAGE/);
  }));

test("transfer status fields and error codes match the helper", (t) =>
  withHelper(t, (source) => {
    if (!source.includes('"transfer_status"')) {
      t.skip("the helper has no transfer commands yet");
      return;
    }
    for (const field of TRANSFER_STATUS_FIELDS) assert.match(source, new RegExp(`"${field}"`), field);
    for (const value of [...ROLES, ...PHASES]) assert.match(source, new RegExp(`"${value}"`), value);
    const sent = helperErrorCodes(source);
    for (const code of TRANSFER_ERROR_CODES) {
      assert.ok(sent.has(code), `helper does not send ${code}`);
      if (HELPER_WORDED_TRANSFER_CODES.includes(code)) {
        // The helper's message says why; there is a text without one.
        assert.equal(transferErrorText(code, "raw"), "raw", code);
        assert.ok(transferErrorText(code, ""), `${code} has a text`);
      } else {
        assert.notEqual(transferErrorText(code, "raw"), "raw", `${code} has a text`);
      }
    }
    // Every TRANSFER_* code the helper can send has a text (the internal
    // "cancelled" one never reaches the extension).
    for (const code of sent) {
      if (!code.startsWith("TRANSFER_") || code === "TRANSFER_CANCELLED") continue;
      assert.ok(TRANSFER_ERROR_CODES.includes(code), `${code} is new: give it a text`);
    }
    // `ping` reports the protocol version constant, and it is the one this
    // extension speaks.
    assert.match(source, /"transfer":\s*transfer::PROTOCOL_VERSION/, "ping announces the transfer version");
    const version = /pub const PROTOCOL_VERSION: u8 = (\d+);/.exec(source);
    assert.ok(version, "PROTOCOL_VERSION not found");
    assert.equal(Number(version[1]), TRANSFER_PROTOCOL);
  }));
