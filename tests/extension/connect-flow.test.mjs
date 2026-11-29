// Connecting with the anti-censorship modes against a scripted helper:
// old and new helpers, the long helper-side "auto", cancelling it, the kill
// switch and lockdown staying closed meanwhile, settings errors that must
// not feed the reconnect loop, and the helper's newer structured fields.

import { test, describe, beforeEach, afterEach, mock } from "node:test";
import assert from "node:assert/strict";

import { deferred, installFakeChrome, ok, fail, settle } from "./helpers/fake-chrome.mjs";
import { assertFailClosed } from "./helpers/invariants.mjs";

const fake = installFakeChrome();
console.warn = () => {};

const store = await import("../../extension/background/store.js");
const connection = await import("../../extension/background/connection.js");
const preferences = await import("../../extension/background/preferences.js");
const native = await import("../../extension/background/native.js");
const credentials = await import("../../extension/background/credentials.js");
const helperInfo = await import("../../extension/background/helper-info.js");
const { session } = await import("../../extension/background/session.js");
const { DEFAULT_STATE, mergeStoredState } = await import("../../extension/background/settings.js");

// Every test ends in a state that keeps the fail-closed promises.
afterEach(async () => {
  await settle();
  assertFailClosed(fake, store.state);
});

const HELPER = { host: "127.0.0.1", port: 50123 };
const RELAY = { hostname: "aa-one-wg-001", country: "Country A", city: "City A" };
const NEW_METHODS = ["auto", "off", "shadowsocks", "udp2tcp", "quic", "lwo"];

const sent = (cmd) => fake.native.sent.filter((message) => message.cmd === cmd);
const blockedProxy = () =>
  Boolean(fake.proxy.regular && fake.proxy.regular.rules && fake.proxy.regular.rules.singleProxy &&
    fake.proxy.regular.rules.singleProxy.port === 9);

/** A helper: `ping` per `pingResult`, `connect` through `onConnect`. */
function scriptHelper({ pingResult = { version: "1.0.0-rs", obfuscation_methods: NEW_METHODS }, onConnect }) {
  fake.native.handler = (message) => {
    if (message.cmd === "ping") return ok(message, pingResult);
    if (message.cmd === "connect") return onConnect(message);
    if (message.cmd === "status") return ok(message, { status: "disconnected" });
    return ok(message, {});
  };
}

const connected = (message, extra = {}) =>
  ok(message, { connected: true, relay: RELAY, proxy: HELPER, ...extra });

async function freshState({ settings = {}, vpn = {} } = {}) {
  fake.storage = { profileId: "flow-test" };
  fake.resetBrowser();
  fake.notifications.length = 0;
  fake.native.sent.length = 0;
  native.resetNativePort("test reset");
  await settle(); // let requests of an earlier test finish failing
  await store.ensureStateLoaded();
  const next = mergeStoredState({
    ...structuredClone(DEFAULT_STATE),
    account: { logged_in: true, masked_account: "1234 **** **** 5678" },
    vpn: { ...structuredClone(DEFAULT_STATE.vpn), ...vpn },
    settings: { ...structuredClone(DEFAULT_STATE.settings), bypassLan: false, ...settings },
  });
  for (const key of Object.keys(store.state)) delete store.state[key];
  Object.assign(store.state, next);
  Object.assign(session, {
    desiredConnected: false,
    reconnecting: false,
    reconnectTimer: null,
    reconnectAttempts: 0,
    progress: null,
  });
  credentials.resetCredentialState();
  helperInfo.resetHelperInfo();
}

describe("older helper (no obfuscation_methods)", () => {
  beforeEach(() => freshState());

  test("auto keeps the extension's direct → Shadowsocks fallback", async () => {
    scriptHelper({
      pingResult: { version: "0.9.0-rs" },
      onConnect: (message) =>
        message.args.obfuscation === "off"
          ? fail(message, "TUNNEL_FAILED", "handshake timed out")
          : connected(message, { obfuscation: "shadowsocks" }),
    });
    await connection.connect("auto", "auto");
    const connects = sent("connect");
    assert.equal(connects.length, 2);
    assert.equal(connects[0].args.obfuscation, "off");
    assert.equal(connects[0].args.handshake_timeout_secs, 12);
    assert.equal(connects[1].args.obfuscation, "shadowsocks");
    assert.equal(connects[1].args.handshake_timeout_secs, 25);
    assert.equal(store.state.vpn.status, "connected");
    assert.equal(store.state.vpn.obfuscation, "shadowsocks");
    assert.equal(store.state.vpn.obfuscationFallback, true);
    assert.ok(fake.notifications.some((n) => /Shadowsocks/.test(n.message)), "fallback announced");
  });

  test("never sends a method the helper would reject", async () => {
    await freshState({ settings: { obfuscation: "quic" } });
    scriptHelper({ pingResult: { version: "0.9.0-rs" }, onConnect: (message) => connected(message) });
    await assert.rejects(connection.connect("auto", "auto"), (error) => {
      assert.equal(error.code, "OBFUSCATION_UNSUPPORTED");
      assert.match(error.message, /does not support QUIC/);
      return true;
    });
    assert.equal(sent("connect").length, 0);
    assert.equal(store.state.vpn.status, "error");
  });

  test("the setting itself is refused while that helper is installed", async () => {
    scriptHelper({ pingResult: { version: "0.9.0-rs" }, onConnect: (message) => connected(message) });
    await native.nativeRequest("ping", {}, 5000);
    await assert.rejects(preferences.updateSettings({ obfuscation: "udp2tcp" }), /does not support UDP-over-TCP/);
    assert.equal(store.state.settings.obfuscation, "auto");
    // The modes it knows are fine.
    await preferences.updateSettings({ obfuscation: "shadowsocks" });
    assert.equal(store.state.settings.obfuscation, "shadowsocks");
  });
});

describe("newer helper", () => {
  beforeEach(() => freshState());

  test("auto is one connect, sent as auto, without a handshake timeout", async () => {
    scriptHelper({
      onConnect: (message) =>
        connected(message, {
          obfuscation: "udp2tcp",
          obfuscation_setting: "auto",
          obfuscation_port: 443,
          obfuscation_fallback: true,
        }),
    });
    await connection.connect("aa", "one");
    const connects = sent("connect");
    assert.equal(connects.length, 1);
    assert.equal(connects[0].args.obfuscation, "auto");
    assert.equal("handshake_timeout_secs" in connects[0].args, false);
    assert.equal(store.state.vpn.obfuscation, "udp2tcp");
    assert.equal(store.state.vpn.obfuscationSetting, "auto");
    assert.equal(store.state.vpn.obfuscationPort, 443);
    assert.equal(store.state.vpn.obfuscationFallback, true);
    const note = fake.notifications.find((n) => n.title === "Mullvad VPN connected");
    assert.match(note.message, /plain WireGuard was blocked, using UDP-over-TCP/);
    // Persisted.
    assert.equal(fake.storage.state.vpn.obfuscationFallback, true);
  });

  test("a forced new method is sent as is", async () => {
    await freshState({ settings: { obfuscation: "lwo" } });
    scriptHelper({ onConnect: (message) => connected(message, { obfuscation: "lwo" }) });
    await connection.connect("auto", "auto");
    assert.equal(sent("connect")[0].args.obfuscation, "lwo");
  });

  test("status keeps the fields; an older status reply does not wipe them", async () => {
    scriptHelper({
      onConnect: (message) => connected(message, { obfuscation: "quic", obfuscation_fallback: true }),
    });
    await connection.connect("auto", "auto");
    fake.native.handler = (message) =>
      ok(message, { status: "connected", proxy: HELPER, relay: RELAY, obfuscation: "quic" });
    await connection.syncStatus();
    assert.equal(store.state.vpn.obfuscation, "quic");
    assert.equal(store.state.vpn.obfuscationFallback, true);
    fake.native.handler = (message) =>
      ok(message, { status: "connected", proxy: HELPER, relay: RELAY, obfuscation: null, obfuscation_fallback: false });
    await connection.syncStatus();
    assert.equal(store.state.vpn.obfuscation, null);
    assert.equal(store.state.vpn.obfuscationFallback, false);
  });
});

describe("a long helper-side auto connect", () => {
  beforeEach(() => mock.timers.enable({ apis: ["setTimeout", "Date"], now: 1_000_000 }));
  afterEach(() => mock.timers.reset());

  test("waits well past the old 150 s limit, shows progress, and times out closed", async () => {
    await freshState({ settings: { lockdown: true } });
    const never = deferred();
    scriptHelper({ onConnect: () => never.promise });
    const pending = connection.connect("auto", "auto");
    await settle();
    assert.equal(sent("connect").length, 1);
    const progress = store.publicState().progress;
    assert.equal(progress.plan, "helper-auto");
    assert.equal(progress.startedAt, 1_000_000);

    // The watchdog / popup sync must not queue a status behind the connect.
    await connection.syncStatus();
    assert.equal(sent("status").length, 0);

    mock.timers.tick(200_000);
    await settle();
    assert.equal(store.state.vpn.status, "connecting", "still waiting at 200 s");
    assert.equal(fake.proxy.regular.rules.singleProxy.port, 9, "lockdown holds while connecting");

    mock.timers.tick(connection.AUTO_CONNECT_TIMEOUT_MS);
    await assert.rejects(pending, (error) => error.code === "TIMEOUT");
    assert.equal(store.state.vpn.status, "error");
    assert.equal(store.state.vpn.blocked, true);
    assert.equal(fake.proxy.regular.rules.singleProxy.port, 9, "still blocked after the timeout");
    assert.equal(store.publicState().progress, null);

    // The helper was stopped: the next request opens a new port.
    const connects = fake.native.connects;
    scriptHelper({ onConnect: (message) => connected(message) });
    await native.nativeRequest("ping", {}, 5000);
    assert.equal(fake.native.connects, connects + 1);
  });

  test("cancel stops the attempt at once and keeps lockdown closed", async () => {
    await freshState({ settings: { lockdown: true } });
    const never = deferred();
    scriptHelper({ onConnect: () => never.promise });
    const pending = connection.connect("auto", "auto");
    await settle();
    assert.equal(store.state.vpn.status, "connecting");
    const before = fake.native.connects;

    const state = await connection.cancelConnect();
    assert.equal(state.vpn.status, "disconnected");
    assert.equal(state.vpn.blocked, true);
    assert.equal(fake.proxy.regular.rules.singleProxy.scheme, "http");
    assert.equal(fake.proxy.regular.rules.singleProxy.port, 9);
    // connect() resolves quietly (no error for the user's own cancel).
    await pending;
    assert.equal(store.state.vpn.status, "disconnected");
    assert.equal(sent("disconnect").length, 0, "no disconnect queued behind the connect");

    // A late answer from the stopped helper changes nothing.
    never.resolve(connected(fake.native.sent.find((m) => m.cmd === "connect")));
    await settle();
    assert.equal(store.state.vpn.status, "disconnected");
    assert.equal(fake.native.connects, before);
  });

  test("cancelling a reconnect keeps the kill switch closed", async () => {
    await freshState({
      settings: { killSwitch: true },
      vpn: { status: "connected", proxy: HELPER },
    });
    store.state.proxyApplied = true;
    session.desiredConnected = true;
    const never = deferred();
    scriptHelper({ onConnect: () => never.promise });
    await connection.scheduleReconnect("lost");
    mock.timers.tick(2000);
    await settle();
    assert.equal(sent("connect").length, 1);
    assert.equal(store.state.vpn.status, "connecting");
    assert.ok(blockedProxy(), "kill switch closed during the reconnect");

    await connection.cancelConnect();
    assert.equal(store.state.vpn.status, "error");
    assert.equal(store.state.vpn.blocked, true);
    assert.match(store.state.vpn.error, /cancelled/i);
    assert.ok(blockedProxy(), "kill switch still closed after cancelling");
    // No further attempts.
    mock.timers.tick(60_000);
    await settle();
    assert.equal(sent("connect").length, 1);
  });

  test("cancelling while nothing was blocked restores the normal connection", async () => {
    await freshState({ settings: { killSwitch: true } });
    const never = deferred();
    scriptHelper({ onConnect: () => never.promise });
    const pending = connection.connect("auto", "auto");
    await settle();
    await connection.cancelConnect();
    await pending;
    assert.equal(store.state.vpn.status, "disconnected");
    assert.equal(store.state.vpn.blocked, false);
    assert.equal(fake.proxy.regular, undefined);
  });
});

describe("settings errors do not feed the reconnect loop", () => {
  beforeEach(() => mock.timers.enable({ apis: ["setTimeout", "Date"], now: 1_000_000 }));
  afterEach(() => mock.timers.reset());

  for (const code of ["OBFUSCATION_UNAVAILABLE", "UNKNOWN_OBFUSCATION"]) {
    test(code + ": one attempt, then fail closed with an actionable message", async () => {
      await freshState({
        settings: { killSwitch: true, obfuscation: "quic" },
        vpn: { status: "connected", proxy: HELPER },
      });
      session.desiredConnected = true;
      scriptHelper({ onConnect: (message) => fail(message, code, "No relay offers QUIC here.") });
      await connection.scheduleReconnect("lost");
      for (let i = 0; i < 10; i += 1) {
        mock.timers.tick(10_000);
        await settle();
      }
      assert.equal(sent("connect").length, 1);
      assert.equal(store.state.vpn.status, "error");
      assert.equal(store.state.vpn.blocked, true);
      assert.ok(blockedProxy());
      assert.match(store.state.vpn.error, /Settings/);
      assert.equal(session.reconnecting, false);
    });
  }

  for (const [name, settings] of [
    ["kill switch", { killSwitch: true, lockdown: false }],
    ["lockdown", { killSwitch: false, lockdown: true }],
  ]) {
    test(`IP_VERSION_UNAVAILABLE (forced IPv6, ${name}): no retry loop, stays blocked`, async () => {
      await freshState({
        settings: { ...settings, deviceIpVersion: "ipv6" },
        vpn: { status: "connected", proxy: HELPER },
      });
      session.desiredConnected = true;
      scriptHelper({
        onConnect: (message) => ({
          id: message.id,
          ok: false,
          error: { code: "IP_VERSION_UNAVAILABLE", message: "no route", family: "ipv6", reason: "route", target: "relay" },
        }),
      });
      await connection.scheduleReconnect("lost");
      for (let i = 0; i < 10; i += 1) {
        mock.timers.tick(10_000);
        await settle();
      }
      assert.equal(sent("connect").length, 1);
      assert.equal(store.state.vpn.status, "error");
      assert.equal(store.state.vpn.blocked, true);
      assert.ok(blockedProxy());
      assert.match(store.state.vpn.error, /Device IP version/);
      assert.equal(session.reconnecting, false);
    });
  }

  test("SHARED_DEVICE_CHANGED: a received device with a new key stops the loop", async () => {
    await freshState({ settings: { killSwitch: true }, vpn: { status: "connected", proxy: HELPER } });
    session.desiredConnected = true;
    scriptHelper({
      onConnect: (message) => fail(message, "SHARED_DEVICE_CHANGED", "Send it from the other computer again."),
    });
    await connection.scheduleReconnect("lost");
    for (let i = 0; i < 10; i += 1) {
      mock.timers.tick(10_000);
      await settle();
    }
    assert.equal(sent("connect").length, 1);
    assert.equal(store.state.vpn.status, "error");
    assert.equal(store.state.vpn.blocked, true);
    assert.ok(blockedProxy());
    assert.match(store.state.vpn.error, /other computer again/);
    assert.equal(session.reconnecting, false);
  });

  test("an ordinary tunnel failure still retries", async () => {
    await freshState({ settings: { killSwitch: true }, vpn: { status: "connected", proxy: HELPER } });
    session.desiredConnected = true;
    scriptHelper({ onConnect: (message) => fail(message, "TUNNEL_FAILED", "handshake timed out") });
    await connection.scheduleReconnect("lost");
    for (let i = 0; i < 10; i += 1) {
      mock.timers.tick(10_000);
      await settle();
    }
    assert.equal(sent("connect").length, 3);
  });
});

describe("newer structured helper fields", () => {
  beforeEach(() => mock.timers.enable({ apis: ["setTimeout", "Date"], now: 1_000_000 }));
  afterEach(() => mock.timers.reset());

  test("retry_after_ms replaces the 30 s credential back-off", async () => {
    await freshState();
    fake.native.handler = (message) => ({
      id: message.id,
      ok: false,
      error: { code: "CREDENTIALS_LOCKED", message: "locked", retry_after_ms: 5000 },
    });
    await assert.rejects(native.nativeRequest("account", {}, 5000), (error) => error.retryAfterMs === 5000);
    assert.equal(credentials.credentialCooldownActive(), true);
    mock.timers.tick(4000);
    assert.equal(credentials.credentialCooldownActive(), true);
    mock.timers.tick(1500);
    assert.equal(credentials.credentialCooldownActive(), false);
  });

  test("without retry_after_ms the default back-off applies", async () => {
    await freshState();
    fake.native.handler = (message) => fail(message, "CREDENTIALS_LOCKED", "locked");
    await assert.rejects(native.nativeRequest("account", {}, 5000));
    mock.timers.tick(credentials.CREDENTIAL_RETRY_MS - 1);
    assert.equal(credentials.credentialCooldownActive(), true);
    mock.timers.tick(2);
    assert.equal(credentials.credentialCooldownActive(), false);
    // Absurd values are capped.
    credentials.noteCredentialsLocked("x", true, Date.now(), 1e12);
    assert.equal(credentials.credentialRetryMs(), credentials.MAX_CREDENTIAL_RETRY_MS);
  });

  test("credential_storage in status is used and marked as such", async () => {
    await freshState();
    const storage = { backend: "linux-secret-service", preferred: "linux-secret-service", state: "ok", locked: false };
    fake.native.handler = (message) => ok(message, { status: "disconnected", credential_storage: storage });
    await native.nativeRequest("status", {}, 5000);
    const view = store.publicState().credentials;
    assert.equal(view.storage.backend, "linux-secret-service");
    assert.equal(view.storageFromStatus, true);
  });

  test("an older status without it leaves the popup on diagnose", async () => {
    await freshState();
    fake.native.handler = (message) => ok(message, { status: "disconnected" });
    await native.nativeRequest("status", {}, 5000);
    assert.equal(store.publicState().credentials.storageFromStatus, false);
  });

  test("IP_VERSION_UNAVAILABLE family / reason reach the error", async () => {
    await freshState();
    fake.native.handler = (message) => ({
      id: message.id,
      ok: false,
      error: { code: "IP_VERSION_UNAVAILABLE", message: "no route", family: "ipv6", reason: "route", target: "relay" },
    });
    await assert.rejects(native.nativeRequest("connect", {}, 5000), (error) => {
      assert.equal(error.family, "ipv6");
      assert.equal(error.reason, "route");
      assert.match(error.message, /cannot reach the Mullvad relay over IPv6/);
      return true;
    });
  });

  test("ping's platform reaches the public state; a closed port forgets it", async () => {
    await freshState();
    fake.native.handler = (message) =>
      ok(message, { version: "1.0.0-rs", platform: "windows", features: ["detect_account"], obfuscation_methods: NEW_METHODS });
    await native.nativeRequest("ping", {}, 5000);
    let helper = store.publicState().helper;
    assert.equal(helper.platform, "windows");
    assert.equal(helper.appDevice, false);
    assert.equal(helper.helperAuto, true);
    fake.native.disconnect();
    helper = store.publicState().helper;
    assert.equal(helper.known, false);
    assert.equal(helper.helperAuto, false);
  });

  test("a missing helper gets a platform install hint", async () => {
    await freshState();
    helperInfo.noteBrowserPlatform("linux");
    fake.native.handler = null;
    const request = native.nativeRequest("ping", {}, 5000);
    await settle();
    chrome.runtime.lastError = { message: "Specified native messaging host not found." };
    fake.native.disconnect();
    chrome.runtime.lastError = undefined;
    await assert.rejects(request, (error) => {
      assert.equal(error.code, "HELPER_MISSING");
      assert.match(error.message, /install\.sh/);
      return true;
    });
  });
});
