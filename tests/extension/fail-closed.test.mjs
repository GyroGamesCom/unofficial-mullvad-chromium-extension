// Failing closed where the tunnel ends from outside: a browser restart or
// update, the helper process dying, and a helper that is alive but reports
// a dead tunnel. Plus a walk through every proxy-changing path under each
// combination of kill switch, lockdown, incognito and split mode, checking
// the fail-closed invariants (helpers/invariants.mjs) after every step.

import { test, describe, beforeEach, afterEach, mock } from "node:test";
import assert from "node:assert/strict";

import { installFakeChrome, ok, fail, settle } from "./helpers/fake-chrome.mjs";
import { assertFailClosed, proxyKind } from "./helpers/invariants.mjs";

const fake = installFakeChrome();
console.warn = () => {};

const store = await import("../../extension/background/store.js");
const connection = await import("../../extension/background/connection.js");
const lifecycle = await import("../../extension/background/lifecycle.js");
const preferences = await import("../../extension/background/preferences.js");
const native = await import("../../extension/background/native.js");
const credentials = await import("../../extension/background/credentials.js");
const helperInfo = await import("../../extension/background/helper-info.js");
const { tunnelDownReason } = await import("../../extension/background/vpn-state.js");
const { buildProxyConfig } = await import("../../extension/background/pac.js");
const { session } = await import("../../extension/background/session.js");

// background.js wires this up in the real worker.
native.setNativeDisconnectHandler(connection.handleNativeDisconnect);
const { DEFAULT_STATE, mergeStoredState } = await import("../../extension/background/settings.js");

const OLD_HELPER = { host: "127.0.0.1", port: 50123 };
const HELPER = { host: "127.0.0.1", port: 50124 };
const RELAY = { hostname: "aa-one-wg-001", country: "Exampleland", city: "Sample City" };
const METHODS = ["auto", "off", "shadowsocks", "udp2tcp", "quic", "lwo"];

const regularClears = () => fake.calls.filter((c) => c[0] === "clear" && c[1] === "regular").length;
const kind = () => proxyKind(fake.proxy.regular);
const check = (label) => assertFailClosed(fake, store.state, label);

/** A helper that connects at once and reports `statusReply` for `status`. */
function scriptHelper(statusReply = { status: "disconnected" }) {
  fake.native.handler = (message) => {
    if (message.cmd === "ping") return ok(message, { version: "1.0.0-rs", obfuscation_methods: METHODS });
    if (message.cmd === "connect") return ok(message, { connected: true, relay: RELAY, proxy: HELPER });
    if (message.cmd === "status") {
      return ok(message, typeof statusReply === "function" ? statusReply() : statusReply);
    }
    return ok(message, { connected: false });
  };
}

/**
 * Reset to a stored state. With `chromeLeftOn` the browser still carries
 * the configuration an earlier session left (Chrome keeps extension proxy
 * settings across restarts): "tunnel" or "block".
 */
async function freshState({ settings = {}, vpn = {}, chromeLeftOn = null } = {}) {
  fake.storage = { profileId: "fail-closed" };
  fake.sessionStorage = {}; // a new browser session
  lifecycle.forgetSessionStart(); // and a new worker
  fake.resetBrowser();
  fake.calls.length = 0;
  fake.notifications.length = 0;
  fake.native.sent.length = 0;
  native.resetNativePort("test reset");
  await settle();
  await store.ensureStateLoaded();
  const fullSettings = { ...structuredClone(DEFAULT_STATE.settings), bypassLan: false, ...settings };
  const next = mergeStoredState({
    ...structuredClone(DEFAULT_STATE),
    account: { logged_in: true, masked_account: "0000 **** **** 0000" },
    vpn: { ...structuredClone(DEFAULT_STATE.vpn), ...vpn },
    settings: fullSettings,
    proxyApplied: Boolean(chromeLeftOn),
    ownProxies: [OLD_HELPER],
  });
  for (const key of Object.keys(store.state)) delete store.state[key];
  Object.assign(store.state, next);
  if (chromeLeftOn) {
    fake.proxy.regular = buildProxyConfig(OLD_HELPER, chromeLeftOn === "block", fullSettings);
    fake.privacy.webRTCIPHandlingPolicy.regular = "disable_non_proxied_udp";
    fake.privacy.networkPredictionEnabled.regular = false;
  }
  Object.assign(session, {
    desiredConnected: false,
    reconnecting: false,
    reconnectTimer: null,
    reconnectAttempts: 0,
    progress: null,
    tunnelRequests: 0,
    hostLostTimer: null,
  });
  credentials.resetCredentialState();
  helperInfo.resetHelperInfo();
  scriptHelper();
}

/** Run the worker's start-up the way Chrome does: init() and onStartup together. */
async function browserStart() {
  const init = lifecycle.init();
  const startup = lifecycle.onStartup();
  await Promise.all([init, startup]);
  await settle();
}

/** A state that is connected through HELPER, the way connect() leaves it. */
async function connectedSession(settings = {}) {
  await freshState({ settings });
  await connection.connect("auto", "auto");
  assert.equal(store.state.vpn.status, "connected");
  check("connected");
}

describe("browser restart with the kill switch", () => {
  beforeEach(() => mock.timers.enable({ apis: ["setTimeout", "Date"], now: 1_000_000 }));
  afterEach(() => mock.timers.reset());

  for (const status of ["connected", "connecting"]) {
    test(`was ${status}, no auto-reconnect: comes up blocked, never direct`, async () => {
      await freshState({
        settings: { killSwitch: true, autoReconnect: false, autoConnect: false },
        vpn: { status, proxy: OLD_HELPER, relay: RELAY },
        chromeLeftOn: "tunnel",
      });
      await browserStart();
      assert.equal(store.state.vpn.status, "error");
      assert.equal(store.state.vpn.blocked, true);
      assert.equal(store.state.vpn.error, lifecycle.RESTART_INTERRUPTED_TEXT);
      assert.equal(kind(), "block");
      assert.equal(regularClears(), 0, "the proxy was cleared on the way (a direct window)");
      check("after restart");
      // Nothing reconnects by itself.
      mock.timers.tick(120_000);
      await settle();
      assert.equal(fake.native.sent.filter((m) => m.cmd === "connect").length, 0);
      assert.equal(store.state.vpn.status, "error");

      // "Unblock traffic" (the popup sends disconnect) restores the normal connection.
      await connection.disconnect();
      assert.equal(store.state.vpn.status, "disconnected");
      assert.equal(kind(), "direct");
      check("after unblock");
    });
  }

  test("onStartup alone (without the worker's init) also blocks", async () => {
    await freshState({
      settings: { killSwitch: true, autoReconnect: false, autoConnect: false },
      vpn: { status: "connected", proxy: OLD_HELPER },
      chromeLeftOn: "tunnel",
    });
    await lifecycle.onStartup();
    assert.equal(store.state.vpn.blocked, true);
    assert.equal(kind(), "block");
    assert.equal(regularClears(), 0);
  });

  test("init alone (onStartup late) never clears the proxy", async () => {
    await freshState({
      settings: { killSwitch: true, autoReconnect: false, autoConnect: false },
      vpn: { status: "connected", proxy: OLD_HELPER },
      chromeLeftOn: "tunnel",
    });
    await lifecycle.init();
    await settle();
    // The first worker of the session decides by itself, without asking a
    // fresh helper about a tunnel it never had.
    assert.equal(store.state.vpn.status, "error");
    assert.equal(store.state.vpn.error, lifecycle.RESTART_INTERRUPTED_TEXT);
    assert.equal(kind(), "block");
    assert.equal(regularClears(), 0);
    assert.equal(fake.native.sent.length, 0, "no helper started");
    await lifecycle.onStartup();
    assert.equal(store.state.vpn.blocked, true);
    assert.equal(kind(), "block");
    check("init then onStartup");
  });

  test("a later worker of the same session asks the helper instead", async () => {
    await freshState({
      settings: { killSwitch: true, autoReconnect: false, autoConnect: false },
      vpn: { status: "connected", proxy: OLD_HELPER },
      chromeLeftOn: "tunnel",
    });
    fake.sessionStorage[lifecycle.SESSION_MARKER] = true;
    await lifecycle.init();
    await settle();
    assert.equal(fake.native.sent.filter((m) => m.cmd === "status").length, 1);
    // No tunnel in the helper: the drop path closes the kill switch.
    assert.equal(store.state.vpn.status, "error");
    assert.equal(kind(), "block");
    assert.equal(regularClears(), 0);
    check("worker restart");
  });

  test("a missed watchdog alarm or an early popup waits for the start-up decision", async () => {
    await freshState({
      settings: { killSwitch: true, autoReconnect: false, autoConnect: false },
      vpn: { status: "connected", proxy: OLD_HELPER },
      chromeLeftOn: "tunnel",
    });
    const { onRuntimeMessage } = await import("../../extension/background/router.js");
    const reply = new Promise((resolve) => onRuntimeMessage({ type: "getState" }, {}, resolve));
    await lifecycle.onAlarm({ name: lifecycle.WATCHDOG_ALARM });
    const answer = await reply;
    assert.equal(answer.state.vpn.status, "error");
    assert.equal(answer.state.vpn.blocked, true);
    assert.equal(fake.native.sent.length, 0, "no helper asked about the stale tunnel");
    assert.equal(kind(), "block");
    assert.equal(regularClears(), 0);
    await lifecycle.onStartup();
    assert.equal(kind(), "block");
    check("alarm and popup first");
  });

  test("a deliberate disconnect before the restart comes back unblocked", async () => {
    await freshState({
      settings: { killSwitch: true, autoReconnect: false, autoConnect: false },
      vpn: { status: "disconnected" },
    });
    await browserStart();
    assert.equal(store.state.vpn.status, "disconnected");
    assert.equal(store.state.vpn.blocked, false);
    assert.equal(kind(), "direct");
    check("deliberately disconnected");
  });

  test("an error that was not blocking comes back unblocked", async () => {
    await freshState({
      settings: { killSwitch: true, autoReconnect: false, autoConnect: false },
      vpn: { status: "error", blocked: false, error: "earlier failure" },
    });
    await browserStart();
    assert.equal(store.state.vpn.blocked, false);
    assert.equal(kind(), "direct");
  });

  test("an earlier block keeps its message and stays blocked", async () => {
    await freshState({
      settings: { killSwitch: true, autoReconnect: false, autoConnect: false },
      vpn: { status: "error", blocked: true, error: "Reconnect failed: earlier." },
      chromeLeftOn: "block",
    });
    await browserStart();
    assert.equal(store.state.vpn.status, "error");
    assert.equal(store.state.vpn.error, "Reconnect failed: earlier.");
    assert.equal(kind(), "block");
    assert.equal(regularClears(), 0);
  });

  test("without the kill switch the user accepted fail-open: direct, disconnected", async () => {
    await freshState({
      settings: { killSwitch: false, autoReconnect: false, autoConnect: false },
      vpn: { status: "connected", proxy: OLD_HELPER },
      chromeLeftOn: "tunnel",
    });
    await browserStart();
    assert.equal(store.state.vpn.status, "disconnected");
    assert.equal(kind(), "direct");
    check("no kill switch");
  });

  test("lockdown is unchanged: disconnected and blocked", async () => {
    await freshState({
      settings: { lockdown: true, killSwitch: true, autoReconnect: false, autoConnect: false },
      vpn: { status: "connected", proxy: OLD_HELPER },
      chromeLeftOn: "tunnel",
    });
    await browserStart();
    assert.equal(store.state.vpn.status, "disconnected");
    assert.equal(store.state.vpn.blocked, true);
    assert.equal(fake.proxy.regular.rules.singleProxy.port, 9);
    assert.equal(regularClears(), 0);
    check("lockdown");
  });

  test("with auto-reconnect: reconnects blocked, then connected", async () => {
    await freshState({
      settings: { killSwitch: true, autoReconnect: true, autoConnect: false },
      vpn: { status: "connected", proxy: OLD_HELPER },
      chromeLeftOn: "tunnel",
    });
    await browserStart();
    assert.equal(store.state.vpn.status, "connecting");
    assert.equal(kind(), "block");
    assert.equal(regularClears(), 0);
    check("reconnecting after restart");
    mock.timers.tick(5000);
    await settle();
    assert.equal(store.state.vpn.status, "connected");
    assert.deepEqual(kind(), { tunnel: HELPER.port });
    check("reconnected");
  });

  test("an update (onInstalled) while connected also fails closed", async () => {
    await freshState({
      settings: { killSwitch: true, autoReconnect: false, autoConnect: false },
      vpn: { status: "connected", proxy: OLD_HELPER },
      chromeLeftOn: "tunnel",
    });
    await lifecycle.onInstalled({ reason: "update" });
    assert.equal(store.state.vpn.status, "error");
    assert.equal(store.state.vpn.blocked, true);
    assert.equal(store.state.vpn.error, lifecycle.RESTART_INTERRUPTED_TEXT);
    assert.equal(kind(), "block");
    assert.equal(regularClears(), 0);
    check("after update");
  });

  test("an update after a deliberate disconnect stays direct", async () => {
    await freshState({ settings: { killSwitch: true }, vpn: { status: "disconnected" } });
    await lifecycle.onInstalled({ reason: "update" });
    assert.equal(store.state.vpn.status, "disconnected");
    assert.equal(kind(), "direct");
  });
});

describe("the helper process dies while connected", () => {
  beforeEach(() => mock.timers.enable({ apis: ["setTimeout", "Date"], now: 1_000_000 }));
  afterEach(() => mock.timers.reset());

  test("kill switch: blocked at once, before any timer runs", async () => {
    await connectedSession({ killSwitch: true, autoReconnect: false });
    fake.native.disconnect();
    assert.equal(store.state.vpn.status, "connecting", "state changes synchronously");
    assert.equal(store.state.vpn.blocked, true);
    await settle();
    assert.equal(kind(), "block", "Chrome left on the dead helper's port");
    check("right after the crash");
    mock.timers.tick(1000);
    await settle();
    assert.equal(store.state.vpn.status, "error");
    assert.equal(store.state.vpn.blocked, true);
    assert.equal(store.state.vpn.error, connection.HELPER_LOST_TEXT);
    check("after the reconnect decision");
  });

  test("lockdown: everything blocked at once", async () => {
    await connectedSession({ lockdown: true, autoReconnect: false });
    fake.native.disconnect();
    await settle();
    assert.equal(fake.proxy.regular.mode, "fixed_servers");
    assert.equal(fake.proxy.regular.rules.singleProxy.port, 9);
    check("lockdown crash");
  });

  test("no kill switch: our proxy is cleared at once (documented fail-open)", async () => {
    await connectedSession({ killSwitch: false, autoReconnect: false });
    fake.native.disconnect();
    await settle();
    assert.equal(kind(), "direct");
    assert.equal(store.state.vpn.blocked, false);
    check("no kill switch crash");
    mock.timers.tick(1000);
    await settle();
    assert.equal(store.state.vpn.status, "error");
    check("no kill switch, failed");
  });

  test("auto-reconnect brings a new helper's tunnel up, blocked meanwhile", async () => {
    await connectedSession({ killSwitch: true, autoReconnect: true });
    fake.native.disconnect();
    await settle();
    assert.equal(kind(), "block");
    mock.timers.tick(1000);
    await settle();
    assert.equal(store.state.vpn.status, "connecting");
    check("reconnecting");
    mock.timers.tick(5000);
    await settle();
    assert.equal(store.state.vpn.status, "connected");
    check("reconnected");
  });

  test("a disconnect within the grace period is not undone by a reconnect", async () => {
    await connectedSession({ killSwitch: true, autoReconnect: true });
    fake.native.disconnect();
    await settle();
    await connection.disconnect();
    mock.timers.tick(60_000);
    await settle();
    assert.equal(store.state.vpn.status, "disconnected");
    assert.equal(fake.native.sent.filter((m) => m.cmd === "connect").length, 1, "only the first connect");
    assert.equal(kind(), "direct");
    check("disconnected after crash");
  });

  test("a failed settings change does not leave Chrome on the old port", async () => {
    await connectedSession({ killSwitch: false, autoReconnect: false });
    fake.native.handler = (message) => {
      if (message.cmd === "connect") return fail(message, "TUNNEL_FAILED", "handshake timed out");
      return ok(message, { connected: false });
    };
    await preferences.updateSettings({ quantumResistant: false });
    mock.timers.tick(1000);
    await settle(30);
    assert.equal(store.state.vpn.status, "error");
    assert.equal(kind(), "direct");
    check("settings change failed");
  });
});

describe("the helper is alive but its tunnel died", () => {
  test("tunnelDownReason: healthy and failed shapes", () => {
    assert.equal(tunnelDownReason({ status: "connected", proxy: HELPER }), null);
    assert.equal(tunnelDownReason({ status: "connected", connected: true }), null);
    const cases = [
      [{ status: "disconnected" }, "The helper is no longer connected.", null],
      [{}, "The helper is no longer connected.", null],
      [{ connected: true }, "The helper is no longer connected.", null],
      [{ status: "connected", connected: false }, "The tunnel stopped unexpectedly.", null],
      [{ status: "error" }, "The tunnel stopped unexpectedly.", null],
      [{ status: "failed", message: "WireGuard task ended." }, "WireGuard task ended.", null],
      [{ status: "connected", error: "WireGuard task ended." }, "WireGuard task ended.", null],
      [
        { status: "connected", error: { code: "TUNNEL_FAILED", message: "WireGuard task ended." } },
        "WireGuard task ended.",
        "TUNNEL_FAILED",
      ],
      [{ status: "connected", code: "TUNNEL_FAILED", message: "gone" }, "gone", "TUNNEL_FAILED"],
      [null, "The helper sent no tunnel status.", null],
    ];
    for (const [status, reason, code] of cases) {
      assert.deepEqual(tunnelDownReason(status), { reason, code }, JSON.stringify(status));
    }
  });

  const deadShapes = [
    { status: "disconnected" },
    { status: "error", error: "WireGuard task ended." },
    { status: "failed" },
    { status: "connected", connected: false, proxy: HELPER },
    { status: "connected", proxy: HELPER, error: { code: "TUNNEL_FAILED", message: "WireGuard task ended." } },
    { status: "connected", proxy: HELPER, code: "TUNNEL_FAILED", message: "WireGuard task ended." },
  ];

  for (const shape of deadShapes) {
    test("kill switch closes for " + JSON.stringify(shape), async () => {
      mock.timers.enable({ apis: ["setTimeout", "Date"], now: 1_000_000 });
      try {
        await connectedSession({ killSwitch: true, autoReconnect: false });
        scriptHelper(shape);
        await connection.syncStatus();
        assert.equal(store.state.vpn.status, "error");
        assert.equal(store.state.vpn.blocked, true);
        assert.equal(kind(), "block");
        check("dead tunnel, kill switch");
      } finally {
        mock.timers.reset();
      }
    });

    test("auto-reconnect takes over for " + JSON.stringify(shape), async () => {
      mock.timers.enable({ apis: ["setTimeout", "Date"], now: 1_000_000 });
      try {
        await connectedSession({ killSwitch: true, autoReconnect: true });
        scriptHelper(shape);
        await connection.syncStatus();
        assert.equal(store.state.vpn.status, "connecting");
        assert.equal(session.reconnecting, true);
        assert.equal(kind(), "block");
        check("dead tunnel, reconnecting");
        mock.timers.tick(5000);
        await settle();
        assert.equal(store.state.vpn.status, "connected");
        check("dead tunnel, reconnected");
      } finally {
        mock.timers.reset();
      }
    });
  }

  test("a healthy status leaves the tunnel alone", async () => {
    await connectedSession({ killSwitch: true });
    scriptHelper({ status: "connected", proxy: HELPER, relay: RELAY });
    await connection.syncStatus();
    assert.equal(store.state.vpn.status, "connected");
    assert.equal(store.state.vpn.warning, null);
    check("healthy");
  });

  test("a failed tunnel is not adopted after the worker woke up", async () => {
    await freshState({ settings: { killSwitch: true }, vpn: { status: "error", blocked: true }, chromeLeftOn: "block" });
    scriptHelper({ status: "connected", proxy: HELPER, error: "WireGuard task ended." });
    await connection.syncStatus();
    assert.equal(store.state.vpn.status, "error");
    assert.equal(kind(), "block");
  });
});

describe("the invariant helper itself", () => {
  test("catches a direct proxy while connected, blocked or under lockdown", async () => {
    await freshState({ vpn: { status: "connected", proxy: HELPER } });
    store.state.proxyApplied = true;
    assert.throws(() => check("connected, direct"), /not on that tunnel/);
    store.state.vpn = { ...store.state.vpn, status: "error", blocked: true };
    assert.throws(() => check("blocked, direct"), /blocked but Chrome is not blocked/);
    store.state.vpn = { ...store.state.vpn, status: "disconnected", blocked: false };
    store.state.settings.lockdown = true;
    assert.throws(() => check("lockdown, direct"), /lockdown but Chrome is direct/);
    store.state.settings.lockdown = false;
    fake.proxy.regular = buildProxyConfig(OLD_HELPER, false, store.state.settings);
    assert.throws(() => check("disconnected on a tunnel"), /tunnel port while not connected/);
  });
});

describe("every proxy-changing path keeps the invariants", () => {
  beforeEach(() => mock.timers.enable({ apis: ["setTimeout", "Date"], now: 1_000_000 }));
  afterEach(() => mock.timers.reset());

  const combos = [];
  for (const killSwitch of [false, true]) {
    for (const lockdown of [false, true]) {
      for (const protectIncognito of [false, true]) {
        for (const splitMode of ["all", "sites"]) {
          combos.push({ killSwitch, lockdown, protectIncognito, splitMode, sites: ["example.com"] });
        }
      }
    }
  }

  for (const settings of combos) {
    for (const autoReconnect of [false, true]) {
      const name = Object.entries({ ...settings, autoReconnect })
        .filter(([key]) => key !== "sites")
        .map(([key, value]) => `${key}=${value}`)
        .join(" ");
      test(name, async () => {
        const all = { ...settings, autoReconnect, autoConnect: false };
        await freshState({ settings: all });
        await lifecycle.onStartup();
        check("start");

        await connection.connect("auto", "auto");
        check("connected");

        await preferences.updateSettings({ bypassLan: true });
        check("setting changed while connected");

        // The helper dies.
        fake.native.disconnect();
        // The state changes at once; Chrome follows within the same turn of
        // proxy calls (regular first, then incognito).
        assert.notEqual(store.state.vpn.status, "connected");
        await settle();
        check("crash, settled");
        mock.timers.tick(1000);
        await settle();
        check("crash, after grace");
        mock.timers.tick(5000);
        await settle();
        check("crash, after a reconnect attempt");

        // The helper reports a dead tunnel.
        if (store.state.vpn.status !== "connected") await connection.connect("auto", "auto");
        scriptHelper({ status: "error", error: "WireGuard task ended." });
        await connection.syncStatus();
        check("dead tunnel");
        scriptHelper();
        mock.timers.tick(5000);
        await settle();
        check("dead tunnel, later");

        // A settings change while failed or reconnecting.
        await preferences.updateSettings({ notifications: false });
        check("setting changed while not connected");

        // The watchdog.
        await lifecycle.onAlarm({ name: lifecycle.WATCHDOG_ALARM });
        check("watchdog");

        // Cancel whatever runs, then disconnect.
        if (store.state.vpn.status === "connecting") await connection.cancelConnect();
        check("cancelled");
        await connection.disconnect();
        check("disconnected");

        // A browser restart after a deliberate disconnect.
        lifecycle.forgetSessionStart();
        await lifecycle.onStartup();
        mock.timers.tick(5000);
        await settle();
        check("restart after disconnect");
      });
    }
  }
});
