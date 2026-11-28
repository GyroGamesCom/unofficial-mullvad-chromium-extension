// A cancel (or disconnect) that lands while a finished `connect` is still
// pointing Chrome at the tunnel (chrome.proxy.settings.set pending). The
// cancelled attempt must never be reported as connected, and the proxy must
// end up the way the newer operation wants it: the user's own connection,
// or blocked under the kill switch / lockdown.

import { test, describe, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";

import { deferred, installFakeChrome, ok, settle } from "./helpers/fake-chrome.mjs";
import { assertFailClosed } from "./helpers/invariants.mjs";

const fake = installFakeChrome();
console.warn = () => {};

const store = await import("../../extension/background/store.js");
const connection = await import("../../extension/background/connection.js");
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
const METHODS = ["auto", "off", "shadowsocks", "udp2tcp", "quic", "lwo"];

const regular = () => fake.proxy.regular || null;
const isSocks = (value) =>
  Boolean(value && value.rules && value.rules.singleProxy && value.rules.singleProxy.scheme === "socks5");
const isBlocked = (value) =>
  Boolean(value && value.rules && value.rules.singleProxy && value.rules.singleProxy.port === 9);

async function freshState(settings = {}, vpn = {}) {
  fake.storage = { profileId: "cancel-race" };
  fake.resetBrowser();
  fake.proxyGate = null;
  fake.native.sent.length = 0;
  native.resetNativePort("test reset");
  await settle();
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
    tunnelRequests: 0,
  });
  credentials.resetCredentialState();
  helperInfo.resetHelperInfo();
  fake.native.handler = (message) => {
    if (message.cmd === "ping") return ok(message, { version: "1.0.0-rs", obfuscation_methods: METHODS });
    if (message.cmd === "connect") return ok(message, { connected: true, relay: RELAY, proxy: HELPER });
    if (message.cmd === "status") return ok(message, { status: "disconnected" });
    return ok(message, { connected: false });
  };
}

/** Start a connect and stop it while applyProxy waits for chrome.proxy. */
async function connectHeldAtProxy() {
  const gate = deferred();
  fake.proxyGate = gate.promise;
  const pending = connection.connect("auto", "auto").catch((error) => error);
  // Wait until the helper answered and the SOCKS5 config is being set.
  for (let i = 0; i < 50 && !fake.calls.some((c) => c[0] === "set" && c[1] === "regular"); i += 1) {
    await settle(1);
  }
  return { gate, pending };
}

describe("cancel while the proxy is being applied", () => {
  beforeEach(() => {
    fake.calls.length = 0;
  });

  test("without kill switch: not connected, normal connection restored", async () => {
    await freshState();
    const { gate, pending } = await connectHeldAtProxy();
    // The stop may itself wait for chrome.proxy; release both together.
    const stopping = connection.cancelConnect();
    await settle();
    fake.proxyGate = null;
    gate.resolve();
    await stopping;
    await pending;
    await settle();
    assert.notEqual(store.state.vpn.status, "connected");
    assert.equal(session.desiredConnected, false);
    assert.equal(isSocks(regular()), false, "Chrome left pointing at a stopped tunnel");
    assert.equal(store.state.proxyApplied, false);
  });

  test("lockdown: stays blocked and not connected", async () => {
    await freshState({ lockdown: true });
    const { gate, pending } = await connectHeldAtProxy();
    // The stop may itself wait for chrome.proxy; release both together.
    const stopping = connection.cancelConnect();
    await settle();
    fake.proxyGate = null;
    gate.resolve();
    await stopping;
    await pending;
    await settle();
    assert.notEqual(store.state.vpn.status, "connected");
    assert.equal(isBlocked(regular()), true);
    assert.equal(store.state.vpn.blocked, true);
  });

  test("kill switch that was blocking: stays blocked", async () => {
    await freshState({ killSwitch: true }, { status: "error", blocked: true });
    const { gate, pending } = await connectHeldAtProxy();
    // The stop may itself wait for chrome.proxy; release both together.
    const stopping = connection.cancelConnect();
    await settle();
    fake.proxyGate = null;
    gate.resolve();
    await stopping;
    await pending;
    await settle();
    assert.equal(store.state.vpn.status, "error");
    assert.equal(isBlocked(regular()), true);
    assert.equal(store.state.vpn.blocked, true);
  });

  test("disconnect instead of cancel: not connected", async () => {
    await freshState();
    const { gate, pending } = await connectHeldAtProxy();
    // The stop may itself wait for chrome.proxy; release both together.
    const stopping = connection.disconnect();
    await settle();
    fake.proxyGate = null;
    gate.resolve();
    await stopping;
    await pending;
    await settle();
    assert.equal(store.state.vpn.status, "disconnected");
    assert.equal(isSocks(regular()), false);
  });
});
