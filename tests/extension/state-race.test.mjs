// The persisted state is loaded once per service-worker start and never
// swapped out while an operation is still mutating it. Before this was
// fixed, the 30 s watchdog alarm re-read chrome.storage and replaced the
// in-memory state object, so a settings change that was still awaiting
// chrome.proxy lost its unpersisted fields.

import { test, describe } from "node:test";
import assert from "node:assert/strict";

import { deferred, installFakeChrome, ok, settle } from "./helpers/fake-chrome.mjs";

const fake = installFakeChrome();

const HELPER = { host: "127.0.0.1", port: 50123 };
const { DEFAULT_STATE } = await import("../../extension/background/settings.js");

fake.storage = {
  profileId: "race-test",
  state: {
    ...structuredClone(DEFAULT_STATE),
    account: { logged_in: true, masked_account: "1234 **** **** 5678" },
    vpn: { ...structuredClone(DEFAULT_STATE.vpn), status: "connected", proxy: HELPER },
    proxyApplied: true,
    ownProxies: [HELPER],
    settings: { ...structuredClone(DEFAULT_STATE.settings), bypassLan: false },
  },
};
fake.proxy.regular = {
  mode: "fixed_servers",
  rules: { singleProxy: { scheme: "socks5", ...HELPER } },
};
fake.native.handler = (message) => {
  if (message.cmd === "status") {
    return ok(message, { status: "connected", proxy: HELPER, relay: { hostname: "xx-yyy-wg-001" } });
  }
  return ok(message, {});
};

const stateReads = () =>
  fake.calls.filter((entry) => entry[0] === "get-state").length;
const originalGet = chrome.storage.local.get;
chrome.storage.local.get = async (keys) => {
  if (keys === "state" || (Array.isArray(keys) && keys.includes("state"))) {
    fake.calls.push(["get-state"]);
  }
  return originalGet(keys);
};

const store = await import("../../extension/background/store.js");
const lifecycle = await import("../../extension/background/lifecycle.js");
const { onRuntimeMessage } = await import("../../extension/background/router.js");

function message(payload) {
  return new Promise((resolve) => {
    onRuntimeMessage(payload, {}, resolve);
  });
}

describe("state loading", () => {
  test("an entry point waits for the stored state before answering", async () => {
    // The very first event of this worker is a popup request.
    const response = await message({ type: "getState" });
    assert.equal(response.ok, true);
    assert.equal(response.state.account.masked_account, "1234 **** **** 5678");
    assert.equal(response.state.vpn.status, "connected");
  });

  test("the watchdog alarm does not reload or replace the state", async () => {
    const before = store.state;
    const reads = stateReads();
    await lifecycle.onAlarm({ name: lifecycle.WATCHDOG_ALARM });
    await lifecycle.onAlarm({ name: lifecycle.WATCHDOG_ALARM });
    assert.equal(store.state, before, "same object");
    // ensureProfileId may read storage once; the state itself is not re-read.
    assert.ok(stateReads() - reads <= 1, "state read again: " + (stateReads() - reads));
  });

  test("a settings change in flight survives a watchdog alarm (lost update)", async () => {
    const gate = deferred();
    fake.proxyGate = gate.promise;
    const pending = message({ type: "setSettings", settings: { notifications: false } });
    await settle();
    // updateSettings is now waiting for chrome.proxy.settings.set.
    assert.equal(store.state.settings.notifications, false);

    await lifecycle.onAlarm({ name: lifecycle.WATCHDOG_ALARM });
    await settle();

    fake.proxyGate = null;
    gate.resolve();
    const response = await pending;
    assert.equal(response.ok, true, JSON.stringify(response));
    await settle();

    assert.equal(store.state.settings.notifications, false, "in memory");
    assert.equal(fake.storage.state.settings.notifications, false, "persisted");
    assert.equal(response.state.settings.notifications, false, "reply");
  });

  test("a location change in flight survives a watchdog alarm", async () => {
    // Slow helper status so the alarm's sync overlaps the change.
    const statusGate = deferred();
    fake.native.handler = async (msg) => {
      if (msg.cmd === "status") {
        await statusGate.promise;
        return ok(msg, { status: "connected", proxy: HELPER });
      }
      return ok(msg, {});
    };
    const alarm = lifecycle.onAlarm({ name: lifecycle.WATCHDOG_ALARM });
    await settle();
    const response = await message({ type: "setLocation", country: "se", city: "got" });
    statusGate.resolve();
    await alarm;
    await settle();
    assert.equal(response.ok, true);
    assert.deepEqual(store.state.location, { country: "se", city: "got" });
    assert.deepEqual(fake.storage.state.location, { country: "se", city: "got" });
  });
});
