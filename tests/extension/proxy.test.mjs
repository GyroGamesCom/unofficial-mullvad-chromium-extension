// Saving, applying and restoring Chrome's proxy settings, with a fake
// chrome.* API. Covers recognising the user's own local SOCKS5 proxy versus
// a stale configuration of ours, and keeping the kill switch closed when
// settings change during a reconnect.

import { test, describe, beforeEach } from "node:test";
import assert from "node:assert/strict";

const calls = [];
let storage = {};
let current = {};

function fakeSetting(isProxy = false) {
  const values = {};
  const target = () => (isProxy ? current : values);
  return {
    async set(details) {
      if (isProxy) calls.push(["set", details.scope]);
      target()[details.scope] = details.value;
    },
    async clear(details) {
      if (isProxy) calls.push(["clear", details.scope]);
      delete target()[details.scope];
    },
    async get(details) {
      const scope = details && details.incognito ? "incognito_persistent" : "regular";
      return { value: current[scope] || current.user || { mode: "system" } };
    },
  };
}

globalThis.chrome = {
  proxy: { settings: fakeSetting(true) },
  privacy: {
    network: { webRTCIPHandlingPolicy: fakeSetting(), networkPredictionEnabled: fakeSetting() },
  },
  storage: {
    local: {
      async get(key) {
        return typeof key === "string" ? { [key]: storage[key] } : { ...storage };
      },
      async set(values) {
        calls.push(["persist"]);
        storage = structuredClone({ ...storage, ...values });
      },
    },
  },
  action: { setBadgeText() {}, setBadgeBackgroundColor() {}, setTitle() {} },
  notifications: { create() {} },
  runtime: { sendMessage: () => Promise.resolve() },
};

const store = await import("../../extension/background/store.js");
const proxy = await import("../../extension/background/proxy.js");
const preferences = await import("../../extension/background/preferences.js");
const lockdown = await import("../../extension/background/lockdown.js");
const { DEFAULT_STATE, mergeStoredState } = await import("../../extension/background/settings.js");
const { applyPrivacyForScope, wantsStrictPrivacy } = await import("../../extension/background/privacy.js");

const SSH_TUNNEL = {
  mode: "fixed_servers",
  rules: { singleProxy: { scheme: "socks5", host: "127.0.0.1", port: 1080 } },
};
const HELPER = { host: "127.0.0.1", port: 50123 };

async function reset(stateOverrides = {}, userProxy = null) {
  calls.length = 0;
  current = userProxy ? { user: userProxy } : {};
  storage = { state: { ...structuredClone(DEFAULT_STATE), ...stateOverrides } };
  // The worker loads its state once; tests start each case from a fresh
  // stored state by refilling the same object in place.
  await store.ensureStateLoaded();
  const fresh = mergeStoredState(storage.state);
  for (const key of Object.keys(store.state)) delete store.state[key];
  Object.assign(store.state, fresh);
  store.state.settings.bypassLan = false;
}

describe("the user's own local SOCKS5 proxy", () => {
  beforeEach(() => reset({}, SSH_TUNNEL));

  test("is saved before connecting and restored on disconnect", async () => {
    await proxy.applyProxy(HELPER);
    assert.deepEqual(store.state.savedProxy, SSH_TUNNEL);
    assert.equal(current.regular.rules.singleProxy.port, HELPER.port);
    await proxy.clearProxy();
    assert.deepEqual(current.regular, SSH_TUNNEL);
    assert.equal(store.state.savedProxy, null);
  });

  test("our endpoint is remembered and persisted before Chrome is changed", async () => {
    await proxy.applyProxy(HELPER);
    const firstSet = calls.findIndex(([kind, scope]) => kind === "set" && scope === "regular");
    const firstPersist = calls.findIndex(([kind]) => kind === "persist");
    assert.ok(firstPersist !== -1 && firstPersist < firstSet, JSON.stringify(calls));
    assert.deepEqual(storage.state.ownProxies[0], HELPER);
  });
});

describe("a stale configuration of ours", () => {
  test("is never saved as the user's previous proxy", async () => {
    // A previous session applied HELPER and the worker died before it could
    // clean up; Chrome still points at it.
    const stale = {
      mode: "fixed_servers",
      rules: { singleProxy: { scheme: "socks5", host: "127.0.0.1", port: HELPER.port } },
    };
    await reset({ ownProxies: [HELPER] }, stale);
    await proxy.applyProxy({ host: "127.0.0.1", port: 50999 });
    assert.equal(store.state.savedProxy, null);
    await proxy.clearProxy();
    assert.equal(current.regular, undefined, "cleared, not restored to a dead proxy");
  });

  test("a stale blocking PAC is not saved either", async () => {
    await reset({}, null);
    store.state.settings.bypassLan = true;
    await proxy.applyBlockedProxy(false);
    const ourPac = current.regular;
    await reset({}, ourPac);
    await proxy.applyProxy(HELPER);
    assert.equal(store.state.savedProxy, null);
  });
});

describe("updateSettings keeps the kill switch closed", () => {
  test("while reconnecting, a settings change rebuilds the block instead of clearing it", async () => {
    await reset({}, null);
    store.state.account = { logged_in: true };
    await proxy.applyBlockedProxy(false);
    store.state.vpn = { ...store.state.vpn, status: "connecting", blocked: true };
    await preferences.updateSettings({ notifications: false });
    assert.equal(store.state.vpn.blocked, true);
    assert.equal(current.regular.rules.singleProxy.port, 9);
  });

  test("rejects a string boolean without touching the proxy", async () => {
    await reset({}, null);
    const before = structuredClone(store.state.settings);
    await assert.rejects(preferences.updateSettings({ killSwitch: "false" }), /true or false/);
    assert.deepEqual(store.state.settings, before);
    assert.equal(calls.filter(([kind]) => kind === "set").length, 0);
  });
});

describe("idle enforcement", () => {
  test("re-applies a kill switch that failed to apply", async () => {
    await reset({}, null);
    store.state.vpn = { ...store.state.vpn, status: "error", blocked: true };
    store.state.proxyApplied = false;
    await lockdown.enforceIdleProxyState();
    assert.equal(store.state.proxyApplied, true);
    assert.equal(current.regular.rules.singleProxy.port, 9);
  });
});

describe("wantsStrictPrivacy", () => {
  test("only 'only selected domains' relaxes WebRTC / prediction", () => {
    assert.equal(wantsStrictPrivacy({ splitMode: "sites", lockdown: false }), false);
    assert.equal(wantsStrictPrivacy({ splitMode: "sites", lockdown: true }), true);
    for (const splitMode of ["all", "exclude", "bogus", undefined]) {
      assert.equal(wantsStrictPrivacy({ splitMode, lockdown: false }), true, String(splitMode));
    }
  });
});

describe("WebRTC policy per mode", () => {
  test("strict modes set disable_non_proxied_udp; only-selected without lockdown clears it", async () => {
    const seen = [];
    const policy = chrome.privacy.network.webRTCIPHandlingPolicy;
    const original = { set: policy.set, clear: policy.clear };
    policy.set = async (details) => seen.push(["set", details.value, details.scope]);
    policy.clear = async (details) => seen.push(["clear", details.scope]);
    try {
      for (const [settings, expected] of [
        [{ splitMode: "all", lockdown: false }, ["set", "disable_non_proxied_udp", "regular"]],
        [{ splitMode: "exclude", lockdown: false }, ["set", "disable_non_proxied_udp", "regular"]],
        [{ splitMode: "sites", lockdown: true }, ["set", "disable_non_proxied_udp", "regular"]],
        [{ splitMode: "sites", lockdown: false }, ["clear", "regular"]],
      ]) {
        seen.length = 0;
        store.state.settings = { ...store.state.settings, ...settings };
        await applyPrivacyForScope("regular");
        assert.deepEqual(seen, [expected], JSON.stringify(settings));
      }
    } finally {
      Object.assign(policy, original);
    }
  });
});

describe("lockdown with LAN bypass on", () => {
  test("applies the fixed blocking proxy, so LAN and IPv6 LAN hosts are blocked too", async () => {
    await reset({ settings: { ...structuredClone(DEFAULT_STATE.settings), lockdown: true, bypassLan: true, splitMode: "exclude", sites: ["fe80::/10"] } }, null);
    await proxy.applyBlockedProxy(true);
    assert.equal(current.regular.mode, "fixed_servers");
    assert.equal(current.regular.rules.singleProxy.port, 9);
    assert.deepEqual(current.regular.rules.bypassList, ["localhost", "127.0.0.1", "[::1]"]);
  });
});
