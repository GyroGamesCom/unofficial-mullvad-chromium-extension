// chrome.proxy's levelOfControl as a second "this is ours" signal. If the
// extension's storage is wiped while Chrome still holds this extension's
// SOCKS5 configuration, the endpoint is no longer in state.ownProxies; the
// configuration must still never be saved (and later "restored") as the
// user's previous proxy.

import { test, describe, beforeEach } from "node:test";
import assert from "node:assert/strict";

import { installFakeChrome } from "./helpers/fake-chrome.mjs";

const fake = installFakeChrome();

const store = await import("../../extension/background/store.js");
const proxy = await import("../../extension/background/proxy.js");
const { DEFAULT_STATE, mergeStoredState } = await import("../../extension/background/settings.js");

const OLD_ENDPOINT = { host: "127.0.0.1", port: 50123 };
const NEW_ENDPOINT = { host: "127.0.0.1", port: 50999 };
const socks = (endpoint) => ({
  mode: "fixed_servers",
  rules: { singleProxy: { scheme: "socks5", ...endpoint }, bypassList: ["localhost"] },
});
const SSH_TUNNEL = {
  mode: "fixed_servers",
  rules: { singleProxy: { scheme: "socks5", host: "127.0.0.1", port: 1080 } },
};

async function wipedStorage() {
  // Fresh worker after chrome.storage.local was cleared: default state,
  // nothing remembered about our own endpoints.
  fake.storage = {};
  fake.proxy = {};
  fake.userProxy = null;
  fake.calls.length = 0;
  await store.ensureStateLoaded();
  const fresh = mergeStoredState(structuredClone(DEFAULT_STATE));
  for (const key of Object.keys(store.state)) delete store.state[key];
  Object.assign(store.state, fresh);
  store.state.settings.bypassLan = false;
}

describe("levelOfControl", () => {
  beforeEach(wipedStorage);

  test("the stale endpoint alone is not recognised as ours any more", () => {
    assert.equal(proxy.isOurProxy(socks(OLD_ENDPOINT)), false);
    assert.equal(
      proxy.isOurSetting({ value: socks(OLD_ENDPOINT), levelOfControl: "controlled_by_this_extension" }),
      true
    );
    assert.equal(
      proxy.isOurSetting({ value: socks(OLD_ENDPOINT), levelOfControl: "controllable_by_this_extension" }),
      false
    );
  });

  test("our leftover SOCKS5 config is not saved as the user's on connect", async () => {
    fake.proxy.regular = socks(OLD_ENDPOINT); // set by this extension earlier
    await proxy.applyProxy(NEW_ENDPOINT);
    assert.equal(store.state.savedProxy, null);
    assert.equal(fake.proxy.regular.rules.singleProxy.port, NEW_ENDPOINT.port);

    const before = fake.calls.length;
    await proxy.clearProxy();
    assert.equal(fake.proxy.regular, undefined, "cleared, not restored to the dead endpoint");
    assert.deepEqual(
      fake.calls.slice(before).filter(([kind, scope]) => scope === "regular"),
      [["clear", "regular"]]
    );
  });

  test("our leftover config is not saved by the kill switch either", async () => {
    fake.proxy.regular = socks(OLD_ENDPOINT);
    await proxy.applyBlockedProxy(false);
    assert.equal(store.state.savedProxy, null);
  });

  test("our leftover incognito config is not saved as the user's", async () => {
    store.state.settings.protectIncognito = true;
    fake.proxy.incognito_persistent = socks(OLD_ENDPOINT);
    await proxy.applyProxy(NEW_ENDPOINT);
    assert.equal(store.state.savedIncognitoProxy, null);
    await proxy.clearProxy();
    assert.equal(fake.proxy.incognito_persistent, undefined);
  });

  test("a leftover config of ours is cleaned up when idle", async () => {
    fake.proxy.regular = socks(OLD_ENDPOINT);
    await proxy.clearProxy();
    assert.equal(fake.proxy.regular, undefined);
  });

  test("the user's own local SOCKS5 proxy is still saved and restored", async () => {
    fake.userProxy = SSH_TUNNEL; // not controlled by this extension
    await proxy.applyProxy(NEW_ENDPOINT);
    assert.deepEqual(store.state.savedProxy, SSH_TUNNEL);
    await proxy.clearProxy();
    assert.deepEqual(fake.proxy.regular, SSH_TUNNEL);
  });

  test("an idle clean-up never touches a config the user controls", async () => {
    fake.userProxy = SSH_TUNNEL;
    await proxy.clearProxy();
    assert.equal(fake.calls.filter(([kind]) => kind === "set" || kind === "clear").length, 0);
  });
});
