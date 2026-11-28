// Locked credentials (a pending or denied system keychain prompt): automatic
// recovery must not ask the helper in a loop, the kill switch and lockdown
// stay closed, and the user's retry asks again. Plus the popup wording.

import { test, describe, beforeEach, afterEach, mock } from "node:test";
import assert from "node:assert/strict";

import { installFakeChrome, ok, fail, settle } from "./helpers/fake-chrome.mjs";
import { assertFailClosed } from "./helpers/invariants.mjs";
import {
  credentialStorageText,
  credentialStoreName,
  credentialsLockedText,
} from "../../extension/shared/credentials.js";
import { credentialStorageLine } from "../../extension/popup/format.js";

const fake = installFakeChrome();
console.warn = () => {};

const store = await import("../../extension/background/store.js");
const connection = await import("../../extension/background/connection.js");
const account = await import("../../extension/background/account.js");
const lifecycle = await import("../../extension/background/lifecycle.js");
const credentials = await import("../../extension/background/credentials.js");
const { session } = await import("../../extension/background/session.js");
const { DEFAULT_STATE, mergeStoredState } = await import("../../extension/background/settings.js");

// Every test ends in a state that keeps the fail-closed promises.
afterEach(async () => {
  await settle();
  assertFailClosed(fake, store.state);
});

const HELPER = { host: "127.0.0.1", port: 50123 };
const LOCKED_TEXT = "Allow access in the system keychain prompt, then retry.";

const commands = () => fake.native.sent.map((message) => message.cmd);
const count = (cmd) => commands().filter((name) => name === cmd).length;

async function connectedState(settings = {}) {
  fake.storage = { profileId: "cred-test" };
  fake.resetBrowser();
  fake.native.sent.length = 0;
  await store.ensureStateLoaded();
  const fresh = mergeStoredState({
    ...structuredClone(DEFAULT_STATE),
    account: { logged_in: true, masked_account: "1234 **** **** 5678" },
    vpn: { ...structuredClone(DEFAULT_STATE.vpn), status: "connected", proxy: HELPER },
    proxyApplied: true,
    ownProxies: [HELPER],
    settings: { ...structuredClone(DEFAULT_STATE.settings), bypassLan: false, ...settings },
  });
  for (const key of Object.keys(store.state)) delete store.state[key];
  Object.assign(store.state, fresh);
  // Chrome as a connected session left it: on the tunnel, WebRTC restricted.
  fake.proxy.regular = { mode: "fixed_servers", rules: { singleProxy: { scheme: "socks5", ...HELPER } } };
  fake.privacy.webRTCIPHandlingPolicy.regular = "disable_non_proxied_udp";
  fake.privacy.networkPredictionEnabled.regular = false;
  Object.assign(session, {
    desiredConnected: true,
    reconnecting: false,
    reconnectTimer: null,
    reconnectAttempts: 0,
  });
  credentials.resetCredentialState();
  fake.native.handler = (message) => {
    if (message.cmd === "connect") {
      return fail(message, "CREDENTIALS_LOCKED", "The helper is waiting for access to the credential store.");
    }
    if (message.cmd === "status") {
      return ok(message, { status: "disconnected", credentials_locked: true });
    }
    if (message.cmd === "account") {
      return fail(message, "CREDENTIALS_LOCKED", "still locked");
    }
    return ok(message, {});
  };
}

describe("locked credentials during automatic reconnect", () => {
  beforeEach(() => mock.timers.enable({ apis: ["setTimeout", "Date"], now: 1_000_000 }));
  afterEach(() => mock.timers.reset());

  test("one attempt, then fail closed with the kill switch kept closed", async () => {
    await connectedState({ killSwitch: true });
    await connection.scheduleReconnect("The helper is no longer connected.");
    for (let i = 0; i < 20; i += 1) {
      mock.timers.tick(5000);
      await settle();
    }
    assert.equal(count("connect"), 1, commands().join(","));
    assert.equal(store.state.vpn.status, "error");
    assert.equal(store.state.vpn.blocked, true);
    assert.equal(store.state.vpn.error, LOCKED_TEXT);
    assert.equal(fake.proxy.regular.rules.singleProxy.port, 9, "kill switch block");
    assert.equal(session.reconnecting, false);
    assert.equal(session.reconnectTimer, null);
    assert.equal(store.publicState().credentials.locked, true);
  });

  test("lockdown stays enforced", async () => {
    await connectedState({ lockdown: true });
    await connection.scheduleReconnect("lost");
    mock.timers.tick(5000);
    await settle();
    assert.equal(store.state.vpn.blocked, true);
    assert.equal(fake.proxy.regular.mode, "fixed_servers");
    assert.equal(fake.proxy.regular.rules.singleProxy.scheme, "http");
    assert.equal(fake.proxy.regular.rules.singleProxy.port, 9);
  });

  test("the watchdog and later recovery triggers do not ask again", async () => {
    await connectedState({ killSwitch: true });
    await connection.scheduleReconnect("lost");
    mock.timers.tick(5000);
    await settle();
    assert.equal(count("connect"), 1);

    // Watchdog ticks while failed: idle enforcement only, no helper call
    // that needs the credentials.
    for (let i = 0; i < 4; i += 1) {
      await lifecycle.onAlarm({ name: lifecycle.WATCHDOG_ALARM });
      mock.timers.tick(5000);
      await settle();
    }
    // A recovery trigger inside the helper's 30 s back-off fails closed at once.
    await connection.scheduleReconnect("The VPN helper stopped unexpectedly.");
    mock.timers.tick(5000);
    await settle();
    // Account refreshes (popup open) leave the credential store alone too.
    await account.refreshAccount();

    assert.equal(count("connect"), 1, commands().join(","));
    assert.equal(count("account"), 0);
    assert.equal(store.state.vpn.blocked, true);
    assert.equal(fake.proxy.regular.rules.singleProxy.port, 9);
  });

  test("a status reply with credentials_locked stops a reconnect before it starts", async () => {
    await connectedState({ killSwitch: true });
    // The worker woke up; the helper restarted and is waiting for the prompt.
    await connection.syncStatus();
    for (let i = 0; i < 10; i += 1) {
      mock.timers.tick(5000);
      await settle();
    }
    assert.equal(count("connect"), 0, commands().join(","));
    assert.equal(store.state.vpn.status, "error");
    assert.equal(store.state.vpn.blocked, true);
  });

  test("after the back-off, automatic work may ask once more", async () => {
    await connectedState({ killSwitch: true });
    credentials.noteCredentialsLocked("locked");
    assert.equal(credentials.credentialCooldownActive(), true);
    mock.timers.tick(credentials.CREDENTIAL_RETRY_MS + 1);
    assert.equal(credentials.credentialCooldownActive(), false);
  });

  test("the user's retry asks the helper again", async () => {
    await connectedState({ killSwitch: true });
    credentials.noteCredentialsLocked("locked");
    await assert.rejects(account.retryCredentials(), (e) => e.code === "CREDENTIALS_LOCKED");
    assert.equal(count("account"), 1);

    fake.native.handler = (message) => ok(message, { logged_in: true, masked_account: "1234 **** **** 5678" });
    const result = await account.retryCredentials();
    assert.equal(result.logged_in, true);
    assert.equal(store.publicState().credentials.locked, false);
  });
});

describe("wording", () => {
  test("names macOS only when the helper reports the macOS Keychain", () => {
    assert.equal(credentialStoreName("macos-keychain"), "macOS Keychain");
    assert.equal(credentialStoreName("some-future-store"), "system keychain / credential store");
    assert.equal(credentialsLockedText(null), LOCKED_TEXT);
    assert.equal(
      credentialsLockedText({ backend: "file", preferred: "macos-keychain", state: "pending" }),
      "Allow access in the macOS Keychain prompt, then retry."
    );
    assert.equal(
      credentialsLockedText({ backend: "file", preferred: "some-future-store" }),
      LOCKED_TEXT
    );
  });

  test("storage line for each state", () => {
    const keychain = { backend: "macos-keychain", preferred: "macos-keychain", state: "ok", locked: false };
    assert.equal(credentialStorageLine(keychain), "macOS Keychain");
    assert.equal(
      credentialStorageLine({ backend: "file", preferred: "macos-keychain", state: "unavailable", locked: false }),
      "protected file (fallback) · macOS Keychain not available"
    );
    assert.equal(
      credentialStorageLine({ backend: "macos-keychain", preferred: "macos-keychain", state: "pending", locked: true }),
      "macOS Keychain · waiting for access"
    );
    assert.equal(
      credentialStorageLine({ backend: "file", preferred: null, state: "disabled", locked: false }),
      "protected file (fallback) · credential store not used"
    );
    assert.equal(credentialStorageLine({ backend: "secret-service", state: "ok" }), "system keychain / credential store");
    assert.equal(credentialStorageLine(null), "—");
  });

  test("the helper's warning and detail are passed through", () => {
    const text = credentialStorageText({
      backend: "file",
      preferred: "macos-keychain",
      state: "unavailable",
      locked: false,
      detail: "access denied",
      warning: "Secrets are in the protected file.",
    });
    assert.equal(text.warning, "Secrets are in the protected file.");
    assert.equal(text.detail, "access denied");
  });
});
