// Fingerprint protection in the service worker: the registered page script
// and the Accept-Language rule follow the setting, only differences are
// written, concurrent reconciles never register twice, errors never reject,
// and turning the setting on or off leaves the proxy alone.

import { test, describe, beforeEach } from "node:test";
import assert from "node:assert/strict";

import { installFakeChrome, settle } from "./helpers/fake-chrome.mjs";

const fake = installFakeChrome();

const store = await import("../../extension/background/store.js");
const { DEFAULT_STATE } = await import("../../extension/background/settings.js");
const status = await import("../../extension/background/fingerprint-status.js");
const {
  ACCEPT_LANGUAGE,
  FINGERPRINT_SCRIPT,
  HEADER_RULE,
  RESOURCE_TYPES,
  reconcileFingerprintProtection,
  releaseSiteAccess,
} = await import("../../extension/background/fingerprint.js");
const { updateSettings } = await import("../../extension/background/preferences.js");
const { onPermissionsChanged } = await import("../../extension/background/lifecycle.js");

const ALL_URLS = "<all_urls>";
const WRITES = new Set([
  "scripting.registerContentScripts",
  "scripting.updateContentScripts",
  "scripting.unregisterContentScripts",
  "declarativeNetRequest.updateDynamicRules",
  "permissions.request",
  "permissions.remove",
]);

const writes = () => fake.apiCalls.map(([name]) => name).filter((name) => WRITES.has(name));
const count = (name) => fake.apiCalls.filter(([call]) => call === name).length;

async function reset() {
  await store.ensureStateLoaded();
  const fresh = structuredClone(DEFAULT_STATE);
  for (const key of Object.keys(store.state)) delete store.state[key];
  Object.assign(store.state, fresh);
  fake.resetBrowser();
  fake.calls.length = 0;
  fake.broadcasts.length = 0;
  status.resetFingerprintStatus();
}

function converged() {
  fake.scripts = [structuredClone(FINGERPRINT_SCRIPT)];
  fake.rules = [structuredClone(HEADER_RULE)];
}

describe("the header rule and the page script", () => {
  test("the rule sets exactly the page script's language on every resource type", () => {
    assert.equal(ACCEPT_LANGUAGE, "en-US,en;q=0.9");
    assert.equal(HEADER_RULE.id, 1);
    assert.equal(HEADER_RULE.priority, 1);
    assert.deepEqual(HEADER_RULE.action, {
      type: "modifyHeaders",
      requestHeaders: [{ header: "accept-language", operation: "set", value: "en-US,en;q=0.9" }],
    });
    assert.ok(HEADER_RULE.condition.resourceTypes.includes("main_frame"));
    assert.deepEqual([...RESOURCE_TYPES].sort(), [
      "csp_report", "font", "image", "main_frame", "media", "object", "other", "ping",
      "script", "stylesheet", "sub_frame", "webbundle", "websocket", "webtransport",
      "xmlhttprequest",
    ]);
    assert.deepEqual(Object.keys(HEADER_RULE.condition), ["resourceTypes"]);
  });

  test("the page script registration matches the agreed options", () => {
    assert.deepEqual(FINGERPRINT_SCRIPT, {
      id: "fingerprint",
      js: ["content/fingerprint.js"],
      matches: ["<all_urls>"],
      world: "MAIN",
      runAt: "document_start",
      allFrames: true,
      matchOriginAsFallback: true,
      persistAcrossSessions: true,
    });
  });
});

describe("reconcile", () => {
  beforeEach(reset);

  for (const enabled of [true, false]) {
    for (const access of ["all", "none"]) {
      for (const registered of [true, false]) {
        test(`setting ${enabled ? "on" : "off"}, access ${access}, ${registered ? "" : "not "}registered`, async () => {
          store.state.settings.fingerprintProtection = enabled;
          if (access === "all") fake.origins = [ALL_URLS];
          if (registered) converged();

          await reconcileFingerprintProtection();

          // Registration follows the setting, never the access.
          assert.deepEqual(fake.scripts, enabled ? [FINGERPRINT_SCRIPT] : []);
          assert.deepEqual(fake.rules, enabled ? [HEADER_RULE] : []);
          const expected =
            enabled === registered
              ? []
              : enabled
                ? ["scripting.registerContentScripts", "declarativeNetRequest.updateDynamicRules"]
                : ["scripting.unregisterContentScripts", "declarativeNetRequest.updateDynamicRules"];
          assert.deepEqual(writes(), expected);
          assert.deepEqual(status.fingerprintPublicState(), {
            registered: enabled,
            access,
            error: "",
          });
          // A reconcile never gives access back.
          assert.deepEqual(fake.origins, access === "all" ? [ALL_URLS] : []);
        });
      }
    }
  }

  test("access granted for some sites only is reported as such", async () => {
    store.state.settings.fingerprintProtection = true;
    fake.origins = ["https://example.com/*"];
    await reconcileFingerprintProtection();
    assert.equal(status.fingerprintPublicState().access, "some");
    assert.deepEqual(fake.scripts, [FINGERPRINT_SCRIPT]);
  });

  test("a converged state performs no writes, run after run", async () => {
    store.state.settings.fingerprintProtection = true;
    fake.origins = [ALL_URLS];
    converged();
    for (let i = 0; i < 3; i += 1) await reconcileFingerprintProtection();
    assert.deepEqual(writes(), []);
  });

  test("a registration that drifted is updated, not registered again", async () => {
    store.state.settings.fingerprintProtection = true;
    converged();
    fake.scripts[0].runAt = "document_idle";
    await reconcileFingerprintProtection();
    assert.deepEqual(writes(), ["scripting.updateContentScripts"]);
    assert.deepEqual(fake.scripts, [FINGERPRINT_SCRIPT]);
  });

  test("a header rule that drifted is replaced", async () => {
    store.state.settings.fingerprintProtection = true;
    converged();
    fake.rules[0].action.requestHeaders[0].value = "en-US";
    await reconcileFingerprintProtection();
    assert.deepEqual(writes(), ["declarativeNetRequest.updateDynamicRules"]);
    const update = fake.apiCalls.find(([name]) => name === "declarativeNetRequest.updateDynamicRules")[1];
    assert.deepEqual(update.removeRuleIds, [1]);
    assert.deepEqual(fake.rules, [HEADER_RULE]);
  });

  test("other dynamic rules are left alone", async () => {
    const other = { id: 7, priority: 1, action: { type: "block" }, condition: { urlFilter: "example.com" } };
    fake.rules = [structuredClone(other)];
    store.state.settings.fingerprintProtection = true;
    await reconcileFingerprintProtection();
    store.state.settings.fingerprintProtection = false;
    await reconcileFingerprintProtection();
    assert.deepEqual(fake.rules, [other]);
  });

  test("many concurrent reconciles register once and settle on the latest setting", async () => {
    const runs = [];
    for (let i = 0; i < 10; i += 1) {
      store.state.settings.fingerprintProtection = i % 2 === 1;
      runs.push(reconcileFingerprintProtection());
    }
    await Promise.all(runs);
    assert.deepEqual(fake.scripts, [FINGERPRINT_SCRIPT]);
    assert.deepEqual(fake.rules, [HEADER_RULE]);
    assert.equal(count("scripting.registerContentScripts"), 1);
    // The first run and exactly one follow-up.
    assert.equal(count("scripting.getRegisteredContentScripts"), 2);
    assert.equal(status.fingerprintPublicState().error, "");
  });

  test("reconciles started while one runs, across awaits, end on the latest setting", async () => {
    store.state.settings.fingerprintProtection = true;
    const first = reconcileFingerprintProtection();
    await settle(1);
    store.state.settings.fingerprintProtection = false;
    const second = reconcileFingerprintProtection();
    await settle(2);
    store.state.settings.fingerprintProtection = true;
    const third = reconcileFingerprintProtection();
    await Promise.all([first, second, third]);
    await reconcileFingerprintProtection();
    assert.deepEqual(fake.scripts, [FINGERPRINT_SCRIPT]);
    assert.deepEqual(fake.rules, [HEADER_RULE]);
    assert.equal(status.fingerprintPublicState().error, "");
  });

  test("concurrent setting changes and permission events never register twice", async () => {
    fake.origins = [ALL_URLS];
    await Promise.all([
      updateSettings({ fingerprintProtection: true }),
      onPermissionsChanged(),
      reconcileFingerprintProtection(),
      onPermissionsChanged(),
    ]);
    assert.deepEqual(fake.scripts, [FINGERPRINT_SCRIPT]);
    assert.equal(count("scripting.registerContentScripts"), 1);
    assert.equal(status.fingerprintPublicState().error, "");
  });

  test("an API that throws never rejects and lands in the status", async (t) => {
    t.mock.method(console, "warn", () => {});
    store.state.settings.fingerprintProtection = true;
    fake.apiErrors["scripting.registerContentScripts"] = new Error("register failed");
    fake.apiErrors["declarativeNetRequest.updateDynamicRules"] = new Error("rule failed");
    fake.apiErrors["permissions.contains"] = new Error("contains failed");
    await assert.doesNotReject(reconcileFingerprintProtection());
    const now = status.fingerprintPublicState();
    assert.equal(now.registered, false);
    assert.match(now.error, /register failed/);
    assert.match(now.error, /rule failed/);
    assert.match(now.error, /contains failed/);

    // The next run that works clears the error.
    fake.apiErrors = {};
    await reconcileFingerprintProtection();
    assert.deepEqual(status.fingerprintPublicState(), { registered: true, access: "none", error: "" });
  });

  test("a missing chrome.scripting is a quiet no-op", async (t) => {
    const warn = t.mock.method(console, "warn", () => {});
    const scripting = globalThis.chrome.scripting;
    delete globalThis.chrome.scripting;
    try {
      store.state.settings.fingerprintProtection = true;
      await assert.doesNotReject(reconcileFingerprintProtection());
      assert.deepEqual(fake.apiCalls, []);
      assert.deepEqual(status.fingerprintPublicState(), { registered: false, access: "none", error: "" });
      assert.equal(warn.mock.callCount(), 0);
    } finally {
      globalThis.chrome.scripting = scripting;
    }
  });

  test("releaseSiteAccess removes the host permission and never rejects", async (t) => {
    t.mock.method(console, "warn", () => {});
    fake.origins = [ALL_URLS];
    assert.equal(await releaseSiteAccess(), true);
    assert.deepEqual(fake.origins, []);
    fake.apiErrors["permissions.remove"] = new Error("remove failed");
    assert.equal(await releaseSiteAccess(), false);
  });
});

describe("the setting", () => {
  beforeEach(reset);

  test("turning it on registers both and does not touch the proxy or privacy settings", async () => {
    fake.origins = [ALL_URLS];
    const proxyBefore = structuredClone(fake.proxy);
    const privacyBefore = structuredClone(fake.privacy);
    const vpnBefore = structuredClone(store.state.vpn);

    const result = await updateSettings({ fingerprintProtection: true });

    assert.deepEqual(fake.scripts, [FINGERPRINT_SCRIPT]);
    assert.deepEqual(fake.rules, [HEADER_RULE]);
    assert.deepEqual(result.fingerprint, { registered: true, access: "all", error: "" });
    assert.deepEqual(fake.proxy, proxyBefore);
    assert.deepEqual(fake.privacy, privacyBefore);
    assert.deepEqual(store.state.vpn, vpnBefore);
    assert.deepEqual(fake.calls, [["persist"]], "no proxy calls");
    assert.equal(count("permissions.remove"), 0);
    assert.equal(fake.storage.state.settings.fingerprintProtection, true);
  });

  test("turning it on without access still registers (Chrome withholds it per site)", async () => {
    await updateSettings({ fingerprintProtection: true });
    assert.deepEqual(fake.scripts, [FINGERPRINT_SCRIPT]);
    assert.equal(store.publicState().fingerprint.access, "none");
  });

  test("turning it off removes the registration, the rule and the host permission", async () => {
    fake.origins = [ALL_URLS];
    await updateSettings({ fingerprintProtection: true });
    fake.calls.length = 0;

    await updateSettings({ fingerprintProtection: false });

    assert.deepEqual(fake.scripts, []);
    assert.deepEqual(fake.rules, []);
    assert.deepEqual(fake.origins, []);
    assert.equal(count("permissions.remove"), 1);
    assert.deepEqual(fake.calls, [["persist"]], "no proxy calls");
    assert.equal(store.state.settings.fingerprintProtection, false);
  });

  test("other settings changes do not reconcile or release access", async () => {
    fake.origins = [ALL_URLS];
    await updateSettings({ notifications: false });
    assert.deepEqual(fake.apiCalls, []);
    assert.deepEqual(fake.origins, [ALL_URLS]);
  });

  test("a failing reconcile does not fail the settings change", async (t) => {
    t.mock.method(console, "warn", () => {});
    fake.apiErrors["scripting.getRegisteredContentScripts"] = new Error("not now");
    const result = await updateSettings({ fingerprintProtection: true });
    assert.equal(result.settings.fingerprintProtection, true);
    assert.match(result.fingerprint.error, /not now/);
  });

  test("a permission event reconciles and broadcasts the new access", async () => {
    store.state.settings.fingerprintProtection = true;
    fake.origins = [ALL_URLS];
    await onPermissionsChanged();
    assert.deepEqual(fake.scripts, [FINGERPRINT_SCRIPT]);
    const last = fake.broadcasts.at(-1);
    assert.equal(last.type, "state");
    assert.deepEqual(last.state.fingerprint, { registered: true, access: "all", error: "" });
  });
});
