// The native messaging client: replies with `id: null`, the request size
// limit, and tracking the helper's credential lock state.

import { test, describe, beforeEach } from "node:test";
import assert from "node:assert/strict";

import { installFakeChrome, ok, fail, settle } from "./helpers/fake-chrome.mjs";

const fake = installFakeChrome();
fake.storage = { profileId: "native-test" };

const warnings = [];
console.warn = (...args) => warnings.push(args.join(" "));

const native = await import("../../extension/background/native.js");
const store = await import("../../extension/background/store.js");
const credentials = await import("../../extension/background/credentials.js");
const deviceInfo = await import("../../extension/background/device-info.js");

beforeEach(() => {
  fake.native.handler = null;
  fake.native.sent.length = 0;
  fake.broadcasts.length = 0;
  warnings.length = 0;
  credentials.resetCredentialState();
  deviceInfo.resetDeviceInfo();
});

describe("replies with id: null", () => {
  test("fail the oldest waiting request with the helper's error code", async () => {
    // The helper has not answered anything yet.
    const first = native.nativeRequest("status", {}, 5000);
    const second = native.nativeRequest("ping", {}, 5000);
    await settle();
    assert.equal(fake.native.sent.length, 2);

    fake.native.reply({
      id: null,
      ok: false,
      error: { code: "INVALID_MESSAGE", message: "The message is not valid JSON." },
    });
    await assert.rejects(first, (error) => {
      assert.equal(error.code, "INVALID_MESSAGE");
      assert.match(error.message, /not valid JSON/);
      return true;
    });
    assert.ok(warnings.some((line) => line.includes("INVALID_MESSAGE")), "logged");

    // The port stays open and the next request still gets its own answer.
    fake.native.reply(ok(fake.native.sent[1], { version: "test" }));
    assert.deepEqual(await second, { version: "test" });
    assert.equal(fake.native.connects, 1, "not treated as a dropped port");
  });

  test("MESSAGE_TOO_LARGE is passed on the same way", async () => {
    const request = native.nativeRequest("devices", {}, 5000);
    await settle();
    fake.native.reply({
      id: null,
      ok: false,
      error: { code: "MESSAGE_TOO_LARGE", message: "too large" },
    });
    await assert.rejects(request, (error) => error.code === "MESSAGE_TOO_LARGE");
  });

  test("with nothing waiting it is only logged", async () => {
    fake.native.handler = (message) => ok(message, { pong: true });
    await native.nativeRequest("ping", {}, 5000); // open the port
    fake.native.reply({ id: null, ok: false, error: { code: "INVALID_MESSAGE", message: "x" } });
    assert.equal(warnings.length, 1);
    assert.deepEqual(await native.nativeRequest("ping", {}, 5000), { pong: true });
  });

  test("a reply for a request that already timed out is ignored", async () => {
    const late = native.nativeRequest("status", {}, 1);
    await assert.rejects(late, /did not answer in time/);
    fake.native.reply(ok(fake.native.sent[0], { status: "connected" }));
    fake.native.handler = (message) => ok(message, { pong: true });
    assert.deepEqual(await native.nativeRequest("ping", {}, 5000), { pong: true });
  });
});

describe("request size", () => {
  test("a request over the limit is rejected before it is sent", async () => {
    const huge = "x".repeat(native.MAX_REQUEST_BYTES);
    await assert.rejects(
      native.nativeRequest("login", { account_number: huge }, 5000),
      (error) => error.code === "MESSAGE_TOO_LARGE"
    );
    assert.equal(fake.native.sent.length, 0);
  });

  test("the limit counts UTF-8 bytes and stays below the helper's 16 MiB", () => {
    assert.ok(native.MAX_REQUEST_BYTES < 16 * 1024 * 1024);
    assert.equal(native.encodedSize({ a: "é" }), '{"a":"é"}'.length + 1);
  });

  test("normal requests are tiny", async () => {
    fake.native.handler = (message) => ok(message, {});
    await native.nativeRequest("connect", { country: "se", city: "got", multihop: true }, 5000);
    assert.ok(native.encodedSize(fake.native.sent[0]) < 1024);
  });
});

describe("credential lock tracking", () => {
  test("CREDENTIALS_LOCKED marks the credentials locked and broadcasts", async () => {
    fake.native.handler = (message) =>
      fail(message, "CREDENTIALS_LOCKED", "The helper is waiting for access.");
    await assert.rejects(native.nativeRequest("connect", {}, 5000), (e) => e.code === "CREDENTIALS_LOCKED");
    const view = store.publicState().credentials;
    assert.equal(view.locked, true);
    assert.equal(view.message, "The helper is waiting for access.");
    assert.ok(fake.broadcasts.some((m) => m.type === "state" && m.state.credentials.locked));
    assert.equal(credentials.credentialCooldownActive(), true);
  });

  test("ping/status report the lock; a successful credential command clears it", async () => {
    fake.native.handler = (message) => ok(message, { version: "x", credentials_locked: true });
    await native.nativeRequest("ping", {}, 5000);
    assert.equal(store.publicState().credentials.locked, true);

    fake.native.handler = (message) => ok(message, { status: "disconnected", credentials_locked: false });
    await native.nativeRequest("status", {}, 5000);
    assert.equal(store.publicState().credentials.locked, false);

    credentials.noteCredentialsLocked("locked");
    fake.native.handler = (message) => ok(message, { logged_in: true });
    await native.nativeRequest("account", {}, 5000);
    assert.equal(store.publicState().credentials.locked, false);
  });

  test("diagnose's credential_storage is recorded for the popup", async () => {
    const storage = {
      backend: "macos-keychain",
      preferred: "macos-keychain",
      state: "ok",
      locked: false,
      detail: null,
      warning: null,
    };
    fake.native.handler = (message) => ok(message, { credential_storage: storage });
    await native.nativeRequest("diagnose", {}, 5000);
    assert.deepEqual(store.publicState().credentials.storage, storage);
  });
});

describe("IP version information from the helper", () => {
  test("diagnose's device_has_ipv6 is recorded and broadcast", async () => {
    fake.native.handler = (message) =>
      ok(message, { device: { name: "Example Device", id: "d1" }, device_has_ipv6: false });
    await native.nativeRequest("diagnose", {}, 5000);
    assert.deepEqual(store.publicState().device, { hasIpv6: false });
    assert.ok(fake.broadcasts.length >= 1);
  });

  test("no device yet, or an older helper: unknown, not 'no IPv6'", async () => {
    for (const result of [
      { device: { name: null, id: null }, device_has_ipv6: false },
      { device: { name: "Example Device", id: "d1" } },
    ]) {
      fake.native.handler = (message) => ok(message, result);
      await native.nativeRequest("diagnose", {}, 5000);
      assert.deepEqual(store.publicState().device, { hasIpv6: null });
    }
  });

  test("IP_VERSION_UNAVAILABLE keeps its code and gets an actionable message", async () => {
    fake.native.handler = (message) =>
      fail(message, "IP_VERSION_UNAVAILABLE", "Cannot connect with IP version ipv6: this computer has no ipv6 route to the relay.");
    await assert.rejects(native.nativeRequest("connect", {}, 5000), (error) => {
      assert.equal(error.code, "IP_VERSION_UNAVAILABLE");
      assert.match(error.message, /cannot reach the Mullvad relay over IPv6/);
      assert.match(error.message, /Device IP version/);
      return true;
    });
  });
});
