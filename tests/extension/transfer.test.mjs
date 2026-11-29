// "Send this device to another computer": the pure status / text / view
// helpers (shared/transfer.js) and the service worker's side
// (background/transfer.js) against a scripted helper: a finished receive
// is applied once like a login, older helpers are detected, errors get
// plain text, and other account actions end a running session.

import { test, describe, beforeEach, afterEach, mock } from "node:test";
import assert from "node:assert/strict";

import { installFakeChrome, ok, fail, settle, deferred } from "./helpers/fake-chrome.mjs";
import { assertFailClosed } from "./helpers/invariants.mjs";
import {
  IDLE_STATUS,
  SHARED_DEVICE_CHANGED_TEXT,
  UPDATE_HELPER_TEXT,
  deviceSharedText,
  logoutQuestion,
  normalizeTransferStatus,
  remainingText,
  transferActive,
  transferErrorText,
  transferLabel,
  transferViewModel,
} from "../../extension/shared/transfer.js";

const fake = installFakeChrome();
console.warn = () => {};

const store = await import("../../extension/background/store.js");
const transfer = await import("../../extension/background/transfer.js");
const native = await import("../../extension/background/native.js");
const helperInfo = await import("../../extension/background/helper-info.js");
const credentials = await import("../../extension/background/credentials.js");
const router = await import("../../extension/background/router.js");
const { session } = await import("../../extension/background/session.js");
const { DEFAULT_STATE, mergeStoredState } = await import("../../extension/background/settings.js");

// ---------------------------------------------------------------------------
// Pure helpers
// ---------------------------------------------------------------------------

describe("status normalization", () => {
  test("junk and unknown values are idle", () => {
    for (const raw of [null, undefined, "x", 3, {}, { role: "steal", phase: "verify" }, { role: "send", phase: "nope" }]) {
      const status = normalizeTransferStatus(raw);
      assert.equal(status.role, "idle");
      assert.equal(status.phase, "idle");
      assert.deepEqual(status.peers, []);
      assert.equal(transferActive(status), false);
    }
  });

  test("fields are typed and only kept where the contract has them", () => {
    const send = normalizeTransferStatus({
      role: "send",
      phase: "discovering",
      name: "Brave on macOS · 4F2A",
      peers: [{ id: "p1", name: "Chrome on Linux · 9C1B" }, { id: "", name: "x" }, { name: "no id" }, null, { id: "p2" }],
      peer: null,
      code: "123 456",
      confirmed: "yes",
      expires_in_ms: 299999.6,
      error: { code: "X" },
    });
    assert.deepEqual(send, {
      role: "send",
      phase: "discovering",
      name: "Brave on macOS · 4F2A",
      peers: [
        { id: "p1", name: "Chrome on Linux · 9C1B" },
        { id: "p2", name: "Unnamed computer" },
      ],
      peer: null,
      code: null, // only in verify
      confirmed: false,
      expiresInMs: 300000,
      error: null, // only when failed
    });
    assert.equal(transferActive(send), true);

    const verify = normalizeTransferStatus({ role: "receive", phase: "verify", peer: { name: "Edge on Windows" }, code: "654 321", peers: [{ id: "p" }] });
    assert.equal(verify.code, "654 321");
    assert.deepEqual(verify.peer, { name: "Edge on Windows" });
    assert.deepEqual(verify.peers, [], "peers only while a sender discovers");

    const failed = normalizeTransferStatus({ role: "send", phase: "failed" });
    assert.deepEqual(failed.error, { code: "TRANSFER_FAILED", message: "" });
    assert.equal(transferActive(failed), false);
  });

  test("the account payload is kept only for a finished receive", () => {
    const account = { logged_in: true, masked_account: "0000 **** **** 0000" };
    assert.deepEqual(normalizeTransferStatus({ role: "receive", phase: "done", account }).account, account);
    assert.equal("account" in normalizeTransferStatus({ role: "send", phase: "done", account }), false);
    assert.equal("account" in normalizeTransferStatus({ role: "receive", phase: "verify", account }), false);
  });
});

describe("label", () => {
  const brands = (...names) => names.map((brand) => ({ brand, version: "1" }));

  test("browser and system, never more", () => {
    assert.equal(transferLabel(brands("Not.A/Brand", "Chromium", "Brave"), "macos"), "Brave on macOS");
    assert.equal(transferLabel(brands("Chromium", "Microsoft Edge"), "windows"), "Edge on Windows");
    assert.equal(transferLabel(brands("Google Chrome", "Chromium"), "linux"), "Chrome on Linux");
    assert.equal(transferLabel(brands("Chromium"), "linux"), "Chromium on Linux");
    assert.equal(transferLabel(undefined, "macos"), "Browser on macOS");
    assert.equal(transferLabel(brands("Some Very Long Unknown Browser Name"), null), "Browser");
    assert.equal(transferLabel([{ brand: 5 }, null], "windows"), "Browser on Windows");
  });
});

describe("texts", () => {
  test("remaining time", () => {
    assert.equal(remainingText(300000), "5:00 left");
    assert.equal(remainingText(64001), "1:05 left");
    assert.equal(remainingText(0), "0:00 left");
    assert.equal(remainingText(null), "");
    assert.equal(remainingText(-1), "");
  });

  test("every error code has plain text; unknown codes keep the helper's message", () => {
    for (const code of [
      "TRANSFER_TIMEOUT",
      "TRANSFER_REJECTED",
      "TRANSFER_PEER_GONE",
      "TRANSFER_PROTOCOL",
      "TRANSFER_IMPORT_FAILED",
      "TRANSFER_LOGGED_IN",
      "TRANSFER_UNSUPPORTED",
      "UNKNOWN_COMMAND",
      "TRANSFER_STOPPED",
    ]) {
      const text = transferErrorText(code, "raw helper text");
      assert.ok(text && text !== "raw helper text" && !text.includes("TRANSFER_"), code);
    }
    assert.equal(transferErrorText("UNKNOWN_COMMAND"), UPDATE_HELPER_TEXT);
    assert.match(transferErrorText("TRANSFER_IMPORT_FAILED", "", "receive"), /^This computer/);
    assert.match(transferErrorText("TRANSFER_IMPORT_FAILED", "", "send"), /^The other computer/);
    assert.equal(transferErrorText("CREDENTIALS_LOCKED", "Allow access."), "Allow access.");
    assert.match(transferErrorText("SOMETHING", ""), /did not work/);
    // Nothing to send: the helper names the reason (such as what the
    // desktop app reported); without one there is still a text.
    assert.equal(transferErrorText("TRANSFER_NOT_AVAILABLE", "The Mullvad app is logged out."), "The Mullvad app is logged out.");
    assert.match(transferErrorText("TRANSFER_NOT_AVAILABLE", ""), /no device on this computer to send/);
    assert.doesNotMatch(transferErrorText("TRANSFER_NOT_AVAILABLE"), /App-device mode/);
  });
});

describe("logout wording for a shared device", () => {
  test("the original computer revokes it for both, the receiving one only forgets it", () => {
    const original = { logged_in: true, device_shared: true, device_imported: false };
    const received = { logged_in: true, device_shared: true, device_imported: true };
    assert.equal(deviceSharedText({ logged_in: true }), "");
    assert.equal(deviceSharedText(null), "");
    assert.match(deviceSharedText(original), /also disconnects it/);
    assert.match(deviceSharedText(received), /this computer only; the other computer keeps using it/);
    assert.equal(logoutQuestion({ logged_in: true }), "Log out and revoke this extension's Mullvad device?");
    assert.match(logoutQuestion(original), /^Log out and revoke.*\n\nAnother computer uses this device too and loses its connection\.$/s);
    assert.match(logoutQuestion(received), /^Log out on this computer\?/);
    assert.doesNotMatch(logoutQuestion(received), /revoke/);
  });

  test("app-device mode: stopping never revokes the app's device", () => {
    const app = { logged_in: true, source: "mullvad-app", device_shared: false };
    const sent = { ...app, device_shared: true };
    assert.equal(deviceSharedText(app), "");
    assert.match(deviceSharedText(sent), /desktop app's device was also sent to another computer/);
    assert.match(deviceSharedText(sent), /until the app replaces its key/);
    assert.equal(logoutQuestion(app), "Stop using the Mullvad app device? The app's device will stay registered.");
    assert.match(logoutQuestion(sent), /stay registered, and the other computer you sent it to keeps using it/);
    for (const account of [app, sent]) assert.doesNotMatch(logoutQuestion(account), /revoke/i);
  });

  test("a received desktop app device, and one whose key changed there", () => {
    const received = { logged_in: true, device_shared: true, device_imported: true, device_desktop_app: true };
    assert.match(deviceSharedText(received), /desktop app's device on another computer/);
    assert.match(deviceSharedText(received), /this computer only/);
    const changed = { ...received, device_changed: true };
    assert.equal(deviceSharedText(changed), SHARED_DEVICE_CHANGED_TEXT);
    assert.match(SHARED_DEVICE_CHANGED_TEXT, /Log out here/);
    assert.match(SHARED_DEVICE_CHANGED_TEXT, /send it from the other computer again/);
    assert.doesNotMatch(logoutQuestion(changed), /revoke/);
    const done = transferViewModel({
      role: "receive",
      account: received,
      status: normalizeTransferStatus({ role: "receive", phase: "done", peer: { name: "Brave on macOS" } }),
    });
    assert.match(done.text, /desktop app's device there: when the app replaces its key, send it again/);
  });

  test("before sending the desktop app's device", () => {
    const view = transferViewModel({ role: "send", intro: true, account: { logged_in: true, source: "mullvad-app" } });
    assert.equal(view.consequences, true);
    assert.equal(view.actions.start, true);
    assert.match(view.text, /this account and the Mullvad desktop app's device/);
    assert.match(view.deviceConsequence, /desktop app, this browser and the other computer/);
    assert.match(view.serverConsequence, /only one of the three connected to the same server/);
    assert.match(view.logoutConsequence, /replaces its device key on its own/);
    assert.match(view.logoutConsequence, /until you send the device again/);
    assert.doesNotMatch(view.logoutConsequence, /revok/i);
    const plain = transferViewModel({ role: "send", intro: true, account: { logged_in: true } });
    assert.match(plain.deviceConsequence, /^Both computers/);
    assert.match(plain.serverConsequence, /If both connect/);
  });

  test("before sending again from a computer that received the device", () => {
    const view = transferViewModel({ role: "send", intro: true, account: { device_imported: true } });
    assert.match(view.logoutConsequence, /Revoking it in the device list/);
    assert.match(transferViewModel({ role: "send", intro: true }).logoutConsequence, /Logging out or revoking/);
  });
});

describe("view model", () => {
  const status = (raw) => normalizeTransferStatus({ expires_in_ms: 125000, ...raw });

  test("before sending: the consequences and a start button", () => {
    const view = transferViewModel({ role: "send", intro: true });
    assert.equal(view.consequences, true);
    assert.equal(view.actions.start, true);
    assert.equal(view.actions.cancel, true);
    assert.equal(view.time, "");
  });

  test("receiver waiting: its name, the firewall hint, the time left", () => {
    const view = transferViewModel({ role: "receive", status: status({ role: "receive", phase: "waiting", name: "Brave on Linux · 1A2B" }) });
    assert.match(view.text, /visible as Brave on Linux · 1A2B/);
    assert.match(view.hint, /incoming connections/);
    assert.equal(view.time, "2:05 left");
    assert.equal(view.peers, null);
  });

  test("sender: empty list hint, then the list", () => {
    const empty = transferViewModel({ role: "send", status: status({ role: "send", phase: "discovering", name: "Chrome on macOS" }) });
    assert.deepEqual(empty.peers, []);
    assert.match(empty.hint, /same local network/);
    assert.match(empty.hint, /firewall/i);
    const found = transferViewModel({
      role: "send",
      status: status({ role: "send", phase: "discovering", peers: [{ id: "a", name: "Brave on Linux" }] }),
    });
    assert.deepEqual(found.peers, [{ id: "a", name: "Brave on Linux" }]);
    assert.equal(found.hint, "");
  });

  test("verify: the code, readable digit by digit, and confirm once", () => {
    const before = transferViewModel({
      role: "send",
      status: status({ role: "send", phase: "verify", code: "123 456", peer: { name: "Brave on Linux" } }),
    });
    assert.equal(before.code, "123 456");
    assert.equal(before.codeLabel, "Code 1 2 3 4 5 6");
    assert.equal(before.actions.confirm, true);
    assert.match(before.text, /Brave on Linux shows the same code/);
    const after = transferViewModel({
      role: "send",
      status: status({ role: "send", phase: "verify", code: "123 456", confirmed: true, peer: { name: "Brave on Linux" } }),
    });
    assert.equal(after.actions.confirm, false);
    assert.match(after.text, /Waiting for Brave on Linux to confirm/);
  });

  test("transferring cannot be cancelled; done and failed end the view", () => {
    const moving = transferViewModel({ role: "receive", status: status({ role: "receive", phase: "transferring" }) });
    assert.equal(moving.actions.cancel, false);
    const done = transferViewModel({ role: "receive", status: status({ role: "receive", phase: "done", peer: { name: "Edge on Windows" } }) });
    assert.equal(done.actions.done, true);
    assert.equal(done.time, "", "no countdown once finished");
    assert.match(done.text, /same Mullvad account and device as Edge on Windows/);
    const failed = transferViewModel({
      role: "send",
      status: status({ role: "send", phase: "failed", error: { code: "TRANSFER_TIMEOUT", message: "timeout" } }),
    });
    assert.equal(failed.actions.retry, true);
    assert.equal(failed.cancelLabel, "Close");
    assert.equal(failed.error, transferErrorText("TRANSFER_TIMEOUT"));
  });

  test("a note about a step that had moved on goes with the current step", () => {
    const view = transferViewModel({
      role: "send",
      status: status({ role: "send", phase: "discovering", peers: [{ id: "b", name: "Edge on Windows" }] }),
      notice: { code: "TRANSFER_PICK_GONE", message: "" },
    });
    assert.equal(view.hint, transferErrorText("TRANSFER_PICK_GONE"));
    assert.equal(view.error, null);
    assert.deepEqual(view.peers, [{ id: "b", name: "Edge on Windows" }]);
  });

  test("a command error is shown next to the step it came from", () => {
    const view = transferViewModel({ role: "send", intro: true, error: { code: "TRANSFER_NOT_AVAILABLE", message: "" } });
    assert.equal(view.actions.start, true);
    assert.equal(view.error, transferErrorText("TRANSFER_NOT_AVAILABLE"));
    const receive = transferViewModel({ role: "receive", status: null, error: { code: "TRANSFER_LOGGED_IN" } });
    assert.equal(receive.actions.retry, true);
    assert.match(receive.error, /already logged in/);
  });
});

// ---------------------------------------------------------------------------
// Service worker
// ---------------------------------------------------------------------------

const ACCOUNT = {
  logged_in: true,
  masked_account: "0000 **** **** 0000",
  device_name: "Example Device",
  device_count: 2,
  max_devices: 5,
  has_extension_device: true,
  device_shared: true,
};

const RAW_IDLE = { role: "idle", phase: "idle", name: null, peers: [], peer: null, code: null, confirmed: false, expires_in_ms: null, error: null, account: null };

/** The scripted helper. */
const helper = {
  ping: { version: "test", platform: "macos", transfer: 1 },
  status: RAW_IDLE,
  /** cmd -> error code to answer with. */
  errors: {},
  /** Reply to transfer_status with these, one per request, then `status`. */
  queue: [],
};

function handler(message) {
  const { cmd } = message;
  if (helper.errors[cmd]) return fail(message, helper.errors[cmd], `helper says ${helper.errors[cmd]}`);
  switch (cmd) {
    case "ping":
      return ok(message, helper.ping);
    case "transfer_status":
      return ok(message, helper.queue.length ? helper.queue.shift() : helper.status);
    case "transfer_receive":
      helper.status = { ...RAW_IDLE, role: "receive", phase: "waiting", name: message.args.label + " · 4F2A", expires_in_ms: 300000 };
      return ok(message, helper.status);
    case "transfer_send":
      helper.status = { ...RAW_IDLE, role: "send", phase: "discovering", name: message.args.label + " · 4F2A", expires_in_ms: 300000 };
      return ok(message, helper.status);
    case "transfer_pick":
      helper.status = { ...helper.status, phase: "connecting", peers: [], peer: { name: "Brave on Linux · 9C1B" } };
      return ok(message, helper.status);
    case "transfer_confirm":
      helper.status = { ...helper.status, confirmed: true };
      return ok(message, helper.status);
    case "transfer_cancel":
      helper.status = RAW_IDLE;
      return ok(message, RAW_IDLE);
    case "account":
      return ok(message, ACCOUNT);
    case "login":
      return ok(message, { ...ACCOUNT, device_shared: false });
    case "logout":
      return ok(message, { logged_out: true });
    case "disconnect":
      return ok(message, { status: "disconnected" });
    default:
      return fail(message, "UNKNOWN_COMMAND", `Unknown command: ${cmd}`);
  }
}

const commands = () => fake.native.sent.map((message) => message.cmd);
const count = (cmd) => commands().filter((name) => name === cmd).length;
const stateBroadcasts = () => fake.broadcasts.filter((message) => message.type === "state").length;

async function ping() {
  await native.nativeRequest("ping", {}, 1000);
}

function send(message) {
  return new Promise((resolve) => router.onRuntimeMessage(message, {}, resolve));
}

beforeEach(async () => {
  // The worker's watch ticks once a second; the tests move the clock.
  mock.timers.enable({ apis: ["setTimeout"] });
  fake.storage = { profileId: "transfer-test" };
  fake.resetBrowser();
  fake.native.sent.length = 0;
  fake.broadcasts.length = 0;
  fake.native.handler = handler;
  Object.assign(helper, { ping: { version: "test", platform: "macos", transfer: 1 }, status: RAW_IDLE, errors: {}, queue: [] });
  await store.ensureStateLoaded();
  const fresh = mergeStoredState(structuredClone(DEFAULT_STATE));
  for (const key of Object.keys(store.state)) delete store.state[key];
  Object.assign(store.state, fresh);
  transfer.resetTransferState();
  helperInfo.resetHelperInfo();
  credentials.resetCredentialState();
  await ping();
  fake.native.sent.length = 0;
});

afterEach(async () => {
  await settle();
  assertFailClosed(fake, store.state);
  transfer.resetTransferState();
  mock.timers.reset();
});

/** Move the mocked clock and let the answers arrive. */
async function tick(ms = 1000) {
  mock.timers.tick(ms);
  await settle(20);
}

const transferBroadcasts = () => fake.broadcasts.filter((message) => message.type === "transfer").map((message) => message.transfer);

describe("background transfer", () => {
  test("ping announces the feature; an old helper is told apart", async () => {
    assert.equal(store.publicState().helper.transfer, true);
    helper.ping = { version: "old", platform: "macos" };
    await ping();
    assert.equal(store.publicState().helper.transfer, false);
    helper.ping = { version: "new", platform: "linux", features: ["detect_account", "transfer"] };
    await ping();
    assert.equal(store.publicState().helper.transfer, true);
    helperInfo.resetHelperInfo();
    assert.equal(store.publicState().helper.transfer, null, "unknown before ping");
  });

  test("an old helper: status is idle without asking, commands say to update", async () => {
    helper.ping = { version: "old", platform: "macos" };
    await ping();
    fake.native.sent.length = 0;
    const status = await transfer.transferStatus();
    assert.equal(status.role, "idle");
    assert.equal(count("transfer_status"), 0);
    // A helper whose ping was not seen and that does not know the command.
    helperInfo.resetHelperInfo();
    helper.errors.transfer_receive = "UNKNOWN_COMMAND";
    const before = stateBroadcasts();
    await assert.rejects(transfer.startReceive(), (error) => {
      assert.equal(error.code, "TRANSFER_UNSUPPORTED");
      assert.equal(error.message, UPDATE_HELPER_TEXT);
      return true;
    });
    assert.equal(store.publicState().helper.transfer, false);
    assert.ok(stateBroadcasts() > before, "the popup learns it from the state");
    // Cancel never fails, whatever the helper.
    assert.equal((await transfer.cancelTransfer()).role, "idle");
  });

  test("helper error codes become plain text, the code is kept", async () => {
    helper.errors.transfer_receive = "TRANSFER_LOGGED_IN";
    const reply = await send({ type: "transferReceive" });
    assert.equal(reply.ok, false);
    assert.equal(reply.error.code, "TRANSFER_LOGGED_IN");
    assert.equal(reply.error.message, transferErrorText("TRANSFER_LOGGED_IN"));
    helper.errors.transfer_send = "TRANSFER_NOT_AVAILABLE";
    await assert.rejects(transfer.startSend(), { code: "TRANSFER_NOT_AVAILABLE" });
  });

  test("the label is short and anonymous", async () => {
    await transfer.startReceive();
    const sent = fake.native.sent.find((message) => message.cmd === "transfer_receive");
    assert.deepEqual(Object.keys(sent.args), ["label"]);
    assert.equal(sent.args.label, transfer.localLabel());
    assert.match(sent.args.label, /^[A-Za-z]+ on macOS$/);
  });

  test("a locked credential store on transfer_send is tracked like other credential commands", async () => {
    helper.errors.transfer_send = "CREDENTIALS_LOCKED";
    await assert.rejects(transfer.startSend(), { code: "CREDENTIALS_LOCKED" });
    assert.equal(credentials.credentialsLocked(), true);
    delete helper.errors.transfer_send;
    await transfer.startSend();
    assert.equal(credentials.credentialsLocked(), false);
  });

  test("the commands map to the helper's, with the contract's arguments", async () => {
    const replies = [];
    replies.push(await send({ type: "transferSend" }));
    replies.push(await send({ type: "transferStatus" }));
    replies.push(await send({ type: "transferPick", peerId: "peer-1" }));
    replies.push(await send({ type: "transferConfirm" }));
    replies.push(await send({ type: "transferCancel" }));
    assert.ok(replies.every((reply) => reply.ok), JSON.stringify(replies));
    assert.deepEqual(commands(), ["transfer_send", "transfer_status", "transfer_pick", "transfer_confirm", "transfer_cancel"]);
    assert.deepEqual(fake.native.sent[2].args, { peer_id: "peer-1" });
    assert.deepEqual(fake.native.sent[3].args, {});
    assert.equal(replies[0].transfer.phase, "discovering");
    assert.equal(replies[2].transfer.phase, "connecting");
    assert.equal(replies[3].transfer.confirmed, true);
    assert.equal(replies[4].transfer.role, "idle");
    assert.equal(replies[0].transfer.expiresInMs, 300000);
    await assert.rejects(transfer.pickPeer(""), { code: "INVALID_INPUT" });
  });

  test("a finished receive is applied once, like a login, then the helper's session is cleared", async () => {
    store.state.vpn.status = "disconnected";
    const epoch = session.operationEpoch;
    session.desiredConnected = true;
    const done = {
      ...RAW_IDLE,
      role: "receive",
      phase: "done",
      name: "Brave on macOS · 4F2A",
      peer: { name: "Chrome on Linux · 9C1B" },
      account: ACCOUNT,
    };
    helper.status = done;
    // Two popups' polls (or a poll and a resume) at the same time.
    const [first, second] = await Promise.all([transfer.transferStatus(), transfer.transferStatus()]);
    assert.deepEqual(first, second);
    assert.equal(first.phase, "done");
    assert.equal(first.accountApplied, true);
    assert.equal("account" in first, false, "the payload stays in the worker");
    assert.deepEqual(store.state.account, ACCOUNT);
    assert.deepEqual(fake.storage.state.account, ACCOUNT, "persisted");
    assert.equal(session.operationEpoch, epoch + 1);
    assert.equal(session.desiredConnected, false);
    assert.equal(store.state.vpn.status, "disconnected");
    assert.equal(count("transfer_cancel"), 1);
    assert.ok(fake.broadcasts.some((message) => message.type === "state" && message.state.account && message.state.account.device_shared));

    // The helper is idle now; a popup opened later still sees the result.
    const later = await transfer.transferStatus();
    assert.deepEqual(later, first);
    assert.equal(session.operationEpoch, epoch + 1, "not applied again");
    assert.equal(count("transfer_cancel"), 1);

    // Closing the view forgets it.
    assert.equal((await transfer.cancelTransfer()).role, "idle");
    assert.equal((await transfer.transferStatus()).role, "idle");
  });

  test("a helper that keeps reporting done after the cancel failed does not apply twice", async () => {
    helper.status = { ...RAW_IDLE, role: "receive", phase: "done", account: ACCOUNT };
    helper.errors.transfer_cancel = "ERROR";
    const epoch = session.operationEpoch;
    await transfer.transferStatus();
    await transfer.transferStatus();
    await transfer.transferStatus();
    assert.equal(session.operationEpoch, epoch + 1);
  });

  test("done without the account payload: the account is asked for", async () => {
    helper.status = { ...RAW_IDLE, role: "receive", phase: "done", account: null };
    const status = await transfer.transferStatus();
    assert.equal(status.accountApplied, true);
    assert.equal(count("account"), 1);
    assert.deepEqual(store.state.account, ACCOUNT);
  });

  test("done with no usable account is an import failure", async () => {
    helper.status = { ...RAW_IDLE, role: "receive", phase: "done", account: { logged_in: false } };
    helper.errors.account = "NOT_LOGGED_IN";
    const status = await transfer.transferStatus();
    assert.equal(status.phase, "failed");
    assert.equal(status.error.code, "TRANSFER_IMPORT_FAILED");
    assert.equal(store.state.account, null);
  });

  test("a finished send refreshes the account once (device_shared)", async () => {
    store.state.account = { ...ACCOUNT, device_shared: false };
    helper.status = { ...RAW_IDLE, role: "send", phase: "done", peer: { name: "Brave on Linux" } };
    await transfer.transferStatus();
    await transfer.transferStatus();
    await settle();
    assert.equal(count("account"), 1);
    assert.equal(store.state.account.device_shared, true);
  });

  test("login, logout and app device end a running session first", async () => {
    await transfer.startReceive();
    fake.native.sent.length = 0;
    const reply = await send({ type: "login", account: "0000000000000000" });
    assert.equal(reply.ok, true);
    assert.deepEqual(commands().slice(0, 2), ["transfer_cancel", "disconnect"]);
    assert.equal(helper.status.role, "idle");

    fake.native.sent.length = 0;
    await send({ type: "logout" });
    assert.equal(commands()[0], "transfer_cancel");

    // An old helper is not asked.
    helper.ping = { version: "old", platform: "macos" };
    await ping();
    fake.native.sent.length = 0;
    await send({ type: "logout" });
    assert.equal(count("transfer_cancel"), 0);
  });
});

test("IDLE_STATUS is frozen", () => {
  assert.ok(Object.isFrozen(IDLE_STATUS));
});

describe("worker-side watch", () => {
  test("a receive completes and is adopted with the popup closed after confirming", async () => {
    // The popup starts receive mode, the user confirms the code, the popup
    // closes: from then on no popup message reaches the worker.
    await send({ type: "transferReceive" });
    assert.equal(transfer.transferWatchActive(), true, "the worker watches a running session");
    helper.status = { ...helper.status, phase: "verify", code: "123 456", peer: { name: "Brave on Linux" } };
    await send({ type: "transferConfirm" });
    fake.native.sent.length = 0;
    fake.broadcasts.length = 0;

    helper.status = { ...helper.status, phase: "transferring", code: null };
    await tick();
    await tick();
    assert.equal(count("transfer_status"), 2, "about once a second");
    assert.equal(store.state.account, null);

    // The helper stores the device while handling the next command.
    helper.status = { ...helper.status, phase: "done", account: ACCOUNT, expires_in_ms: null };
    await tick();
    assert.deepEqual(store.state.account, ACCOUNT, "adopted without a popup");
    assert.equal(count("transfer_cancel"), 1, "the helper's session is cleared");
    assert.equal(transfer.transferWatchActive(), false, "the watch stops once done");
    const last = transferBroadcasts().at(-1);
    assert.equal(last.phase, "done");
    assert.equal(last.accountApplied, true);
    assert.equal("account" in last, false);

    const asked = count("transfer_status");
    await tick(5000);
    assert.equal(count("transfer_status"), asked, "nothing more once done");
    // A popup opened now still sees the result.
    assert.equal((await send({ type: "transferStatus" })).transfer.accountApplied, true);
  });

  test("a finished send refreshes the account with the popup closed", async () => {
    store.state.account = { ...ACCOUNT, device_shared: false };
    await transfer.startSend();
    helper.status = { ...helper.status, phase: "transferring", peer: { name: "Brave on Linux" } };
    await tick();
    helper.status = { ...helper.status, phase: "done", expires_in_ms: null };
    await tick();
    await settle(20);
    assert.equal(store.state.account.device_shared, true);
    assert.equal(transfer.transferWatchActive(), false);
  });

  test("one status request at a time, however slow, shared with the popup", async () => {
    await transfer.startReceive();
    const slow = deferred();
    let calls = 0;
    fake.native.handler = (message) => {
      if (message.cmd !== "transfer_status") return handler(message);
      calls += 1;
      return slow.promise.then(() => ok(message, helper.status));
    };
    await tick();
    // The popup opens while the worker's request waits (the helper is
    // storing a device, which can take seconds).
    const popup = transfer.transferStatus();
    await tick();
    await tick();
    await tick();
    assert.equal(calls, 1, "no overlapping transfer_status");
    assert.equal(transfer.TRANSFER_TIMEOUTS.transfer_status >= 20000, true);
    slow.resolve();
    await settle(20);
    assert.equal((await popup).phase, "waiting");
    await tick();
    assert.equal(calls, 2, "the watch goes on after the slow answer");
  });

  test("cancel and other account actions stop the watch", async () => {
    await transfer.startReceive();
    assert.equal(transfer.transferWatchActive(), true);
    await send({ type: "transferCancel" });
    assert.equal(transfer.transferWatchActive(), false);
    fake.native.sent.length = 0;
    await tick(3000);
    assert.equal(count("transfer_status"), 0);

    await transfer.startReceive();
    await send({ type: "login", account: "0000000000000000" });
    assert.equal(transfer.transferWatchActive(), false);
    assert.equal(transferBroadcasts().at(-1).role, "idle", "an open popup leaves the view");
  });

  test("a helper that restarted (session gone) ends the watch", async () => {
    await transfer.startReceive();
    // The port closes; the next helper process knows no session.
    fake.native.disconnect();
    helper.status = RAW_IDLE;
    await tick();
    assert.equal(transfer.transferWatchActive(), false);
    assert.equal(transferBroadcasts().at(-1).role, "idle");
  });

  test("a helper that keeps failing ends the watch after a few tries", async () => {
    await transfer.startReceive();
    helper.errors.transfer_status = "ERROR";
    for (let i = 0; i < transfer.MAX_WATCH_FAILURES - 1; i += 1) await tick();
    assert.equal(transfer.transferWatchActive(), true, "a single failure is retried");
    await tick();
    assert.equal(transfer.transferWatchActive(), false);
    assert.equal(transferBroadcasts().at(-1).role, "idle");
  });
});

describe("commands that came too late", () => {
  test("a pick of a computer that left shows the list as it is now", async () => {
    await transfer.startSend();
    helper.status = { ...helper.status, peers: [{ id: "p2", name: "Edge on Windows" }] };
    helper.errors.transfer_pick = "TRANSFER_PEER_GONE";
    const reply = await send({ type: "transferPick", peerId: "p1" });
    assert.equal(reply.ok, true);
    assert.equal(reply.transfer.phase, "discovering");
    assert.deepEqual(reply.transfer.peers, [{ id: "p2", name: "Edge on Windows" }]);
    assert.equal(reply.transfer.notice.code, "TRANSFER_PICK_GONE");
    assert.match(transferErrorText("TRANSFER_PICK_GONE"), /no longer waiting/);
  });

  test("a confirm in the wrong phase shows the phase it is in", async () => {
    await transfer.startReceive();
    helper.status = { ...helper.status, phase: "failed", error: { code: "TRANSFER_TIMEOUT", message: "" } };
    helper.errors.transfer_confirm = "TRANSFER_INVALID_STATE";
    const reply = await send({ type: "transferConfirm" });
    assert.equal(reply.ok, true);
    assert.equal(reply.transfer.phase, "failed");
    assert.equal(reply.transfer.notice.code, "TRANSFER_INVALID_STATE");
  });

  test("other errors of transfer_send keep their own text", async () => {
    helper.errors.transfer_send = "MAX_DEVICES_REACHED";
    const reply = await send({ type: "transferSend" });
    assert.equal(reply.error.code, "MAX_DEVICES_REACHED");
    assert.equal(reply.error.message, "helper says MAX_DEVICES_REACHED");
    // The popup shows that text as it is.
    const view = transferViewModel({ role: "send", intro: true, error: reply.error });
    assert.equal(view.error, "helper says MAX_DEVICES_REACHED");
    helper.errors.transfer_send = "TRANSFER_NETWORK";
    assert.match((await send({ type: "transferSend" })).error.message, /network port/);
  });
});
