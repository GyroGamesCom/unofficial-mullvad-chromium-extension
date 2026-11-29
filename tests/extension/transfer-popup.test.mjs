// The popup's transfer view (popup/transfer.js): resuming a session on
// open, following the service worker's broadcasts (the worker polls the
// helper; the popup never does), and the view replacing the login / main
// view. Runs the real popup modules against a minimal DOM stand-in and a
// scripted service worker.

import { test, describe, beforeEach, afterEach, mock } from "node:test";
import assert from "node:assert/strict";

import { settle } from "./helpers/fake-chrome.mjs";

/** Just enough of an element for the popup's render code. */
class Element {
  constructor(id) {
    this.id = id;
    this.hidden = false;
    this.disabled = false;
    this.title = "";
    this.className = "";
    this.value = "";
    this.checked = false;
    this.open = false;
    this.type = "";
    this.dataset = {};
    this.options = [];
    this.children = [];
    this.attributes = {};
    this.listeners = {};
    this.text = "";
    this.classList = { add() {}, remove() {}, toggle() {}, contains: () => false };
  }
  get textContent() {
    return this.text + this.children.map((child) => child.textContent).join("");
  }
  set textContent(value) {
    this.text = String(value);
    this.children = [];
  }
  setAttribute(name, value) {
    this.attributes[name] = String(value);
  }
  removeAttribute(name) {
    delete this.attributes[name];
  }
  appendChild(child) {
    this.children.push(child);
    return child;
  }
  addEventListener(type, listener) {
    (this.listeners[type] ||= []).push(listener);
  }
  click() {
    for (const listener of this.listeners.click || []) listener();
  }
}

const elements = new Map();
globalThis.document = {
  getElementById(id) {
    if (!elements.has(id)) elements.set(id, new Element(id));
    return elements.get(id);
  },
  querySelectorAll: () => [],
  createElement: (tag) => new Element(tag),
  activeElement: null,
};
const $ = (id) => document.getElementById(id);

/** The scripted service worker (see answer()). */
const worker = { messages: [], status: null, state: null };

function answer(message) {
  switch (message.type) {
    case "getState":
      return { ok: true, state: worker.state };
    case "transferStatus":
    case "transferReceive":
    case "transferSend":
    case "transferPick":
    case "transferConfirm":
      if (worker.error) return { ok: false, error: worker.error };
      return { ok: true, transfer: worker.reply || worker.status };
    case "transferCancel":
      worker.status = { ...IDLE };
      return { ok: true, transfer: worker.status };
    default:
      return { ok: false, error: { message: "not in this test" } };
  }
}

globalThis.chrome = {
  runtime: {
    lastError: undefined,
    sendMessage(message, callback) {
      worker.messages.push(message);
      const reply = structuredClone(answer(message));
      // Not setTimeout: the tests replace it with mock timers.
      setImmediate(() => callback(reply));
    },
    onMessage: { addListener() {} },
  },
};

const IDLE = { role: "idle", phase: "idle", name: null, peers: [], peer: null, code: null, confirmed: false, expiresInMs: null, error: null };

const BASE_STATE = {
  account: null,
  location: { country: "auto", city: "auto" },
  vpn: { status: "disconnected", relay: null, error: null, blocked: false, reconnectAttempt: 0 },
  settings: { splitMode: "all", sites: [], lockdown: false, fingerprintProtection: false },
  credentials: { locked: false, storage: null },
  device: { hasIpv6: null },
  helper: { known: true, platform: "macos", transfer: true, appDevice: true },
  fingerprint: null,
  profileId: "00000000-0000-4000-8000-000000000000",
};

const storeModule = await import("../../extension/popup/store.js");
const popupTransfer = await import("../../extension/popup/transfer.js");

const statusCount = () => worker.messages.filter((message) => message.type === "transferStatus").length;

async function tick(ms) {
  mock.timers.tick(ms);
  await settle();
}

beforeEach(async () => {
  mock.timers.enable({ apis: ["setTimeout"] });
  worker.messages.length = 0;
  worker.error = null;
  worker.reply = null;
  worker.status = { ...IDLE };
  worker.state = structuredClone(BASE_STATE);
  storeModule.setState(structuredClone(BASE_STATE));
});

afterEach(async () => {
  // Leave the view (and its poll timer) before the mocked timers go.
  if (storeModule.transferUi) await popupTransfer.closeTransfer();
  await settle();
  mock.timers.reset();
});

/** The service worker's broadcast of a new status. */
async function broadcast(status) {
  worker.status = status;
  popupTransfer.onTransferBroadcast(structuredClone(status));
  await settle();
}

describe("popup transfer view", () => {
  test("nothing runs: opening the popup shows the normal view and asks once", async () => {
    await popupTransfer.resumeTransfer();
    assert.equal(storeModule.transferUi, null);
    await tick(5000);
    assert.equal(statusCount(), 1, "only the question on open");
  });

  test("an old helper is not even asked", async () => {
    storeModule.setState({ ...structuredClone(BASE_STATE), helper: { ...BASE_STATE.helper, transfer: false } });
    await popupTransfer.resumeTransfer();
    assert.equal(statusCount(), 0);
  });

  test("a running session is resumed on open and follows the worker, without polling", async () => {
    worker.status = { ...IDLE, role: "receive", phase: "waiting", name: "Brave on macOS · 4F2A", expiresInMs: 200000 };
    await popupTransfer.resumeTransfer();
    assert.equal(storeModule.transferUi.role, "receive");
    assert.equal($("transferView").hidden, false);
    assert.equal($("loginView").hidden, true, "the transfer view replaces the login view");
    assert.match($("transferText").textContent, /visible as Brave on macOS · 4F2A/);
    assert.equal($("transferTime").textContent, "3:20 left");
    await tick(5000);
    assert.equal(statusCount(), 1, "the popup itself never polls");

    await broadcast({ ...worker.status, expiresInMs: 199000 });
    assert.equal($("transferTime").textContent, "3:19 left");

    // The code arrives: shown, confirm offered.
    await broadcast({ ...worker.status, phase: "verify", code: "123 456", peer: { name: "Chrome on Linux" } });
    assert.equal($("transferCode").textContent, "123 456");
    assert.equal($("transferCode").attributes["aria-label"], "Code 1 2 3 4 5 6");
    assert.equal($("transferConfirm").hidden, false);

    // A slow answer while the device is stored is simply "transferring".
    await broadcast({ ...worker.status, phase: "transferring", code: null });
    assert.equal($("transferError").hidden, true);
    assert.match($("transferText").textContent, /Receiving the account and device/);

    await broadcast({ ...worker.status, phase: "done", expiresInMs: null, accountApplied: true });
    assert.equal($("transferDone").hidden, false);
    assert.equal($("transferTime").textContent, "");
  });

  test("broadcasts without an open view are ignored", async () => {
    await broadcast({ ...IDLE, role: "send", phase: "discovering" });
    assert.equal(storeModule.transferUi, null);
  });

  test("closing the view cancels the session", async () => {
    worker.status = { ...IDLE, role: "send", phase: "discovering", name: "Brave on macOS", expiresInMs: 100000 };
    await popupTransfer.resumeTransfer();
    // No computer yet: the hint instead of a list.
    assert.equal($("transferPeers").hidden, true);
    assert.match($("transferHint").textContent, /same local network/);
    await popupTransfer.closeTransfer();
    assert.equal(storeModule.transferUi, null);
    assert.equal($("transferView").hidden, true);
    assert.ok(worker.messages.some((message) => message.type === "transferCancel"));
  });

  test("send: explanation first, then the list, then a pick", async () => {
    storeModule.setState({ ...structuredClone(BASE_STATE), account: { logged_in: true, device_imported: true } });
    popupTransfer.openSend();
    assert.equal($("transferConsequences").hidden, false);
    assert.match($("transferLogoutConsequence").textContent, /Revoking it in the device list/);
    assert.equal($("transferStart").hidden, false);
    assert.equal($("mainView").hidden, true);
    assert.equal(worker.messages.length, 0, "nothing starts before the user agrees");
    // A broadcast does not skip the explanation.
    await broadcast({ ...IDLE, role: "send", phase: "discovering" });
    assert.equal($("transferStart").hidden, false);

    worker.status = { ...IDLE, role: "send", phase: "discovering", peers: [{ id: "p1", name: "Brave on Linux" }], expiresInMs: 300000 };
    await popupTransfer.startSend();
    assert.equal($("transferConsequences").hidden, true);
    assert.equal($("transferPeers").children.length, 1);
    assert.equal($("transferPeers").children[0].textContent, "Brave on LinuxSend");
    // Re-rendering the same list keeps its buttons (and the focus).
    const button = $("transferPeers").children[0];
    await broadcast({ ...worker.status, expiresInMs: 299000 });
    assert.equal($("transferPeers").children[0], button);

    worker.status = { ...worker.status, phase: "connecting", peers: [], peer: { name: "Brave on Linux" } };
    button.click();
    await settle();
    const pick = worker.messages.find((message) => message.type === "transferPick");
    assert.equal(pick.peerId, "p1");
    assert.match($("transferText").textContent, /Connecting to Brave on Linux/);
  });

  test("app-device mode offers Send, explained for the desktop app's device", async () => {
    const { render } = await import("../../extension/popup/render.js");
    const appAccount = { logged_in: true, source: "mullvad-app", device_name: "Quick Heron", device_shared: false };
    storeModule.setState({ ...structuredClone(BASE_STATE), account: appAccount });
    render();
    assert.equal($("mainView").hidden, false);
    assert.equal($("sendDevice").hidden, false, "Send is offered in app-device mode");
    assert.equal($("logoutButton").textContent, "Stop using app device");
    assert.equal($("deviceSharedNote").hidden, true);

    // Once sent, the account box says so; stopping still keeps the app's device.
    storeModule.setState({ ...structuredClone(BASE_STATE), account: { ...appAccount, device_shared: true } });
    render();
    assert.equal($("deviceSharedNote").hidden, false);
    assert.match($("deviceSharedNote").textContent, /until the app replaces its key/);

    // An older helper: the update hint instead of the entry, as elsewhere.
    storeModule.setState({
      ...structuredClone(BASE_STATE),
      account: appAccount,
      helper: { ...BASE_STATE.helper, transfer: false },
    });
    render();
    assert.equal($("sendDevice").hidden, true);
    assert.equal($("sendUnsupported").hidden, false);

    storeModule.setState({ ...structuredClone(BASE_STATE), account: appAccount });
    popupTransfer.openSend();
    assert.equal($("transferConsequences").hidden, false);
    assert.match($("transferText").textContent, /Mullvad desktop app's device/);
    assert.match($("transferDeviceConsequence").textContent, /desktop app, this browser and the other computer/);
    assert.match($("transferServerConsequence").textContent, /only one of the three/);
    assert.match($("transferLogoutConsequence").textContent, /until you send the device again/);
    assert.equal(worker.messages.length, 0, "nothing starts before the user agrees");

    // The helper's reason for refusing is shown as it is.
    worker.error = {
      code: "TRANSFER_NOT_AVAILABLE",
      message: "The Mullvad app has replaced its device key since this browser copied it. Connect here once to copy the new key, then send it.",
    };
    await popupTransfer.startSend();
    assert.match($("transferError").textContent, /Connect here once to copy the new key/);
  });

  test("a pick that came too late shows the list as it is now, with a note", async () => {
    worker.status = { ...IDLE, role: "send", phase: "discovering", peers: [{ id: "p1", name: "Brave on Linux" }], expiresInMs: 300000 };
    await popupTransfer.resumeTransfer();
    const now = { ...worker.status, peers: [{ id: "p2", name: "Edge on Windows" }] };
    worker.reply = { ...now, notice: { code: "TRANSFER_PICK_GONE", message: "gone" } };
    await popupTransfer.pickPeer({ id: "p1" });
    assert.equal($("transferError").hidden, true, "not a dead end");
    assert.match($("transferHint").textContent, /no longer waiting/);
    assert.equal($("transferPeers").children[0].textContent, "Edge on WindowsSend");
    // The note stays while the step does, and goes when it moves on.
    await broadcast(now);
    assert.match($("transferHint").textContent, /no longer waiting/);
    await broadcast({ ...now, phase: "connecting", peers: [], peer: { name: "Edge on Windows" } });
    assert.doesNotMatch($("transferHint").textContent, /no longer waiting/);
  });

  test("a start error stays on its step with a retry", async () => {
    worker.error = { code: "TRANSFER_LOGGED_IN", message: "This computer is already logged in. Log out first to receive a device." };
    await popupTransfer.startReceive();
    assert.equal($("transferError").hidden, false);
    assert.match($("transferError").textContent, /already logged in/);
    assert.equal($("transferRetry").hidden, false);
  });

  test("a session that disappears while shown is reported, not left spinning", async () => {
    worker.status = { ...IDLE, role: "receive", phase: "waiting", expiresInMs: 100000 };
    await popupTransfer.resumeTransfer();
    await broadcast({ ...IDLE });
    assert.equal(storeModule.transferUi.status.phase, "failed");
    assert.match($("transferError").textContent, /stopped/);
  });
});
