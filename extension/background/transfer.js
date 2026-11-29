/**
 * "Send this device to another computer": drives the helper's transfer
 * session. The helper keeps the session (it outlives a closed popup) and
 * moves the secrets to the other computer's helper itself, encrypted; the
 * extension never sees them. See shared/transfer.js for the status object.
 *
 * The receiving helper stores a received device only when it handles its
 * next command, so while a session runs this worker asks for
 * `transfer_status` about once a second itself (the "watch"), whether a
 * popup is open or not, and broadcasts every status to an open popup
 * (`{type: "transfer", transfer}`). The popup does not poll. Only one
 * `transfer_status` request is ever in flight.
 *
 * When a receive finishes, the account the helper reports is applied here
 * exactly like a successful login, once, and the helper's session is then
 * cleared with `transfer_cancel`. The finished status is kept in memory so
 * a popup opened afterwards can still say so, until the popup closes the
 * view or another account action starts.
 */

import { adoptTransferredAccount, refreshAccount } from "./account.js";
import {
  currentPlatform,
  helperTransferSupport,
  noteTransferUnsupported,
} from "./helper-info.js";
import { nativeRequest } from "./native.js";
import { broadcast } from "./store.js";
import {
  IDLE_STATUS,
  POLL_MS,
  UPDATE_HELPER_TEXT,
  isReceiveDone,
  isSendDone,
  normalizeTransferStatus,
  transferActive,
  transferErrorText,
  transferLabel,
} from "../shared/transfer.js";

/**
 * Timeouts per command, in ms. `transfer_send` may wait for a keychain
 * prompt or create the device first; a `transfer_status` that stores a
 * received device also fetches the account (up to about 10 s).
 */
export const TRANSFER_TIMEOUTS = {
  transfer_status: 20000,
  transfer_receive: 15000,
  transfer_send: 60000,
  transfer_pick: 15000,
  transfer_confirm: 20000,
  transfer_cancel: 20000,
};

/** Failed watch requests in a row after which the watch gives up. */
export const MAX_WATCH_FAILURES = 5;

/** Public status of a received device that was already applied, or null. */
let finished = null;
/** The running (or settled) application of a finished receive, or null. */
let applying = null;
/** A finished send was seen (the account is refreshed once for `device_shared`). */
let sendDoneSeen = false;
/** The `transfer_status` request in flight, shared by every caller, or null. */
let statusInFlight = null;
/** The watch's next tick (setTimeout handle), or null. */
let watchTimer = null;
let watchFailures = 0;
/** Bumped to stop a watch tick that is already waiting for its answer. */
let watchGeneration = 0;

const idle = () => ({ ...IDLE_STATUS, peers: [] });

/** The status without the account payload, for the popup. */
function publicStatus(status) {
  const { account, ...rest } = status;
  return rest;
}

/** This computer's label, e.g. "Brave on macOS". */
export function localLabel() {
  const uaData = globalThis.navigator && globalThis.navigator.userAgentData;
  return transferLabel(uaData && uaData.brands, currentPlatform());
}

function mapError(error) {
  const code = error && error.code;
  if (code === "UNKNOWN_COMMAND") {
    if (noteTransferUnsupported()) broadcast();
    const err = new Error(UPDATE_HELPER_TEXT);
    err.code = "TRANSFER_UNSUPPORTED";
    return err;
  }
  if ((typeof code === "string" && code.startsWith("TRANSFER_")) || code === "INVALID_INPUT") {
    const err = new Error(transferErrorText(code, error.message));
    err.code = code;
    return err;
  }
  // Anything else (MAX_DEVICES_REACHED from creating the device first,
  // CREDENTIALS_LOCKED, ...) keeps the text native.js gave it.
  return error;
}

const validAccount = (account) =>
  Boolean(account && typeof account === "object" && account.logged_in === true);

async function applyReceived(status) {
  let account = validAccount(status.account) ? status.account : null;
  if (!account) {
    // A helper that did not include the payload: ask for it.
    try {
      const fetched = await nativeRequest("account", {}, 20000);
      if (validAccount(fetched)) account = fetched;
    } catch (error) {
      // Reported as an import failure below.
    }
  }
  if (!account) {
    return {
      ...publicStatus(status),
      phase: "failed",
      error: { code: "TRANSFER_IMPORT_FAILED", message: "" },
    };
  }
  await adoptTransferredAccount(account);
  finished = { ...publicStatus(status), accountApplied: true };
  // Clear the helper's session; the finished status stays here.
  await nativeRequest("transfer_cancel", {}, TRANSFER_TIMEOUTS.transfer_cancel).catch(() => {});
  return finished;
}

/** Act on a status from the helper and return what the popup gets. */
async function settle(status) {
  let result;
  if (isReceiveDone(status)) {
    // Concurrent status requests share one application.
    if (!applying) applying = applyReceived(status);
    result = await applying;
  } else {
    applying = null;
    if (isSendDone(status)) {
      if (!sendDoneSeen) {
        sendDoneSeen = true;
        // The account now reports `device_shared`.
        refreshAccount().catch(() => {});
      }
    } else {
      sendDoneSeen = false;
    }
    result = status.role === "idle" && finished ? finished : publicStatus(status);
  }
  updateWatch(result);
  return result;
}

/** The answer to a transfer command (`call`, its pending request). */
async function settled(call) {
  let raw;
  try {
    raw = await call;
  } catch (error) {
    throw mapError(error);
  }
  return settle(normalizeTransferStatus(raw));
}

// ---------------------------------------------------------------------------
// The watch: ask for the status about once a second while a session runs.
// ---------------------------------------------------------------------------

function stopWatch() {
  if (watchTimer) clearTimeout(watchTimer);
  watchTimer = null;
  watchFailures = 0;
  watchGeneration += 1;
}

/** Start, keep or stop the watch for the latest status. */
function updateWatch(status) {
  if (!transferActive(status)) {
    stopWatch();
    return;
  }
  if (!watchTimer) scheduleWatch();
}

function scheduleWatch() {
  const generation = watchGeneration;
  watchTimer = setTimeout(() => watchTick(generation), POLL_MS);
}

async function watchTick(generation) {
  watchTimer = null;
  if (generation !== watchGeneration) return;
  let status;
  try {
    status = await currentStatus();
  } catch (error) {
    if (generation !== watchGeneration) return;
    watchFailures += 1;
    // An old helper, or one that keeps failing (it restarted and lost the
    // session, say): stop; the popup's next question settles the view.
    if (error.code === "TRANSFER_UNSUPPORTED" || watchFailures >= MAX_WATCH_FAILURES) {
      stopWatch();
      broadcastTransfer(idle());
      return;
    }
    if (!watchTimer) scheduleWatch();
    return;
  }
  // Every answer goes to an open popup, the final one (done, failed,
  // idle) included; settle() already started or stopped the next tick.
  watchFailures = 0;
  broadcastTransfer(status);
}

function broadcastTransfer(status) {
  chrome.runtime.sendMessage({ type: "transfer", transfer: status }).catch(() => {});
}

/** One `transfer_status` at a time; callers share the answer. */
function currentStatus() {
  if (!statusInFlight) {
    statusInFlight = settled(
      nativeRequest("transfer_status", {}, TRANSFER_TIMEOUTS.transfer_status)
    ).finally(() => {
      statusInFlight = null;
    });
  }
  return statusInFlight;
}

function forgetFinished() {
  finished = null;
  applying = null;
  sendDoneSeen = false;
}

// ---------------------------------------------------------------------------
// Commands for the popup (router.js)
// ---------------------------------------------------------------------------

/** The current session, for a popup that opens. Never touches the credentials. */
export async function transferStatus() {
  if (helperTransferSupport() === false) return finished || idle();
  return currentStatus();
}

/** Start receive mode (logged out only). */
export async function startReceive() {
  forgetFinished();
  return settled(
    nativeRequest("transfer_receive", { label: localLabel() }, TRANSFER_TIMEOUTS.transfer_receive)
  );
}

/** Start send mode: look for computers in receive mode. */
export async function startSend() {
  forgetFinished();
  return settled(nativeRequest("transfer_send", { label: localLabel() }, TRANSFER_TIMEOUTS.transfer_send));
}

/**
 * A command that came too late for the session's current step: show the
 * step it is at now, with a note, instead of a dead end.
 */
async function currentWithNotice(error, code) {
  let status;
  try {
    status = await currentStatus();
  } catch (statusError) {
    throw error;
  }
  return { ...status, notice: { code, message: error.message } };
}

/** Connect to a computer from the list. */
export async function pickPeer(peerId) {
  if (typeof peerId !== "string" || !peerId) {
    const error = new Error(transferErrorText("INVALID_INPUT"));
    error.code = "INVALID_INPUT";
    throw error;
  }
  try {
    return await settled(nativeRequest("transfer_pick", { peer_id: peerId }, TRANSFER_TIMEOUTS.transfer_pick));
  } catch (error) {
    // The computer left the list (or answered someone else) meanwhile.
    if (error.code === "TRANSFER_PEER_GONE") return currentWithNotice(error, "TRANSFER_PICK_GONE");
    if (error.code === "TRANSFER_INVALID_STATE") return currentWithNotice(error, "TRANSFER_INVALID_STATE");
    throw error;
  }
}

/** The user says both computers show the same code. */
export async function confirmTransfer() {
  try {
    return await settled(nativeRequest("transfer_confirm", {}, TRANSFER_TIMEOUTS.transfer_confirm));
  } catch (error) {
    if (error.code === "TRANSFER_INVALID_STATE") return currentWithNotice(error, "TRANSFER_INVALID_STATE");
    throw error;
  }
}

/**
 * Stop the session (or close a finished one). Always ends idle for the
 * popup: a helper that cannot be reached has no session to keep either.
 */
export async function cancelTransfer() {
  forgetFinished();
  stopWatch();
  if (helperTransferSupport() === false) return idle();
  try {
    return await settled(nativeRequest("transfer_cancel", {}, TRANSFER_TIMEOUTS.transfer_cancel));
  } catch (error) {
    return idle();
  }
}

/**
 * Another account action (login, logout, app device) starts: end any
 * session so no transfer view stays behind. Never fails. (The helper
 * cancels it for these commands too; this also clears the worker's side.)
 */
export async function abandonTransfer() {
  forgetFinished();
  stopWatch();
  if (helperTransferSupport() !== true) return;
  await nativeRequest("transfer_cancel", {}, TRANSFER_TIMEOUTS.transfer_cancel).catch(() => {});
  broadcastTransfer(idle());
}

/** True while the watch is scheduled (tests). */
export function transferWatchActive() {
  return Boolean(watchTimer);
}

/** Forget everything (tests). */
export function resetTransferState() {
  forgetFinished();
  stopWatch();
  statusInFlight = null;
}
