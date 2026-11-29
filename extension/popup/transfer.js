/**
 * "Send this device to another computer": the popup's side. The session
 * lives in the helper and the service worker keeps asking for its status
 * while it runs (see background/transfer.js), broadcasting every answer;
 * this view only shows the latest one. A popup that opens asks once and
 * resumes the view. The popup closes whenever it loses focus, so nothing
 * here is needed to finish a transfer.
 */

import { transferActive } from "../shared/transfer.js";
import { refreshFromBackground, render } from "./render.js";
import { send } from "./rpc.js";
import { loadServers } from "./servers.js";
import { setTransferUi, state, transferUi } from "./store.js";
import { setPickHandler } from "./transfer-view.js";

/** Bumped whenever the view opens or closes; older replies are dropped. */
let generation = 0;

function show(ui) {
  setTransferUi(ui);
  render();
}

const current = (token) => token === generation && Boolean(transferUi);

/**
 * Show a status from the service worker (a reply or a broadcast). A
 * `notice` on it (a step that had moved on) stays while the phase does.
 */
function applyStatus(status) {
  const previous = transferUi;
  if (!previous) return;
  if ((!status || status.role === "idle") && transferActive(previous.status)) {
    // The session ended without this popup (the helper restarted, say).
    show({
      ...previous,
      pending: false,
      notice: null,
      status: { ...previous.status, phase: "failed", error: { code: "TRANSFER_STOPPED", message: "" } },
    });
    return;
  }
  const { notice: fresh, ...clean } = status || {};
  let notice = fresh ? { ...fresh, phase: clean.phase } : null;
  if (!notice && previous.notice && previous.status && previous.status.phase === clean.phase) {
    notice = previous.notice;
  }
  const role = status && status.role !== "idle" ? status.role : previous.role;
  show({
    ...previous,
    role,
    intro: false,
    status: status ? clean : null,
    error: null,
    notice,
    pending: false,
  });
}

/** A `{type: "transfer"}` broadcast from the service worker. */
export function onTransferBroadcast(status) {
  if (!transferUi || transferUi.pending || transferUi.intro) return;
  applyStatus(status);
}

async function run(type, extra = {}) {
  if (!transferUi) return;
  const token = generation;
  setTransferUi({ ...transferUi, pending: true, error: null });
  render();
  try {
    const response = await send(type, extra);
    if (current(token)) applyStatus(response.transfer);
  } catch (error) {
    if (!current(token)) return;
    show({ ...transferUi, pending: false, error: { code: error.code, message: error.message } });
    // An older helper: the service worker now says so in the state.
    if (error.code === "TRANSFER_UNSUPPORTED") await refreshFromBackground();
  }
}

function open(ui) {
  generation += 1;
  show({
    status: null,
    error: null,
    notice: null,
    pending: false,
    intro: false,
    account: (state && state.account) || null,
    ...ui,
  });
  // The view is shorter than the main view it replaces: start at its top.
  if (typeof window !== "undefined" && typeof window.scrollTo === "function") window.scrollTo(0, 0);
}

/** "Send this device to another computer": first say what it means. */
export function openSend() {
  open({ role: "send", intro: true });
}

/** "Find the other computer" after the explanation. */
export function startSend() {
  return run("transferSend");
}

/** "Receive from another computer" on the login view. */
export function startReceive() {
  open({ role: "receive" });
  return run("transferReceive");
}

/** A computer from the list was picked. */
export function pickPeer(peer) {
  return run("transferPick", { peerId: peer.id });
}

setPickHandler(pickPeer);

/** "Codes match". */
export function confirmCode() {
  return run("transferConfirm");
}

/** "Try again" after a failure: start the same role again. */
export function retryTransfer() {
  if (!transferUi) return undefined;
  return run(transferUi.role === "receive" ? "transferReceive" : "transferSend");
}

/** Cancel, Close or Done: end the session (if any) and leave the view. */
export async function closeTransfer() {
  const received = Boolean(
    transferUi && transferUi.status && transferUi.status.role === "receive" && transferUi.status.phase === "done"
  );
  generation += 1;
  setTransferUi(null);
  render();
  try {
    await send("transferCancel");
  } catch (error) {
    // Nothing to end.
  }
  await refreshFromBackground();
  if (received && state && state.account) await loadServers(false);
}

/**
 * On open: resume the view of a session the helper is running (or of a
 * receive that finished while the popup was closed). The answer can take
 * a few seconds while the helper stores a received device; the rest of the
 * popup does not wait for it.
 */
export async function resumeTransfer() {
  if (!state || (state.helper && state.helper.transfer === false)) return;
  const token = generation;
  try {
    const response = await send("transferStatus");
    const status = response.transfer;
    // The user started something else meanwhile: keep that.
    if (token !== generation || transferUi) return;
    if (status && status.role !== "idle") open({ role: status.role, status });
  } catch (error) {
    // An older or missing helper: there is nothing to resume.
  }
}
