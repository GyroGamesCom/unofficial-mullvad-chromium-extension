/**
 * Rendering the transfer view ("Send this device to another computer")
 * from the popup's transfer state. The handler set with setPickHandler()
 * is called with the peer when an entry of the list of computers is
 * clicked (transfer.js sets it; it imports the renderer, so the renderer
 * cannot import it).
 */

import { transferViewModel } from "../shared/transfer.js";
import { $ } from "./dom.js";

let onPick = () => {};
export function setPickHandler(handler) {
  onPick = handler;
}

function renderPeers(peers, disabled) {
  const container = $("transferPeers");
  container.hidden = !peers || !peers.length;
  // Rebuilt only when the list changes, so a poll does not take the
  // keyboard focus away from an entry.
  const key = JSON.stringify(peers || []);
  if (container.dataset.peers === key) {
    for (const button of container.children) button.disabled = disabled;
    return;
  }
  container.dataset.peers = key;
  container.textContent = "";
  if (!peers) return;
  for (const peer of peers) {
    const button = document.createElement("button");
    button.className = "peerRow";
    button.type = "button";
    button.disabled = disabled;
    button.setAttribute("aria-label", `Send to ${peer.name}`);
    const name = document.createElement("strong");
    name.textContent = peer.name;
    const action = document.createElement("span");
    action.textContent = "Send";
    button.appendChild(name);
    button.appendChild(action);
    button.addEventListener("click", () => onPick(peer));
    container.appendChild(button);
  }
}

/** Show `ui` (see store.js transferUi); `pending` disables the buttons. */
export function renderTransfer(ui) {
  const view = transferViewModel(ui);
  const pending = Boolean(ui && ui.pending);
  $("transferTitle").textContent = view.title;
  // Only changed text is written, so the live region announces phase
  // changes and not every poll.
  if ($("transferText").textContent !== view.text) $("transferText").textContent = view.text;
  $("transferText").hidden = !view.text;
  $("transferConsequences").hidden = !view.consequences;
  if (view.consequences) {
    $("transferDeviceConsequence").textContent = view.deviceConsequence;
    $("transferServerConsequence").textContent = view.serverConsequence;
    $("transferLogoutConsequence").textContent = view.logoutConsequence;
  }
  renderPeers(view.peers, pending);
  $("transferCodeBox").hidden = !view.code;
  $("transferCode").textContent = view.code || "";
  if (view.codeLabel) $("transferCode").setAttribute("aria-label", view.codeLabel);
  else $("transferCode").removeAttribute("aria-label");
  $("transferHint").hidden = !view.hint;
  if ($("transferHint").textContent !== view.hint) $("transferHint").textContent = view.hint;
  $("transferError").hidden = !view.error;
  if ($("transferError").textContent !== (view.error || "")) {
    $("transferError").textContent = view.error || "";
  }
  for (const [id, key] of [
    ["transferStart", "start"],
    ["transferConfirm", "confirm"],
    ["transferRetry", "retry"],
    ["transferDone", "done"],
  ]) {
    $(id).hidden = !view.actions[key];
    $(id).disabled = pending;
  }
  $("transferCancel").hidden = !view.actions.cancel;
  $("transferCancel").textContent = view.cancelLabel;
  $("transferTime").textContent = view.time;
}
