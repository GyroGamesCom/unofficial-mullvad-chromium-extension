/**
 * Message router for the popup (chrome.runtime.onMessage).
 *
 * Every reply is {ok: true, ...} or {ok: false, error: {message, code}}.
 */

import {
  detectAccount,
  getDevices,
  getServers,
  login,
  logout,
  refreshAccount,
  retryCredentials,
  revokeDevice,
  useAppDevice,
} from "./account.js";
import { cancelConnect, connect, disconnect, syncStatus } from "./connection.js";
import { ensureSessionStarted } from "./lifecycle.js";
import { nativeRequest } from "./native.js";
import { setLocation, setSitePreference, updateSettings } from "./preferences.js";
import { ensureStateLoaded, publicState } from "./store.js";
import {
  abandonTransfer,
  cancelTransfer,
  confirmTransfer,
  pickPeer,
  startReceive,
  startSend,
  transferStatus,
} from "./transfer.js";

async function handleMessage(message) {
  await ensureStateLoaded();
  // A popup opened right at browser start waits for the start-up decision.
  await ensureSessionStarted();
  switch (message.type) {
    case "getState":
      return { ok: true, state: publicState() };
    case "ping":
      return { ok: true, ping: await nativeRequest("ping", {}, 10000) };
    case "sync":
      return { ok: true, state: await syncStatus() };
    case "setLocation":
      return {
        ok: true,
        state: await setLocation(message.country || "auto", message.city || "auto"),
      };
    case "login":
      await abandonTransfer();
      return { ok: true, account: await login(message.account) };
    case "useAppDevice":
      await abandonTransfer();
      return { ok: true, account: await useAppDevice() };
    case "logout":
      await abandonTransfer();
      return await logout();
    // "Send this device to another computer" (see transfer.js).
    case "transferStatus":
      return { ok: true, transfer: await transferStatus() };
    case "transferReceive":
      return { ok: true, transfer: await startReceive() };
    case "transferSend":
      return { ok: true, transfer: await startSend() };
    case "transferPick":
      return { ok: true, transfer: await pickPeer(message.peerId) };
    case "transferConfirm":
      return { ok: true, transfer: await confirmTransfer() };
    case "transferCancel":
      return { ok: true, transfer: await cancelTransfer() };
    case "servers":
      return { ok: true, servers: await getServers(message.refresh) };
    case "connect":
      return { ok: true, state: await connect(message.country, message.city) };
    case "disconnect":
      return await disconnect();
    case "cancelConnect":
      return { ok: true, state: await cancelConnect() };
    case "account":
      return { ok: true, account: await refreshAccount() };
    case "retryCredentials":
      return { ok: true, account: await retryCredentials(), state: publicState() };
    case "setSettings":
      return { ok: true, state: await updateSettings(message.settings || {}) };
    case "devices":
      return { ok: true, devices: await getDevices() };
    case "revokeDevice":
      return {
        ok: true,
        result: await revokeDevice(message.id),
        state: publicState(),
      };
    case "detectAccount":
      return { ok: true, ...(await detectAccount()) };
    case "setSite":
      return {
        ok: true,
        ...(await setSitePreference(message.host, Boolean(message.viaVpn))),
      };
    case "diagnose":
      return { ok: true, diagnose: await nativeRequest("diagnose", {}, 15000) };
    default:
      throw new Error("Unknown extension command: " + message.type);
  }
}

/** chrome.runtime.onMessage listener. Returns true to answer asynchronously. */
export function onRuntimeMessage(message, _sender, sendResponse) {
  if (!message || typeof message.type !== "string") return false;

  handleMessage(message)
    .then(sendResponse)
    .catch((error) => {
      sendResponse({
        ok: false,
        error: { message: error.message || String(error), code: error.code },
      });
    });
  return true;
}
