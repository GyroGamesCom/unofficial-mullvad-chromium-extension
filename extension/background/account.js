/**
 * Account and device actions: log in / out, the Mullvad app's device, the
 * relay list, and device management.
 */

import { disconnect } from "./connection.js";
import { clearCredentialCooldown, credentialCooldownActive } from "./credentials.js";
import { resetDeviceInfo } from "./device-info.js";
import { applyDisconnectedProxyState } from "./lockdown.js";
import { nativeRequest } from "./native.js";
import { cancelTunnelReconnect, clearReconnectTimer, session } from "./session.js";
import { broadcast, persist, state } from "./store.js";

export async function login(accountNumber) {
  session.operationEpoch += 1;
  cancelTunnelReconnect();
  await nativeRequest("disconnect", {}, 10000).catch(() => {});
  const account = await nativeRequest("login", { account_number: accountNumber }, 60000);
  clearReconnectTimer();
  session.reconnecting = false;
  session.reconnectAttempts = 0;
  session.desiredConnected = false;
  state.account = account;
  resetDeviceInfo(); // another device now; learnt again from `diagnose`
  await applyDisconnectedProxyState();
  await persist();
  broadcast();
  return account;
}

export async function useAppDevice() {
  const account = await nativeRequest("use_app_device", {}, 150000);
  session.operationEpoch += 1;
  clearReconnectTimer();
  session.reconnecting = false;
  session.reconnectAttempts = 0;
  session.desiredConnected = false;
  state.account = account;
  resetDeviceInfo(); // another device now; learnt again from `diagnose`
  await applyDisconnectedProxyState();
  await persist();
  broadcast();
  return account;
}

/**
 * Take over the account another computer sent ("Send this device to
 * another computer"): `account` is the `login` payload from the helper's
 * finished receive. The same as a successful login from here on.
 */
export async function adoptTransferredAccount(account) {
  session.operationEpoch += 1;
  cancelTunnelReconnect();
  clearReconnectTimer();
  session.reconnecting = false;
  session.reconnectAttempts = 0;
  session.desiredConnected = false;
  state.account = account;
  resetDeviceInfo(); // another device now; learnt again from `diagnose`
  await applyDisconnectedProxyState();
  await persist();
  broadcast();
  return account;
}

export async function logout() {
  session.operationEpoch += 1;
  cancelTunnelReconnect();
  let warning = null;
  try {
    const result = await nativeRequest("logout", {}, 30000);
    warning = result && result.warning;
  } catch (error) {
    warning = error.message;
  }
  session.desiredConnected = false;
  session.reconnecting = false;
  session.reconnectAttempts = 0;
  clearReconnectTimer();
  state.account = null;
  resetDeviceInfo();
  await applyDisconnectedProxyState();
  await persist();
  broadcast();
  return { ok: true, warning };
}

export async function refreshAccount() {
  if (!state.account) return null;
  // "account" needs the saved credentials. While they are locked and the
  // helper is backing off, asking again would only fail or re-open the
  // system prompt; show the cached account instead.
  if (credentialCooldownActive()) return state.account;
  try {
    const account = await nativeRequest("account", {}, 20000);
    state.account = account;
    await persist();
    broadcast();
    return account;
  } catch (error) {
    return state.account;
  }
}

/**
 * The user's retry after allowing access in the system keychain prompt:
 * ask the helper for the account, which reads the credentials again.
 * Errors (still locked, say) are passed on so the popup can show them.
 */
export async function retryCredentials() {
  clearCredentialCooldown();
  if (!state.account) return null;
  const account = await nativeRequest("account", {}, 20000);
  state.account = account;
  await persist();
  broadcast();
  return account;
}

export async function getServers(refresh) {
  return nativeRequest("servers", { refresh: Boolean(refresh) }, 60000);
}

export async function getDevices() {
  const result = await nativeRequest("devices", {}, 20000);
  return result.devices || [];
}

export async function revokeDevice(deviceId) {
  const result = await nativeRequest("revokeDevice", { id: deviceId }, 30000);
  if (result.was_extension_device) {
    await disconnect();
    if (state.account) {
      state.account.has_extension_device = false;
      state.account.device_name = null;
    }
  }
  await refreshAccount();
  return result;
}

export async function detectAccount() {
  return nativeRequest("detect_account", {}, 15000);
}
