/**
 * Proxy state while no tunnel is wanted: lockdown keeps everything blocked,
 * otherwise the user's proxy settings are restored.
 */

import { applyBlockedProxy, clearProxy } from "./proxy.js";
import { broadcast, persist, state } from "./store.js";
import { setBadge } from "./ui.js";
import { disconnectedVpn } from "./vpn-state.js";

export async function applyDisconnectedProxyState() {
  if (state.settings.lockdown) {
    try {
      await applyBlockedProxy(true);
    } catch (error) {
      console.warn("could not apply lockdown proxy", error);
    }
    state.vpn = { ...disconnectedVpn(), blocked: true };
  } else {
    await clearProxy();
    state.vpn = disconnectedVpn();
  }
  setBadge(state.vpn.status);
}

/**
 * Housekeeping while disconnected (or in error): re-apply the lockdown block
 * if it went missing, or drop a stale VPN proxy that is no longer blocking.
 */
export async function enforceIdleProxyState() {
  if (state.settings.lockdown) {
    if (!state.vpn.blocked || !state.proxyApplied) {
      await applyBlockedProxy(true);
      state.vpn.blocked = true;
      setBadge(state.vpn.status);
      await persist();
      broadcast();
    }
  } else if (
    state.settings.killSwitch &&
    state.vpn.status === "error" &&
    state.vpn.blocked &&
    !state.proxyApplied
  ) {
    // The kill switch is meant to be closed but applying it failed earlier
    // (or the state was restored without it): try again.
    await applyBlockedProxy(false);
    setBadge(state.vpn.status);
    await persist();
    broadcast();
  } else if (state.proxyApplied && !state.vpn.blocked) {
    await clearProxy();
    await persist();
  }
}
