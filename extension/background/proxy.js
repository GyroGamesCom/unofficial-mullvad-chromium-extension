/**
 * Applying, blocking and restoring Chrome's proxy settings (regular and
 * incognito). The kill switch and lockdown both work through
 * applyBlockedProxy; see pac.js for the configurations themselves.
 *
 * The user's own proxy configuration is saved before the first change and
 * restored afterwards. A configuration that this extension wrote is never
 * saved as "the user's". Two independent signals say "ours": Chrome's
 * `levelOfControl` ("controlled_by_this_extension" means the value in
 * effect was set through this extension's chrome.proxy calls), and the
 * configuration itself (our PAC marker, the blocking port, or a SOCKS5
 * endpoint recorded in state.ownProxies). The first still works after the
 * extension's storage was wiped and the recorded endpoints are gone.
 *
 * A value this extension controls is never the user's own: whatever the
 * user had configured (system settings, another extension) sits below it
 * and comes back when this extension clears its setting.
 */

/** Chrome's levelOfControl for a value that this extension set. */
export const CONTROLLED_BY_THIS_EXTENSION = "controlled_by_this_extension";

import { blockAllConfig, buildProxyConfig, looksLikeOurProxy } from "./pac.js";
import {
  clearIncognitoPrivacy,
  clearRegularPrivacy,
  setPrivacyForMode,
} from "./privacy.js";
import { rememberOwnProxy } from "./settings.js";
import { persist, state } from "./store.js";

/** Proxy endpoints this extension may have left in Chrome's settings. */
function ownProxies() {
  return rememberOwnProxy(state.ownProxies, state.vpn && state.vpn.proxy);
}

/**
 * Record a SOCKS5 endpoint as ours and persist that before Chrome is
 * pointed at it, so that even if the worker dies right after the change,
 * the configuration is recognised as ours later and never saved or
 * restored as the user's.
 */
async function rememberConfig(config) {
  const proxy = config && config.rules && config.rules.singleProxy;
  if (!proxy || proxy.scheme !== "socks5") return;
  const next = rememberOwnProxy(state.ownProxies, proxy);
  const unchanged =
    Array.isArray(state.ownProxies) &&
    state.ownProxies.length &&
    state.ownProxies[0].host === proxy.host &&
    state.ownProxies[0].port === proxy.port;
  state.ownProxies = next;
  if (!unchanged) await persist();
}

export function isOurProxy(value) {
  return looksLikeOurProxy(value, ownProxies());
}

/**
 * True when a chrome.proxy.settings.get() result is this extension's own
 * configuration, judged by levelOfControl or by the value itself.
 */
export function isOurSetting(details) {
  if (!details) return false;
  if (details.levelOfControl === CONTROLLED_BY_THIS_EXTENSION) return true;
  return isOurProxy(details.value || null);
}

/**
 * The proxy configuration to restore later, or null when the one in effect
 * is ours (then clearing our setting is the restore).
 */
export async function readCurrentProxy(incognito = false) {
  try {
    const current = await chrome.proxy.settings.get({ incognito });
    const value = (current && current.value) || null;
    if (isOurSetting(current)) return null;
    return value;
  } catch (error) {
    console.warn("Could not read proxy settings", error);
    return null;
  }
}

async function applyProxyToIncognito(config) {
  if (!state.settings.protectIncognito) {
    await restoreIncognitoProxy();
    return;
  }
  try {
    if (!state.incognitoProxyApplied) {
      state.savedIncognitoProxy = await readCurrentProxy(true);
    }
    await chrome.proxy.settings.set({
      value: config,
      scope: "incognito_persistent",
    });
    state.incognitoProxyApplied = true;
    state.incognitoError = null;
  } catch (error) {
    console.warn("Could not apply incognito proxy", error);
    state.incognitoProxyApplied = false;
    state.incognitoError =
      "Could not apply the proxy to incognito windows. Allow this extension in incognito on the browser's Extensions page (Details → Allow in Incognito).";
  }
}

export async function restoreIncognitoProxy() {
  if (!state.incognitoProxyApplied && !state.savedIncognitoProxy) {
    state.incognitoError = null;
    return;
  }
  try {
    if (state.savedIncognitoProxy && !isOurProxy(state.savedIncognitoProxy)) {
      await chrome.proxy.settings.set({
        value: state.savedIncognitoProxy,
        scope: "incognito_persistent",
      });
    } else {
      await chrome.proxy.settings.clear({ scope: "incognito_persistent" });
    }
  } catch (error) {
    console.warn("Could not restore incognito proxy", error);
  }
  state.incognitoProxyApplied = false;
  state.savedIncognitoProxy = null;
  state.incognitoError = null;
  await clearIncognitoPrivacy();
}

/** Route traffic through the helper's SOCKS5 proxy. */
export async function applyProxy(proxy) {
  if (!proxy || !proxy.port) throw new Error("The helper did not return a proxy port.");
  if (!state.proxyApplied) {
    state.savedProxy = await readCurrentProxy(false);
  }
  const config = buildProxyConfig(proxy, false, state.settings);
  await rememberConfig(config);
  await chrome.proxy.settings.set({ value: config, scope: "regular" });
  state.proxyApplied = true;
  state.vpn.blocked = false;
  await applyProxyToIncognito(config);
  await setPrivacyForMode();
  await persist();
}

/**
 * Block traffic that would use the VPN (kill switch), or all traffic when
 * `forceAll` is set (lockdown).
 */
export async function applyBlockedProxy(forceAll = false) {
  if (!state.proxyApplied) {
    state.savedProxy = await readCurrentProxy(false);
  }
  const config = forceAll
    ? blockAllConfig()
    : buildProxyConfig({ host: "127.0.0.1", port: 9 }, true, state.settings);
  await chrome.proxy.settings.set({ value: config, scope: "regular" });
  state.proxyApplied = true;
  state.vpn.blocked = true;
  await applyProxyToIncognito(config);
  await setPrivacyForMode();
  await persist();
}

/** Restore the user's proxy settings. Lockdown wins unless `force` is set. */
export async function clearProxy(force = false) {
  if (!force && state.settings.lockdown && state.vpn.status !== "connected") {
    // Lockdown keeps Chrome blocked until the user turns it off.
    return;
  }
  if (
    !force &&
    !state.proxyApplied &&
    !state.savedProxy &&
    !state.incognitoProxyApplied &&
    !state.savedIncognitoProxy
  ) {
    // Also recover from a stale proxy left by an earlier crash, but never
    // touch a proxy configuration that the user set themselves.
    try {
      const current = await chrome.proxy.settings.get({ incognito: false });
      if (current && current.value && !isOurSetting(current)) {
        state.vpn.blocked = false;
        return;
      }
    } catch (error) {
      state.vpn.blocked = false;
      return;
    }
  }
  try {
    if (state.savedProxy && !isOurProxy(state.savedProxy)) {
      await chrome.proxy.settings.set({ value: state.savedProxy, scope: "regular" });
    } else {
      await chrome.proxy.settings.clear({ scope: "regular" });
    }
  } catch (error) {
    console.warn("Could not restore proxy settings", error);
  }
  state.proxyApplied = false;
  state.savedProxy = null;
  state.vpn.blocked = false;

  await clearRegularPrivacy();
  await restoreIncognitoProxy();
  await persist();
}
