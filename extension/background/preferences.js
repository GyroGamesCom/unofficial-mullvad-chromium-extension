/**
 * Changing settings, the exit location and per-site split-tunnel scope.
 * Re-applies the proxy immediately and schedules a tunnel reconnect when a
 * tunnel-affecting setting changed.
 */

import {
  isObfuscationMode,
  supportedObfuscationModes,
  unsupportedObfuscationMessage,
} from "../shared/obfuscation.js";
import { patchAffectsTunnel } from "../shared/settings.js";
import { planSitePreference } from "../shared/sites.js";
import { scheduleTunnelReconnect } from "./connection.js";
import { reconcileFingerprintProtection, releaseSiteAccess } from "./fingerprint.js";
import { helperInfoKnown, helperMethods } from "./helper-info.js";
import {
  applyBlockedProxy,
  applyProxy,
  clearProxy,
  restoreIncognitoProxy,
} from "./proxy.js";
import { applySettingsPatch, isValidLocationCode } from "./settings.js";
import { broadcast, persist, publicState, state } from "./store.js";
import { setBadge } from "./ui.js";

/**
 * Apply a settings patch from the popup (or setSitePreference). Only known
 * keys with values of the right type are accepted; see validateSettingsPatch.
 */
export async function updateSettings(patch) {
  if (
    patch &&
    typeof patch === "object" &&
    "obfuscation" in patch &&
    helperInfoKnown() &&
    isObfuscationMode(patch.obfuscation) &&
    !supportedObfuscationModes(helperMethods()).includes(patch.obfuscation)
  ) {
    // A valid mode the installed helper does not list. (Unknown values are
    // rejected by applySettingsPatch below.) Checked again at connect time,
    // since the helper may be replaced in between.
    const error = new Error(unsupportedObfuscationMessage(patch.obfuscation));
    error.code = "OBFUSCATION_UNSUPPORTED";
    throw error;
  }
  const previous = { ...state.settings, sites: [...state.settings.sites] };
  const next = applySettingsPatch(state.settings, patch);

  state.settings = next;
  try {
    if (state.vpn.status === "connected" && state.vpn.proxy) {
      await applyProxy(state.vpn.proxy);
    } else if (next.lockdown) {
      await applyBlockedProxy(true);
      state.vpn.blocked = true;
    } else if (
      next.killSwitch &&
      (state.vpn.status === "error" || state.vpn.status === "connecting") &&
      state.vpn.blocked
    ) {
      // Keep the kill switch closed while failed or reconnecting; only
      // rebuild the blocking config for the new split settings.
      await applyBlockedProxy(false);
      state.vpn.blocked = true;
    } else if (state.vpn.blocked) {
      await clearProxy();
      state.vpn.blocked = false;
    }
  } catch (error) {
    state.settings = previous;
    throw error;
  }

  if ("protectIncognito" in patch) {
    if (!next.protectIncognito || !state.proxyApplied) {
      await restoreIncognitoProxy();
    }
  }

  setBadge(state.vpn.status);
  await persist();
  if ("fingerprintProtection" in patch) {
    // Neither rejects: a failure is shown in the popup, the setting stays.
    await reconcileFingerprintProtection();
    if (!next.fingerprintProtection) await releaseSiteAccess();
  }
  broadcast();
  if (patchAffectsTunnel(patch, state.location)) scheduleTunnelReconnect();
  return publicState();
}

export async function setLocation(country, city) {
  if (!isValidLocationCode(country) || !isValidLocationCode(city)) {
    throw new Error("Unknown relay location.");
  }
  const changed =
    state.location.country !== country || state.location.city !== city;
  state.location = { country, city };
  await persist();
  broadcast();
  if (changed) scheduleTunnelReconnect();
  return publicState();
}

/**
 * Route one site through the VPN (`viaVpn`) or around it with the smallest
 * change to the rules (see planSitePreference): a rule for exactly this host
 * is added or removed, a broader rule that covers it is never removed.
 * Used by the context menu and the popup's current-site box.
 */
export async function setSitePreference(host, viaVpn) {
  if (!state.account || !state.account.logged_in) {
    return { changed: false, reason: "not_logged_in" };
  }
  const plan = planSitePreference(
    host,
    viaVpn,
    state.settings.splitMode,
    state.settings.sites || []
  );
  if (!plan.changed) return plan;
  const nextState = await updateSettings({ splitMode: plan.mode, sites: plan.sites });
  return { changed: true, state: nextState, mode: plan.mode };
}
