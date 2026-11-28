/**
 * chrome.privacy settings that close leaks around the proxy: WebRTC
 * non-proxied UDP and network prediction (DNS prefetch / preconnect).
 */

import { state } from "./store.js";

/** True when the current mode should force WebRTC and prediction off. */
export function wantsStrictPrivacy(settings) {
  // Only "only selected domains" relaxes it; any other (or unknown) mode
  // routes like whole-browser and gets the strict policy.
  return Boolean(settings.lockdown || settings.splitMode !== "sites");
}

export async function applyPrivacyForScope(scope) {
  if (wantsStrictPrivacy(state.settings)) {
    await chrome.privacy.network.webRTCIPHandlingPolicy.set({
      value: "disable_non_proxied_udp",
      scope,
    });
    await chrome.privacy.network.networkPredictionEnabled.set({
      value: false,
      scope,
    });
  } else {
    // In include-only mode most sites are supposed to work normally, so do
    // not disable WebRTC globally. Proxied sites can still leak WebRTC; this
    // is documented in the README.
    await chrome.privacy.network.webRTCIPHandlingPolicy.clear({ scope });
    await chrome.privacy.network.networkPredictionEnabled.clear({ scope });
  }
}

export async function clearIncognitoPrivacy() {
  try {
    await chrome.privacy.network.webRTCIPHandlingPolicy.clear({
      scope: "incognito_session_only",
    });
    await chrome.privacy.network.networkPredictionEnabled.clear({
      scope: "incognito_session_only",
    });
  } catch (error) {
    console.warn("Could not clear incognito privacy policy", error);
  }
}

export async function clearRegularPrivacy() {
  try {
    await chrome.privacy.network.webRTCIPHandlingPolicy.clear({
      scope: "regular",
    });
    await chrome.privacy.network.networkPredictionEnabled.clear({
      scope: "regular",
    });
  } catch (error) {
    console.warn("Could not restore WebRTC policy", error);
  }
}

export async function setPrivacyForMode() {
  try {
    await applyPrivacyForScope("regular");
  } catch (error) {
    console.warn("Could not update privacy settings", error);
  }
  if (!state.settings.protectIncognito) return;
  try {
    await applyPrivacyForScope("incognito_session_only");
  } catch (error) {
    console.warn("Could not update incognito privacy settings", error);
    state.incognitoError =
      "Incognito WebRTC protection could not be applied. Allow this extension in incognito on the browser's Extensions page (Details → Allow in Incognito).";
  }
}
