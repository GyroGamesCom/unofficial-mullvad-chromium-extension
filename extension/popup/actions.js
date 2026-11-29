/**
 * Popup actions: account, connect / disconnect, settings, location,
 * per-site scope, split-tunnel import / export and diagnostics.
 */

import {
  helperMissingText,
  platformFromBrowserOs,
  waitingForAuthorizationText,
} from "../shared/platform.js";
import { patchAffectsTunnel } from "../shared/settings.js";
import { logoutQuestion } from "../shared/transfer.js";
import { invalidSitesMessage, parseSites, siteUnchangedMessage } from "../shared/sites.js";
import { $, showError, showNotice } from "./dom.js";
import {
  currentPlatform,
  refreshFromBackground,
  render,
  renderStatus,
  setBusy,
  setPopupPlatform,
} from "./render.js";
import { send } from "./rpc.js";
import { loadServers } from "./servers.js";
import {
  currentDomain,
  servers,
  setDevices,
  setServers,
  setState,
  state,
} from "./store.js";

/**
 * The browser's own platform, used for wording until (or unless) the
 * helper reports its platform; this matters most for the install hint,
 * shown exactly when the helper cannot answer.
 */
export async function detectPlatform() {
  try {
    if (typeof chrome.runtime.getPlatformInfo !== "function") return;
    const info = await chrome.runtime.getPlatformInfo();
    setPopupPlatform(platformFromBrowserOs(info && info.os));
  } catch (error) {
    // Unknown: neutral wording.
  }
}

export async function showHelperInfo() {
  try {
    const response = await send("ping");
    const info = response.ping || {};
    $("helperInfo").textContent = `helper ${info.version || ""}`.trim();
    $("helperInfo").className = "helper ok";
    $("helperInfo").title = "";
    $("helperMissing").hidden = true;
  } catch (error) {
    const hint = helperMissingText(currentPlatform());
    $("helperInfo").textContent = "helper missing";
    $("helperInfo").className = "helper bad";
    $("helperInfo").title = hint;
    $("helperMissing").textContent = hint;
    $("helperMissing").hidden = false;
  }
}

export async function detectCurrentDomain() {
  try {
    const tabs = await chrome.tabs.query({ active: true, currentWindow: true });
    const tab = tabs && tabs[0];
    if (!tab || !tab.url) return null;
    const url = new URL(tab.url);
    if (url.protocol !== "http:" && url.protocol !== "https:") return null;
    return url.hostname.toLowerCase().replace(/^www\./, "");
  } catch (error) {
    return null;
  }
}

export async function setSitePreference(viaVpn) {
  if (!state || !currentDomain) return;
  setBusy(true);
  try {
    const response = await send("setSite", {
      host: currentDomain,
      viaVpn,
    });
    if (response.state) setState(response.state);
    if (response.changed) {
      render();
      showNotice(
        viaVpn ? "This site now uses the VPN." : "This site now bypasses the VPN."
      );
    } else {
      showNotice(siteUnchangedMessage(response, "This site"));
    }
  } catch (error) {
    showError(error.message);
  } finally {
    setBusy(false);
  }
}

/**
 * Save the split tunneling rules from the textarea (or an imported file).
 * Invalid rules are rejected before anything is sent, so the text stays in
 * the textarea for the user to fix.
 */
export async function saveSites(text) {
  const message = invalidSitesMessage(parseSites(text).invalid);
  if (message) {
    showError(message);
    return false;
  }
  return saveSettings({ sites: text });
}

export async function saveSettings(patch) {
  const appliesToTunnel = patchAffectsTunnel(patch, state && state.location);
  if (appliesToTunnel && state && state.vpn.status === "connected") {
    showNotice("Applying new tunnel settings…");
  }
  setBusy(true);
  try {
    const response = await send("setSettings", { settings: patch });
    setState(response.state);
    render();
    showError(null);
    return true;
  } catch (error) {
    const message = error.message;
    await refreshFromBackground();
    showError(message);
    return false;
  } finally {
    setBusy(false);
  }
}

/** The optional host permission fingerprint protection needs. */
const ALL_SITES = { origins: ["<all_urls>"] };

/**
 * Ask for access to every site. Must be called before anything else in a
 * click or change handler: the prompt needs the user's gesture. Resolves
 * to true when access is granted, false otherwise.
 */
function requestSiteAccess() {
  try {
    return Promise.resolve(chrome.permissions.request(ALL_SITES)).then(
      (granted) => granted === true,
      () => false
    );
  } catch (error) {
    return Promise.resolve(false);
  }
}

const RELOAD_TABS = "Reload open tabs to apply it.";

/**
 * Turn fingerprint protection on or off. Turning it on asks for access to
 * every site first and saves the setting without waiting for the answer:
 * the prompt may close the popup, and the service worker finishes the job
 * when access is granted. If the popup is still open and access is
 * refused, the setting is turned off again.
 */
export function setFingerprintProtection(enabled) {
  if (enabled) {
    const granted = requestSiteAccess();
    const saved = saveSettings({ fingerprintProtection: true });
    return finishFingerprintOn(granted, saved);
  }
  return saveSettings({ fingerprintProtection: false }).then((saved) => {
    if (saved) showNotice("Fingerprint protection is off. " + RELOAD_TABS);
    return saved;
  });
}

async function finishFingerprintOn(granted, saved) {
  const [allowed, ok] = await Promise.all([granted, saved]);
  if (!ok) return false;
  if (allowed) {
    showNotice("Fingerprint protection is on. " + RELOAD_TABS);
    return true;
  }
  await saveSettings({ fingerprintProtection: false });
  showError("Fingerprint protection needs access to all sites, so it was turned off.");
  return false;
}

/** "Allow site access" under the toggle, while access is missing. */
export function onAllowSiteAccess() {
  return requestSiteAccess().then(async (allowed) => {
    await refreshFromBackground();
    if (allowed) showNotice("Site access allowed. " + RELOAD_TABS);
    else showError("Site access was not allowed.");
    return allowed;
  });
}

export async function saveLocation() {
  if (!state) return;
  const country = $("countrySelect").value;
  const city = country === "auto" ? "auto" : $("citySelect").value;
  if (state.vpn.status === "connected") {
    showNotice("Applying new tunnel settings…");
  }
  try {
    const response = await send("setLocation", { country, city });
    setState(response.state);
  } catch (error) {
    showError("Could not save the server selection: " + error.message);
  }
}

export function exportSites() {
  const text = ($("sitesInput").value || "").trim();
  if (!text) {
    showNotice("No split tunneling rules to export.");
    return;
  }
  const blob = new Blob([text + "\n"], { type: "text/plain" });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = "mullvad-split-tunneling.txt";
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export async function importSites(file) {
  if (!file) return;
  if (file.size > 1024 * 1024) {
    showError("The split tunneling file is too large (max 1 MB).");
    return;
  }
  try {
    const text = await file.text();
    const saved = await saveSites(text);
    if (saved) {
      const count = (state.settings.sites || []).length;
      showNotice(`Imported ${count} rule${count === 1 ? "" : "s"}.`);
    }
  } catch (error) {
    showError("Could not import the split tunneling file: " + error.message);
  } finally {
    $("importSitesFile").value = "";
  }
}

export async function onLogin() {
  const account = $("accountInput").value.trim();
  if (!account) {
    showError("Enter your Mullvad account number.", "loginError");
    return;
  }
  showError(null, "loginError");
  setBusy(true);
  $("loginButton").textContent = "Logging in…";
  try {
    await send("login", { account });
    await refreshFromBackground();
    await loadServers(false);
    render();
  } catch (error) {
    showError(error.message, "loginError");
  } finally {
    setBusy(false);
    $("loginButton").textContent = "Log in";
  }
}

export async function onDetectAccount() {
  setBusy(true);
  showError(null, "loginError");
  try {
    const response = await send("detectAccount");
    $("accountInput").value = response.account_number;
    $("detectAccount").textContent = `Filled ${response.masked_account}`;
  } catch (error) {
    showError(error.message, "loginError");
  } finally {
    setBusy(false);
  }
}

export async function onUseAppDevice() {
  setBusy(true);
  showError(null, "loginError");
  $("useAppDevice").textContent = waitingForAuthorizationText(currentPlatform());
  try {
    await send("useAppDevice");
    await refreshFromBackground();
    await loadServers(false);
    render();
  } catch (error) {
    showError(error.message, "loginError");
  } finally {
    $("useAppDevice").textContent = "Use app device";
    setBusy(false);
  }
}

export async function onLogout() {
  const appMode = Boolean(state.account && state.account.source === "mullvad-app");
  const question = appMode
    ? "Stop using the Mullvad app device? The app's device will stay registered."
    : logoutQuestion(state.account);
  if (!confirm(question)) return;
  setBusy(true);
  try {
    const response = await send("logout");
    setServers(null);
    setDevices(null);
    await refreshFromBackground();
    showError(response.warning ? "Logged out. " + response.warning : null);
  } catch (error) {
    showError(error.message);
  } finally {
    setBusy(false);
  }
}

export async function doConnect() {
  if (!servers) {
    await loadServers(false);
    if (!servers) return;
  }
  const country = $("countrySelect").value;
  const city = country === "auto" ? "auto" : $("citySelect").value;

  state.vpn = {
    status: "connecting",
    relay: null,
    proxy: null,
    error: null,
    blocked: false,
    reconnectAttempt: 0,
  };
  renderStatus();
  setBusy(true);
  showError(null);
  try {
    await send("connect", { country, city });
    await refreshFromBackground();
    if (state.vpn.status === "error") showError(state.vpn.error);
  } catch (error) {
    await refreshFromBackground();
    // A locked credential store is explained by the notice with its Retry;
    // a cancelled attempt was the user's own choice.
    if (error.code !== "CREDENTIALS_LOCKED" && error.code !== "CANCELLED") {
      showError(error.message);
    }
  } finally {
    setBusy(false);
  }
}

async function doDisconnect() {
  setBusy(true);
  try {
    await send("disconnect");
    await refreshFromBackground();
  } catch (error) {
    showError(error.message);
  } finally {
    setBusy(false);
  }
}

/**
 * Cancel a running connection attempt or reconnect run. The service
 * worker keeps lockdown and an already-closed kill switch in force.
 */
async function doCancel() {
  try {
    const response = await send("cancelConnect");
    if (response.state) setState(response.state);
    render();
    showNotice("Connection cancelled.");
  } catch (error) {
    showError(error.message);
  }
}

export async function onToggle() {
  if (!state) return;
  const vpn = state.vpn;
  if (vpn.status === "connecting") {
    await doCancel();
    return;
  }
  if (vpn.status === "connected") {
    await doDisconnect();
    return;
  }
  if (vpn.status === "error" && vpn.blocked) {
    if (state.settings.lockdown) {
      await saveSettings({ lockdown: false });
    }
    await doDisconnect();
    return;
  }
  await doConnect();
}

/**
 * Ask the helper where it keeps the keys; the service worker records the
 * answer and broadcasts it. Newer helpers report it in `status`, which the
 * popup's sync already asked for, so `diagnose` is only needed for older
 * helpers, or (with `needDevice`) to learn whether the device has an IPv6
 * address, which only `diagnose` reports.
 */
export async function loadCredentialStorage({ needDevice = false, fresh = false } = {}) {
  const credentials = (state && state.credentials) || {};
  const deviceKnown = Boolean(state && state.device && state.device.hasIpv6 !== null);
  if (credentials.storageFromStatus && credentials.storage && (!needDevice || deviceKnown)) {
    if (!fresh) return;
    try {
      // `status` carries the store too; no `diagnose` needed.
      await send("sync");
      await refreshFromBackground();
      return;
    } catch (error) {
      // Fall back to diagnose below.
    }
  }
  try {
    await send("diagnose");
    await refreshFromBackground();
  } catch (error) {
    // Older helpers or a missing helper: the row just stays "—".
  }
}

/**
 * Retry after the user allowed access in the system keychain prompt. A
 * failed or reconnecting tunnel is connected again; otherwise only the
 * account is read again, which asks the helper for the credentials once.
 */
export async function onRetryCredentials() {
  if (!state) return;
  const status = state.vpn.status;
  if (status === "error" || status === "connecting") {
    await doConnect();
    await loadCredentialStorage({ fresh: true });
    return;
  }
  setBusy(true);
  showError(null);
  try {
    await send("retryCredentials");
    await refreshFromBackground();
  } catch (error) {
    await refreshFromBackground();
    showError(error.message);
  } finally {
    setBusy(false);
  }
  await loadCredentialStorage({ fresh: true });
}

export async function onDiagnose(force = false) {
  const details = $("diagnoseDetails");
  if (!details.open && !force) return;
  $("diagnoseOutput").textContent = "Loading…";
  try {
    const response = await send("diagnose");
    $("diagnoseOutput").textContent = JSON.stringify(response.diagnose, null, 2);
  } catch (error) {
    $("diagnoseOutput").textContent = "Diagnostics failed: " + error.message;
  }
}
