/**
 * Rendering the popup from `state`, and pulling a fresh state from the
 * service worker.
 */

import { credentialStorageText, credentialsLockedText } from "../shared/credentials.js";
import {
  appDeviceUnsupportedText,
  appDeviceWarningText,
  authorizationPrompt,
  computerName,
  importCommand,
} from "../shared/platform.js";
import { UPDATE_HELPER_TEXT, deviceSharedText } from "../shared/transfer.js";
import { renderDevices } from "./devices-view.js";
import { $, showError } from "./dom.js";
import { renderTransfer } from "./transfer-view.js";
import {
  badgeFor,
  connectedDetail,
  connectingDetail,
  credentialStorageLine,
  dnsBlockingLabel,
  fingerprintHint,
  fingerprintWarning,
  formatDate,
  ipv6Note,
  ipVersionLine,
  obfuscationHelpText,
  obfuscationOptions,
  obfuscationWarning,
  profileLabel,
  siteScope,
  splitHint,
  timeZoneLine,
} from "./format.js";
import { send } from "./rpc.js";
import {
  busy,
  currentDomain,
  devices,
  setBusyFlag,
  setState,
  state,
  transferUi,
} from "./store.js";

/**
 * The platform to word things for: the helper's, else the browser's (see
 * the service worker's helper-info.js), else the popup's own guess.
 */
let popupPlatform = null;
export function setPopupPlatform(value) {
  popupPlatform = value || null;
}
export function currentPlatform() {
  return (state && state.helper && state.helper.platform) || popupPlatform || null;
}

export function setBusy(value) {
  setBusyFlag(value);
  const connected = state && state.vpn.status === "connected";
  const connecting = state && state.vpn.status === "connecting";
  // While connecting, the button cancels; it stays usable even while the
  // popup waits for the connect it started.
  $("toggleButton").disabled = (value && !connecting) || !state || !state.account;
  $("retryButton").disabled = value;
  $("credentialsRetry").disabled = value;
  $("loginButton").disabled = value;
  $("detectAccount").disabled = value;
  $("useAppDevice").disabled = value;
  $("logoutButton").disabled = value;
  $("sendDevice").disabled = value;
  $("receiveDevice").disabled = value;
  $("refreshServers").disabled = value;
  $("saveSites").disabled = value;
  $("exportSites").disabled = value;
  $("importSites").disabled = value;
  $("toggleButton").dataset.connected = connected ? "1" : "";
  renderSiteBox();
}

export function renderStatus() {
  const vpn = state.vpn;
  const badge = badgeFor(vpn.status, state && state.settings.lockdown);
  $("badge").textContent = badge.text;
  $("badge").className = "badge " + badge.cls;

  const dot = $("statusDot");
  dot.className = "dot";
  if (vpn.status === "connected") dot.classList.add("on");
  else if (vpn.status === "connecting") dot.classList.add("connecting");
  else if (
    vpn.status === "error" ||
    (vpn.status === "disconnected" && state.settings.lockdown)
  ) {
    dot.classList.add("error");
  }

  const retry = $("retryButton");
  const button = $("toggleButton");
  retry.hidden = vpn.status !== "error";

  if (vpn.status === "connected") {
    $("statusTitle").textContent = "Protected";
    $("statusDetail").textContent = connectedDetail(vpn);
    button.textContent = "Turn off VPN";
    button.classList.add("dangerMode");
    retry.hidden = true;
    showError(null);
  } else if (vpn.status === "connecting") {
    const attempt = vpn.reconnectAttempt || 0;
    $("statusTitle").textContent = attempt ? "Reconnecting…" : "Connecting…";
    $("statusDetail").textContent = connectingDetail(state.progress, Date.now(), {
      attempt,
      blocked: Boolean(vpn.blocked),
      lockdown: Boolean(state.settings.lockdown),
    });
    button.textContent = attempt ? "Stop reconnecting" : "Cancel";
    button.classList.add("dangerMode");
    retry.hidden = true;
  } else if (vpn.status === "error") {
    $("statusTitle").textContent = vpn.blocked
      ? "Traffic blocked"
      : "Not protected";
    $("statusDetail").textContent = vpn.blocked
      ? state.settings.lockdown
        ? "Lockdown mode is active. Chrome cannot reach the internet."
        : "Kill switch is active. Chrome cannot reach the internet."
      : "The VPN is not running. Check the error below.";
    button.textContent = vpn.blocked ? "Unblock traffic" : "Try again";
    button.classList.toggle("dangerMode", Boolean(vpn.blocked));
    retry.hidden = !vpn.blocked;
  } else if (state.settings.lockdown) {
    $("statusTitle").textContent = "Lockdown mode";
    $("statusDetail").textContent =
      "Chrome is blocked until the VPN connects. Turn off lockdown in Settings to browse without VPN.";
    button.textContent = "Turn on VPN";
    button.classList.remove("dangerMode");
    retry.hidden = true;
  } else {
    $("statusTitle").textContent = "Not protected";
    $("statusDetail").textContent = "Chrome is using your normal connection.";
    button.textContent = "Turn on VPN";
    button.classList.remove("dangerMode");
    retry.hidden = true;
  }

  const credentialsLocked = Boolean(state.credentials && state.credentials.locked);
  if (vpn.status === "error" && vpn.error && !credentialsLocked) {
    // While the credentials are locked, the "allow access" notice with its
    // Retry button says it instead.
    showError(vpn.error);
  } else if (vpn.status === "error" && credentialsLocked) {
    showError(null);
    retry.hidden = true; // the notice has its own Retry
  } else if (vpn.status === "disconnected") {
    showError(null);
  }
  scheduleProgressTick(vpn.status === "connecting" && Boolean(state.progress));
}

/** Re-render the status every second while an attempt reports progress. */
let progressTimer = null;
function scheduleProgressTick(active) {
  if (active && !progressTimer) {
    progressTimer = setInterval(() => {
      if (state && state.vpn.status === "connecting") renderStatus();
      else scheduleProgressTick(false);
    }, 1000);
  } else if (!active && progressTimer) {
    clearInterval(progressTimer);
    progressTimer = null;
  }
}

/**
 * Platform wording ("this Mac" / "this computer"), the app-device
 * section (hidden behind an explanation where the helper does not support
 * it) and the "helper missing" hint.
 */
export function renderPlatform() {
  const platform = currentPlatform();
  for (const node of document.querySelectorAll("[data-computer]")) {
    node.textContent = computerName(platform);
  }
  const helper = (state && state.helper) || null;
  const supported = helper ? helper.appDevice !== false : true;
  $("appDeviceUnsupported").hidden = supported;
  $("appDeviceUnsupported").textContent = supported ? "" : appDeviceUnsupportedText(platform);
  $("useAppDevice").hidden = !supported;
  $("appDeviceAuth").textContent = authorizationPrompt(platform);
  const command = supported ? importCommand(platform, state && state.profileId) : null;
  $("importCommand").hidden = !command;
  $("importCommandIntro").hidden = !command;
  $("copyImportCommand").hidden = !command;
  if (command) $("importCommand").textContent = command;
}

function renderAccount() {
  const account = state.account;
  const profile = state.profileId;
  $("profileId").textContent = profileLabel(profile);
  $("profileId").title = profile || "";
  const appMode = Boolean(account && account.source === "mullvad-app");
  $("appDeviceWarning").hidden = !appMode;
  $("ipVersionInfo").textContent = ipVersionLine(state.vpn, state.device);
  const note = ipv6Note(state.vpn, state.device, appMode);
  $("ipv6Note").hidden = !note;
  $("ipv6Note").textContent = note || "";
  $("devicesDetails").hidden = appMode;
  // In app-device mode the desktop app's device is what is sent.
  renderTransferEntry("send", true);
  const sharedNote = deviceSharedText(account);
  $("deviceSharedNote").hidden = !sharedNote;
  $("deviceSharedNote").textContent = sharedNote;
  $("logoutButton").textContent = appMode
    ? "Stop using app device"
    : account && account.device_imported
      ? "Log out"
      : "Log out and revoke device";

  if (appMode) {
    $("accountMasked").textContent = "Mullvad desktop app";
    $("deviceName").textContent = account.device_name || "Imported device";
    $("deviceSlots").textContent = "shared with app";
    $("accountExpiry").textContent = "—";
    $("deviceCount").textContent = "";
    $("deviceWarning").hidden = true;
    $("appDeviceWarning").textContent = appDeviceWarningText(
      currentPlatform(),
      Boolean(account.app_connected)
    );
    return;
  }

  $("accountMasked").textContent = (account && account.masked_account) || "—";
  $("deviceName").textContent =
    (account && account.device_name) || "created on first connect";
  const count = account ? account.device_count || 0 : 0;
  const max = account ? account.max_devices || 5 : 5;
  $("deviceSlots").textContent = account ? `${count} / ${max}` : "—";
  $("deviceCount").textContent = account ? `${count}/${max}` : "";
  $("dnsBlocking").textContent = dnsBlockingLabel(state.settings);
  $("accountExpiry").textContent = account
    ? formatDate(account.account_expiry)
    : "—";
  const full = account && count >= max && !account.has_extension_device;
  $("deviceWarning").hidden = !full;
}

/**
 * Where the helper keeps the keys, its warning, and the "allow access"
 * message with a retry while the saved credentials are locked.
 */
function renderCredentials() {
  const credentials = state.credentials || {};
  const storage = credentials.storage || null;
  const text = credentialStorageText(storage);
  $("credentialStorage").textContent = credentialStorageLine(storage);
  $("credentialStorage").title = (text && text.detail) || "";
  $("credentialWarning").hidden = !(text && text.warning);
  $("credentialWarning").textContent = (text && text.warning) || "";
  $("credentialsLocked").hidden = !credentials.locked;
  $("credentialsLockedText").textContent = credentialsLockedText(storage, currentPlatform());
}

function applySettingsToUi() {
  const settings = state.settings;
  $("killSwitch").checked = Boolean(settings.killSwitch);
  $("lockdown").checked = Boolean(settings.lockdown);
  $("autoReconnect").checked = Boolean(settings.autoReconnect);
  $("autoConnect").checked = Boolean(settings.autoConnect);
  $("preferLocal").checked = Boolean(settings.preferLocal);
  $("quantumResistant").checked = Boolean(settings.quantumResistant);
  renderObfuscation(settings.obfuscation || "auto");
  $("deviceIpVersion").value = settings.deviceIpVersion || "auto";
  $("multihop").checked = Boolean(settings.multihop);
  $("entryFields").hidden = !settings.multihop;
  $("countryLabel").textContent = settings.multihop ? "Exit country" : "Country";
  $("cityLabel").textContent = settings.multihop ? "Exit city" : "City";
  const entryCountry = $("entryCountrySelect");
  if (
    [...entryCountry.options].some(
      (option) => option.value === (settings.entryCountry || "auto")
    )
  ) {
    entryCountry.value = settings.entryCountry || "auto";
  }
  const entryCity = $("entryCitySelect");
  if (
    [...entryCity.options].some(
      (option) => option.value === (settings.entryCity || "auto")
    )
  ) {
    entryCity.value = settings.entryCity || "auto";
  }
  $("notifications").checked = Boolean(settings.notifications);
  $("blockAds").checked = Boolean(settings.blockAds);
  $("blockTrackers").checked = Boolean(settings.blockTrackers);
  $("blockMalware").checked = Boolean(settings.blockMalware);
  $("blockGambling").checked = Boolean(settings.blockGambling);
  $("blockAdult").checked = Boolean(settings.blockAdult);
  $("blockSocial").checked = Boolean(settings.blockSocial);
  $("bypassLan").checked = Boolean(settings.bypassLan);
  $("protectIncognito").checked = Boolean(settings.protectIncognito);
  $("incognitoWarning").hidden = !state.incognitoError;
  $("incognitoWarning").textContent = state.incognitoError || "";
  $("splitMode").value = settings.splitMode;
  const split = settings.splitMode !== "all";
  $("sitesField").hidden = !split;
  $("saveSites").hidden = !split;
  $("sitesLabel").textContent =
    settings.splitMode === "exclude"
      ? "Domains that bypass the VPN"
      : "Domains to route through VPN";
  if (document.activeElement !== $("sitesInput")) {
    $("sitesInput").value = (settings.sites || []).join("\n");
  }

  $("splitHint").textContent = splitHint(settings);
  renderFingerprint();
  $("timeZoneInfo").textContent = timeZoneLine(browserTimeZone());
}

/** The time zone this browser reports to pages, or null when unknown. */
function browserTimeZone() {
  try {
    return Intl.DateTimeFormat().resolvedOptions().timeZone || null;
  } catch {
    return null;
  }
}

/** A time zone name in the form this browser reports it, or null. */
function canonicalTimeZone(zone) {
  try {
    return new Intl.DateTimeFormat("en", { timeZone: zone }).resolvedOptions().timeZone;
  } catch (error) {
    return null;
  }
}

function systemTimeZone() {
  try {
    return canonicalTimeZone(Intl.DateTimeFormat().resolvedOptions().timeZone);
  } catch (error) {
    return null;
  }
}

/** The time zones of a country ("se"), or [] when the browser does not know. */
function zonesForCountry(code) {
  try {
    const locale = new Intl.Locale("und-" + String(code).toUpperCase());
    const zones =
      (typeof locale.getTimeZones === "function" ? locale.getTimeZones() : locale.timeZones) || [];
    return zones.map(canonicalTimeZone).filter(Boolean);
  } catch (error) {
    return [];
  }
}

/**
 * The "Fingerprint protection" toggle, its warning (with "Allow site
 * access" while access is missing) and the hint under the status.
 */
function renderFingerprint() {
  const settings = state.settings;
  const fingerprint = state.fingerprint || null;
  const enabled = Boolean(settings.fingerprintProtection);
  $("fingerprintProtection").checked = enabled;
  const warning = fingerprintWarning(settings, fingerprint);
  $("fingerprintWarning").hidden = !warning;
  $("fingerprintWarningText").textContent = warning;
  $("fingerprintAllow").hidden = !(enabled && fingerprint && fingerprint.access !== "all");

  const hint = fingerprintHint({
    connected: state.vpn.status === "connected",
    enabled,
    relay: state.vpn.relay,
    timeZone: systemTimeZone(),
    languages: typeof navigator !== "undefined" ? [...(navigator.languages || [])] : [],
    zonesForCountry,
  });
  $("fingerprintHint").hidden = !hint;
  $("fingerprintHint").textContent = hint;
}

/**
 * The "Anti-censorship" select: options the installed helper does not
 * support are disabled (so they cannot be chosen), plus the help line for
 * the chosen mode and a warning when the saved mode is not supported.
 */
function renderObfuscation(mode) {
  const helper = state.helper || null;
  const select = $("obfuscation");
  for (const option of obfuscationOptions(helper)) {
    const node = [...select.options].find((item) => item.value === option.value);
    if (!node) continue;
    node.textContent = option.label;
    // The saved value stays selectable so the select can show it.
    node.disabled = option.disabled && option.value !== mode;
  }
  select.value = mode;
  $("obfuscationHelp").textContent = obfuscationHelpText(mode, helper);
  const warning = obfuscationWarning(mode, helper);
  $("obfuscationWarning").hidden = !warning;
  $("obfuscationWarning").textContent = warning || "";
}

export function renderSiteBox() {
  const box = $("siteBox");
  if (!state || !state.account || !currentDomain) {
    box.hidden = true;
    return;
  }
  box.hidden = false;
  $("currentDomain").textContent = currentDomain;

  const { viaVpn, canUse, canBypass } = siteScope(
    currentDomain,
    state.settings.splitMode,
    state.settings.sites || []
  );

  $("siteScope").textContent = viaVpn ? "via VPN" : "outside VPN";
  $("siteUseVpn").hidden = viaVpn;
  $("siteBypassVpn").hidden = !viaVpn;
  $("siteUseVpn").disabled = busy || !canUse;
  $("siteBypassVpn").disabled = busy || !canBypass;
}

/**
 * The "Send this device…" (main view) or "Receive from another computer"
 * (login view) button, or the hint to update a helper without the
 * transfer commands.
 */
function renderTransferEntry(role, offered) {
  const supported = !(state.helper && state.helper.transfer === false);
  const button = role === "send" ? $("sendDevice") : $("receiveDevice");
  const hint = role === "send" ? $("sendUnsupported") : $("receiveUnsupported");
  button.hidden = !offered || !supported;
  hint.hidden = !offered || supported;
  hint.textContent = offered && !supported ? UPDATE_HELPER_TEXT : "";
}

export function render() {
  if (!state) return;
  const loggedIn = Boolean(state.account && state.account.logged_in);
  const transferring = Boolean(transferUi);
  renderPlatform();
  // The transfer view replaces both views while it is open.
  $("transferView").hidden = !transferring;
  $("loginView").hidden = loggedIn || transferring;
  $("mainView").hidden = !loggedIn || transferring;
  if (transferring) renderTransfer(transferUi);
  if (!loggedIn) {
    renderTransferEntry("receive", true);
    $("loginLockdown").hidden = !(state.settings && state.settings.lockdown);
    $("loginFingerprint").hidden = !(state.settings && state.settings.fingerprintProtection);
  }

  if (loggedIn) {
    renderStatus();
    renderAccount();
    renderCredentials();
    applySettingsToUi();
    renderSiteBox();
    if (!devices) renderDevices(null);
  }
  setBusy(busy);
}

export async function refreshFromBackground() {
  try {
    const response = await send("getState");
    setState(response.state);
    render();
  } catch (error) {
    showError(error.message);
  }
}
