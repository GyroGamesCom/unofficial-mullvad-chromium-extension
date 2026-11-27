/* Popup UI for the Unofficial Mullvad Browser VPN. */

const $ = (id) => document.getElementById(id);

let state = null;
let servers = null;
let devices = null;
let busy = false;
let currentDomain = null;
let noticeTimer = null;

function send(type, extra = {}) {
  return new Promise((resolve, reject) => {
    chrome.runtime.sendMessage({ type, ...extra }, (response) => {
      const runtimeError = chrome.runtime.lastError;
      if (runtimeError) {
        reject(new Error(runtimeError.message));
        return;
      }
      if (!response) {
        reject(new Error("The extension background did not answer."));
        return;
      }
      if (!response.ok) {
        const error = new Error(
          (response.error && response.error.message) || "Request failed."
        );
        error.code = response.error && response.error.code;
        reject(error);
        return;
      }
      resolve(response);
    });
  });
}

function showError(message, target = "globalError") {
  const node = $(target);
  if (!message) {
    node.hidden = true;
    node.textContent = "";
    return;
  }
  node.hidden = false;
  node.textContent = message;
}

function showNotice(message) {
  const node = $("notice");
  node.textContent = message;
  node.hidden = false;
  if (noticeTimer) clearTimeout(noticeTimer);
  noticeTimer = setTimeout(() => {
    node.hidden = true;
    node.textContent = "";
    noticeTimer = null;
  }, 3500);
}

async function showHelperInfo() {
  try {
    const response = await send("ping");
    const info = response.ping || {};
    const name = info.helper === "rust" ? "Rust" : "Python";
    $("helperInfo").textContent = `${name} ${info.version || ""}`.trim();
    $("helperInfo").className = "helper ok";
  } catch (error) {
    $("helperInfo").textContent = "helper missing";
    $("helperInfo").className = "helper bad";
  }
}

function setBusy(value) {
  busy = value;
  const connected = state && state.vpn.status === "connected";
  const connecting = state && state.vpn.status === "connecting";
  const reconnectingNow =
    connecting && Boolean(state.vpn.reconnectAttempt);
  $("toggleButton").disabled =
    value || !state || !state.account || (connecting && !reconnectingNow);
  $("retryButton").disabled = value;
  $("loginButton").disabled = value;
  $("detectAccount").disabled = value;
  $("useAppDevice").disabled = value;
  $("logoutButton").disabled = value;
  $("refreshServers").disabled = value;
  $("saveSites").disabled = value;
  $("exportSites").disabled = value;
  $("importSites").disabled = value;
  $("toggleButton").dataset.connected = connected ? "1" : "";
  renderSiteBox();
}

function formatDate(value) {
  if (!value) return "—";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return "—";
  return date.toLocaleDateString(undefined, {
    year: "numeric",
    month: "short",
    day: "numeric",
  });
}

function badgeFor(status) {
  if (status === "disconnected" && state && state.settings.lockdown) {
    return { text: "LOCK", cls: "error" };
  }
  if (status === "connected") return { text: "ON", cls: "on" };
  if (status === "connecting") return { text: "…", cls: "connecting" };
  if (status === "error") return { text: "!", cls: "error" };
  return { text: "OFF", cls: "off" };
}

function relayDetail(relay, entryRelay) {
  if (!relay) return "Mullvad relay";
  const where = [relay.country, relay.city].filter(Boolean).join(", ");
  const latency =
    relay.latency_ms !== undefined && relay.latency_ms !== null
      ? " · " + Math.round(relay.latency_ms) + " ms"
      : "";
  const pq = state && state.vpn && state.vpn.quantumResistant ? " · PQ" : "";
  const obfs =
    state && state.vpn && state.vpn.obfuscation === "shadowsocks" ? " · SS" : "";
  const dns =
    state && state.vpn && state.vpn.dnsBlockMask ? " · DNS" : "";
  const host = relay.hostname || "Mullvad relay";
  const route = entryRelay
    ? `${entryRelay.hostname || "entry relay"} → ${host}`
    : host;
  return (where ? where + " · " : "") + route + latency + pq + obfs + dns;
}

function renderStatus() {
  const vpn = state.vpn;
  const badge = badgeFor(vpn.status);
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
    $("statusDetail").textContent =
      relayDetail(vpn.relay, vpn.entryRelay) +
      (vpn.warning ? " · " + vpn.warning : "");
    button.textContent = "Turn off VPN";
    button.classList.add("dangerMode");
    retry.hidden = true;
    showError(null);
  } else if (vpn.status === "connecting") {
    const attempt = vpn.reconnectAttempt || 0;
    $("statusTitle").textContent = attempt ? "Reconnecting…" : "Connecting…";
    $("statusDetail").textContent = state.settings.lockdown
      ? "Chrome is blocked until the tunnel is ready."
      : attempt
        ? `Attempt ${attempt} of 3.`
        : "Setting up a WireGuard tunnel for this browser.";
    button.textContent = attempt ? "Stop reconnecting" : "Connecting…";
    button.classList.toggle("dangerMode", Boolean(attempt));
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

  if (vpn.status === "error" && vpn.error) {
    showError(vpn.error);
  } else if (vpn.status === "disconnected") {
    showError(null);
  }
}

function renderAccount() {
  const account = state.account;
  const profile = state.profileId;
  $("profileId").textContent = !profile
    ? "—"
    : profile === "default"
      ? "default (legacy)"
      : profile.slice(0, 8) + "…";
  $("profileId").title = profile || "";
  const appMode = Boolean(account && account.source === "mullvad-app");
  $("appDeviceWarning").hidden = !appMode;
  $("devicesDetails").hidden = appMode;
  $("logoutButton").textContent = appMode
    ? "Stop using app device"
    : "Log out and revoke device";

  if (appMode) {
    $("accountMasked").textContent = "Mullvad desktop app";
    $("deviceName").textContent = account.device_name || "Imported device";
    $("deviceSlots").textContent = "shared with app";
    $("accountExpiry").textContent = "—";
    $("deviceCount").textContent = "";
    $("deviceWarning").hidden = true;
    $("appDeviceWarning").textContent = account.app_connected
      ? "The Mullvad app is currently connected. Disconnect it before using this VPN here. This mode is experimental and shares the app's device key."
      : "Experimental: this VPN uses the Mullvad desktop app's device key. Keep the app disconnected while connected here. After key rotation the next connect asks macOS for authorization automatically.";
    return;
  }

  $("accountMasked").textContent = (account && account.masked_account) || "—";
  $("deviceName").textContent =
    (account && account.device_name) || "created on first connect";
  const count = account ? account.device_count || 0 : 0;
  const max = account ? account.max_devices || 5 : 5;
  $("deviceSlots").textContent = account ? `${count} / ${max}` : "—";
  $("deviceCount").textContent = account ? `${count}/${max}` : "";
  const dnsLabels = [];
  if (state.settings.blockAds) dnsLabels.push("Ads");
  if (state.settings.blockTrackers) dnsLabels.push("Trackers");
  if (state.settings.blockMalware) dnsLabels.push("Malware");
  if (state.settings.blockGambling) dnsLabels.push("Gambling");
  if (state.settings.blockAdult) dnsLabels.push("Adult");
  if (state.settings.blockSocial) dnsLabels.push("Social");
  $("dnsBlocking").textContent = dnsLabels.length ? dnsLabels.join(", ") : "Off";
  $("accountExpiry").textContent = account
    ? formatDate(account.account_expiry)
    : "—";
  const full = account && count >= max && !account.has_extension_device;
  $("deviceWarning").hidden = !full;
}

function applySettingsToUi() {
  const settings = state.settings;
  $("killSwitch").checked = Boolean(settings.killSwitch);
  $("lockdown").checked = Boolean(settings.lockdown);
  $("autoReconnect").checked = Boolean(settings.autoReconnect);
  $("autoConnect").checked = Boolean(settings.autoConnect);
  $("preferLocal").checked = Boolean(settings.preferLocal);
  $("quantumResistant").checked = Boolean(settings.quantumResistant);
  $("obfuscation").value = settings.obfuscation || "auto";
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

  const sites = settings.sites || [];
  if (settings.splitMode === "all") {
    $("splitHint").textContent = "Whole browser goes through Mullvad.";
  } else if (settings.splitMode === "exclude") {
    $("splitHint").textContent = sites.length
      ? "These domains bypass Mullvad; everything else goes through it."
      : "Everything goes through Mullvad until you add exclusions.";
  } else {
    $("splitHint").textContent = sites.length
      ? "Only these domains go through Mullvad; everything else goes direct."
      : "No domains yet — browser traffic currently goes direct.";
  }
}

function render() {
  if (!state) return;
  const loggedIn = Boolean(state.account && state.account.logged_in);
  $("loginView").hidden = loggedIn;
  $("mainView").hidden = !loggedIn;
  if (!loggedIn) {
    $("loginLockdown").hidden = !(state.settings && state.settings.lockdown);
  }

  if (loggedIn) {
    renderStatus();
    renderAccount();
    applySettingsToUi();
    renderSiteBox();
    if (!devices) renderDevices(null);
  }
  setBusy(busy);
}

async function detectCurrentDomain() {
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

function ipv4ToInt(value) {
  if (typeof value !== "string") return null;
  const parts = value.split(".");
  if (parts.length !== 4) return null;
  let result = 0;
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null;
    const octet = Number(part);
    if (octet > 255) return null;
    result = result * 256 + octet;
  }
  return result >>> 0;
}

function intToIpv4(value) {
  return [24, 16, 8, 0]
    .map((shift) => (value >>> shift) & 255)
    .join(".");
}

function normalizeCidr(value) {
  const match = /^(\d{1,3}(?:\.\d{1,3}){3})\/(\d{1,2})$/.exec(value);
  if (!match) return null;
  const ip = ipv4ToInt(match[1]);
  const prefix = Number(match[2]);
  if (ip === null || prefix < 0 || prefix > 32) return null;
  const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
  const network = (ip & mask) >>> 0;
  return {
    cidr: `${intToIpv4(network)}/${prefix}`,
    network: intToIpv4(network),
    mask: intToIpv4(mask),
  };
}

function globToRegex(pattern) {
  const escaped = pattern
    .replace(/[.*+?^${}()|[\]\\]/g, "\\$&")
    .replace(/\\\*/g, ".*");
  return new RegExp("^" + escaped + "$", "i");
}

function siteMatches(host, rule) {
  const value = String(rule || "").trim().toLowerCase();
  const target = String(host || "")
    .trim()
    .toLowerCase()
    .replace(/\.$/, "");
  if (!value || !target) return false;
  if (value.includes("/")) {
    const cidr = normalizeCidr(value);
    const ip = ipv4ToInt(target);
    if (!cidr || ip === null) return false;
    const network = ipv4ToInt(cidr.network);
    const mask = ipv4ToInt(cidr.mask);
    return ((ip & mask) >>> 0) === ((network & mask) >>> 0);
  }
  if (ipv4ToInt(value) !== null) return target === value;
  if (value.includes("*")) return globToRegex(value).test(target);
  return target === value || target.endsWith("." + value);
}

function siteCovered(host, sites) {
  return (sites || []).find((rule) => siteMatches(host, rule));
}

function renderSiteBox() {
  const box = $("siteBox");
  if (!state || !state.account || !currentDomain) {
    box.hidden = true;
    return;
  }
  box.hidden = false;
  $("currentDomain").textContent = currentDomain;

  const mode = state.settings.splitMode;
  const sites = state.settings.sites || [];
  const covered = siteCovered(currentDomain, sites);
  let viaVpn;
  let canUse;
  let canBypass;
  if (mode === "all") {
    viaVpn = true;
    canUse = false;
    canBypass = true;
  } else if (mode === "sites") {
    viaVpn = Boolean(covered);
    canUse = !covered;
    canBypass = Boolean(covered);
  } else {
    viaVpn = !covered;
    canUse = Boolean(covered);
    canBypass = !covered;
  }

  $("siteScope").textContent = viaVpn ? "via VPN" : "outside VPN";
  $("siteUseVpn").hidden = viaVpn;
  $("siteBypassVpn").hidden = !viaVpn;
  $("siteUseVpn").disabled = busy || !canUse;
  $("siteBypassVpn").disabled = busy || !canBypass;
}

async function setSitePreference(viaVpn) {
  if (!state || !currentDomain) return;
  setBusy(true);
  try {
    const response = await send("setSite", {
      host: currentDomain,
      viaVpn,
    });
    if (response.state) state = response.state;
    if (response.changed) {
      render();
      showNotice(
        viaVpn ? "This site now uses the VPN." : "This site now bypasses the VPN."
      );
    } else if (response.reason === "already_vpn") {
      showNotice("This site already uses the VPN.");
    } else if (response.reason === "already_direct") {
      showNotice("This site already bypasses the VPN.");
    } else if (response.reason === "not_logged_in") {
      showNotice("Log in to the extension first.");
    } else if (response.reason === "invalid") {
      showNotice("This page does not have a usable domain name.");
    } else {
      showNotice("Could not update this site's VPN scope.");
    }
  } catch (error) {
    showError(error.message);
  } finally {
    setBusy(false);
  }
}

function currentSearch() {
  return ($("serverSearch").value || "").trim().toLowerCase();
}

function buildCountryOptions() {
  const select = $("countrySelect");
  const selected = select.value;
  const desired =
    selected && selected !== "auto"
      ? selected
      : (state && state.location && state.location.country) || "auto";
  const query = currentSearch();
  select.innerHTML = "";

  const auto = document.createElement("option");
  auto.value = "auto";
  auto.textContent = state.settings.preferLocal
    ? "Automatic (nearest local server)"
    : "Automatic (nearest fast relay)";
  select.appendChild(auto);

  for (const country of (servers && servers.countries) || []) {
    const haystack = (country.name + " " + country.code).toLowerCase();
    if (query && !haystack.includes(query)) continue;
    const option = document.createElement("option");
    option.value = country.code;
    option.textContent = `${country.name} (${country.relay_count})`;
    select.appendChild(option);
  }

  if ([...select.options].some((option) => option.value === desired)) {
    select.value = desired;
  } else {
    select.value = "auto";
  }
  populateCities();
}

function populateCities() {
  const countryCode = $("countrySelect").value;
  const citySelect = $("citySelect");
  const selected = citySelect.value;
  const desired =
    selected && selected !== "auto"
      ? selected
      : (state && state.location && state.location.city) || "auto";
  const query = currentSearch();
  citySelect.innerHTML = "";

  const auto = document.createElement("option");
  auto.value = "auto";
  auto.textContent = "Automatic";
  citySelect.appendChild(auto);

  if (countryCode !== "auto" && servers) {
    const country = servers.countries.find((item) => item.code === countryCode);
    for (const city of (country && country.cities) || []) {
      if (query && !city.name.toLowerCase().includes(query) && !city.code.includes(query)) {
        continue;
      }
      const option = document.createElement("option");
      option.value = city.code;
      option.textContent = `${city.name} (${city.relay_count})`;
      citySelect.appendChild(option);
    }
  }

  if ([...citySelect.options].some((option) => option.value === desired)) {
    citySelect.value = desired;
  } else {
    citySelect.value = "auto";
  }
  citySelect.disabled = busy || countryCode === "auto";
}

function buildEntryCountryOptions() {
  const select = $("entryCountrySelect");
  const desired =
    (state && state.settings && state.settings.entryCountry) ||
    select.value ||
    "auto";
  const query = currentSearch();
  select.innerHTML = "";

  const auto = document.createElement("option");
  auto.value = "auto";
  auto.textContent = state.settings.preferLocal
    ? "Automatic (nearest local relay)"
    : "Automatic (nearest fast relay)";
  select.appendChild(auto);

  for (const country of (servers && servers.countries) || []) {
    const haystack = (country.name + " " + country.code).toLowerCase();
    if (query && !haystack.includes(query)) continue;
    const option = document.createElement("option");
    option.value = country.code;
    option.textContent = `${country.name} (${country.relay_count})`;
    select.appendChild(option);
  }

  select.value = [...select.options].some((option) => option.value === desired)
    ? desired
    : "auto";
  populateEntryCities();
}

function populateEntryCities() {
  const countryCode = $("entryCountrySelect").value;
  const citySelect = $("entryCitySelect");
  const desired =
    (state && state.settings && state.settings.entryCity) ||
    citySelect.value ||
    "auto";
  const query = currentSearch();
  citySelect.innerHTML = "";

  const auto = document.createElement("option");
  auto.value = "auto";
  auto.textContent = "Automatic";
  citySelect.appendChild(auto);

  if (countryCode !== "auto" && servers) {
    const country = servers.countries.find((item) => item.code === countryCode);
    for (const city of (country && country.cities) || []) {
      if (
        query &&
        !city.name.toLowerCase().includes(query) &&
        !city.code.includes(query)
      ) {
        continue;
      }
      const option = document.createElement("option");
      option.value = city.code;
      option.textContent = `${city.name} (${city.relay_count})`;
      citySelect.appendChild(option);
    }
  }

  if ([...citySelect.options].some((option) => option.value === desired)) {
    citySelect.value = desired;
  } else {
    citySelect.value = "auto";
  }
  citySelect.disabled = busy || countryCode === "auto";
}

async function loadServers(refresh = false) {
  if (!state || !state.account) return;
  $("refreshServers").disabled = true;
  try {
    const response = await send("servers", { refresh });
    servers = response.servers;
    const countrySelect = $("countrySelect");
    const citySelect = $("citySelect");
    const savedCountry = (state.location && state.location.country) || "auto";
    const savedCity = (state.location && state.location.city) || "auto";
    if (countrySelect.value === "auto" && savedCountry !== "auto") {
      countrySelect.value = savedCountry;
    }
    if (citySelect.value === "auto" && savedCity !== "auto") {
      citySelect.value = savedCity;
    }
    buildCountryOptions();
    buildEntryCountryOptions();
    showError(null);
  } catch (error) {
    showError("Could not load the Mullvad relay list: " + error.message);
  } finally {
    $("refreshServers").disabled = busy;
  }
}

async function refreshFromBackground() {
  try {
    const response = await send("getState");
    state = response.state;
    render();
  } catch (error) {
    showError(error.message);
  }
}

async function saveSettings(patch) {
  const tunnelSettings = new Set([
    "multihop",
    "entryCountry",
    "entryCity",
    "obfuscation",
    "quantumResistant",
    "blockAds",
    "blockTrackers",
    "blockMalware",
    "blockGambling",
    "blockAdult",
    "blockSocial",
  ]);
  const appliesToTunnel =
    Object.keys(patch).some((key) => tunnelSettings.has(key)) ||
    ("preferLocal" in patch &&
      state &&
      state.location &&
      state.location.country === "auto");
  if (appliesToTunnel && state && state.vpn.status === "connected") {
    showNotice("Applying new tunnel settings…");
  }
  setBusy(true);
  try {
    const response = await send("setSettings", { settings: patch });
    state = response.state;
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

async function saveLocation() {
  if (!state) return;
  const country = $("countrySelect").value;
  const city = country === "auto" ? "auto" : $("citySelect").value;
  if (state.vpn.status === "connected") {
    showNotice("Applying new tunnel settings…");
  }
  try {
    const response = await send("setLocation", { country, city });
    state = response.state;
  } catch (error) {
    showError("Could not save the server selection: " + error.message);
  }
}

function exportSites() {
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

async function importSites(file) {
  if (!file) return;
  if (file.size > 1024 * 1024) {
    showError("The split tunneling file is too large (max 1 MB).");
    return;
  }
  try {
    const text = await file.text();
    const saved = await saveSettings({ sites: text });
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

function renderDevices(list) {
  const container = $("deviceList");
  container.textContent = "";
  if (list === null) {
    container.textContent = "Open to load devices.";
    return;
  }
  if (!list.length) {
    container.textContent = "No devices on the account.";
    return;
  }
  for (const device of list) {
    const row = document.createElement("div");
    row.className = "deviceRow";

    const info = document.createElement("div");
    info.className = "deviceInfo";
    const name = document.createElement("strong");
    name.textContent = device.name || device.id;
    if (device.is_extension_device) {
      const badge = document.createElement("span");
      badge.className = "deviceBadge";
      badge.textContent = "this extension";
      name.appendChild(badge);
    }
    const meta = document.createElement("small");
    meta.textContent = device.created
      ? "Created " + formatDate(device.created)
      : "Unknown creation date";
    info.appendChild(name);
    info.appendChild(meta);

    const revoke = document.createElement("button");
    revoke.className = "link danger";
    revoke.textContent = "Revoke";
    revoke.addEventListener("click", () => revokeDevice(device));

    row.appendChild(info);
    row.appendChild(revoke);
    container.appendChild(row);
  }
}

async function loadDevices() {
  if (!state || !state.account) return;
  $("deviceList").textContent = "Loading…";
  try {
    const response = await send("devices");
    devices = response.devices;
    renderDevices(devices);
  } catch (error) {
    $("deviceList").textContent = "Could not load devices: " + error.message;
  }
}

async function revokeDevice(device) {
  const label = device.name || device.id;
  if (
    !confirm(
      `Revoke "${label}"?\n\n` +
        "That device will lose access to the account. This cannot be undone."
    )
  ) {
    return;
  }
  setBusy(true);
  try {
    const response = await send("revokeDevice", { id: device.id });
    await refreshFromBackground();
    devices = null;
    if ($("devicesDetails").open) await loadDevices();
    if (response.result && response.result.was_extension_device) {
      showError(
        "The extension's device was revoked. It will be recreated on the next connect."
      );
    }
  } catch (error) {
    showError(error.message);
  } finally {
    setBusy(false);
  }
}

async function onLogin() {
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

async function onDetectAccount() {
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

async function onUseAppDevice() {
  setBusy(true);
  showError(null, "loginError");
  $("useAppDevice").textContent = "Waiting for macOS…";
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

async function onLogout() {
  const appMode = Boolean(state.account && state.account.source === "mullvad-app");
  const question = appMode
    ? "Stop using the Mullvad app device? The app's device will stay registered."
    : "Log out and revoke this extension's Mullvad device?";
  if (!confirm(question)) return;
  setBusy(true);
  try {
    const response = await send("logout");
    servers = null;
    devices = null;
    await refreshFromBackground();
    showError(response.warning ? "Logged out. " + response.warning : null);
  } catch (error) {
    showError(error.message);
  } finally {
    setBusy(false);
  }
}

async function doConnect() {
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
    showError(error.message);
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

async function onToggle() {
  if (!state) return;
  const vpn = state.vpn;
  if (vpn.status === "connected" || vpn.status === "connecting") {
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

async function onDiagnose(force = false) {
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

function bind() {
  $("loginButton").addEventListener("click", onLogin);
  $("detectAccount").addEventListener("click", onDetectAccount);
  $("useAppDevice").addEventListener("click", onUseAppDevice);
  $("copyImportCommand").addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText($("importCommand").textContent);
      $("copyImportCommand").textContent = "Copied";
      setTimeout(() => ($("copyImportCommand").textContent = "Copy command"), 1200);
    } catch (error) {
      showError("Could not copy the command: " + error.message, "loginError");
    }
  });
  $("accountInput").addEventListener("keydown", (event) => {
    if (event.key === "Enter") onLogin();
  });
  $("logoutButton").addEventListener("click", onLogout);
  $("toggleButton").addEventListener("click", onToggle);
  $("retryButton").addEventListener("click", doConnect);
  $("countrySelect").addEventListener("change", async () => {
    const country = $("countrySelect").value;
    $("citySelect").value = "auto";
    if (state) state.location = { country, city: "auto" };
    populateCities();
    await saveLocation();
  });
  $("citySelect").addEventListener("change", () => {
    if (state) state.location.city = $("citySelect").value;
    saveLocation();
  });
  $("serverSearch").addEventListener("input", () => {
    buildCountryOptions();
    buildEntryCountryOptions();
  });
  $("refreshServers").addEventListener("click", () => loadServers(true));

  $("killSwitch").addEventListener("change", () =>
    saveSettings({ killSwitch: $("killSwitch").checked })
  );
  $("lockdown").addEventListener("change", async () => {
    const enabled = $("lockdown").checked;
    await saveSettings({ lockdown: enabled });
    if (enabled && state && state.vpn.status !== "connected") {
      showNotice(
        "Lockdown mode is on; Chrome is blocked until the VPN connects."
      );
    }
  });
  $("disableLockdown").addEventListener("click", () =>
    saveSettings({ lockdown: false })
  );
  $("autoReconnect").addEventListener("change", () =>
    saveSettings({ autoReconnect: $("autoReconnect").checked })
  );
  $("autoConnect").addEventListener("change", () =>
    saveSettings({ autoConnect: $("autoConnect").checked })
  );
  $("preferLocal").addEventListener("change", async () => {
    await saveSettings({ preferLocal: $("preferLocal").checked });
    if (servers) {
      buildCountryOptions();
      buildEntryCountryOptions();
    }
  });
  $("multihop").addEventListener("change", async () => {
    await saveSettings({ multihop: $("multihop").checked });
    if (servers) buildEntryCountryOptions();
  });
  $("entryCountrySelect").addEventListener("change", async () => {
    await saveSettings({
      entryCountry: $("entryCountrySelect").value,
      entryCity: "auto",
    });
    populateEntryCities();
  });
  $("entryCitySelect").addEventListener("change", () =>
    saveSettings({ entryCity: $("entryCitySelect").value })
  );
  $("quantumResistant").addEventListener("change", () =>
    saveSettings({ quantumResistant: $("quantumResistant").checked })
  );
  $("obfuscation").addEventListener("change", () =>
    saveSettings({ obfuscation: $("obfuscation").value })
  );
  $("deviceIpVersion").addEventListener("change", () =>
    saveSettings({ deviceIpVersion: $("deviceIpVersion").value })
  );
  $("blockAds").addEventListener("change", () =>
    saveSettings({ blockAds: $("blockAds").checked })
  );
  $("blockTrackers").addEventListener("change", () =>
    saveSettings({ blockTrackers: $("blockTrackers").checked })
  );
  $("blockMalware").addEventListener("change", () =>
    saveSettings({ blockMalware: $("blockMalware").checked })
  );
  $("blockGambling").addEventListener("change", () =>
    saveSettings({ blockGambling: $("blockGambling").checked })
  );
  $("blockAdult").addEventListener("change", () =>
    saveSettings({ blockAdult: $("blockAdult").checked })
  );
  $("blockSocial").addEventListener("change", () =>
    saveSettings({ blockSocial: $("blockSocial").checked })
  );
  $("notifications").addEventListener("change", () =>
    saveSettings({ notifications: $("notifications").checked })
  );
  $("bypassLan").addEventListener("change", () =>
    saveSettings({ bypassLan: $("bypassLan").checked })
  );
  $("protectIncognito").addEventListener("change", () =>
    saveSettings({ protectIncognito: $("protectIncognito").checked })
  );
  $("splitMode").addEventListener("change", async () => {
    const mode = $("splitMode").value;
    $("sitesField").hidden = mode === "all";
    $("saveSites").hidden = mode === "all";
    await saveSettings({ splitMode: mode });
  });
  $("siteUseVpn").addEventListener("click", () => setSitePreference(true));
  $("siteBypassVpn").addEventListener("click", () => setSitePreference(false));
  $("saveSites").addEventListener("click", () =>
    saveSettings({ sites: $("sitesInput").value })
  );
  $("exportSites").addEventListener("click", exportSites);
  $("importSites").addEventListener("click", () => $("importSitesFile").click());
  $("importSitesFile").addEventListener("change", () =>
    importSites($("importSitesFile").files[0])
  );
  $("sitesInput").addEventListener("keydown", (event) => {
    if ((event.metaKey || event.ctrlKey) && event.key === "Enter") {
      saveSettings({ sites: $("sitesInput").value });
    }
  });

  $("devicesDetails").addEventListener("toggle", () => {
    if ($("devicesDetails").open) loadDevices();
  });
  $("manageDevices").addEventListener("click", () => {
    $("devicesDetails").open = true;
    loadDevices();
  });

  $("diagnoseDetails").addEventListener("toggle", () => onDiagnose(false));
  $("copyDiagnose").addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText($("diagnoseOutput").textContent);
      $("copyDiagnose").textContent = "Copied";
      setTimeout(() => ($("copyDiagnose").textContent = "Copy diagnostics"), 1200);
    } catch (error) {
      showError("Could not copy diagnostics: " + error.message);
    }
  });

  chrome.runtime.onMessage.addListener((message) => {
    if (message && message.type === "state" && message.state) {
      state = message.state;
      render();
      if ($("devicesDetails").open && !devices) loadDevices();
    }
  });
}

async function init() {
  $("version").textContent = "v" + chrome.runtime.getManifest().version;
  bind();
  await showHelperInfo();
  try {
    const response = await send("getState");
    state = response.state;
    currentDomain = await detectCurrentDomain();
    render();
    if (!state.account) return;

    try {
      const synced = await send("sync");
      if (synced && synced.state) state = synced.state;
    } catch (error) {
      // The helper may not be installed yet; other calls will surface it.
    }
    try {
      await send("account");
    } catch (error) {
      // Best effort; the cached account information is still shown.
    }
    await refreshFromBackground();
    await loadServers(false);
    render();
  } catch (error) {
    showError(
      "Could not talk to the extension background. Reload the extension. " +
        error.message
    );
  }
}

init();
