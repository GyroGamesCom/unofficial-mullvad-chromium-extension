/**
 * Background service worker for the Unofficial Mullvad Browser VPN extension.
 *
 * The VPN is a native helper (native/host.py) that runs wireproxy and exposes
 * a local SOCKS5 proxy. This worker holds the native messaging port open
 * (which also keeps the service worker alive), points Chrome at the proxy,
 * enforces the optional kill switch, and reconnects after failures.
 */

const HOST_NAME = "net.mullvad.browser_vpn";

const DEFAULT_SETTINGS = {
  killSwitch: true,
  lockdown: false,
  autoReconnect: true,
  autoConnect: true,
  preferLocal: true,
  quantumResistant: true,
  multihop: false,
  entryCountry: "auto",
  entryCity: "auto",
  obfuscation: "auto", // "auto" | "off" | "shadowsocks"
  deviceIpVersion: "auto", // "auto" | "ipv4"; this build is IPv4-only
  blockAds: false,
  blockTrackers: false,
  blockMalware: false,
  blockGambling: false,
  blockAdult: false,
  blockSocial: false,
  notifications: true,
  splitMode: "all", // "all" | "sites" | "exclude"
  sites: [],
  bypassLan: true,
  protectIncognito: false,
};

const DEFAULT_VPN = {
  status: "disconnected", // disconnected | connecting | connected | error
  relay: null,
  entryRelay: null,
  multihop: false,
  bridge: null,
  obfuscation: null,
  dnsBlockMask: 0,
  dns: null,
  proxy: null,
  error: null,
  blocked: false,
  reconnectAttempt: 0,
  quantumResistant: false,
  warning: null,
};

const DEFAULT_STATE = {
  account: null,
  location: { country: "auto", city: "auto" },
  vpn: { ...DEFAULT_VPN },
  settings: { ...DEFAULT_SETTINGS },
  proxyApplied: false,
  savedProxy: null,
  incognitoProxyApplied: false,
  savedIncognitoProxy: null,
  incognitoError: null,
};

const PROXY_BYPASS = ["localhost", "127.0.0.1", "[::1]"];
const RECONNECT_DELAYS = [2000, 5000, 10000];

let state = structuredClone(DEFAULT_STATE);
let port = null;
let pending = new Map();
let nextRequestId = 1;
let desiredConnected = false;
let reconnectTimer = null;
let reconnectAttempts = 0;
let reconnecting = false;
let hostLostTimer = null;
let operationEpoch = 0;
let tunnelReconnectTimer = null;
let tunnelReconnectGeneration = 0;
let applyingTunnelSettings = false;
let pendingTunnelSettings = false;
let profileId = null;
let profileIdPromise = null;

async function ensureProfileId() {
  if (profileId) return profileId;
  if (!profileIdPromise) {
    profileIdPromise = (async () => {
      const stored = await chrome.storage.local.get(["profileId", "state"]);
      let id =
        typeof stored.profileId === "string" &&
        /^[A-Za-z0-9_-]{1,64}$/.test(stored.profileId)
          ? stored.profileId
          : null;
      if (!id) {
        const saved = stored.state;
        // Keep the first upgraded profile on the legacy global state so the
        // existing login/app-device setup keeps working. Fresh browser
        // profiles get an isolated state directory.
        const legacy =
          saved &&
          (saved.account ||
            (saved.vpn && saved.vpn.status && saved.vpn.status !== "disconnected"));
        id = legacy ? "default" : crypto.randomUUID();
        await chrome.storage.local.set({ profileId: id });
      }
      profileId = id;
      return id;
    })();
  }
  return profileIdPromise;
}

// ---------------------------------------------------------------------------
// Persistence and UI state
// ---------------------------------------------------------------------------

async function loadState() {
  const stored = await chrome.storage.local.get("state");
  if (stored && stored.state && typeof stored.state === "object") {
    const saved = stored.state;
    state = {
      ...structuredClone(DEFAULT_STATE),
      ...saved,
      location: { ...DEFAULT_STATE.location, ...(saved.location || {}) },
      vpn: { ...DEFAULT_VPN, ...(saved.vpn || {}) },
      settings: {
        ...DEFAULT_SETTINGS,
        ...(saved.settings || {}),
        sites: normalizeSites((saved.settings && saved.settings.sites) || []),
      },
    };
  }
}

async function persist() {
  await chrome.storage.local.set({ state });
}

function broadcast() {
  chrome.runtime.sendMessage({ type: "state", state: publicState() }).catch(() => {});
}

function publicState() {
  return {
    account: state.account,
    location: state.location,
    vpn: state.vpn,
    settings: state.settings,
    incognitoError: state.incognitoError || null,
    profileId: profileId || null,
  };
}

function notify(title, message) {
  if (!state.settings.notifications) return;
  try {
    chrome.notifications.create({
      type: "basic",
      iconUrl: "icons/icon128.png",
      title,
      message,
      priority: 1,
    });
  } catch (error) {
    console.warn("notification failed", error);
  }
}

function routeLabel(result) {
  if (!result || !result.relay) return "Mullvad";
  const place = (relay) =>
    [relay.country, relay.city].filter(Boolean).join(", ") ||
    relay.hostname ||
    "Mullvad";
  const exit = place(result.relay);
  if (result.multihop && result.entry_relay) {
    return place(result.entry_relay) + " → " + exit;
  }
  return exit;
}

// ---------------------------------------------------------------------------
// Native messaging
// ---------------------------------------------------------------------------

function ensurePort() {
  if (port) return port;
  try {
    port = chrome.runtime.connectNative(HOST_NAME);
  } catch (error) {
    port = null;
    throw new Error(
      "Could not start the native helper. Run native/install.sh, then reload the extension. (" +
        error.message +
        ")"
    );
  }
  port.onMessage.addListener(onNativeMessage);
  port.onDisconnect.addListener(onNativeDisconnect);
  return port;
}

function onNativeMessage(message) {
  if (!message || typeof message !== "object") return;
  const entry = pending.get(message.id);
  if (!entry) return;
  pending.delete(message.id);
  clearTimeout(entry.timer);
  if (message.ok) {
    entry.resolve(message.result);
  } else {
    const error = message.error || { code: "ERROR", message: "Unknown helper error." };
    const err = new Error(error.message || "Native helper error.");
    err.code = error.code;
    entry.reject(err);
  }
}

function onNativeDisconnect() {
  const runtimeError = chrome.runtime.lastError;
  port = null;
  for (const [, entry] of pending) {
    clearTimeout(entry.timer);
    entry.reject(
      new Error(
        "Native helper disconnected" +
          (runtimeError && runtimeError.message ? ": " + runtimeError.message : ".")
      )
    );
  }
  pending = new Map();

  const shouldRecover =
    desiredConnected ||
    reconnecting ||
    state.vpn.status === "connected" ||
    state.vpn.status === "connecting";
  if (shouldRecover) {
    if (hostLostTimer) clearTimeout(hostLostTimer);
    hostLostTimer = setTimeout(() => {
      hostLostTimer = null;
      if (reconnecting) return;
      void scheduleReconnect("The VPN helper stopped unexpectedly.");
    }, 1000);
  }
}

function nativeRequest(cmd, args = {}, timeoutMs = 60000) {
  return (async () => {
    const pid = await ensureProfileId();
    return new Promise((resolve, reject) => {
      let connection;
      try {
        connection = ensurePort();
      } catch (error) {
        reject(error);
        return;
      }
      const id = nextRequestId++;
      const timer = setTimeout(() => {
        pending.delete(id);
        reject(new Error("The native helper did not answer in time."));
      }, timeoutMs);
      pending.set(id, { resolve, reject, timer });
      try {
        connection.postMessage({ id, cmd, args, profile_id: pid });
      } catch (error) {
        clearTimeout(timer);
        pending.delete(id);
        reject(new Error("Could not talk to the native helper: " + error.message));
      }
    });
  })();
}

// ---------------------------------------------------------------------------
// Split tunneling / proxy configuration
// ---------------------------------------------------------------------------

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

function normalizeSites(input) {
  const lineInput = Array.isArray(input)
    ? input
    : String(input || "").split(/\r?\n/);
  const result = [];
  for (const rawLine of lineInput) {
    const line = String(rawLine || "").split("#")[0].trim();
    if (!line) continue;
    for (const token of line.split(/[\s,]+/)) {
      let site = token.trim().toLowerCase();
      if (!site) continue;
      const cidr = normalizeCidr(site);
      if (cidr) {
        if (!result.includes(cidr.cidr)) result.push(cidr.cidr);
        continue;
      }
      site = site.replace(/^[a-z][a-z0-9+.-]*:\/\//, "");
      site = site.split("/")[0].split(":")[0].replace(/\.$/, "");
      if (!site) continue;
      if (site.startsWith("*.") && !site.slice(2).includes("*")) {
        site = site.slice(2);
      }
      const ip = ipv4ToInt(site);
      if (ip !== null) {
        site = intToIpv4(ip);
      } else if (site.includes("*")) {
        if (
          !/^[a-z0-9.*-]+\.[a-z0-9.*-]+$/.test(site) ||
          site.includes("..") ||
          site.startsWith(".") ||
          site.endsWith(".")
        ) {
          continue;
        }
      } else if (
        !/^[a-z0-9.-]+\.[a-z0-9-]{2,}$/.test(site) ||
        site.includes("..") ||
        site.startsWith(".") ||
        site.endsWith(".")
      ) {
        continue;
      }
      if (!result.includes(site)) result.push(site);
    }
  }
  return result;
}

function buildPac(port, sites, blocked, mode, bypassLan) {
  const viaVpn = blocked ? "PROXY 127.0.0.1:9" : "SOCKS5 127.0.0.1:" + port;
  const matchResult = mode === "exclude" ? "DIRECT" : viaVpn;
  const fallback =
    mode === "exclude" || mode === "all" ? viaVpn : "DIRECT";
  const rules = sites
    .map((site) => {
      if (site.includes("/")) {
        const cidr = normalizeCidr(site);
        return cidr
          ? { type: "cidr", network: cidr.network, mask: cidr.mask }
          : null;
      }
      if (site.includes("*")) return { type: "glob", value: site };
      if (ipv4ToInt(site) !== null) return { type: "ip", value: site };
      return { type: "domain", value: site };
    })
    .filter(Boolean);
  return [
    "function isLocalHost(host) {",
    '  if (host.charAt(host.length - 1) === ".") host = host.slice(0, -1);',
    '  if (host === "localhost" || host === "127.0.0.1" || host === "::1" || host === "[::1]") return true;',
    '  if (host === "local" || dnsDomainIs(host, ".local") || shExpMatch(host, "*.local")) return true;',
    '  if (isPlainHostName(host)) return true;',
    '  if (/^\\d{1,3}(\\.\\d{1,3}){3}$/.test(host)) {',
    '    if (isInNet(host, "10.0.0.0", "255.0.0.0")) return true;',
    '    if (isInNet(host, "172.16.0.0", "255.240.0.0")) return true;',
    '    if (isInNet(host, "192.168.0.0", "255.255.0.0")) return true;',
    '    if (isInNet(host, "169.254.0.0", "255.255.0.0")) return true;',
    '    if (isInNet(host, "127.0.0.0", "255.0.0.0")) return true;',
    "  }",
    "  var h = host;",
    '  if (h.charAt(0) === "[" && h.charAt(h.length - 1) === "]") h = h.slice(1, -1);',
    '  if (h.indexOf(":") !== -1) {',
    '    if (h === "::1" || h.indexOf("fc") === 0 || h.indexOf("fd") === 0 || h.indexOf("fe80") === 0) return true;',
    "  }",
    "  return false;",
    "}",
    "function FindProxyForURL(url, host) {",
    "  host = host.toLowerCase();",
    '  if (host.charAt(host.length - 1) === ".") host = host.slice(0, -1);',
    "  var rules = " + JSON.stringify(rules) + ";",
    "  var bypassLan = " + (bypassLan ? "true" : "false") + ";",
    '  if (bypassLan && isLocalHost(host)) return "DIRECT";',
    "  for (var i = 0; i < rules.length; i++) {",
    "    var r = rules[i];",
    '    if (r.type === "domain") {',
    '      if (host === r.value || host.slice(-(r.value.length + 1)) === "." + r.value) return "' + matchResult + '";',
    '    } else if (r.type === "glob") {',
    '      if (shExpMatch(host, r.value)) return "' + matchResult + '";',
    '    } else if (r.type === "cidr") {',
    '      if (/^\\d{1,3}(\\.\\d{1,3}){3}$/.test(host) && isInNet(host, r.network, r.mask)) return "' + matchResult + '";',
    '    } else if (r.type === "ip") {',
    '      if (host === r.value) return "' + matchResult + '";',
    "    }",
    "  }",
    '  return "' + fallback + '";',
    "}",
  ].join("\n");
}

function buildProxyConfig(proxy, blocked) {
  const mode = state.settings.splitMode;
  const split = mode === "sites" || mode === "exclude";
  const sites = normalizeSites(state.settings.sites);
  const bypassLan = Boolean(state.settings.bypassLan);

  if (split || bypassLan) {
    return {
      mode: "pac_script",
      pacScript: {
        data: buildPac(
          (proxy && proxy.port) || 9,
          sites,
          blocked,
          mode,
          bypassLan
        ),
        mandatory: false,
      },
    };
  }

  if (blocked) {
    return {
      mode: "fixed_servers",
      rules: {
        singleProxy: { scheme: "http", host: "127.0.0.1", port: 9 },
        bypassList: PROXY_BYPASS,
      },
    };
  }

  if (!proxy || !proxy.port) throw new Error("The helper did not return a proxy port.");
  return {
    mode: "fixed_servers",
    rules: {
      singleProxy: {
        scheme: "socks5",
        host: proxy.host || "127.0.0.1",
        port: proxy.port,
      },
      bypassList: PROXY_BYPASS,
    },
  };
}

async function readCurrentProxy(incognito = false) {
  try {
    const current = await chrome.proxy.settings.get({ incognito });
    const value = current.value || null;
    if (looksLikeOurProxy(value)) return null;
    return value;
  } catch (error) {
    console.warn("Could not read proxy settings", error);
    return null;
  }
}

function looksLikeOurProxy(value) {
  if (!value) return false;
  if (value.mode === "fixed_servers" && value.rules && value.rules.singleProxy) {
    const proxy = value.rules.singleProxy;
    return (
      proxy.host === "127.0.0.1" &&
      (proxy.scheme === "socks5" || (proxy.scheme === "http" && proxy.port === 9))
    );
  }
  if (value.mode === "pac_script" && value.pacScript && value.pacScript.data) {
    return (
      value.pacScript.data.includes("FindProxyForURL") &&
      value.pacScript.data.includes("127.0.0.1:")
    );
  }
  return false;
}

async function applyPrivacyForScope(scope) {
  if (
    state.settings.lockdown ||
    state.settings.splitMode === "all" ||
    state.settings.splitMode === "exclude"
  ) {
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

async function clearIncognitoPrivacy() {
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

async function setPrivacyForMode() {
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
      "Incognito WebRTC protection could not be applied. Allow this extension in incognito (brave://extensions → Details).";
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
      "Could not apply the proxy to incognito windows. Allow this extension in incognito (brave://extensions → Details).";
  }
}

async function restoreIncognitoProxy() {
  if (!state.incognitoProxyApplied && !state.savedIncognitoProxy) {
    state.incognitoError = null;
    return;
  }
  try {
    if (state.savedIncognitoProxy) {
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

async function applyProxy(proxy) {
  if (!proxy || !proxy.port) throw new Error("The helper did not return a proxy port.");
  if (!state.proxyApplied) {
    state.savedProxy = await readCurrentProxy(false);
  }
  const config = buildProxyConfig(proxy, false);
  await chrome.proxy.settings.set({ value: config, scope: "regular" });
  state.proxyApplied = true;
  state.vpn.blocked = false;
  await applyProxyToIncognito(config);
  await setPrivacyForMode();
  await persist();
}

async function applyBlockedProxy(forceAll = false) {
  if (!state.proxyApplied) {
    state.savedProxy = await readCurrentProxy(false);
  }
  const config = forceAll
    ? {
        mode: "fixed_servers",
        rules: {
          singleProxy: { scheme: "http", host: "127.0.0.1", port: 9 },
          bypassList: PROXY_BYPASS,
        },
      }
    : buildProxyConfig({ host: "127.0.0.1", port: 9 }, true);
  await chrome.proxy.settings.set({ value: config, scope: "regular" });
  state.proxyApplied = true;
  state.vpn.blocked = true;
  await applyProxyToIncognito(config);
  await setPrivacyForMode();
  await persist();
}

async function clearProxy(force = false) {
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
      if (current.value && !looksLikeOurProxy(current.value)) {
        state.vpn.blocked = false;
        return;
      }
    } catch (error) {
      state.vpn.blocked = false;
      return;
    }
  }
  try {
    if (state.savedProxy) {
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
  await restoreIncognitoProxy();
  await persist();
}

// ---------------------------------------------------------------------------
// Status helpers
// ---------------------------------------------------------------------------

function setBadge(kind) {
  if (kind === "disconnected" && state.settings.lockdown) {
    chrome.action.setBadgeText({ text: "LOCK" });
    chrome.action.setBadgeBackgroundColor({ color: "#b71c1c" });
    chrome.action.setTitle({ title: "Mullvad: lockdown mode, traffic blocked" });
    return;
  }
  const table = {
    connected: { text: "ON", color: "#1b5e20", title: "Mullvad: protected" },
    connecting: { text: "…", color: "#8a6d00", title: "Mullvad: connecting" },
    error: { text: "!", color: "#b71c1c", title: "Mullvad: error" },
    disconnected: { text: "OFF", color: "#424242", title: "Mullvad: not protected" },
  };
  const entry = table[kind] || table.disconnected;
  chrome.action.setBadgeText({ text: entry.text });
  chrome.action.setBadgeBackgroundColor({ color: entry.color });
  chrome.action.setTitle({ title: entry.title });
}

function clearReconnectTimer() {
  if (reconnectTimer) {
    clearTimeout(reconnectTimer);
    reconnectTimer = null;
  }
}

function disconnectedVpn() {
  return { ...DEFAULT_VPN };
}

async function applyDisconnectedProxyState() {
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

async function failClosed(reason) {
  reconnecting = false;
  desiredConnected = false;
  reconnectAttempts = 0;
  clearReconnectTimer();

  const block = Boolean(state.settings.lockdown || state.settings.killSwitch);
  if (block) {
    try {
      await applyBlockedProxy(Boolean(state.settings.lockdown));
    } catch (error) {
      console.warn("could not apply blocking proxy", error);
    }
  } else {
    await clearProxy();
  }

  state.vpn = {
    status: "error",
    relay: state.vpn.relay,
    proxy: state.vpn.proxy,
    error: reason,
    blocked: block,
    reconnectAttempt: 0,
  };
  setBadge("error");
  await persist();
  broadcast();
  notify("Mullvad VPN error", reason);
}

function cancelTunnelReconnect() {
  if (tunnelReconnectTimer) {
    clearTimeout(tunnelReconnectTimer);
  }
  tunnelReconnectTimer = null;
  tunnelReconnectGeneration += 1;
  pendingTunnelSettings = false;
}

// Reconnect shortly after a tunnel-affecting setting changes. A small delay
// lets the user pick both a country and a city without reconnecting twice.
function scheduleTunnelReconnect() {
  if (applyingTunnelSettings) {
    pendingTunnelSettings = true;
    return;
  }
  if (reconnecting) return;
  if (!desiredConnected || state.vpn.status !== "connected") return;

  if (tunnelReconnectTimer) clearTimeout(tunnelReconnectTimer);
  const generation = ++tunnelReconnectGeneration;
  tunnelReconnectTimer = setTimeout(async () => {
    tunnelReconnectTimer = null;
    if (generation !== tunnelReconnectGeneration) return;
    if (!desiredConnected || state.vpn.status !== "connected") return;
    await applyTunnelSettings();
  }, 700);
}

// Stop the old tunnel, keep Chrome blocked (or on the old proxy), then connect
// with the new settings. The proxy is only switched after the host is ready.
async function applyTunnelSettings() {
  if (applyingTunnelSettings) {
    pendingTunnelSettings = true;
    return;
  }
  if (!desiredConnected || state.vpn.status !== "connected") return;

  applyingTunnelSettings = true;
  const epoch = ++operationEpoch;
  const blocked = Boolean(state.settings.killSwitch || state.settings.lockdown);

  state.vpn = {
    status: "connecting",
    relay: state.vpn.relay,
    proxy: state.vpn.proxy,
    error: null,
    blocked,
    reconnectAttempt: 0,
  };
  setBadge("connecting");

  try {
    if (blocked) {
      await applyBlockedProxy(Boolean(state.settings.lockdown));
    }
  } catch (error) {
    console.warn("could not apply kill switch while changing settings", error);
  }
  await persist();
  broadcast();
  notify("Mullvad VPN", "Applying new tunnel settings…");

  try {
    await nativeRequest("disconnect", {}, 10000);
  } catch (error) {
    console.warn("could not stop the old tunnel before applying settings", error);
  }
  if (epoch !== operationEpoch) return;

  try {
    const result = await startTunnel();
    if (epoch !== operationEpoch) return;
    await applyProxy(result.proxy);
    state.vpn = {
      status: "connected",
      relay: result.relay,
      entryRelay: result.entry_relay || null,
      multihop: Boolean(result.multihop),
      proxy: result.proxy,
      error: null,
      blocked: false,
      reconnectAttempt: 0,
      quantumResistant: Boolean(result.quantum_resistant),
      bridge: result.bridge || null,
      obfuscation: result.obfuscation || null,
      dnsBlockMask: Number(result.dns_block_mask) || 0,
      dns: result.dns || null,
      warning: result.warning || null,
    };
    if (state.account && result.device_name) {
      state.account.device_name = result.device_name;
      state.account.has_extension_device = true;
    }
    desiredConnected = true;
    setBadge("connected");
    await persist();
    broadcast();
    notify("Mullvad VPN", "New tunnel settings applied.");
  } catch (error) {
    if (epoch !== operationEpoch) return;
    state.vpn = {
      status: "error",
      relay: state.vpn.relay,
      proxy: state.vpn.proxy,
      error: error.message,
      blocked,
      reconnectAttempt: 0,
    };
    setBadge("error");
    await persist();
    broadcast();
    notify("Mullvad VPN error", error.message);
  } finally {
    applyingTunnelSettings = false;
    if (pendingTunnelSettings) {
      pendingTunnelSettings = false;
      scheduleTunnelReconnect();
    }
  }
}

async function scheduleReconnect(reason, force = false) {
  if (reconnecting || reconnectTimer) return;
  if (!state.account || !state.account.logged_in) {
    await failClosed(reason);
    return;
  }
  if (!force && !state.settings.autoReconnect) {
    await failClosed(reason);
    return;
  }

  const epoch = operationEpoch;
  reconnecting = true;
  reconnectAttempts = 0;
  desiredConnected = true;
  state.vpn = {
    status: "connecting",
    relay: state.vpn.relay,
    proxy: state.vpn.proxy,
    error: reason,
    blocked: Boolean(state.settings.killSwitch || state.settings.lockdown),
    reconnectAttempt: 0,
  };
  setBadge("connecting");
  try {
    if (state.settings.lockdown || state.settings.killSwitch) {
      await applyBlockedProxy(Boolean(state.settings.lockdown));
    } else {
      await clearProxy();
    }
  } catch (error) {
    console.warn("could not apply reconnect proxy state", error);
  }
  await persist();
  broadcast();

  const attempt = async () => {
    reconnectTimer = null;
    if (epoch !== operationEpoch) return;
    reconnectAttempts += 1;
    state.vpn.reconnectAttempt = reconnectAttempts;
    broadcast();

    try {
      const result = await startTunnel();
      if (epoch !== operationEpoch) return;
      await applyProxy(result.proxy);
      state.vpn = {
        status: "connected",
        relay: result.relay,
        entryRelay: result.entry_relay || null,
        multihop: Boolean(result.multihop),
        proxy: result.proxy,
        error: null,
        blocked: false,
        reconnectAttempt: 0,
        quantumResistant: Boolean(result.quantum_resistant),
        bridge: result.bridge || null,
        obfuscation: result.obfuscation || null,
        dnsBlockMask: Number(result.dns_block_mask) || 0,
        dns: result.dns || null,
        warning: result.warning || null,
      };
      desiredConnected = true;
      reconnecting = false;
      reconnectAttempts = 0;
      if (state.account && result.device_name) {
        state.account.device_name = result.device_name;
        state.account.has_extension_device = true;
      }
      setBadge("connected");
      await persist();
      broadcast();
      notify("Mullvad VPN reconnected", routeLabel(result) || "Tunnel restored.");
    } catch (error) {
      if (epoch !== operationEpoch) return;
      if (reconnectAttempts < RECONNECT_DELAYS.length) {
        reconnectTimer = setTimeout(attempt, RECONNECT_DELAYS[reconnectAttempts]);
        return;
      }
      await failClosed("Reconnect failed: " + (error.message || String(error)));
    }
  };

  reconnectTimer = setTimeout(attempt, RECONNECT_DELAYS[0]);
}

function dnsBlockMask(settings) {
  return (
    (settings.blockAds ? 1 : 0) |
    (settings.blockTrackers ? 2 : 0) |
    (settings.blockMalware ? 4 : 0) |
    (settings.blockAdult ? 8 : 0) |
    (settings.blockGambling ? 16 : 0) |
    (settings.blockSocial ? 32 : 0)
  );
}

function connectArgs(obfuscationOverride) {
  const obfuscation =
    obfuscationOverride || state.settings.obfuscation || "auto";
  return {
    country: state.location.country,
    city: state.location.city,
    prefer_local: Boolean(state.settings.preferLocal),
    quantum_resistant: Boolean(state.settings.quantumResistant),
    multihop: Boolean(state.settings.multihop),
    entry_country: state.settings.entryCountry || "auto",
    entry_city: state.settings.entryCity || "auto",
    obfuscation: obfuscation === "auto" ? "off" : obfuscation,
    device_ip_version: state.settings.deviceIpVersion || "auto",
    dns_block_mask: dnsBlockMask(state.settings),
  };
}

async function startTunnel() {
  const mode = state.settings.obfuscation || "auto";
  if (mode !== "auto") {
    return nativeRequest("connect", connectArgs(mode), 150000);
  }

  try {
    return await nativeRequest(
      "connect",
      { ...connectArgs("off"), handshake_timeout_secs: 12 },
      90000
    );
  } catch (error) {
    if (error.code !== "TUNNEL_FAILED") throw error;
    console.warn("direct tunnel failed, trying Shadowsocks", error);
    notify(
      "Mullvad VPN",
      "Direct connection failed; trying the anti-censorship bridge…"
    );
    return nativeRequest(
      "connect",
      { ...connectArgs("shadowsocks"), handshake_timeout_secs: 25 },
      150000
    );
  }
}

// ---------------------------------------------------------------------------
// User actions
// ---------------------------------------------------------------------------

async function login(accountNumber) {
  operationEpoch += 1;
  cancelTunnelReconnect();
  await nativeRequest("disconnect", {}, 10000).catch(() => {});
  const account = await nativeRequest("login", { account_number: accountNumber }, 60000);
  clearReconnectTimer();
  reconnecting = false;
  reconnectAttempts = 0;
  desiredConnected = false;
  state.account = account;
  await applyDisconnectedProxyState();
  await persist();
  broadcast();
  return account;
}

async function useAppDevice() {
  const account = await nativeRequest("use_app_device", {}, 150000);
  operationEpoch += 1;
  clearReconnectTimer();
  reconnecting = false;
  reconnectAttempts = 0;
  desiredConnected = false;
  state.account = account;
  await applyDisconnectedProxyState();
  await persist();
  broadcast();
  return account;
}

async function logout() {
  operationEpoch += 1;
  cancelTunnelReconnect();
  let warning = null;
  try {
    const result = await nativeRequest("logout", {}, 30000);
    warning = result && result.warning;
  } catch (error) {
    warning = error.message;
  }
  desiredConnected = false;
  reconnecting = false;
  reconnectAttempts = 0;
  clearReconnectTimer();
  state.account = null;
  await applyDisconnectedProxyState();
  await persist();
  broadcast();
  return { ok: true, warning };
}

async function connect(country, city) {
  if (!state.account || !state.account.logged_in) {
    throw new Error("Log in with your Mullvad account first.");
  }
  if (state.vpn.status === "connected" || state.vpn.status === "connecting") {
    await disconnect();
  }

  const epoch = ++operationEpoch;
  const wasBlocked = Boolean(state.vpn.blocked);
  clearReconnectTimer();
  reconnecting = false;
  reconnectAttempts = 0;
  desiredConnected = false;

  state.location = { country: country || "auto", city: city || "auto" };
  state.vpn = {
    status: "connecting",
    relay: state.vpn.relay,
    proxy: null,
    error: null,
    blocked: wasBlocked,
    reconnectAttempt: 0,
  };
  setBadge("connecting");
  await persist();
  broadcast();

  try {
    const result = await startTunnel();
    if (epoch !== operationEpoch) return publicState();
    await applyProxy(result.proxy);
    state.vpn = {
      status: "connected",
      relay: result.relay,
      entryRelay: result.entry_relay || null,
      multihop: Boolean(result.multihop),
      proxy: result.proxy,
      error: null,
      blocked: false,
      reconnectAttempt: 0,
      quantumResistant: Boolean(result.quantum_resistant),
      bridge: result.bridge || null,
      obfuscation: result.obfuscation || null,
      dnsBlockMask: Number(result.dns_block_mask) || 0,
      dns: result.dns || null,
      warning: result.warning || null,
    };
    if (state.account && result.device_name) {
      state.account.device_name = result.device_name;
      state.account.has_extension_device = true;
    }
    desiredConnected = true;
    setBadge("connected");
    await persist();
    broadcast();
    notify("Mullvad VPN connected", routeLabel(result) || "Tunnel established.");
    return publicState();
  } catch (error) {
    if (epoch !== operationEpoch) return publicState();
    desiredConnected = false;
    reconnecting = false;
    const block = Boolean(
      state.settings.lockdown || (wasBlocked && state.settings.killSwitch)
    );
    if (block) {
      try {
        await applyBlockedProxy(Boolean(state.settings.lockdown));
      } catch (blockError) {
        console.warn("could not keep blocking proxy", blockError);
      }
      state.vpn = {
        status: "error",
        relay: state.vpn.relay,
        proxy: null,
        error: error.message,
        blocked: true,
        reconnectAttempt: 0,
      };
    } else {
      await clearProxy();
      state.vpn = {
        status: "error",
        relay: null,
        proxy: null,
        error: error.message,
        blocked: false,
        reconnectAttempt: 0,
      };
    }
    setBadge("error");
    await persist();
    broadcast();
    notify("Mullvad VPN error", error.message);
    throw error;
  }
}

async function disconnect() {
  operationEpoch += 1;
  cancelTunnelReconnect();
  desiredConnected = false;
  reconnecting = false;
  reconnectAttempts = 0;
  clearReconnectTimer();
  try {
    await nativeRequest("disconnect", {}, 15000);
  } catch (error) {
    console.warn("disconnect failed", error);
  }
  await applyDisconnectedProxyState();
  await persist();
  broadcast();
  return { ok: true };
}

async function syncStatus() {
  if (reconnecting || applyingTunnelSettings) return publicState();
  try {
    const status = await nativeRequest("status", {}, 10000);

    if (status.status === "connected") {
      if (state.vpn.status === "connected" && state.vpn.proxy) {
        state.vpn.entryRelay = status.entry_relay || null;
        state.vpn.multihop = Boolean(status.multihop);
        state.vpn.bridge = status.bridge || null;
        state.vpn.obfuscation = status.obfuscation || null;
        state.vpn.dnsBlockMask = Number(status.dns_block_mask) || 0;
        state.vpn.dns = status.dns || null;
        state.vpn.warning = status.warning || state.vpn.warning || null;
        if (!state.proxyApplied || state.vpn.blocked) {
          await applyProxy(state.vpn.proxy);
        }
      } else if (
        state.vpn.status === "connecting" ||
        state.vpn.status === "error"
      ) {
        // The helper finished a connection while the worker was asleep.
        await applyProxy(status.proxy);
        state.vpn = {
          status: "connected",
          relay: status.relay,
          entryRelay: status.entry_relay || null,
          multihop: Boolean(status.multihop),
          proxy: status.proxy,
          error: null,
          blocked: false,
          reconnectAttempt: 0,
          quantumResistant: Boolean(status.quantum_resistant),
          bridge: status.bridge || null,
          obfuscation: status.obfuscation || null,
          dnsBlockMask: Number(status.dns_block_mask) || 0,
          dns: status.dns || null,
          warning: status.warning || null,
        };
        desiredConnected = true;
        reconnecting = false;
        reconnectAttempts = 0;
        clearReconnectTimer();
      } else {
        // A tunnel exists but we did not ask for one (e.g. cleared storage).
        await nativeRequest("disconnect", {}, 10000).catch(() => {});
        await applyDisconnectedProxyState();
      }
    } else if (status.status === "error") {
      if (state.vpn.status === "connected" || state.vpn.status === "connecting") {
        await scheduleReconnect(status.error || "The tunnel stopped unexpectedly.");
      }
    } else if (state.vpn.status === "connected" || state.vpn.status === "connecting") {
      await scheduleReconnect("The helper is no longer connected.");
    } else if (state.vpn.status === "disconnected") {
      if (state.settings.lockdown) {
        if (!state.vpn.blocked || !state.proxyApplied) {
          await applyBlockedProxy(true);
          state.vpn.blocked = true;
          setBadge("disconnected");
        }
      } else if (state.proxyApplied) {
        await clearProxy();
      }
    }

    setBadge(state.vpn.status);
    await persist();
    broadcast();
    return publicState();
  } catch (error) {
    // The helper may not be installed yet; that is not fatal for the popup.
    return publicState();
  }
}

async function updateSettings(patch) {
  const previous = { ...state.settings, sites: [...state.settings.sites] };
  const next = { ...state.settings, ...patch };
  if ("sites" in patch) next.sites = normalizeSites(patch.sites);
  if (!["all", "sites", "exclude"].includes(next.splitMode)) {
    throw new Error("Unknown proxy mode.");
  }
  if (!["auto", "off", "shadowsocks"].includes(next.obfuscation)) {
    throw new Error("Unknown obfuscation mode.");
  }
  if (!["auto", "ipv4"].includes(next.deviceIpVersion)) {
    throw new Error("Unknown device IP version.");
  }

  state.settings = next;
  try {
    if (state.vpn.status === "connected" && state.vpn.proxy) {
      await applyProxy(state.vpn.proxy);
    } else if (next.lockdown) {
      await applyBlockedProxy(true);
      state.vpn.blocked = true;
    } else if (
      next.killSwitch &&
      state.vpn.status === "error" &&
      state.vpn.blocked
    ) {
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
  broadcast();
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
  let needsReconnect = Object.keys(patch).some((key) =>
    tunnelSettings.has(key)
  );
  if ("preferLocal" in patch && state.location.country === "auto") {
    needsReconnect = true;
  }
  if (needsReconnect) scheduleTunnelReconnect();
  return publicState();
}

async function refreshAccount() {
  if (!state.account) return null;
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

async function getServers(refresh) {
  return nativeRequest("servers", { refresh: Boolean(refresh) }, 60000);
}

async function getDevices() {
  const result = await nativeRequest("devices", {}, 20000);
  return result.devices || [];
}

async function revokeDevice(deviceId) {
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

async function detectAccount() {
  return nativeRequest("detect_account", {}, 15000);
}

function cleanHost(host) {
  let value = String(host || "").trim().toLowerCase();
  value = value.replace(/^[a-z][a-z0-9+.-]*:\/\//, "");
  value = value.split("/")[0].split(":")[0].replace(/\.$/, "");
  value = value.replace(/^www\./, "");
  const normalized = normalizeSites([value]);
  return normalized.length ? normalized[0] : null;
}

async function setSitePreference(host, viaVpn) {
  const clean = cleanHost(host);
  if (!clean) return { changed: false, reason: "invalid" };
  if (!state.account) await loadState();
  if (!state.account || !state.account.logged_in) {
    return { changed: false, reason: "not_logged_in" };
  }

  const mode = state.settings.splitMode;
  let nextMode = mode;
  let sites = [...(state.settings.sites || [])];
  const covered = siteCovered(clean, sites);

  if (viaVpn) {
    if (mode === "all") {
      return { changed: false, reason: "already_vpn" };
    }
    if (mode === "exclude") {
      if (!covered) return { changed: false, reason: "already_vpn" };
      sites = sites.filter((domain) => domain !== covered);
    } else {
      if (covered) return { changed: false, reason: "already_vpn" };
      sites.push(clean);
    }
  } else {
    if (mode === "all") {
      nextMode = "exclude";
      if (!covered) sites.push(clean);
    } else if (mode === "sites") {
      if (!covered) return { changed: false, reason: "already_direct" };
      sites = sites.filter((domain) => domain !== covered);
    } else {
      if (covered) return { changed: false, reason: "already_direct" };
      sites.push(clean);
    }
  }

  const nextState = await updateSettings({ splitMode: nextMode, sites });
  return { changed: true, state: nextState, mode: nextMode };
}

function setupContextMenus() {
  const ignore = () => {
    void chrome.runtime.lastError;
  };
  chrome.contextMenus.create(
    {
      id: "mullvad-bypass-site",
      title: "Mullvad: keep this site outside the VPN",
      contexts: ["page"],
      documentUrlPatterns: ["http://*/*", "https://*/*"],
    },
    ignore
  );
  chrome.contextMenus.create(
    {
      id: "mullvad-use-site",
      title: "Mullvad: route this site through the VPN",
      contexts: ["page"],
      documentUrlPatterns: ["http://*/*", "https://*/*"],
    },
    ignore
  );
}

chrome.contextMenus.onClicked.addListener(async (info, tab) => {
  const raw = info.pageUrl || (tab && tab.url) || "";
  let host = "";
  try {
    const url = new URL(raw);
    if (url.protocol !== "http:" && url.protocol !== "https:") return;
    host = url.hostname;
  } catch (error) {
    return;
  }
  const viaVpn = info.menuItemId === "mullvad-use-site";
  try {
    const result = await setSitePreference(host, viaVpn);
    if (result.changed) {
      notify(
        "Mullvad site scope",
        viaVpn
          ? host + " now uses the VPN."
          : host + " now bypasses the VPN."
      );
    } else if (result.reason === "not_logged_in") {
      notify("Mullvad site scope", "Log in to the extension first.");
    } else if (result.reason === "invalid") {
      notify("Mullvad site scope", "This page does not have a domain name.");
    } else {
      notify(
        "Mullvad site scope",
        result.reason === "already_vpn"
          ? host + " already uses the VPN."
          : host + " already bypasses the VPN."
      );
    }
  } catch (error) {
    notify("Mullvad site scope", error.message || String(error));
  }
});

// ---------------------------------------------------------------------------
// Message router
// ---------------------------------------------------------------------------

chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
  if (!message || typeof message.type !== "string") return false;

  const run = async () => {
    switch (message.type) {
      case "getState":
        return { ok: true, state: publicState() };
      case "ping":
        return { ok: true, ping: await nativeRequest("ping", {}, 10000) };
      case "sync":
        return { ok: true, state: await syncStatus() };
      case "setLocation": {
        const country = message.country || "auto";
        const city = message.city || "auto";
        const changed =
          state.location.country !== country || state.location.city !== city;
        state.location = { country, city };
        await persist();
        broadcast();
        if (changed) scheduleTunnelReconnect();
        return { ok: true, state: publicState() };
      }
      case "login":
        return { ok: true, account: await login(message.account) };
      case "useAppDevice":
        return { ok: true, account: await useAppDevice() };
      case "logout":
        return await logout();
      case "servers":
        return { ok: true, servers: await getServers(message.refresh) };
      case "connect":
        return { ok: true, state: await connect(message.country, message.city) };
      case "disconnect":
        return await disconnect();
      case "account":
        return { ok: true, account: await refreshAccount() };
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
  };

  run()
    .then(sendResponse)
    .catch((error) => {
      sendResponse({
        ok: false,
        error: { message: error.message || String(error), code: error.code },
      });
    });
  return true;
});

// ---------------------------------------------------------------------------
// Startup and housekeeping
// ---------------------------------------------------------------------------

chrome.runtime.onInstalled.addListener(async () => {
  await loadState();
  setupContextMenus();
  desiredConnected = false;
  reconnecting = false;
  clearReconnectTimer();
  await applyDisconnectedProxyState();
  await persist();
  chrome.alarms.create("watchdog", { periodInMinutes: 0.5 });
});

chrome.runtime.onStartup.addListener(async () => {
  await loadState();
  setupContextMenus();
  clearReconnectTimer();
  reconnecting = false;
  reconnectAttempts = 0;

  const loggedIn = Boolean(state.account && state.account.logged_in);
  const previousActive =
    state.vpn.status === "connected" ||
    state.vpn.status === "connecting" ||
    (state.vpn.status === "error" && state.vpn.blocked);
  const shouldRestore =
    loggedIn && state.settings.autoReconnect && previousActive;
  const shouldAutoConnect = loggedIn && state.settings.autoConnect;
  const shouldStart = shouldRestore || shouldAutoConnect;

  if (shouldStart) {
    state.vpn = {
      status: "connecting",
      relay: state.vpn.relay,
      proxy: state.vpn.proxy,
      error: null,
      blocked: Boolean(state.settings.killSwitch || state.settings.lockdown),
      reconnectAttempt: 0,
    };
    setBadge("connecting");
    if (state.settings.killSwitch || state.settings.lockdown) {
      try {
        await applyBlockedProxy(Boolean(state.settings.lockdown));
      } catch (error) {
        console.warn("could not block traffic on startup", error);
      }
    } else {
      await clearProxy();
    }
    await persist();
    broadcast();
    await scheduleReconnect(
      shouldRestore
        ? "Reconnecting after browser restart."
        : "Starting the VPN automatically.",
      shouldAutoConnect
    );
  } else {
    if (state.settings.lockdown) {
      await applyBlockedProxy(true);
      state.vpn = {
        ...state.vpn,
        status: "disconnected",
        blocked: true,
        reconnectAttempt: 0,
      };
      setBadge("disconnected");
      await persist();
      broadcast();
    } else if (state.vpn.blocked && state.settings.killSwitch) {
      // Fail-closed across browser restarts: keep blocking until the person
      // explicitly unblocks or reconnects.
      state.vpn = {
        ...state.vpn,
        status: "error",
        reconnectAttempt: 0,
      };
      setBadge("error");
      await persist();
      broadcast();
    } else {
      await applyDisconnectedProxyState();
      await persist();
    }
  }
  chrome.alarms.create("watchdog", { periodInMinutes: 0.5 });
});

chrome.alarms.onAlarm.addListener(async (alarm) => {
  if (alarm.name !== "watchdog") return;
  await loadState();
  if (state.vpn.status === "connected" || state.vpn.status === "connecting") {
    await syncStatus();
  } else if (state.settings.lockdown) {
    if (!state.vpn.blocked || !state.proxyApplied) {
      await applyBlockedProxy(true);
      state.vpn.blocked = true;
      setBadge(state.vpn.status);
      await persist();
      broadcast();
    }
  } else if (state.proxyApplied && !state.vpn.blocked) {
    await clearProxy();
    await persist();
  }
});

chrome.runtime.onSuspend.addListener(() => {
  // Do not disconnect here: Chrome may suspend/reload the worker during normal
  // operation. The native port keeps the worker alive while connected.
});

async function init() {
  await loadState();
  setupContextMenus();
  setBadge(state.vpn.status);
  if (state.vpn.status === "connected" || state.vpn.status === "connecting") {
    await syncStatus();
  } else if (state.settings.lockdown) {
    if (!state.vpn.blocked || !state.proxyApplied) {
      await applyBlockedProxy(true);
      state.vpn.blocked = true;
      setBadge(state.vpn.status);
      await persist();
      broadcast();
    }
  } else if (state.proxyApplied && !state.vpn.blocked) {
    await clearProxy();
    await persist();
  }
  chrome.alarms.create("watchdog", { periodInMinutes: 0.5 });
}

void init();
