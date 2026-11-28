/**
 * Default state, stored-state normalisation, settings validation and the
 * arguments sent to the helper's "connect" command.
 *
 * Pure: no chrome.* access, so it can be unit-tested in Node.
 */

import {
  OBFUSCATION_MODES,
  isObfuscationMethod,
  isObfuscationMode,
} from "../shared/obfuscation.js";
import { invalidSitesMessage, normalizeSites, parseSites } from "../shared/sites.js";
import { isProxyEndpoint, looksLikeOurProxy } from "./pac.js";

export const DEFAULT_SETTINGS = {
  killSwitch: true,
  lockdown: false,
  autoReconnect: true,
  autoConnect: true,
  preferLocal: true,
  quantumResistant: true,
  multihop: false,
  entryCountry: "auto",
  entryCity: "auto",
  // "auto" | "off" | "shadowsocks" | "udp2tcp" | "quic" | "lwo"
  // (see shared/obfuscation.js; the last three need a helper that lists them).
  obfuscation: "auto",
  // How the first relay (or bridge) is reached: "auto" | "ipv4" | "ipv6".
  // Sites use IPv6 inside the tunnel whenever the device has an IPv6
  // address, whatever this says.
  deviceIpVersion: "auto",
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
  // Experimental: a page script and a request header rule that report
  // common values (see fingerprint.js). Independent of the tunnel.
  fingerprintProtection: false,
};

export const DEFAULT_VPN = {
  status: "disconnected", // disconnected | connecting | connected | error
  relay: null,
  entryRelay: null,
  multihop: false,
  bridge: null,
  // Method carrying the traffic: null (plain WireGuard), "shadowsocks",
  // "udp2tcp", "quic" or "lwo".
  obfuscation: null,
  obfuscationSetting: null, // the setting the tunnel was requested with
  obfuscationPort: null, // the method's service port, when the helper reports it
  obfuscationFallback: false, // true when "auto" had to leave plain WireGuard
  dnsBlockMask: 0,
  dns: null,
  proxy: null,
  error: null,
  blocked: false,
  reconnectAttempt: 0,
  quantumResistant: false,
  warning: null,
  ipVersion: null, // family used to reach the first relay: "ipv4" | "ipv6"
  tunnelIpv6: null, // true when sites can be reached over IPv6 in the tunnel
};

export const DEFAULT_STATE = {
  account: null,
  location: { country: "auto", city: "auto" },
  vpn: { ...DEFAULT_VPN },
  settings: { ...DEFAULT_SETTINGS },
  proxyApplied: false,
  savedProxy: null,
  incognitoProxyApplied: false,
  savedIncognitoProxy: null,
  incognitoError: null,
  /**
   * SOCKS5 endpoints ({host, port}) this extension has pointed Chrome at,
   * most recent first. Recorded before each change so a stale configuration
   * of ours is never mistaken for the user's own local proxy.
   */
  ownProxies: [],
};

/** How many of our recent proxy endpoints are remembered. */
export const OWN_PROXY_HISTORY = 8;

export const SPLIT_MODES = ["all", "sites", "exclude"];
export { OBFUSCATION_MODES };
export const DEVICE_IP_VERSIONS = ["auto", "ipv4", "ipv6"];
/** Address families the helper reports as actually used. */
export const IP_FAMILIES = ["ipv4", "ipv6"];
export const VPN_STATUSES = ["disconnected", "connecting", "connected", "error"];

export const BOOLEAN_SETTINGS = Object.keys(DEFAULT_SETTINGS).filter(
  (key) => typeof DEFAULT_SETTINGS[key] === "boolean"
);
const ENUM_SETTINGS = {
  splitMode: { values: SPLIT_MODES, message: "Unknown proxy mode." },
  obfuscation: { values: OBFUSCATION_MODES, message: "Unknown obfuscation mode." },
  deviceIpVersion: { values: DEVICE_IP_VERSIONS, message: "Unknown device IP version." },
};
const LOCATION_SETTINGS = ["entryCountry", "entryCity"];

/** A relay location code ("auto", a country code such as "se", a city code). */
export function isValidLocationCode(value) {
  return typeof value === "string" && /^[A-Za-z0-9_.-]{1,64}$/.test(value);
}

/** A TCP/UDP port number. */
export function isPort(value) {
  return Number.isInteger(value) && value > 0 && value <= 65535;
}

function isPlainObject(value) {
  return Boolean(value) && typeof value === "object" && !Array.isArray(value);
}

/**
 * Validate and normalise stored settings. Every known key gets a value of
 * the right type (falling back to its default), unknown keys are dropped and
 * invalid site rules are removed. Fails closed: a corrupted split mode
 * becomes "all", and a corrupted site list in "only selected" mode switches
 * to "all" rather than sending everything direct.
 */
export function normalizeSettings(raw) {
  const saved = isPlainObject(raw) ? raw : {};
  const settings = { ...DEFAULT_SETTINGS, sites: [] };
  for (const key of BOOLEAN_SETTINGS) {
    if (typeof saved[key] === "boolean") settings[key] = saved[key];
  }
  for (const [key, { values }] of Object.entries(ENUM_SETTINGS)) {
    if (values.includes(saved[key])) settings[key] = saved[key];
  }
  for (const key of LOCATION_SETTINGS) {
    if (isValidLocationCode(saved[key])) settings[key] = saved[key];
  }
  if (Array.isArray(saved.sites)) {
    settings.sites = normalizeSites(saved.sites);
  } else if (saved.sites !== undefined && settings.splitMode === "sites") {
    settings.splitMode = "all";
  }
  return settings;
}

/** A remembered list of our own proxy endpoints, de-duplicated and capped. */
export function rememberOwnProxy(list, endpoint) {
  const known = (Array.isArray(list) ? list : []).filter(isProxyEndpoint);
  if (!isProxyEndpoint(endpoint)) return known.slice(0, OWN_PROXY_HISTORY);
  const entry = { host: endpoint.host, port: endpoint.port };
  return [
    entry,
    ...known.filter((item) => item.host !== entry.host || item.port !== entry.port),
  ].slice(0, OWN_PROXY_HISTORY);
}

function normalizeVpn(raw, settings) {
  const saved = isPlainObject(raw) ? raw : {};
  const vpn = { ...DEFAULT_VPN, ...saved };
  if (!VPN_STATUSES.includes(vpn.status)) {
    // Unknown status: treat like a failed tunnel so the kill switch applies.
    vpn.status = "error";
    vpn.blocked = Boolean(settings.killSwitch || settings.lockdown);
  }
  if (typeof vpn.blocked !== "boolean") {
    vpn.blocked = Boolean(settings.killSwitch || settings.lockdown);
  }
  vpn.proxy = isProxyEndpoint(vpn.proxy)
    ? { host: vpn.proxy.host, port: vpn.proxy.port }
    : null;
  if (vpn.status === "connected" && !vpn.proxy) {
    // "Connected" without a usable proxy cannot be re-applied; reconcile
    // through the error path instead (kill switch blocks if enabled).
    vpn.status = "error";
    vpn.blocked = Boolean(settings.killSwitch || settings.lockdown);
  }
  if (!Number.isInteger(vpn.reconnectAttempt) || vpn.reconnectAttempt < 0) {
    vpn.reconnectAttempt = 0;
  }
  vpn.multihop = Boolean(vpn.multihop);
  vpn.quantumResistant = Boolean(vpn.quantumResistant);
  vpn.dnsBlockMask = Number.isInteger(vpn.dnsBlockMask) ? vpn.dnsBlockMask : 0;
  if (vpn.error !== null && typeof vpn.error !== "string") vpn.error = null;
  if (vpn.warning !== null && typeof vpn.warning !== "string") vpn.warning = null;
  if (!isObfuscationMethod(vpn.obfuscation)) vpn.obfuscation = null;
  if (!isObfuscationMode(vpn.obfuscationSetting)) vpn.obfuscationSetting = null;
  if (!isPort(vpn.obfuscationPort)) vpn.obfuscationPort = null;
  vpn.obfuscationFallback = vpn.obfuscationFallback === true;
  if (!IP_FAMILIES.includes(vpn.ipVersion)) vpn.ipVersion = null;
  if (typeof vpn.tunnelIpv6 !== "boolean") vpn.tunnelIpv6 = null;
  return vpn;
}

function normalizeSavedProxy(value, ownProxies) {
  if (!isPlainObject(value) || typeof value.mode !== "string") return null;
  // Never restore a configuration of ours as "the user's previous settings".
  if (looksLikeOurProxy(value, ownProxies)) return null;
  return value;
}

/**
 * Merge a state object read from chrome.storage over the defaults,
 * validating every field (see normalizeSettings).
 */
export function mergeStoredState(saved) {
  const raw = isPlainObject(saved) ? saved : {};
  const settings = normalizeSettings(raw.settings);
  const location = isPlainObject(raw.location) ? raw.location : {};
  const vpn = normalizeVpn(raw.vpn, settings);
  const ownProxies = rememberOwnProxy(raw.ownProxies, null);
  return {
    ...structuredClone(DEFAULT_STATE),
    account: isPlainObject(raw.account) ? raw.account : null,
    location: {
      country: isValidLocationCode(location.country) ? location.country : "auto",
      city: isValidLocationCode(location.city) ? location.city : "auto",
    },
    vpn,
    settings,
    proxyApplied: raw.proxyApplied === true,
    savedProxy: normalizeSavedProxy(raw.savedProxy, ownProxies),
    incognitoProxyApplied: raw.incognitoProxyApplied === true,
    savedIncognitoProxy: normalizeSavedProxy(raw.savedIncognitoProxy, ownProxies),
    incognitoError: typeof raw.incognitoError === "string" ? raw.incognitoError : null,
    ownProxies,
  };
}

/**
 * Validate a settings patch from the popup: only known keys, booleans must
 * be booleans, enumerated values must be known, location codes well formed
 * and every site rule valid. Throws an Error describing the first problem.
 */
export function validateSettingsPatch(patch) {
  if (!isPlainObject(patch)) throw new Error("Settings must be an object.");
  for (const [key, value] of Object.entries(patch)) {
    if (!Object.prototype.hasOwnProperty.call(DEFAULT_SETTINGS, key)) {
      throw new Error("Unknown setting: " + key);
    }
    if (BOOLEAN_SETTINGS.includes(key)) {
      if (typeof value !== "boolean") {
        throw new Error(`Setting "${key}" must be true or false.`);
      }
    } else if (ENUM_SETTINGS[key]) {
      if (!ENUM_SETTINGS[key].values.includes(value)) {
        throw new Error(ENUM_SETTINGS[key].message);
      }
    } else if (LOCATION_SETTINGS.includes(key)) {
      if (!isValidLocationCode(value)) throw new Error("Unknown relay location.");
    } else if (key === "sites") {
      const isList =
        Array.isArray(value) && value.every((item) => typeof item === "string");
      if (typeof value !== "string" && !isList) {
        throw new Error("Split tunneling rules must be text.");
      }
      const message = invalidSitesMessage(parseSites(value).invalid);
      if (message) throw new Error(message);
    }
  }
}

/**
 * Apply a settings patch from the popup. Returns the new settings object or
 * throws when the patch is invalid (see validateSettingsPatch) or the merged
 * result is. Does not mutate `current`.
 */
export function applySettingsPatch(current, patch) {
  validateSettingsPatch(patch);
  const next = { ...current, ...patch };
  if ("sites" in patch) next.sites = normalizeSites(patch.sites);
  // Also catches settings that were already invalid before this patch.
  for (const [key, { values, message }] of Object.entries(ENUM_SETTINGS)) {
    if (!values.includes(next[key])) throw new Error(message);
  }
  return next;
}

export function dnsBlockMask(settings) {
  return (
    (settings.blockAds ? 1 : 0) |
    (settings.blockTrackers ? 2 : 0) |
    (settings.blockMalware ? 4 : 0) |
    (settings.blockAdult ? 8 : 0) |
    (settings.blockGambling ? 16 : 0) |
    (settings.blockSocial ? 32 : 0)
  );
}

/**
 * Arguments for the helper's "connect" command. `obfuscationOverride` is the
 * value to send instead of the setting. "auto" is sent as "auto" only with
 * `helperAuto` (a helper that lists it in `obfuscation_methods`); older
 * helpers do not know it, so it is sent as "off" and the extension runs the
 * fallback itself.
 */
export function connectArgs(location, settings, obfuscationOverride, { helperAuto = false } = {}) {
  const obfuscation = obfuscationOverride || settings.obfuscation || "auto";
  return {
    country: location.country,
    city: location.city,
    prefer_local: Boolean(settings.preferLocal),
    quantum_resistant: Boolean(settings.quantumResistant),
    multihop: Boolean(settings.multihop),
    entry_country: settings.entryCountry || "auto",
    entry_city: settings.entryCity || "auto",
    obfuscation: obfuscation === "auto" && !helperAuto ? "off" : obfuscation,
    device_ip_version: settings.deviceIpVersion || "auto",
    dns_block_mask: dnsBlockMask(settings),
  };
}

export function isValidProfileId(value) {
  return typeof value === "string" && /^[A-Za-z0-9_-]{1,64}$/.test(value);
}

/**
 * True when a stored state predates per-profile isolation and was in use
 * (logged in, or not idle). Such a profile keeps the legacy "default" id.
 */
export function isLegacyState(saved) {
  return Boolean(
    saved &&
      (saved.account ||
        (saved.vpn && saved.vpn.status && saved.vpn.status !== "disconnected"))
  );
}
