/**
 * Text and display decisions for the popup. Pure: no DOM or chrome.* access.
 */

import { credentialStorageText } from "../shared/credentials.js";
import {
  LEGACY_OBFUSCATION_MODES,
  OBFUSCATION_MODES,
  fallbackSentence,
  obfuscationHelp,
  obfuscationLabel,
  obfuscationMethodName,
  obfuscationSuffix,
  unsupportedObfuscationMessage,
} from "../shared/obfuscation.js";
import { siteCovered } from "../shared/sites.js";

export function formatDate(value) {
  if (!value) return "—";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return "—";
  return date.toLocaleDateString(undefined, {
    year: "numeric",
    month: "short",
    day: "numeric",
  });
}

export function badgeFor(status, lockdown) {
  if (status === "disconnected" && lockdown) {
    return { text: "LOCK", cls: "error" };
  }
  if (status === "connected") return { text: "ON", cls: "on" };
  if (status === "connecting") return { text: "…", cls: "connecting" };
  if (status === "error") return { text: "!", cls: "error" };
  return { text: "OFF", cls: "off" };
}

/** One-line description of the relay route; `vpn` is state.vpn (may be null). */
export function relayDetail(relay, entryRelay, vpn) {
  if (!relay) return "Mullvad relay";
  const where = [relay.country, relay.city].filter(Boolean).join(", ");
  const latency =
    relay.latency_ms !== undefined && relay.latency_ms !== null
      ? " · " + Math.round(relay.latency_ms) + " ms"
      : "";
  const pq = vpn && vpn.quantumResistant ? " · PQ" : "";
  const suffix = vpn ? obfuscationSuffix(vpn.obfuscation) : "";
  const obfs = suffix ? " · " + suffix : "";
  const dns = vpn && vpn.dnsBlockMask ? " · DNS" : "";
  const host = relay.hostname || "Mullvad relay";
  const route = entryRelay
    ? `${entryRelay.hostname || "entry relay"} → ${host}`
    : host;
  return (where ? where + " · " : "") + route + latency + pq + obfs + dns;
}

/**
 * The "Keys stored in" line for the account box, from the helper's
 * `credential_storage` (null until diagnostics were loaded).
 */
export function credentialStorageLine(storage) {
  const text = credentialStorageText(storage);
  if (!text) return "—";
  return text.note ? `${text.label} · ${text.note}` : text.label;
}

export function profileLabel(profile) {
  return !profile
    ? "—"
    : profile === "default"
      ? "default (legacy)"
      : profile.slice(0, 8) + "…";
}

export function dnsBlockingLabel(settings) {
  const dnsLabels = [];
  if (settings.blockAds) dnsLabels.push("Ads");
  if (settings.blockTrackers) dnsLabels.push("Trackers");
  if (settings.blockMalware) dnsLabels.push("Malware");
  if (settings.blockGambling) dnsLabels.push("Gambling");
  if (settings.blockAdult) dnsLabels.push("Adult");
  if (settings.blockSocial) dnsLabels.push("Social");
  return dnsLabels.length ? dnsLabels.join(", ") : "Off";
}

export function splitHint(settings) {
  const sites = settings.sites || [];
  if (settings.splitMode === "all") {
    return "Whole browser goes through Mullvad.";
  } else if (settings.splitMode === "exclude") {
    return sites.length
      ? "These domains bypass Mullvad; everything else goes through it."
      : "Everything goes through Mullvad until you add exclusions.";
  }
  return sites.length
    ? "Only these domains go through Mullvad; everything else goes direct."
    : "No domains yet — browser traffic currently goes direct.";
}

/**
 * Time zone names that mean UTC itself, lower case. Decided by name, not by
 * offset: a zone such as Europe/London is at UTC+0 part of the year but
 * still names a region.
 */
const UTC_ZONE_NAMES = new Set([
  "utc", "etc/utc", "gmt", "etc/gmt", "uct", "etc/uct",
  "universal", "etc/universal", "zulu", "etc/zulu",
  "greenwich", "etc/greenwich", "gmt0", "etc/gmt0", "etc/gmt+0", "etc/gmt-0",
]);

export function isUtcZone(zone) {
  return typeof zone === "string" && UTC_ZONE_NAMES.has(zone.trim().toLowerCase());
}

/**
 * The "Browser time zone" line in Settings, from the zone the browser
 * reports (Intl resolvedOptions().timeZone; may be missing).
 */
export function timeZoneLine(zone) {
  const name = typeof zone === "string" ? zone.trim() : "";
  if (!name) return "Browser time zone: unknown";
  if (isUtcZone(name)) return "Browser time zone: UTC";
  return `Browser time zone: ${name} (not UTC)`;
}

/**
 * Whether `domain` currently uses the VPN under `mode`/`sites`, and which of
 * the two site buttons can change that.
 */
export function siteScope(domain, mode, sites) {
  const covered = siteCovered(domain, sites || []);
  if (mode === "all") {
    return { viaVpn: true, canUse: false, canBypass: true };
  } else if (mode === "sites") {
    return {
      viaVpn: Boolean(covered),
      canUse: !covered,
      canBypass: Boolean(covered),
    };
  }
  return { viaVpn: !covered, canUse: Boolean(covered), canBypass: !covered };
}

/**
 * The "IP versions" row: which families sites can use inside the tunnel
 * and how the relay is reached (while connected), or what the device can
 * do (otherwise). `device` is state.device ({hasIpv6}); either may be null.
 */
export function ipVersionLine(vpn, device) {
  if (vpn && vpn.status === "connected") {
    const parts = [];
    if (vpn.tunnelIpv6 === true) parts.push("sites IPv4 + IPv6");
    else if (vpn.tunnelIpv6 === false) parts.push("sites IPv4 only");
    if (vpn.ipVersion === "ipv6") parts.push("relay via IPv6");
    else if (vpn.ipVersion === "ipv4") parts.push("relay via IPv4");
    if (!parts.length) return "—";
    const text = parts.join(" · ");
    return text.charAt(0).toUpperCase() + text.slice(1);
  }
  const hasIpv6 = device ? device.hasIpv6 : null;
  if (hasIpv6 === true) return "IPv4 + IPv6";
  if (hasIpv6 === false) return "IPv4 only";
  return "—";
}

/**
 * A short explanation when the device has no IPv6 tunnel address, or null.
 * Shown as fine print in the account box, never as a warning or
 * notification: dual-stack sites still work over IPv4.
 */
export function ipv6Note(vpn, device, appMode) {
  const connected = Boolean(vpn && vpn.status === "connected");
  const missing = connected
    ? vpn.tunnelIpv6 === false
    : Boolean(device && device.hasIpv6 === false);
  if (!missing) return null;
  return (
    "This device has no IPv6 tunnel address, so sites that are only reachable " +
    "over IPv6 will not load; all other sites use IPv4 as usual. " +
    (appMode
      ? "The device belongs to the Mullvad app; it gets one when the app creates a new device and you use it here again."
      : "Logging out and in again creates a new device that has one.")
  );
}

/**
 * The status line while connected: route, and a note when "auto" had to
 * leave plain WireGuard.
 */
export function connectedDetail(vpn) {
  if (!vpn) return "Mullvad relay";
  const parts = [relayDetail(vpn.relay, vpn.entryRelay, vpn)];
  const fallback = fallbackSentence(vpn);
  if (fallback) parts.push(fallback);
  return parts.join(" · ");
}

/**
 * How long helper-side "auto" spends on plain WireGuard before it races
 * the anti-censorship methods (the helper's 12 s handshake timeout plus a
 * little set-up). Only used to word the progress; the helper does not
 * report its steps.
 */
export const AUTO_PLAIN_PHASE_MS = 13000;

function seconds(ms) {
  return Math.max(0, Math.floor(ms / 1000)) + " s";
}

/**
 * What the running attempt is doing, from `state.progress` (see the
 * service worker's session.progress), or null when unknown.
 */
export function progressText(progress, now) {
  if (!progress || typeof progress !== "object") return null;
  const started = Number(progress.startedAt) || now;
  const elapsed = seconds(now - started);
  if (progress.plan === "helper-auto") {
    if (now - started < AUTO_PLAIN_PHASE_MS) return `Trying plain WireGuard… ${elapsed}`;
    return (
      "Plain WireGuard has not connected yet; trying anti-censorship methods… " +
      `${elapsed} (this can take up to a minute)`
    );
  }
  if (progress.plan === "legacy-auto") {
    return progress.step === "bridge"
      ? `Direct connection failed; trying the Shadowsocks bridge… ${elapsed}`
      : `Trying direct WireGuard… ${elapsed}`;
  }
  if (progress.plan === "single") {
    return `Connecting with ${obfuscationMethodName(progress.method)}… ${elapsed}`;
  }
  return null;
}

/** The status line while connecting or reconnecting. */
export function connectingDetail(progress, now, { attempt = 0, blocked = false, lockdown = false } = {}) {
  const parts = [];
  if (attempt) parts.push(`Attempt ${attempt} of 3.`);
  const step = progressText(progress, now);
  if (step) parts.push(step);
  else if (!attempt) parts.push("Setting up a WireGuard tunnel for this browser.");
  if (lockdown) parts.push("Chrome is blocked until the tunnel is ready.");
  else if (blocked) parts.push("The kill switch keeps Chrome blocked until the tunnel is ready.");
  return parts.join(" ");
}

/**
 * The "Anti-censorship" options for the installed helper (`helper` is
 * state.helper): every mode, with the ones the helper does not list
 * disabled and marked, so a value an older helper would reject cannot be
 * chosen.
 */
export function obfuscationOptions(helper) {
  const modes =
    helper && Array.isArray(helper.obfuscationModes)
      ? helper.obfuscationModes
      : LEGACY_OBFUSCATION_MODES;
  const helperAuto = Boolean(helper && helper.helperAuto);
  const known = Boolean(helper && helper.known);
  return OBFUSCATION_MODES.map((mode) => {
    const supported = modes.includes(mode);
    let label = obfuscationLabel(mode);
    if (mode === "auto") {
      label = helperAuto ? "Automatic (try every method if blocked)" : "Automatic (direct, then Shadowsocks)";
    }
    if (!supported) label += known ? " — needs a newer helper" : " — helper not detected";
    return { value: mode, label, disabled: !supported };
  });
}

/** Help line under the "Anti-censorship" select for the chosen mode. */
export function obfuscationHelpText(mode, helper) {
  return obfuscationHelp(mode, Boolean(helper && helper.helperAuto));
}

/**
 * A warning when the saved mode is one the installed helper does not
 * support (the connect would be refused), else null.
 */
export function obfuscationWarning(mode, helper) {
  if (!helper || !helper.known || !Array.isArray(helper.obfuscationModes)) return null;
  if (helper.obfuscationModes.includes(mode)) return null;
  return unsupportedObfuscationMessage(mode);
}

/**
 * The warning under "Fingerprint protection" while it is on: missing site
 * access (the popup then offers "Allow site access") or a failed setup.
 * `fingerprint` is state.fingerprint; "" when there is nothing to say.
 */
export function fingerprintWarning(settings, fingerprint) {
  if (!settings || !settings.fingerprintProtection || !fingerprint) return "";
  if (fingerprint.access === "none") {
    return "Needs access to all sites. Without it, no site is protected.";
  }
  if (fingerprint.access === "some") {
    return "Only sites the extension can access are protected. Allow access to all sites to protect every site.";
  }
  if (fingerprint.error) {
    return "Fingerprint protection could not be set up: " + fingerprint.error;
  }
  return "";
}

/**
 * Two-letter country code of the exit relay: from its location code
 * ("se-got"), else its country code, else its host name ("se-got-wg-001").
 * Lower case, or null.
 */
export function exitCountryCode(relay) {
  if (!relay || typeof relay !== "object") return null;
  for (const source of [relay.location, relay.country_code, relay.hostname]) {
    const match = typeof source === "string" ? /^([a-z]{2})(?:-|$)/i.exec(source) : null;
    if (match) return match[1].toLowerCase();
  }
  return null;
}

/**
 * A hint while connected with fingerprint protection off, when websites can
 * still tell where the browser really is: the system time zone is not one
 * of the exit country's zones, or the language list holds more than one
 * language. Never names the zone or the languages. All inputs are passed
 * in: `timeZone` (canonical IANA name), `languages` (navigator.languages)
 * and `zonesForCountry(code)` (canonical zones of a country; an empty list
 * when unknown). "" when there is nothing to say.
 */
export function fingerprintHint({
  connected = false,
  enabled = false,
  relay = null,
  timeZone = null,
  languages = [],
  zonesForCountry = null,
} = {}) {
  if (!connected || enabled) return "";
  let zone = false;
  const country = exitCountryCode(relay);
  if (country && timeZone && typeof zonesForCountry === "function") {
    const zones = zonesForCountry(country);
    zone = Array.isArray(zones) && zones.length > 0 && !zones.includes(timeZone);
  }
  const bases = new Set(
    (Array.isArray(languages) ? languages : [])
      .map((tag) => String(tag).split("-")[0].toLowerCase())
      .filter(Boolean)
  );
  const language = bases.size > 1;
  if (!zone && !language) return "";
  const what = zone && language
    ? "a time zone and a language list"
    : zone
      ? "a time zone"
      : "a language list";
  return (
    `Websites can see ${what} that may not match the VPN location. ` +
    "Fingerprint protection in Settings reports UTC and English instead."
  );
}
