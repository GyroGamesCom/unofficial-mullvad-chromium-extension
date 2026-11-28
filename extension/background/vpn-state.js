/**
 * Builders for the `state.vpn` object and labels derived from helper
 * results. Pure: no chrome.* access.
 */

import {
  isObfuscationMethod,
  isObfuscationMode,
  obfuscationMethodName,
} from "../shared/obfuscation.js";
import { DEFAULT_VPN, IP_FAMILIES, isPort } from "./settings.js";

/**
 * Helper (and extension) error codes caused by the chosen settings rather
 * than by the network. Retrying with the same settings cannot help, so they
 * never feed the automatic reconnect loop; the user has to change a setting
 * or the location.
 */
export const SETTINGS_ERROR_CODES = new Set([
  "OBFUSCATION_UNAVAILABLE",
  "UNKNOWN_OBFUSCATION",
  "OBFUSCATION_UNSUPPORTED", // extension-side: the installed helper lacks the mode
  // A forced "Device IP version" the network or the relay cannot provide.
  "IP_VERSION_UNAVAILABLE",
  "UNSUPPORTED_IP_VERSION", // the installed helper lacks the IP version setting
]);

export function isSettingsError(error) {
  return Boolean(error && SETTINGS_ERROR_CODES.has(error.code));
}

export function disconnectedVpn() {
  return { ...DEFAULT_VPN };
}

/** `state.vpn` after the helper reported a working tunnel. */
export function connectedVpn(result) {
  return {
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
    ...obfuscationState(result),
    dnsBlockMask: Number(result.dns_block_mask) || 0,
    dns: result.dns || null,
    // Kept in the stored shape for older stored states; no helper sends one.
    warning: null,
    ...ipVersionState(result),
  };
}

/**
 * Whether a helper `status` reply says the tunnel is down, and why.
 * Returns null only for a working tunnel: `status: "connected"` with no
 * `connected: false` and no `error` / `code` field. Anything else is a
 * tunnel that is not (or no longer) carrying traffic:
 *
 * - `connected: false`
 * - `status` missing, or any string other than "connected" (such as
 *   "disconnected", "error" or "failed")
 * - an `error` field: a string, or an object `{code, message, ...}`
 * - a `code` field (with an optional `message` next to it)
 *
 * Returns `{reason, code}`: the text to show and the error code, if any.
 */
export function tunnelDownReason(status) {
  if (!status || typeof status !== "object") {
    return { reason: "The helper sent no tunnel status.", code: null };
  }
  const error = status.error;
  if (error && typeof error === "object") {
    const code = typeof error.code === "string" && error.code ? error.code : null;
    return {
      reason: helperErrorMessage(code, error.message, error) || "The tunnel stopped unexpectedly.",
      code,
    };
  }
  if (typeof error === "string" && error) return { reason: error, code: null };
  if (typeof status.code === "string" && status.code) {
    return { reason: helperErrorMessage(status.code, status.message, status), code: status.code };
  }
  if (status.connected === false || status.status !== "connected") {
    const message = typeof status.message === "string" && status.message ? status.message : null;
    if (message) return { reason: message, code: null };
    return {
      reason:
        status.status === "disconnected" || status.status === undefined
          ? "The helper is no longer connected."
          : "The tunnel stopped unexpectedly.",
      code: null,
    };
  }
  return null;
}

/**
 * `obfuscation` (the method carrying traffic), `obfuscationSetting`,
 * `obfuscationPort` and `obfuscationFallback` from a helper `connect` or
 * `status` result. Older helpers send only `obfuscation`; the rest is then
 * unknown (null / false).
 */
export function obfuscationState(result) {
  const source = result && typeof result === "object" ? result : {};
  return {
    obfuscation: isObfuscationMethod(source.obfuscation) ? source.obfuscation : null,
    obfuscationSetting: isObfuscationMode(source.obfuscation_setting)
      ? source.obfuscation_setting
      : null,
    obfuscationPort: isPort(source.obfuscation_port) ? source.obfuscation_port : null,
    obfuscationFallback: source.obfuscation_fallback === true,
  };
}

/**
 * `ipVersion` / `tunnelIpv6` from a helper `connect` or `status` result.
 * Older helpers send neither field (or always "ipv4"); unknown is null.
 */
export function ipVersionState(result) {
  const source = result && typeof result === "object" ? result : {};
  return {
    ipVersion: IP_FAMILIES.includes(source.device_ip_version) ? source.device_ip_version : null,
    tunnelIpv6: typeof source.tunnel_ipv6 === "boolean" ? source.tunnel_ipv6 : null,
  };
}

const FAMILY_NAMES = { ipv4: "IPv4", ipv6: "IPv6" };

/**
 * Which family an IP_VERSION_UNAVAILABLE error is about and why. Uses the
 * helper's structured fields when it sends them: `family` ("ipv4" |
 * "ipv6"), `reason` ("route": this computer cannot reach that family;
 * "address": the relay or bridge has no such address) and `target`
 * ("relay" | "bridge"). Otherwise family and reason are read from the
 * English message, as older helpers only send that. `reason` is returned
 * as "no_route" | "no_address" | null.
 */
const REASONS = { route: "no_route", address: "no_address", no_route: "no_route", no_address: "no_address" };

export function ipVersionErrorDetail(extra, detail) {
  const source = extra && typeof extra === "object" ? extra : {};
  let family = FAMILY_NAMES[source.family] || null;
  let reason = REASONS[source.reason] || null;
  const target = source.target === "bridge" ? "bridge" : source.target === "relay" ? "relay" : null;
  if (!family) {
    family = /ipv6/i.test(detail) ? "IPv6" : /ipv4/i.test(detail) ? "IPv4" : null;
  }
  if (!reason) {
    reason = /route/i.test(detail) ? "no_route" : /address/i.test(detail) ? "no_address" : null;
  }
  return { family, reason, target };
}

/**
 * The text shown for a helper error. Errors about the IP version and the
 * anti-censorship mode get an explanation and what to change; every other
 * message is passed through. `extra` is the helper's error object, which
 * may carry structured fields next to `code` and `message`.
 */
export function helperErrorMessage(code, message, extra) {
  const detail = typeof message === "string" && message ? message : "";
  const withDetail = (text) => (detail ? `${text} (${detail})` : text);
  if (code === "IP_VERSION_UNAVAILABLE") {
    const { family, reason, target } = ipVersionErrorDetail(extra, detail);
    const which = family || "the chosen IP version";
    const what = target === "bridge" ? "Shadowsocks bridge" : "relay";
    let text;
    if (reason === "no_route") {
      text =
        `This network cannot reach the Mullvad ${what} over ${which}. ` +
        'Set "Device IP version" to Automatic in Settings, or use a network that has ' +
        (family || "it") +
        ".";
    } else if (reason === "no_address") {
      text =
        `The selected ${what} has no ${which} address. Choose another location, ` +
        'or set "Device IP version" to Automatic in Settings.';
    } else {
      text =
        `Cannot reach the Mullvad relay over ${which}. ` +
        'Set "Device IP version" to Automatic in Settings.';
    }
    return withDetail(text);
  }
  if (code === "UNSUPPORTED_IP_VERSION") {
    return withDetail(
      "The installed helper does not support this Device IP version. Update the " +
        'helper (0.9.0-rs or later) or set "Device IP version" to Automatic in Settings.'
    );
  }
  if (code === "OBFUSCATION_UNAVAILABLE") {
    return withDetail(
      "No relay in the selected location offers this anti-censorship method. Choose " +
        'another location, or set "Anti-censorship" to Automatic in Settings.'
    );
  }
  if (code === "UNKNOWN_OBFUSCATION") {
    return withDetail(
      "The installed helper does not know this anti-censorship mode. Update the helper, " +
        'or set "Anti-censorship" to Automatic in Settings.'
    );
  }
  return detail || "Native helper error.";
}

/**
 * The notification text after connecting: the route, plus a note when
 * "auto" had to fall back from plain WireGuard.
 */
export function connectedNotice(result, vpn) {
  const route = routeLabel(result);
  if (!vpn || !vpn.obfuscationFallback) return route;
  const how = vpn.obfuscation
    ? `plain WireGuard was blocked, using ${obfuscationMethodName(vpn.obfuscation)}`
    : "plain WireGuard needed a second relay";
  return `${route} (${how})`;
}

/** "Country, City" of the exit relay, prefixed by the entry for multihop. */
export function routeLabel(result) {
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
