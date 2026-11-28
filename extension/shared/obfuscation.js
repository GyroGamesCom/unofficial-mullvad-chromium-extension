/**
 * Anti-censorship (obfuscation) modes: names, help text, what the installed
 * helper supports and how a setting is turned into `connect` requests.
 * Shared by the service worker and the popup. Pure: no chrome.* access.
 *
 * Helpers that know the newer methods list them in `ping` / `diagnose` as
 * `obfuscation_methods` (e.g. ["auto", "off", "shadowsocks", "udp2tcp",
 * "quic", "lwo"]). Older helpers send no list and accept only "off" and
 * "shadowsocks"; for them "auto" is run by the extension itself (a direct
 * attempt, then a Shadowsocks bridge).
 */

/** Every value of the "obfuscation" setting, in menu order. */
export const OBFUSCATION_MODES = ["auto", "off", "shadowsocks", "udp2tcp", "quic", "lwo"];

/** Values every helper accepts ("auto" is emulated for older helpers). */
export const LEGACY_OBFUSCATION_MODES = ["auto", "off", "shadowsocks"];

/** Methods that can carry traffic (`obfuscation` in connect / status). */
export const OBFUSCATION_METHODS = ["shadowsocks", "udp2tcp", "quic", "lwo"];

const MODE_INFO = {
  auto: {
    label: "Automatic",
    help:
      "Tries plain WireGuard first. If it is blocked, tries every anti-censorship " +
      "method and keeps the first that works; this can take up to a minute.",
    legacyHelp:
      "Tries plain WireGuard first, then a Shadowsocks bridge if WireGuard is blocked.",
  },
  off: {
    label: "Off (plain WireGuard)",
    help: "Fastest. Use it on networks that do not block VPNs.",
  },
  shadowsocks: {
    label: "Shadowsocks",
    help:
      "Wraps WireGuard in Shadowsocks (served by the relay itself; older helpers use " +
      "a bridge server). Helps where WireGuard traffic is recognised and blocked.",
  },
  udp2tcp: {
    label: "UDP-over-TCP",
    help:
      "Carries WireGuard over TCP (port 80, 443 or 5001). Helps when UDP is blocked; " +
      "slower on lossy networks.",
  },
  quic: {
    label: "QUIC",
    help:
      "Disguises the tunnel as HTTP/3 web traffic on UDP port 443. Helps where only " +
      "web traffic is allowed.",
  },
  lwo: {
    label: "LWO (lightweight)",
    help:
      "Scrambles WireGuard's headers with almost no overhead. Helps against simple " +
      "WireGuard detection; not every location offers it.",
  },
};

/** Short names of the methods, for the status line and notifications. */
const METHOD_NAMES = {
  shadowsocks: "Shadowsocks",
  udp2tcp: "UDP-over-TCP",
  quic: "QUIC",
  lwo: "LWO",
};

/** Route suffixes shown after the relay in the status line. */
const METHOD_SUFFIXES = {
  shadowsocks: "SS",
  udp2tcp: "TCP",
  quic: "QUIC",
  lwo: "LWO",
};

export function isObfuscationMode(value) {
  return OBFUSCATION_MODES.includes(value);
}

export function isObfuscationMethod(value) {
  return OBFUSCATION_METHODS.includes(value);
}

/**
 * The helper's `obfuscation_methods` as a clean list, or null when the
 * helper did not send one (an older helper).
 */
export function helperObfuscationMethods(value) {
  if (!Array.isArray(value)) return null;
  return value
    .filter((item) => typeof item === "string")
    .map((item) => item.trim().toLowerCase())
    .filter((item, index, list) => item && list.indexOf(item) === index);
}

/** True when the helper runs "auto" itself (one `connect` call). */
export function helperRunsAuto(methods) {
  return Array.isArray(methods) && methods.includes("auto");
}

/**
 * Setting values that can be used with a helper that lists `methods`
 * (null: older or unknown helper). "auto", "off" and "shadowsocks" always
 * work; the others only when the helper lists them.
 */
export function supportedObfuscationModes(methods) {
  const listed = Array.isArray(methods) ? methods : [];
  return OBFUSCATION_MODES.filter(
    (mode) => LEGACY_OBFUSCATION_MODES.includes(mode) || listed.includes(mode)
  );
}

/**
 * How to connect for the setting `mode` with a helper that lists `methods`:
 *
 * - `{kind: "helper-auto"}`: one `connect` with `obfuscation: "auto"`;
 * - `{kind: "legacy-auto"}`: `off`, then `shadowsocks` on a tunnel failure;
 * - `{kind: "single", value}`: one `connect` with that value;
 * - `{kind: "unsupported", value}`: the helper would reject it; send nothing.
 */
export function obfuscationPlan(mode, methods) {
  const setting = isObfuscationMode(mode) ? mode : "auto";
  if (setting === "auto") {
    return helperRunsAuto(methods) ? { kind: "helper-auto" } : { kind: "legacy-auto" };
  }
  if (supportedObfuscationModes(methods).includes(setting)) {
    return { kind: "single", value: setting };
  }
  return { kind: "unsupported", value: setting };
}

/** Menu label of a setting value. */
export function obfuscationLabel(mode) {
  return (MODE_INFO[mode] && MODE_INFO[mode].label) || String(mode || "");
}

/** One-line help for a setting value (`helperAuto`: helper-side "auto"). */
export function obfuscationHelp(mode, helperAuto = true) {
  const info = MODE_INFO[mode];
  if (!info) return "";
  if (mode === "auto" && !helperAuto) return info.legacyHelp;
  return info.help;
}

/** Human name of the method carrying traffic ("plain WireGuard" for none). */
export function obfuscationMethodName(method) {
  return METHOD_NAMES[method] || "plain WireGuard";
}

/** Status-line suffix for the method in use, e.g. "QUIC", or "". */
export function obfuscationSuffix(method) {
  return METHOD_SUFFIXES[method] || "";
}

/**
 * Sentence telling the user that "auto" had to leave plain WireGuard, or
 * null when no fallback happened.
 */
export function fallbackSentence(vpn) {
  if (!vpn || vpn.obfuscationFallback !== true) return null;
  const name = obfuscationMethodName(vpn.obfuscation);
  return vpn.obfuscation
    ? `Plain WireGuard was blocked; connected with ${name}.`
    : "Plain WireGuard did not answer on the first relay; connected through another relay.";
}

/** The message for a setting the installed helper does not support. */
export function unsupportedObfuscationMessage(mode) {
  return (
    `The installed helper does not support ${obfuscationLabel(mode)}. Update the helper, ` +
    'or choose another "Anti-censorship" mode in Settings.'
  );
}
