/**
 * What the installed helper says about itself in `ping` (and `diagnose`):
 * its version, the anti-censorship modes it accepts, its platform and its
 * optional features. Plus the browser's own platform as a fallback for
 * the time before the helper has answered.
 *
 * In memory only: learnt again after a worker restart, and forgotten when
 * the helper's port closes (the next port may start a different, updated
 * helper). No chrome.* access, so it can be unit-tested in Node.
 *
 * Helper fields used, all optional (older helpers send none of them):
 *   ping.version              string
 *   ping.obfuscation_methods  string[]  e.g. ["auto","off","shadowsocks","udp2tcp","quic","lwo"]
 *   ping.platform             "macos" | "linux" | "windows"
 *   ping.features             string[] such as ["detect_account", "app_device"]
 *                             (an object of booleans is accepted too)
 *   ping.transfer             number, the version of the "send this device to
 *                             another computer" commands (1); absent on
 *                             helpers without them
 */

import { helperObfuscationMethods, helperRunsAuto, supportedObfuscationModes } from "../shared/obfuscation.js";
import { appDeviceSupported, normalizePlatform, resolvePlatform } from "../shared/platform.js";

const EMPTY = {
  known: false,
  version: null,
  platform: null,
  obfuscationMethods: null,
  features: null,
  /** Version of the transfer commands (0: none), or null before `ping`. */
  transfer: null,
};

let info = { ...EMPTY };
/** Platform reported by chrome.runtime.getPlatformInfo(), or null. */
let browserPlatform = null;

function cleanFeatures(value) {
  if (Array.isArray(value)) {
    return value.filter((item) => typeof item === "string");
  }
  if (value && typeof value === "object") {
    const out = {};
    for (const [key, flag] of Object.entries(value)) {
      if (typeof flag === "boolean") out[key] = flag;
    }
    return out;
  }
  return null;
}

/** The transfer protocol version a `ping` result announces (0: none). */
function transferVersion(result) {
  if (typeof result.transfer === "number" && Number.isFinite(result.transfer) && result.transfer >= 1) {
    return Math.floor(result.transfer);
  }
  const features = result.features;
  if (Array.isArray(features) && features.includes("transfer")) return 1;
  if (features && typeof features === "object" && features.transfer === true) return 1;
  return 0;
}

/** Record a `ping` result. Returns true when the public state changed. */
export function noteHelperPing(result) {
  if (!result || typeof result !== "object") return false;
  const next = {
    known: true,
    version: typeof result.version === "string" ? result.version : null,
    platform: normalizePlatform(result.platform),
    obfuscationMethods: helperObfuscationMethods(result.obfuscation_methods),
    features: cleanFeatures(result.features),
    transfer: transferVersion(result),
  };
  const changed = JSON.stringify(next) !== JSON.stringify(info);
  info = next;
  return changed;
}

/**
 * Record what `diagnose` says. It lists `obfuscation_methods` too (and,
 * from helpers that report it, `platform`); it never makes an unknown
 * helper "known", since it does not carry every `ping` field.
 */
export function noteHelperDiagnose(result) {
  if (!result || typeof result !== "object") return false;
  const methods = helperObfuscationMethods(result.obfuscation_methods);
  const platform = normalizePlatform(result.platform);
  const next = {
    ...info,
    obfuscationMethods: methods || info.obfuscationMethods,
    platform: platform || info.platform,
  };
  const changed = JSON.stringify(next) !== JSON.stringify(info);
  info = next;
  return changed;
}

/** Record the browser's platform (`chrome.runtime.getPlatformInfo().os` mapped). */
export function noteBrowserPlatform(platform) {
  const next = normalizePlatform(platform);
  const changed = next !== browserPlatform;
  browserPlatform = next;
  return changed;
}

/** True once a `ping` reply from the current helper process was seen. */
export function helperInfoKnown() {
  return info.known;
}

/**
 * The helper answered a transfer command with UNKNOWN_COMMAND: it is
 * older than its `ping` suggested (or `ping` was not seen yet). Returns
 * true when the public state changed.
 */
export function noteTransferUnsupported() {
  const changed = info.transfer !== 0;
  info = { ...info, transfer: 0 };
  return changed;
}

/**
 * Whether the helper has the transfer commands: true, false, or null while
 * no `ping` reply was seen.
 */
export function helperTransferSupport() {
  if (info.transfer === null) return null;
  return info.transfer > 0;
}

/** The helper's `obfuscation_methods`, or null (older or unknown helper). */
export function helperMethods() {
  return info.obfuscationMethods;
}

/** The platform to word things for: the helper's, else the browser's. */
export function currentPlatform() {
  return resolvePlatform(info.platform, browserPlatform);
}

/** For publicState(). */
export function helperPublicState() {
  const platform = currentPlatform();
  return {
    known: info.known,
    version: info.version,
    platform,
    helperPlatform: info.platform,
    browserPlatform,
    obfuscationMethods: info.obfuscationMethods ? [...info.obfuscationMethods] : null,
    obfuscationModes: supportedObfuscationModes(info.obfuscationMethods),
    helperAuto: helperRunsAuto(info.obfuscationMethods),
    appDevice: appDeviceSupported(info.features, info.platform || platform),
    // "Send this device to another computer": true, false (older helper:
    // the popup asks to update it), or null while unknown.
    transfer: helperTransferSupport(),
  };
}

/** The helper process went away; the next one may be a different version. */
export function forgetHelperInfo() {
  const changed = info.known || info.obfuscationMethods !== null || info.transfer !== null;
  info = { ...EMPTY };
  return changed;
}

/** Forget everything (tests). */
export function resetHelperInfo() {
  info = { ...EMPTY };
  browserPlatform = null;
}
