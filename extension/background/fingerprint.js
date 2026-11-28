/**
 * Fingerprint protection (experimental): while the setting is on, one page
 * script (content/fingerprint.js, in the page's own world) reports common
 * values for language, time zone, screen and hardware and adds noise to
 * canvas, WebGL and audio readings, and one request header rule sends the
 * matching Accept-Language.
 *
 * Both follow the setting only. Chrome injects the script and applies the
 * header rule only on sites the extension has access to, so access that is
 * missing, granted for some sites or revoked later needs nothing here; the
 * popup asks for it. Nothing in the proxy, connection or lockdown code
 * depends on this module.
 */

import { setFingerprintStatus } from "./fingerprint-status.js";
import { ensureStateLoaded, state } from "./store.js";

/** The permission request for every site (an optional host permission). */
export const ALL_SITES = { origins: ["<all_urls>"] };

export const FINGERPRINT_SCRIPT_ID = "fingerprint";

export const FINGERPRINT_SCRIPT = {
  id: FINGERPRINT_SCRIPT_ID,
  js: ["content/fingerprint.js"],
  matches: ["<all_urls>"],
  world: "MAIN",
  runAt: "document_start",
  allFrames: true,
  // about:blank, data: and blob: frames get it from their creator's origin.
  matchOriginAsFallback: true,
  persistAcrossSessions: true,
};

/** The language list the page script reports, as a request header. */
export const ACCEPT_LANGUAGE = "en-US,en;q=0.9";

export const HEADER_RULE_ID = 1;

/** Every resource type, listed so that top-level pages are included too. */
export const RESOURCE_TYPES = [
  "main_frame",
  "sub_frame",
  "stylesheet",
  "script",
  "image",
  "font",
  "object",
  "xmlhttprequest",
  "ping",
  "csp_report",
  "media",
  "websocket",
  "webtransport",
  "webbundle",
  "other",
];

export const HEADER_RULE = {
  id: HEADER_RULE_ID,
  priority: 1,
  action: {
    type: "modifyHeaders",
    requestHeaders: [
      { header: "accept-language", operation: "set", value: ACCEPT_LANGUAGE },
    ],
  },
  condition: { resourceTypes: RESOURCE_TYPES },
};

function hasApi(namespace, ...methods) {
  return Boolean(namespace) && methods.every((name) => typeof namespace[name] === "function");
}

function errorText(error) {
  return (error && error.message) || String(error);
}

function samePaths(a, b) {
  const strip = (list) => (Array.isArray(list) ? list.map((item) => String(item).replace(/^\//, "")) : []);
  return JSON.stringify(strip(a)) === JSON.stringify(strip(b));
}

/** True when a registered script matches FINGERPRINT_SCRIPT in every field we set. */
export function sameScript(current) {
  if (!current || typeof current !== "object") return false;
  return Object.entries(FINGERPRINT_SCRIPT).every(([key, value]) => {
    if (key === "js") return samePaths(current.js, value);
    if (Array.isArray(value)) return JSON.stringify(current[key]) === JSON.stringify(value);
    return current[key] === value;
  });
}

function ruleShape(rule) {
  const action = (rule && rule.action) || {};
  const condition = (rule && rule.condition) || {};
  const headers = Array.isArray(action.requestHeaders) ? action.requestHeaders : [];
  return JSON.stringify({
    priority: rule && rule.priority,
    type: action.type,
    requestHeaders: headers.map((item) => [
      String(item && item.header).toLowerCase(),
      item && item.operation,
      item && item.value,
    ]),
    responseHeaders: Boolean(action.responseHeaders && action.responseHeaders.length),
    resourceTypes: [...(condition.resourceTypes || [])].sort(),
    // Any other condition narrows the rule.
    other: Object.keys(condition)
      .filter((key) => key !== "resourceTypes" && condition[key] !== undefined && condition[key] !== false)
      .sort(),
  });
}

/** True when a dynamic rule matches HEADER_RULE. */
export function sameRule(current) {
  return ruleShape(current) === ruleShape(HEADER_RULE);
}

/** Register, update or unregister the page script. Returns whether it is registered. */
async function reconcileScript(wanted) {
  const scripting = chrome.scripting;
  const ids = [FINGERPRINT_SCRIPT_ID];
  const found = await scripting.getRegisteredContentScripts({ ids });
  const current = (Array.isArray(found) ? found : []).find(
    (script) => script && script.id === FINGERPRINT_SCRIPT_ID
  );
  if (!wanted) {
    if (current) await scripting.unregisterContentScripts({ ids });
    return false;
  }
  if (!current) {
    await scripting.registerContentScripts([FINGERPRINT_SCRIPT]);
  } else if (!sameScript(current)) {
    await scripting.updateContentScripts([FINGERPRINT_SCRIPT]);
  }
  return true;
}

/** Add, replace or remove the Accept-Language rule. */
async function reconcileHeaderRule(wanted) {
  const dnr = chrome.declarativeNetRequest;
  const rules = await dnr.getDynamicRules();
  const current = (Array.isArray(rules) ? rules : []).find(
    (rule) => rule && rule.id === HEADER_RULE_ID
  );
  if (!wanted) {
    if (current) await dnr.updateDynamicRules({ removeRuleIds: [HEADER_RULE_ID] });
    return;
  }
  if (current && sameRule(current)) return;
  await dnr.updateDynamicRules({
    removeRuleIds: current ? [HEADER_RULE_ID] : [],
    addRules: [HEADER_RULE],
  });
}

/** "all", "some" or "none": the host access the extension holds. */
async function siteAccess() {
  const permissions = chrome.permissions;
  if (!hasApi(permissions, "contains")) return "none";
  if (await permissions.contains(ALL_SITES)) return "all";
  if (!hasApi(permissions, "getAll")) return "none";
  const all = await permissions.getAll();
  const origins = all && Array.isArray(all.origins) ? all.origins : [];
  return origins.length ? "some" : "none";
}

async function reconcileOnce() {
  if (typeof chrome === "undefined" || !hasApi(chrome.scripting, "getRegisteredContentScripts")) {
    return;
  }
  // Never act on the defaults: a permission event can arrive first.
  await ensureStateLoaded();
  const wanted = Boolean(state.settings && state.settings.fingerprintProtection);
  const errors = [];
  let registered = false;
  try {
    registered = await reconcileScript(wanted);
  } catch (error) {
    errors.push("page script: " + errorText(error));
  }
  if (hasApi(chrome.declarativeNetRequest, "getDynamicRules", "updateDynamicRules")) {
    try {
      await reconcileHeaderRule(wanted);
    } catch (error) {
      errors.push("language header: " + errorText(error));
    }
  }
  let access = "none";
  try {
    access = await siteAccess();
  } catch (error) {
    errors.push("site access: " + errorText(error));
  }
  const error = errors.join("; ");
  if (error) console.warn("fingerprint protection:", error);
  setFingerprintStatus({ registered, access, error });
}

let running = null;
let again = false;

/**
 * Bring the registered page script and header rule in line with the
 * setting as it is when the run starts. Writes only what differs.
 *
 * Single flight: a call while a run is in progress schedules one more run
 * (however many calls arrive) and returns the promise of the whole chain,
 * so the caller sees the latest setting applied. Never rejects; errors are
 * recorded in the status.
 */
export function reconcileFingerprintProtection() {
  if (running) {
    again = true;
    return running;
  }
  running = (async () => {
    try {
      do {
        again = false;
        try {
          await reconcileOnce();
        } catch (error) {
          console.warn("fingerprint protection:", error);
          setFingerprintStatus({ error: errorText(error) });
        }
      } while (again);
    } finally {
      running = null;
    }
  })();
  return running;
}

/**
 * Give back the access to every site. Called only when the user turns the
 * setting off, never from a reconcile: a permission granted in the prompt
 * can arrive before the setting is saved. Never rejects.
 */
export async function releaseSiteAccess() {
  try {
    if (typeof chrome === "undefined" || !hasApi(chrome.permissions, "remove")) return false;
    return Boolean(await chrome.permissions.remove(ALL_SITES));
  } catch (error) {
    console.warn("could not release site access", error);
    return false;
  }
}
