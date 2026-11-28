/**
 * What the last fingerprint-protection reconcile found (see fingerprint.js):
 * whether the page script is registered, how much site access the extension
 * has, and the last error.
 *
 * In memory only: every worker start reconciles again. No imports and no
 * chrome.* access, so it can be unit-tested in Node.
 */

/** "all" (every site), "some" (some sites only) or "none". */
export const SITE_ACCESS = ["all", "some", "none"];

let status = { registered: false, access: "none", error: "" };

/** Record what a reconcile found. Unknown fields are ignored. */
export function setFingerprintStatus(next) {
  if (!next || typeof next !== "object") return;
  status = {
    registered: typeof next.registered === "boolean" ? next.registered : status.registered,
    access: SITE_ACCESS.includes(next.access) ? next.access : status.access,
    error: typeof next.error === "string" ? next.error : status.error,
  };
}

/** For publicState(): a copy of `{registered, access, error}`. */
export function fingerprintPublicState() {
  return { ...status };
}

/** Forget everything (tests). */
export function resetFingerprintStatus() {
  status = { registered: false, access: "none", error: "" };
}
