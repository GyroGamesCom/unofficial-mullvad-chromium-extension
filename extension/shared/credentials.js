/**
 * Plain-language wording for the helper's credential storage, shared by
 * the service worker and the popup. Pure: no chrome.* access.
 *
 * The helper reports a backend id: "macos-keychain", "windows-credential-
 * manager", "linux-secret-service", or "file" for the protected-file fallback. Only a backend the
 * helper actually reports is named; anything else is called the system
 * keychain / credential store.
 */

const BACKEND_NAMES = {
  "macos-keychain": "macOS Keychain",
  "windows-credential-manager": "Windows Credential Manager",
  "linux-secret-service": "Secret Service keyring",
};

/** The usual store of each platform, for wording before the helper says. */
const PLATFORM_STORES = {
  macos: "macos-keychain",
  windows: "windows-credential-manager",
  linux: "linux-secret-service",
};

/** Human name of a credential-store backend id, platform-neutral by default. */
export function credentialStoreName(backend) {
  return BACKEND_NAMES[backend] || "system keychain / credential store";
}

/** The store the helper wants to use (or uses), from `credential_storage`. */
function preferredStore(storage) {
  if (!storage) return null;
  if (storage.preferred && storage.preferred !== "file") return storage.preferred;
  if (storage.backend && storage.backend !== "file") return storage.backend;
  return null;
}

/**
 * What to tell the user while the saved credentials are locked behind a
 * pending or denied system prompt. `platform` ("macos" | "linux" |
 * "windows" | null) names the usual store when the helper did not say.
 */
export function credentialsLockedText(storage, platform = null) {
  const store = preferredStore(storage) || PLATFORM_STORES[platform] || null;
  const where = BACKEND_NAMES[store] || "system keychain";
  return `Allow access in the ${where} prompt, then retry.`;
}

/**
 * Display text for diagnose's `credential_storage`:
 * `{label, note, warning, detail}`, or null when unknown.
 *
 * - label:   where the keys are, e.g. "macOS Keychain" or
 *            "protected file (fallback)"
 * - note:    short state remark ("waiting for access", "macOS Keychain not
 *            available"), or ""
 * - warning: the helper's warning, if any
 * - detail:  the helper's technical detail (for a tooltip), if any
 */
export function credentialStorageText(storage) {
  if (!storage || typeof storage !== "object" || !storage.backend) return null;
  const label =
    storage.backend === "file"
      ? "protected file (fallback)"
      : credentialStoreName(storage.backend);
  const preferred = preferredStore(storage);
  let note = "";
  if (storage.locked || storage.state === "pending") {
    note = "waiting for access";
  } else if (storage.state === "unavailable") {
    note = (preferred ? credentialStoreName(preferred) : "credential store") + " not available";
  } else if (storage.state === "disabled" && storage.backend === "file") {
    note = "credential store not used";
  }
  return {
    label,
    note,
    warning: typeof storage.warning === "string" && storage.warning ? storage.warning : null,
    detail: typeof storage.detail === "string" && storage.detail ? storage.detail : null,
  };
}
