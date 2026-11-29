/**
 * What the helper reports about its credential storage (system keychain /
 * credential store, or the protected-file fallback), and whether the saved
 * credentials are locked behind a pending or denied system prompt.
 *
 * In memory only: a restarted worker learns it again from the helper's
 * `ping`, `status` and `diagnose` replies. No chrome.* access, so it can be
 * unit-tested in Node.
 */

/**
 * After the helper reported the credentials as locked, automatic work
 * (reconnect attempts, account refreshes) does not ask it again for this
 * long. The helper itself waits 30 s after a denial before it shows the
 * system prompt again; asking sooner would only fail, asking in a loop
 * later would keep re-opening the prompt.
 */
export const CREDENTIAL_RETRY_MS = 30000;

/**
 * Upper bound for the helper's `retry_after_ms`, so a bogus value cannot
 * silence automatic recovery for longer than this.
 */
export const MAX_CREDENTIAL_RETRY_MS = 10 * 60 * 1000;

/**
 * The helper's `retry_after_ms` (on a CREDENTIALS_LOCKED error) as a
 * back-off in ms, or null when it sent none or nothing usable; then
 * CREDENTIAL_RETRY_MS applies.
 */
export function retryAfterMs(value) {
  if (typeof value !== "number" || !Number.isFinite(value) || value < 0) return null;
  return Math.min(Math.round(value), MAX_CREDENTIAL_RETRY_MS);
}

/** Helper commands that need the stored credentials (and may prompt). */
export const CREDENTIAL_COMMANDS = new Set([
  "login",
  "logout",
  "account",
  "use_app_device",
  "transfer_send",
  "detect_account",
  "devices",
  "revokeDevice",
  "connect",
]);

const lock = {
  locked: false,
  /** Date.now() of the latest CREDENTIALS_LOCKED answer, 0 when none. */
  lockedAt: 0,
  /** Back-off the helper asked for (`retry_after_ms`), or null for the default. */
  retryAfter: null,
  message: null,
};

/** Last `credential_storage` object from `diagnose` or `status`, or null. */
let storage = null;
/** True once a `status` reply carried `credential_storage` (newer helpers). */
let storageFromStatus = false;

export function credentialsLocked() {
  return lock.locked;
}

/**
 * The helper answered CREDENTIALS_LOCKED (`fresh`) or reported
 * `credentials_locked: true`. `retryAfter` is the error's `retry_after_ms`
 * (undefined / null: the default back-off). Returns true when the public
 * state changed.
 */
export function noteCredentialsLocked(message, fresh = true, now = Date.now(), retryAfter = null) {
  const changed = !lock.locked || (message && message !== lock.message);
  if (fresh || !lock.locked) {
    lock.lockedAt = now;
    lock.retryAfter = retryAfterMs(retryAfter);
  }
  lock.locked = true;
  if (message) lock.message = message;
  if (storage) storage = { ...storage, locked: true };
  return Boolean(changed);
}

/** The credentials are readable again. Returns true when that is news. */
export function noteCredentialsUnlocked() {
  const changed = lock.locked;
  lock.locked = false;
  lock.lockedAt = 0;
  lock.retryAfter = null;
  lock.message = null;
  if (storage && storage.locked) storage = { ...storage, locked: false };
  return changed;
}

/**
 * Record `credential_storage` from `diagnose` or (newer helpers) `status`.
 * Returns true when it changed.
 */
export function noteCredentialStorage(value, now = Date.now(), fromStatus = false) {
  if (!value || typeof value !== "object") return false;
  if (fromStatus) storageFromStatus = true;
  const next = {
    backend: typeof value.backend === "string" ? value.backend : null,
    preferred: typeof value.preferred === "string" ? value.preferred : null,
    state: typeof value.state === "string" ? value.state : null,
    locked: value.locked === true,
    detail: typeof value.detail === "string" ? value.detail : null,
    warning: typeof value.warning === "string" ? value.warning : null,
  };
  const changed = JSON.stringify(next) !== JSON.stringify(storage);
  storage = next;
  if (next.locked && !lock.locked) {
    noteCredentialsLocked(next.detail, false, now);
    return true;
  }
  if (!next.locked && lock.locked) {
    noteCredentialsUnlocked();
    return true;
  }
  return changed;
}

/** The back-off in force after the latest denial, in ms. */
export function credentialRetryMs() {
  return lock.retryAfter === null ? CREDENTIAL_RETRY_MS : lock.retryAfter;
}

/**
 * True while automatic work should leave the credential store alone: the
 * credentials are locked and the last denial is younger than the helper's
 * `retry_after_ms` (CREDENTIAL_RETRY_MS when it sent none). A user's
 * explicit retry ignores this.
 */
export function credentialCooldownActive(now = Date.now()) {
  return lock.locked && now - lock.lockedAt < credentialRetryMs();
}

/** The user asked to retry: allow the next automatic attempt right away. */
export function clearCredentialCooldown() {
  lock.lockedAt = 0;
}

/**
 * For publicState(): `{locked, message, storage, storageFromStatus}`.
 * `storageFromStatus` tells the popup that `status` keeps `storage` fresh,
 * so it need not ask for `diagnose` just for that.
 */
export function credentialsPublicState() {
  return {
    locked: lock.locked,
    message: lock.message,
    storage: storage ? { ...storage } : null,
    storageFromStatus,
  };
}

/** Forget everything (tests, logout). */
export function resetCredentialState() {
  noteCredentialsUnlocked();
  storage = null;
  storageFromStatus = false;
}
