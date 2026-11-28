/**
 * Native messaging client for the mullvad-browser-host helper.
 *
 * Requests are {id, cmd, args, profile_id}; replies are
 * {id, ok, result} or {id, ok: false, error: {code, message}}.
 * The open port also keeps the service worker alive while connected.
 *
 * The helper handles one request at a time and answers in order. A frame it
 * cannot use (not JSON, not an object, too large) is answered with
 * `id: null`; that reply belongs to the oldest request still waiting here.
 */

import {
  CREDENTIAL_COMMANDS,
  noteCredentialStorage,
  noteCredentialsLocked,
  noteCredentialsUnlocked,
} from "./credentials.js";
import { noteDiagnose } from "./device-info.js";
import {
  currentPlatform,
  forgetHelperInfo,
  noteHelperDiagnose,
  noteHelperPing,
} from "./helper-info.js";
import { helperMissingText } from "../shared/platform.js";
import { broadcast, ensureProfileId } from "./store.js";
import { helperErrorMessage } from "./vpn-state.js";

export const HOST_NAME = "net.mullvad.browser_vpn";

/**
 * Largest request this client sends, in bytes of UTF-8 JSON. The helper
 * accepts up to 16 MiB; every real request is a few hundred bytes, so this
 * leaves a wide margin and catches a runaway argument before it reaches the
 * helper.
 */
export const MAX_REQUEST_BYTES = 1024 * 1024;

let port = null;
let pending = new Map();
let nextRequestId = 1;
let disconnectHandler = null;

/**
 * Register the callback run after the helper's port closes and every
 * pending request has been rejected. Set once at worker start-up; it lives
 * here as a callback so this module does not import the connection logic.
 */
export function setNativeDisconnectHandler(handler) {
  disconnectHandler = handler;
}

function ensurePort() {
  if (port) return port;
  try {
    port = chrome.runtime.connectNative(HOST_NAME);
  } catch (error) {
    port = null;
    const err = new Error(helperMissingText(currentPlatform()) + " (" + error.message + ")");
    err.code = "HELPER_MISSING";
    throw err;
  }
  // Ignore a port that resetNativePort() already let go of.
  const current = port;
  current.onMessage.addListener((message) => {
    if (port === current) onNativeMessage(message);
  });
  current.onDisconnect.addListener(() => {
    if (port === current) onNativeDisconnect();
  });
  return current;
}

/**
 * An Error for a helper error object `{code, message, ...}`. Optional
 * structured fields are kept on the Error: `family` and `reason` (on
 * IP_VERSION_UNAVAILABLE) and `retryAfterMs` (`retry_after_ms`, on
 * CREDENTIALS_LOCKED).
 */
function helperError(error) {
  const detail = error && typeof error === "object" ? error : {};
  const err = new Error(helperErrorMessage(detail.code, detail.message, detail));
  err.code = detail.code || "ERROR";
  if (typeof detail.family === "string") err.family = detail.family;
  if (typeof detail.reason === "string") err.reason = detail.reason;
  if (typeof detail.retry_after_ms === "number") err.retryAfterMs = detail.retry_after_ms;
  return err;
}

/**
 * Keep the credential lock state (and the device's IPv6 capability from
 * `diagnose`) in step with what the helper says.
 */
function trackCredentials(cmd, message) {
  let changed = false;
  if (message.ok) {
    const result = message.result;
    if (result && typeof result === "object") {
      if ((cmd === "diagnose" || cmd === "status") && result.credential_storage) {
        // Newer helpers report the store in `status` too.
        changed = noteCredentialStorage(result.credential_storage, Date.now(), cmd === "status");
      } else if (typeof result.credentials_locked === "boolean") {
        changed = result.credentials_locked
          ? noteCredentialsLocked(null, false)
          : noteCredentialsUnlocked();
      }
    }
    if (CREDENTIAL_COMMANDS.has(cmd) && !(result && result.credentials_locked === true)) {
      // The command needed the credentials and got them.
      changed = noteCredentialsUnlocked() || changed;
    }
  } else if (message.error && message.error.code === "CREDENTIALS_LOCKED") {
    changed = noteCredentialsLocked(
      message.error.message,
      true,
      Date.now(),
      message.error.retry_after_ms
    );
  }
  if (cmd === "diagnose" && message.ok && noteDiagnose(message.result)) changed = true;
  if (cmd === "diagnose" && message.ok && noteHelperDiagnose(message.result)) changed = true;
  if (cmd === "ping" && message.ok && noteHelperPing(message.result)) changed = true;
  if (changed) broadcast();
}

function onNativeMessage(message) {
  if (!message || typeof message !== "object") return;

  if (message.id === null || message.id === undefined) {
    // The helper could not read one of our frames. It answers in order, so
    // the frame was the oldest request that is still waiting.
    console.warn(
      "native helper rejected a request:",
      (message.error && message.error.code) || "no code",
      (message.error && message.error.message) || ""
    );
    const oldest = pending.entries().next();
    if (oldest.done || message.ok) return;
    const [id, entry] = oldest.value;
    pending.delete(id);
    clearTimeout(entry.timer);
    entry.reject(helperError(message.error));
    return;
  }

  const entry = pending.get(message.id);
  if (!entry) return;
  pending.delete(message.id);
  clearTimeout(entry.timer);
  try {
    trackCredentials(entry.cmd, message);
  } catch (error) {
    console.warn("could not track credential state", error);
  }
  if (message.ok) {
    entry.resolve(message.result);
  } else {
    entry.reject(
      helperError(message.error || { code: "ERROR", message: "Unknown helper error." })
    );
  }
}

function rejectAllPending(makeError) {
  const entries = pending;
  pending = new Map();
  for (const [, entry] of entries) {
    clearTimeout(entry.timer);
    entry.reject(makeError());
  }
}

function onNativeDisconnect() {
  const runtimeError = chrome.runtime.lastError;
  port = null;
  forgetHelperInfo();
  const reason = runtimeError && runtimeError.message ? runtimeError.message : "";
  // Chrome says "Specified native messaging host not found." when the
  // helper is not installed (or its manifest is missing).
  const missing = /not found/i.test(reason);
  rejectAllPending(() => {
    const error = new Error(
      missing
        ? helperMissingText(currentPlatform()) + " (" + reason + ")"
        : "Native helper disconnected" + (reason ? ": " + reason : ".")
    );
    if (missing) error.code = "HELPER_MISSING";
    return error;
  });
  if (disconnectHandler) disconnectHandler();
}

/**
 * Close the helper's port on purpose: Chrome then stops the helper
 * process, which ends any connection attempt it is still running. Used to
 * cancel a long `connect` (the helper answers one request at a time, so a
 * `disconnect` request would only run after it). Every waiting request
 * fails with `code` ("CANCELLED" by default). The disconnect handler is not
 * called: this was not an unexpected loss. Returns true when a port was open.
 */
export function resetNativePort(message = "Cancelled.", code = "CANCELLED") {
  const open = port;
  port = null;
  forgetHelperInfo();
  if (open) {
    try {
      open.disconnect();
    } catch (error) {
      console.warn("could not close the native port", error);
    }
  }
  rejectAllPending(() => {
    const error = new Error(message);
    error.code = code;
    return error;
  });
  return Boolean(open);
}

/** Size in bytes of `value` as the UTF-8 JSON Chrome sends to the helper. */
export function encodedSize(value) {
  return new TextEncoder().encode(JSON.stringify(value)).length;
}

export function nativeRequest(cmd, args = {}, timeoutMs = 60000) {
  return (async () => {
    const pid = await ensureProfileId();
    return new Promise((resolve, reject) => {
      const id = nextRequestId++;
      const request = { id, cmd, args, profile_id: pid };
      let size;
      try {
        size = encodedSize(request);
      } catch (error) {
        const err = new Error("Could not encode the request to the native helper.");
        err.code = "INVALID_MESSAGE";
        reject(err);
        return;
      }
      if (size > MAX_REQUEST_BYTES) {
        const err = new Error(
          `The request to the native helper is too large (${size} bytes; the limit is ${MAX_REQUEST_BYTES}).`
        );
        err.code = "MESSAGE_TOO_LARGE";
        reject(err);
        return;
      }
      let connection;
      try {
        connection = ensurePort();
      } catch (error) {
        reject(error);
        return;
      }
      const timer = setTimeout(() => {
        pending.delete(id);
        const error = new Error("The native helper did not answer in time.");
        error.code = "TIMEOUT";
        reject(error);
      }, timeoutMs);
      pending.set(id, { resolve, reject, timer, cmd });
      try {
        connection.postMessage(request);
      } catch (error) {
        clearTimeout(timer);
        pending.delete(id);
        reject(new Error("Could not talk to the native helper: " + error.message));
      }
    });
  })();
}
