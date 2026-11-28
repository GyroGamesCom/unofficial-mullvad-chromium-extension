/**
 * Persisted extension state (chrome.storage.local "state" and "profileId")
 * and its publication to the popup.
 *
 * `state` is one object for the whole life of the service worker. It is
 * filled from storage exactly once per worker start (ensureStateLoaded) and
 * never replaced afterwards: an async operation that is still running
 * (connect, reconnect, a settings change) keeps mutating the same object
 * that everyone else reads and persists, so no unpersisted change can be
 * lost to a reload. Every event entry point awaits ensureStateLoaded()
 * before touching `state`.
 */

import { credentialsPublicState } from "./credentials.js";
import { deviceInfoPublicState } from "./device-info.js";
import { fingerprintPublicState } from "./fingerprint-status.js";
import { helperPublicState } from "./helper-info.js";
import { session } from "./session.js";
import {
  DEFAULT_STATE,
  isLegacyState,
  isValidProfileId,
  mergeStoredState,
} from "./settings.js";

export const state = structuredClone(DEFAULT_STATE);

let stateLoaded = null;

let profileId = null;
let profileIdPromise = null;

export async function ensureProfileId() {
  if (profileId) return profileId;
  if (!profileIdPromise) {
    profileIdPromise = (async () => {
      const stored = await chrome.storage.local.get(["profileId", "state"]);
      let id = isValidProfileId(stored.profileId) ? stored.profileId : null;
      if (!id) {
        // Keep the first upgraded profile on the legacy global state so the
        // existing login/app-device setup keeps working. Fresh browser
        // profiles get an isolated state directory.
        id = isLegacyState(stored.state) ? "default" : crypto.randomUUID();
        await chrome.storage.local.set({ profileId: id });
      }
      profileId = id;
      return id;
    })();
  }
  return profileIdPromise;
}

/**
 * Load the persisted state into `state`, once per worker start. All callers
 * share the same promise, so concurrent entry points (onStartup and the
 * worker's own init, a popup message, an alarm) wait for one read and none
 * of them can overwrite changes another one already made.
 *
 * Nothing re-reads storage later: only this worker writes "state", so the
 * in-memory object is always at least as new as the stored one.
 */
export function ensureStateLoaded() {
  if (!stateLoaded) {
    stateLoaded = (async () => {
      let stored = null;
      try {
        stored = await chrome.storage.local.get("state");
      } catch (error) {
        console.warn("could not read the stored state", error);
      }
      if (stored && stored.state && typeof stored.state === "object") {
        // Fill the existing object in place: nothing has mutated it yet
        // (every entry point awaits this promise first), and keeping its
        // identity means no reference to it can ever go stale.
        const loaded = mergeStoredState(stored.state);
        for (const key of Object.keys(state)) delete state[key];
        Object.assign(state, loaded);
      }
    })();
  }
  return stateLoaded;
}

export async function persist() {
  await chrome.storage.local.set({ state });
}

export function publicState() {
  return {
    account: state.account,
    location: state.location,
    vpn: state.vpn,
    settings: state.settings,
    incognitoError: state.incognitoError || null,
    profileId: profileId || null,
    credentials: credentialsPublicState(),
    device: deviceInfoPublicState(),
    helper: helperPublicState(),
    // Fingerprint protection: page script registered, site access, error.
    fingerprint: fingerprintPublicState(),
    // What a running connection attempt is doing (see session.progress).
    progress: state.vpn.status === "connecting" ? session.progress : null,
  };
}

/** Push the current state to an open popup, if any. */
export function broadcast() {
  chrome.runtime.sendMessage({ type: "state", state: publicState() }).catch(() => {});
}
