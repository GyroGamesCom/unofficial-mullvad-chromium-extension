/**
 * Install, browser start-up, worker start-up and the watchdog alarm.
 */

import { scheduleReconnect, syncStatus } from "./connection.js";
import { setupContextMenus } from "./context-menus.js";
import { reconcileFingerprintProtection } from "./fingerprint.js";
import { applyDisconnectedProxyState, enforceIdleProxyState } from "./lockdown.js";
import { platformFromBrowserOs } from "../shared/platform.js";
import { noteBrowserPlatform } from "./helper-info.js";
import { applyBlockedProxy, clearProxy } from "./proxy.js";
import { clearReconnectTimer, session } from "./session.js";
import { broadcast, ensureStateLoaded, persist, state } from "./store.js";
import { setBadge } from "./ui.js";
import { disconnectedVpn } from "./vpn-state.js";

export const WATCHDOG_ALARM = "watchdog";

function ensureWatchdogAlarm() {
  chrome.alarms.create(WATCHDOG_ALARM, { periodInMinutes: 0.5 });
}

async function watchdogCheck() {
  if (state.vpn.status === "connected" || state.vpn.status === "connecting") {
    await syncStatus();
  } else {
    await enforceIdleProxyState();
  }
}

/**
 * chrome.runtime.onInstalled listener. A fresh install starts disconnected.
 * An update of the extension (or of the browser) ended the old worker and
 * its helper, so it is handled like a browser start: an interrupted tunnel
 * is restored (auto-reconnect) or kept blocked (kill switch), and a
 * deliberate disconnect stays disconnected.
 */
export async function onInstalled(details) {
  // Noted before any await, so a start-up decision already running sees it.
  if (details && details.reason === "update") extensionUpdated = true;
  await ensureStateLoaded();
  setupContextMenus();
  if (details && details.reason && details.reason !== "install") {
    await handleSessionStart();
    return;
  }
  session.desiredConnected = false;
  session.reconnecting = false;
  clearReconnectTimer();
  await applyDisconnectedProxyState();
  await persist();
  ensureWatchdogAlarm();
}

/** Shown when a browser restart or an update ended the tunnel under the kill switch. */
export const RESTART_INTERRUPTED_TEXT =
  "The VPN was interrupted by a browser restart or an update. Reconnect, or unblock traffic.";

/**
 * True when the persisted state says a tunnel was wanted when this worker
 * last ran: connected, connecting, or already failed closed. A deliberate
 * disconnect leaves "disconnected" (or an unblocked "error") behind.
 */
function wasInterrupted() {
  return (
    state.vpn.status === "connected" ||
    state.vpn.status === "connecting" ||
    (state.vpn.status === "error" && Boolean(state.vpn.blocked))
  );
}

/**
 * Fail closed after the tunnel was ended from outside (browser restart,
 * update): the blocking configuration replaces whatever Chrome restored
 * (the old tunnel's port, or an earlier block) without ever clearing it in
 * between, and the popup offers "Unblock traffic" and "Retry VPN".
 */
async function blockAfterInterruption(text) {
  const keepError = state.vpn.status === "error" && state.vpn.error;
  // The state first, so nothing running meanwhile sees a "connected" tunnel.
  state.vpn = {
    ...disconnectedVpn(),
    status: "error",
    relay: state.vpn.relay,
    error: keepError ? state.vpn.error : text,
    blocked: true,
  };
  setBadge("error");
  try {
    await applyBlockedProxy(false);
  } catch (error) {
    // enforceIdleProxyState() retries while proxyApplied is false.
    console.warn("could not block traffic after the tunnel was interrupted", error);
  }
  await persist();
  broadcast();
}

/**
 * chrome.storage.session key set by the first worker of a browser (or
 * extension) session. chrome.storage.session lives in memory: it is empty
 * after a browser restart and after the extension was reloaded or updated,
 * and it survives the worker being stopped and started again in between.
 */
export const SESSION_MARKER = "sessionStarted";

let sessionStart = null;
/**
 * Set by onInstalled for an extension update: that is not a browser start,
 * so "Connect on browser start" does not apply (an interrupted tunnel is
 * still restored or kept blocked).
 */
let extensionUpdated = false;

/**
 * True for the first worker of this browser / extension session. The
 * helper of the previous session ran as a child of the previous browser
 * process and is gone, so a stored "connected" state is stale.
 */
async function firstWorkerOfSession() {
  try {
    const area = chrome.storage && chrome.storage.session;
    if (!area) return false;
    const stored = await area.get(SESSION_MARKER);
    return !(stored && stored[SESSION_MARKER]);
  } catch (error) {
    return false;
  }
}

async function markSessionStarted() {
  try {
    const area = chrome.storage && chrome.storage.session;
    if (area) await area.set({ [SESSION_MARKER]: true });
  } catch (error) {
    // Without session storage only onStartup runs the start-up path.
  }
}

/**
 * The start-up decision, once per worker: onStartup and the worker's own
 * init() (when it is the first worker of the session) share it, so their
 * order does not matter and neither can undo the other.
 */
function handleSessionStart() {
  if (!sessionStart) sessionStart = restoreAfterStart();
  return sessionStart;
}

/** Forget that this worker handled the session start (tests). */
export function forgetSessionStart() {
  sessionStart = null;
  extensionUpdated = false;
}

/** chrome.runtime.onStartup listener: restore or auto-start the tunnel. */
export async function onStartup() {
  await ensureStateLoaded();
  await handleSessionStart();
}

/**
 * Restore or auto-start the tunnel after a browser start, or fail closed.
 *
 * Chrome keeps the extension's proxy setting (scope "regular") on disk and
 * applies it again when the profile loads, before this worker runs and
 * before restored tabs load. After a restart that is the old tunnel's
 * SOCKS5 port, now without a helper behind it: requests fail rather than
 * go direct. This function replaces it with the blocking configuration
 * (kill switch, lockdown) without clearing it first, so there is no moment
 * in which tabs load directly; only without the kill switch is the user's
 * own connection restored.
 */
async function restoreAfterStart() {
  setupContextMenus();
  clearReconnectTimer();
  session.reconnecting = false;
  session.reconnectAttempts = 0;

  const loggedIn = Boolean(state.account && state.account.logged_in);
  const previousActive = wasInterrupted();
  const shouldRestore =
    loggedIn && state.settings.autoReconnect && previousActive;
  const shouldAutoConnect = loggedIn && state.settings.autoConnect && !extensionUpdated;
  const shouldStart = shouldRestore || shouldAutoConnect;

  if (shouldStart) {
    state.vpn = {
      status: "connecting",
      relay: state.vpn.relay,
      proxy: state.vpn.proxy,
      error: null,
      blocked: Boolean(state.settings.killSwitch || state.settings.lockdown),
      reconnectAttempt: 0,
    };
    setBadge("connecting");
    if (state.settings.killSwitch || state.settings.lockdown) {
      try {
        await applyBlockedProxy(Boolean(state.settings.lockdown));
      } catch (error) {
        console.warn("could not block traffic on startup", error);
      }
    } else {
      await clearProxy();
    }
    await persist();
    broadcast();
    await scheduleReconnect(
      shouldRestore
        ? "Reconnecting after browser restart."
        : "Starting the VPN automatically.",
      shouldAutoConnect
    );
  } else {
    if (state.settings.lockdown) {
      await applyBlockedProxy(true);
      state.vpn = {
        ...state.vpn,
        status: "disconnected",
        blocked: true,
        reconnectAttempt: 0,
      };
      setBadge("disconnected");
      await persist();
      broadcast();
    } else if (state.settings.killSwitch && previousActive) {
      // Fail closed across browser restarts: the tunnel was up (or being
      // brought up, or already blocking) and the user never turned it off,
      // so keep blocking until they reconnect or unblock.
      await blockAfterInterruption(RESTART_INTERRUPTED_TEXT);
    } else {
      await applyDisconnectedProxyState();
      await persist();
    }
  }
  await markSessionStarted();
  ensureWatchdogAlarm();
}

/**
 * Wait for the start-up decision of this browser session: run it when this
 * worker is the session's first and nobody has yet, or wait for the one
 * running. Every entry point that may touch the proxy calls this first, so
 * nothing (a missed watchdog alarm fired at browser start, a popup opened
 * at once) acts on the stale stored state before it was handled. Returns
 * true when this call ran or joined the start-up decision.
 */
export async function ensureSessionStarted() {
  if (sessionStart) {
    await sessionStart;
    return true;
  }
  if (await firstWorkerOfSession()) {
    await handleSessionStart();
    return true;
  }
  return false;
}

/**
 * chrome.alarms.onAlarm listener. Does not re-read storage: the state was
 * loaded when this worker started (a restarted worker loads it again), and
 * replacing it here would drop changes of an operation still in flight.
 */
export async function onAlarm(alarm) {
  if (!alarm || alarm.name !== WATCHDOG_ALARM) return;
  await ensureStateLoaded();
  if (await ensureSessionStarted()) return;
  await watchdogCheck();
}

/** chrome.runtime.onSuspend listener. */
export function onSuspend() {
  // Do not disconnect here: Chrome may suspend/reload the worker during normal
  // operation. The native port keeps the worker alive while connected.
}

/**
 * Learn the browser's platform, for wording (install hints, "this Mac" or
 * "this computer") before the helper has answered, or when it is missing.
 */
async function learnBrowserPlatform() {
  try {
    if (typeof chrome.runtime.getPlatformInfo !== "function") return;
    const info = await chrome.runtime.getPlatformInfo();
    if (info && noteBrowserPlatform(platformFromBrowserOs(info.os))) broadcast();
  } catch (error) {
    // Unknown platform: the wording stays neutral.
  }
}

/**
 * chrome.permissions.onAdded / onRemoved listener: site access was granted
 * or taken back (in the popup's prompt or on the extensions page).
 */
export async function onPermissionsChanged() {
  await ensureStateLoaded();
  await reconcileFingerprintProtection();
  broadcast();
}

/** Runs every time the service worker starts. */
export async function init() {
  void learnBrowserPlatform();
  await ensureStateLoaded();
  setupContextMenus();
  setBadge(state.vpn.status);
  // Not awaited: the tunnel never waits for fingerprint protection.
  void reconcileFingerprintProtection();
  // On the first worker of a browser session (onStartup is on its way) or
  // of a reloaded / updated extension the stored tunnel is gone: decide
  // once, here or in onStartup, instead of asking a fresh helper about a
  // tunnel it never had. A later worker checks with the helper.
  if (!(await ensureSessionStarted())) await watchdogCheck();
  ensureWatchdogAlarm();
}
