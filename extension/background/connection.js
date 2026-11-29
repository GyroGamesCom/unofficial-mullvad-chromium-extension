/**
 * Tunnel state machine: connect, disconnect, automatic reconnect with
 * backoff, re-applying tunnel settings, failing closed, and reconciling with
 * the helper's status after the worker wakes up.
 *
 * Every user operation bumps session.operationEpoch; async work started by an
 * older operation compares its epoch and stops instead of overwriting state.
 *
 * When the helper answers CREDENTIALS_LOCKED (the saved credentials wait
 * behind a system keychain prompt), automatic recovery stops at once and
 * fails closed instead of retrying: every retry could re-open the prompt.
 * Only the user's own retry asks again.
 *
 * Errors caused by the settings (an anti-censorship method no relay in the
 * location offers, or one the helper does not know) also fail closed at
 * once: retrying with the same settings cannot help.
 *
 * Anti-censorship "auto": a helper that lists "auto" in
 * `obfuscation_methods` runs the whole fallback itself in one long
 * `connect`; for older helpers the extension tries "off" and then
 * "shadowsocks". A running attempt can be cancelled (cancelConnect): the
 * helper answers one request at a time, so cancelling closes its port,
 * which stops the helper process and the attempt with it.
 */

/** Text shown while the saved credentials are locked. */
export function credentialsLockedReason() {
  return credentialsLockedText(credentialsPublicState().storage, currentPlatform());
}

import { credentialsLockedText } from "../shared/credentials.js";
import { SHARED_DEVICE_CHANGED_TEXT } from "../shared/transfer.js";
import {
  obfuscationPlan,
  unsupportedObfuscationMessage,
} from "../shared/obfuscation.js";
import { reconnectDelay } from "./backoff.js";
import {
  clearCredentialCooldown,
  credentialCooldownActive,
  credentialsPublicState,
} from "./credentials.js";
import { currentPlatform, helperInfoKnown, helperMethods } from "./helper-info.js";
import { applyDisconnectedProxyState } from "./lockdown.js";
import { nativeRequest, resetNativePort } from "./native.js";
import { applyBlockedProxy, applyProxy, clearProxy } from "./proxy.js";
import { cancelTunnelReconnect, clearReconnectTimer, session } from "./session.js";
import { connectArgs, isValidLocationCode } from "./settings.js";
import { broadcast, persist, publicState, state } from "./store.js";
import { notify, setBadge } from "./ui.js";
import {
  connectedNotice,
  connectedVpn,
  ipVersionState,
  isSettingsError,
  obfuscationState,
  tunnelDownReason,
} from "./vpn-state.js";

/**
 * Timeout of one helper-side "auto" `connect`: the plain WireGuard step
 * (handshake up to 12 s), the race on a fresh relay (handshake 20 s, 25 s
 * for multihop, after the candidates have started), the relay list, the
 * device and post-quantum key set-up, and a possible authorization prompt
 * in app-device mode. The user can cancel earlier.
 */
export const AUTO_CONNECT_TIMEOUT_MS = 240000;
/** Timeout of a `connect` with one fixed method. */
export const CONNECT_TIMEOUT_MS = 150000;
/** Older helpers: the extension's own direct attempt before the bridge. */
export const LEGACY_DIRECT_TIMEOUT_MS = 90000;

export async function failClosed(reason, title = "Mullvad VPN error") {
  session.reconnecting = false;
  session.desiredConnected = false;
  session.reconnectAttempts = 0;
  clearReconnectTimer();

  const block = Boolean(state.settings.lockdown || state.settings.killSwitch);
  if (block) {
    try {
      await applyBlockedProxy(Boolean(state.settings.lockdown));
    } catch (error) {
      console.warn("could not apply blocking proxy", error);
    }
  } else {
    await clearProxy();
  }

  state.vpn = {
    status: "error",
    relay: state.vpn.relay,
    proxy: state.vpn.proxy,
    error: reason,
    blocked: block,
    reconnectAttempt: 0,
  };
  setBadge("error");
  await persist();
  broadcast();
  notify(title, reason);
}

/**
 * A newer operation (cancel, disconnect, another connect) started while
 * applyProxy() for an older one was still waiting for chrome.proxy. That
 * older call may have pointed Chrome at its tunnel after the newer
 * operation had already set the proxy state, and it cleared
 * `state.vpn.blocked` on the newer operation's state. Re-apply what the
 * current state wants, erring on blocking. A connecting or connected
 * operation applies its own proxy and is left alone.
 */
async function reassertProxyAfterStaleApply() {
  if (state.vpn.status === "connected" || state.vpn.status === "connecting") return;
  try {
    if (state.settings.lockdown) {
      await applyBlockedProxy(true);
    } else if (state.settings.killSwitch && state.vpn.status === "error") {
      await applyBlockedProxy(false);
    } else {
      await clearProxy();
    }
  } catch (error) {
    console.warn("could not restore the proxy state after a cancelled connect", error);
  }
  setBadge(state.vpn.status);
  await persist();
  broadcast();
}

// Reconnect shortly after a tunnel-affecting setting changes. A small delay
// lets the user pick both a country and a city without reconnecting twice.
export function scheduleTunnelReconnect() {
  if (session.applyingTunnelSettings) {
    session.pendingTunnelSettings = true;
    return;
  }
  if (session.reconnecting) return;
  if (!session.desiredConnected || state.vpn.status !== "connected") return;

  if (session.tunnelReconnectTimer) clearTimeout(session.tunnelReconnectTimer);
  const generation = ++session.tunnelReconnectGeneration;
  session.tunnelReconnectTimer = setTimeout(async () => {
    session.tunnelReconnectTimer = null;
    if (generation !== session.tunnelReconnectGeneration) return;
    if (!session.desiredConnected || state.vpn.status !== "connected") return;
    await applyTunnelSettings();
  }, 700);
}

// Stop the old tunnel, keep Chrome blocked (or on the old proxy), then connect
// with the new settings. The proxy is only switched after the host is ready.
async function applyTunnelSettings() {
  if (session.applyingTunnelSettings) {
    session.pendingTunnelSettings = true;
    return;
  }
  if (!session.desiredConnected || state.vpn.status !== "connected") return;

  session.applyingTunnelSettings = true;
  const epoch = ++session.operationEpoch;
  const blocked = Boolean(state.settings.killSwitch || state.settings.lockdown);

  state.vpn = {
    status: "connecting",
    relay: state.vpn.relay,
    proxy: state.vpn.proxy,
    error: null,
    blocked,
    reconnectAttempt: 0,
  };
  setBadge("connecting");

  try {
    if (blocked) {
      await applyBlockedProxy(Boolean(state.settings.lockdown));
    }
  } catch (error) {
    console.warn("could not apply kill switch while changing settings", error);
  }
  await persist();
  broadcast();
  notify("Mullvad VPN", "Applying new tunnel settings…");

  try {
    await nativeRequest("disconnect", {}, 10000);
  } catch (error) {
    console.warn("could not stop the old tunnel before applying settings", error);
  }
  if (epoch !== session.operationEpoch) return;

  try {
    const result = await startTunnel();
    if (epoch !== session.operationEpoch) return;
    await applyProxy(result.proxy);
    if (epoch !== session.operationEpoch) {
      await reassertProxyAfterStaleApply();
      return;
    }
    state.vpn = connectedVpn(result);
    if (state.account && result.device_name) {
      state.account.device_name = result.device_name;
      state.account.has_extension_device = true;
    }
    session.desiredConnected = true;
    setBadge("connected");
    await persist();
    broadcast();
    notify("Mullvad VPN", "New tunnel settings applied. " + connectedNotice(result, state.vpn));
  } catch (error) {
    if (epoch !== session.operationEpoch) return;
    if (blocked) {
      try {
        await applyBlockedProxy(Boolean(state.settings.lockdown));
      } catch (blockError) {
        console.warn("could not keep the kill switch closed", blockError);
      }
    } else {
      // Chrome still points at the old tunnel's port, which the helper has
      // let go of: back to the user's connection, as after any failure
      // without the kill switch.
      await clearProxy();
    }
    if (epoch !== session.operationEpoch) return;
    state.vpn = {
      status: "error",
      relay: state.vpn.relay,
      proxy: state.vpn.proxy,
      error: error.message,
      blocked,
      reconnectAttempt: 0,
    };
    setBadge("error");
    await persist();
    broadcast();
    notify("Mullvad VPN error", error.message);
  } finally {
    session.applyingTunnelSettings = false;
    if (session.pendingTunnelSettings) {
      session.pendingTunnelSettings = false;
      scheduleTunnelReconnect();
    }
  }
}

export async function scheduleReconnect(reason, force = false) {
  if (session.reconnecting || session.reconnectTimer) return;
  if (!state.account || !state.account.logged_in) {
    await failClosed(reason);
    return;
  }
  if (!force && credentialCooldownActive()) {
    // The helper just reported the credentials as locked; another attempt
    // now would fail or re-open the system prompt. Fail closed and wait
    // for the user to retry.
    await failClosed(credentialsLockedReason());
    return;
  }
  if (!force && !state.settings.autoReconnect) {
    await failClosed(reason);
    return;
  }

  const epoch = session.operationEpoch;
  session.reconnecting = true;
  session.reconnectAttempts = 0;
  session.desiredConnected = true;
  state.vpn = {
    status: "connecting",
    relay: state.vpn.relay,
    proxy: state.vpn.proxy,
    error: reason,
    blocked: Boolean(state.settings.killSwitch || state.settings.lockdown),
    reconnectAttempt: 0,
  };
  setBadge("connecting");
  try {
    if (state.settings.lockdown || state.settings.killSwitch) {
      await applyBlockedProxy(Boolean(state.settings.lockdown));
    } else {
      await clearProxy();
    }
  } catch (error) {
    console.warn("could not apply reconnect proxy state", error);
  }
  await persist();
  broadcast();

  const attempt = async () => {
    session.reconnectTimer = null;
    if (epoch !== session.operationEpoch) return;
    session.reconnectAttempts += 1;
    state.vpn.reconnectAttempt = session.reconnectAttempts;
    broadcast();

    try {
      const result = await startTunnel();
      if (epoch !== session.operationEpoch) return;
      await applyProxy(result.proxy);
      if (epoch !== session.operationEpoch) {
        await reassertProxyAfterStaleApply();
        return;
      }
      state.vpn = connectedVpn(result);
      session.desiredConnected = true;
      session.reconnecting = false;
      session.reconnectAttempts = 0;
      if (state.account && result.device_name) {
        state.account.device_name = result.device_name;
        state.account.has_extension_device = true;
      }
      setBadge("connected");
      await persist();
      broadcast();
      notify("Mullvad VPN reconnected", connectedNotice(result, state.vpn) || "Tunnel restored.");
    } catch (error) {
      if (epoch !== session.operationEpoch) return;
      if (error.code === "CREDENTIALS_LOCKED") {
        await failClosed(credentialsLockedReason());
        return;
      }
      if (isSettingsError(error)) {
        // Same settings, same answer: stop and let the user change them.
        await failClosed(error.message, "Mullvad VPN: check the settings");
        return;
      }
      if (error.code === "SHARED_DEVICE_CHANGED") {
        // A device received from another computer got a new key there.
        // Retrying cannot help; it has to be sent again.
        await failClosed(error.message || SHARED_DEVICE_CHANGED_TEXT, "Mullvad VPN: send the device again");
        return;
      }
      const delay = reconnectDelay(session.reconnectAttempts);
      if (delay !== null) {
        session.reconnectTimer = setTimeout(attempt, delay);
        return;
      }
      await failClosed("Reconnect failed: " + (error.message || String(error)));
    }
  };

  session.reconnectTimer = setTimeout(attempt, reconnectDelay(0));
}

export const HELPER_LOST_TEXT = "The VPN helper stopped unexpectedly.";

/**
 * Called by native.js after the helper's port closed unexpectedly.
 *
 * While connected, Chrome points at the dead helper's SOCKS5 port on
 * 127.0.0.1. That fails closed, but once the port is free another local
 * process could listen on it and receive the browser's traffic. So the
 * proxy is switched at once, before the reconnect decision: to the
 * blocking configuration under the kill switch or lockdown, otherwise
 * (fail-open accepted by turning the kill switch off) back to the user's
 * own connection, exactly as a dropped tunnel would be handled.
 *
 * The reconnect itself waits a moment, so that a `connect` that was
 * running when the port closed can settle its own state first.
 */
export function handleNativeDisconnect() {
  const shouldRecover =
    session.desiredConnected ||
    session.reconnecting ||
    state.vpn.status === "connected" ||
    state.vpn.status === "connecting";
  if (state.vpn.status === "connected") {
    const block = Boolean(state.settings.lockdown || state.settings.killSwitch);
    state.vpn = {
      status: "connecting",
      relay: state.vpn.relay,
      proxy: state.vpn.proxy,
      error: HELPER_LOST_TEXT,
      blocked: block,
      reconnectAttempt: 0,
    };
    setBadge("connecting");
    void leaveDeadHelperProxy(block, session.operationEpoch);
  }
  if (shouldRecover) {
    const epoch = session.operationEpoch;
    if (session.hostLostTimer) clearTimeout(session.hostLostTimer);
    session.hostLostTimer = setTimeout(() => {
      session.hostLostTimer = null;
      // The user disconnected, cancelled or connected again meanwhile.
      if (epoch !== session.operationEpoch) return;
      if (session.reconnecting) return;
      void scheduleReconnect(HELPER_LOST_TEXT);
    }, 1000);
  }
}

/** Point Chrome away from a helper port that no longer has a helper behind it. */
async function leaveDeadHelperProxy(block, epoch) {
  try {
    if (block) {
      await applyBlockedProxy(Boolean(state.settings.lockdown));
    } else {
      await clearProxy();
    }
  } catch (error) {
    console.warn("could not leave the stopped helper's proxy", error);
  }
  if (epoch !== session.operationEpoch) {
    await reassertProxyAfterStaleApply();
    return;
  }
  await persist();
  broadcast();
}

/** Ask the helper what it supports, once per helper process. */
async function helperMethodsForConnect() {
  if (!helperInfoKnown()) {
    try {
      await nativeRequest("ping", {}, 10000);
    } catch (error) {
      // A missing helper fails the connect itself with a clearer message.
    }
  }
  return helperMethods();
}

/** Progress of the running attempt for the popup (see session.progress). */
function beginProgress(plan, step, method) {
  const now = Date.now();
  const progress = { plan, step, method: method || null, startedAt: now, stepStartedAt: now };
  session.progress = progress;
  broadcast();
  return progress;
}

function advanceProgress(progress, step, method) {
  if (session.progress !== progress) return;
  progress.step = step;
  progress.method = method || null;
  progress.stepStartedAt = Date.now();
  broadcast();
}

function endProgress(progress) {
  if (session.progress === progress) session.progress = null;
}

/** One `connect` request, counted so cancel / disconnect know one is running. */
async function connectRequest(args, timeoutMs) {
  session.tunnelRequests += 1;
  try {
    return await nativeRequest("connect", args, timeoutMs);
  } catch (error) {
    if (error.code === "TIMEOUT") {
      // The helper may still be connecting; stop it so no tunnel comes up
      // behind our back after we have given up.
      resetNativePort("The native helper did not answer in time.", "TIMEOUT");
    }
    throw error;
  } finally {
    session.tunnelRequests -= 1;
  }
}

/**
 * Bring the tunnel up with the current settings. Never sends an
 * anti-censorship value the installed helper does not list.
 */
async function startTunnel() {
  const epoch = session.operationEpoch;
  const methods = await helperMethodsForConnect();
  if (epoch !== session.operationEpoch) {
    // Cancelled (or replaced) while asking the helper what it supports.
    const error = new Error("Connection cancelled.");
    error.code = "CANCELLED";
    throw error;
  }
  const plan = obfuscationPlan(state.settings.obfuscation, methods);
  const args = (value, options) => connectArgs(state.location, state.settings, value, options);

  if (plan.kind === "unsupported") {
    const error = new Error(unsupportedObfuscationMessage(plan.value));
    error.code = "OBFUSCATION_UNSUPPORTED";
    throw error;
  }

  if (plan.kind === "single") {
    const progress = beginProgress("single", "single", plan.value === "off" ? null : plan.value);
    try {
      return await connectRequest(args(plan.value), CONNECT_TIMEOUT_MS);
    } finally {
      endProgress(progress);
    }
  }

  if (plan.kind === "helper-auto") {
    // One request; the helper tries plain WireGuard, then races every
    // method. No handshake_timeout_secs: the helper's defaults are tuned
    // for this (12 s for the plain step, 20 / 25 s for the race).
    const progress = beginProgress("helper-auto", "auto");
    try {
      return await connectRequest(args("auto", { helperAuto: true }), AUTO_CONNECT_TIMEOUT_MS);
    } finally {
      endProgress(progress);
    }
  }

  // An older helper: direct WireGuard, then the Shadowsocks bridge.
  const progress = beginProgress("legacy-auto", "direct");
  try {
    try {
      return await connectRequest(
        { ...args("off"), handshake_timeout_secs: 12 },
        LEGACY_DIRECT_TIMEOUT_MS
      );
    } catch (error) {
      if (error.code !== "TUNNEL_FAILED" || epoch !== session.operationEpoch) throw error;
      console.warn("direct tunnel failed, trying Shadowsocks", error);
      notify("Mullvad VPN", "Direct connection failed; trying the anti-censorship bridge…");
      advanceProgress(progress, "bridge", "shadowsocks");
      const result = await connectRequest(
        { ...args("shadowsocks"), handshake_timeout_secs: 25 },
        CONNECT_TIMEOUT_MS
      );
      // Record the fallback the way a newer helper reports it.
      return { ...result, obfuscation_setting: "auto", obfuscation_fallback: true };
    }
  } finally {
    endProgress(progress);
  }
}

/**
 * Stop whatever the helper is doing for the tunnel. While a `connect` is
 * still running, the helper would only read a `disconnect` after it, so
 * its port is closed instead (which stops the helper process).
 */
async function stopHelperTunnel(message, timeoutMs) {
  if (session.tunnelRequests > 0) {
    resetNativePort(message);
    return;
  }
  try {
    await nativeRequest("disconnect", {}, timeoutMs);
  } catch (error) {
    console.warn("disconnect failed", error);
  }
}

/**
 * The user cancelled a connection attempt (or a reconnect run). Fails
 * closed: lockdown keeps Chrome blocked, and so does the kill switch when
 * it was already blocking (a reconnect after a drop, say). Otherwise the
 * user's normal connection is restored, as after a disconnect.
 */
export async function cancelConnect() {
  session.operationEpoch += 1;
  cancelTunnelReconnect();
  clearReconnectTimer();
  session.desiredConnected = false;
  session.reconnecting = false;
  session.reconnectAttempts = 0;
  session.progress = null;
  const keepBlocked = Boolean(
    !state.settings.lockdown && state.settings.killSwitch && state.vpn.blocked
  );
  await stopHelperTunnel("Connection cancelled.", 10000);

  if (keepBlocked) {
    try {
      await applyBlockedProxy(false);
    } catch (error) {
      console.warn("could not keep the kill switch closed", error);
    }
    state.vpn = {
      status: "error",
      relay: state.vpn.relay,
      proxy: null,
      error:
        "Connection cancelled. The kill switch keeps the browser blocked until you " +
        "connect or unblock traffic.",
      blocked: true,
      reconnectAttempt: 0,
    };
    setBadge("error");
  } else {
    // Lockdown: stays blocked; otherwise the normal connection is back.
    await applyDisconnectedProxyState();
  }
  await persist();
  broadcast();
  return publicState();
}

export async function connect(country, city) {
  if (!state.account || !state.account.logged_in) {
    throw new Error("Log in with your Mullvad account first.");
  }
  country = country || "auto";
  city = city || "auto";
  if (!isValidLocationCode(country) || !isValidLocationCode(city)) {
    throw new Error("Unknown relay location.");
  }
  if (state.vpn.status === "connected" || state.vpn.status === "connecting") {
    await disconnect();
  }
  // An explicit connect is the user's retry: ask the helper even if it
  // reported the credentials as locked a moment ago.
  clearCredentialCooldown();

  const epoch = ++session.operationEpoch;
  const wasBlocked = Boolean(state.vpn.blocked);
  clearReconnectTimer();
  session.reconnecting = false;
  session.reconnectAttempts = 0;
  session.desiredConnected = false;

  state.location = { country, city };
  state.vpn = {
    status: "connecting",
    relay: state.vpn.relay,
    proxy: null,
    error: null,
    blocked: wasBlocked || Boolean(state.settings.lockdown),
    reconnectAttempt: 0,
  };
  setBadge("connecting");
  if (state.settings.lockdown) {
    // Lockdown holds for the whole attempt, however long "auto" takes.
    try {
      await applyBlockedProxy(true);
    } catch (error) {
      console.warn("could not keep lockdown closed while connecting", error);
    }
  }
  await persist();
  broadcast();

  try {
    const result = await startTunnel();
    if (epoch !== session.operationEpoch) return publicState();
    await applyProxy(result.proxy);
    if (epoch !== session.operationEpoch) {
      // Cancelled (or disconnected) while Chrome was being pointed at the
      // tunnel: never report this attempt as connected.
      await reassertProxyAfterStaleApply();
      return publicState();
    }
    state.vpn = connectedVpn(result);
    if (state.account && result.device_name) {
      state.account.device_name = result.device_name;
      state.account.has_extension_device = true;
    }
    session.desiredConnected = true;
    setBadge("connected");
    await persist();
    broadcast();
    notify("Mullvad VPN connected", connectedNotice(result, state.vpn) || "Tunnel established.");
    return publicState();
  } catch (error) {
    if (epoch !== session.operationEpoch) return publicState();
    session.desiredConnected = false;
    session.reconnecting = false;
    const block = Boolean(
      state.settings.lockdown || (wasBlocked && state.settings.killSwitch)
    );
    if (block) {
      try {
        await applyBlockedProxy(Boolean(state.settings.lockdown));
      } catch (blockError) {
        console.warn("could not keep blocking proxy", blockError);
      }
      state.vpn = {
        status: "error",
        relay: state.vpn.relay,
        proxy: null,
        error: error.message,
        blocked: true,
        reconnectAttempt: 0,
      };
    } else {
      await clearProxy();
      state.vpn = {
        status: "error",
        relay: null,
        proxy: null,
        error: error.message,
        blocked: false,
        reconnectAttempt: 0,
      };
    }
    setBadge("error");
    await persist();
    broadcast();
    notify("Mullvad VPN error", error.message);
    throw error;
  }
}

export async function disconnect() {
  session.operationEpoch += 1;
  cancelTunnelReconnect();
  session.desiredConnected = false;
  session.reconnecting = false;
  session.reconnectAttempts = 0;
  clearReconnectTimer();
  session.progress = null;
  await stopHelperTunnel("Disconnected.", 15000);
  await applyDisconnectedProxyState();
  await persist();
  broadcast();
  return { ok: true };
}

/** Reconcile with the helper's view of the tunnel (popup open, watchdog). */
export async function syncStatus() {
  // While a connect is running the helper would only answer after it.
  if (session.reconnecting || session.applyingTunnelSettings || session.tunnelRequests > 0) {
    return publicState();
  }
  try {
    const status = await nativeRequest("status", {}, 10000);
    const down = tunnelDownReason(status);
    const active = state.vpn.status === "connected" || state.vpn.status === "connecting";

    if (!down) {
      if (state.vpn.status === "connected" && state.vpn.proxy) {
        state.vpn.entryRelay = status.entry_relay || null;
        state.vpn.multihop = Boolean(status.multihop);
        state.vpn.bridge = status.bridge || null;
        // Older helpers send only `obfuscation`; keep what the connect
        // reported for the fields they lack.
        const obfuscation = obfuscationState(status);
        state.vpn.obfuscation = obfuscation.obfuscation;
        if ("obfuscation_setting" in status) {
          state.vpn.obfuscationSetting = obfuscation.obfuscationSetting;
        }
        if ("obfuscation_port" in status) state.vpn.obfuscationPort = obfuscation.obfuscationPort;
        if ("obfuscation_fallback" in status) {
          state.vpn.obfuscationFallback = obfuscation.obfuscationFallback;
        }
        state.vpn.dnsBlockMask = Number(status.dns_block_mask) || 0;
        state.vpn.dns = status.dns || null;
        Object.assign(state.vpn, ipVersionState(status));
        if (!state.proxyApplied || state.vpn.blocked) {
          await applyProxy(state.vpn.proxy);
        }
      } else if (
        state.vpn.status === "connecting" ||
        state.vpn.status === "error"
      ) {
        // The helper finished a connection while the worker was asleep.
        await applyProxy(status.proxy);
        state.vpn = connectedVpn(status);
        session.desiredConnected = true;
        session.reconnecting = false;
        session.reconnectAttempts = 0;
        clearReconnectTimer();
      } else {
        // A tunnel exists but we did not ask for one (e.g. cleared storage).
        await nativeRequest("disconnect", {}, 10000).catch(() => {});
        await applyDisconnectedProxyState();
      }
    } else if (active) {
      // The tunnel is gone (or failed inside a running helper) while we
      // believe it is up: the same path as a dropped tunnel, so the kill
      // switch closes and auto-reconnect (if on) takes over.
      await scheduleReconnect(down.reason);
    } else if (state.vpn.status === "disconnected") {
      if (state.settings.lockdown) {
        if (!state.vpn.blocked || !state.proxyApplied) {
          await applyBlockedProxy(true);
          state.vpn.blocked = true;
          setBadge("disconnected");
        }
      } else if (state.proxyApplied) {
        await clearProxy();
      }
    }

    setBadge(state.vpn.status);
    await persist();
    broadcast();
    return publicState();
  } catch (error) {
    // The helper may not be installed yet; that is not fatal for the popup.
    return publicState();
  }
}
