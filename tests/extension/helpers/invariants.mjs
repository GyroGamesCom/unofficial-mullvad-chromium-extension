// The fail-closed invariants of the proxy and privacy state, checked
// against the fake chrome.* state (helpers/fake-chrome.mjs) and the
// extension's `state` (background/store.js).
//
// "direct" below means that no configuration of this extension is in
// effect, so Chrome uses the user's own connection (or the user's own
// proxy). It is allowed only while that matches the documented promises:
//
// - never while `state.vpn.status` is "connected" (Chrome must use the
//   tunnel the state names);
// - never while `state.vpn.blocked` is true (Chrome must be blocked);
// - never while lockdown is on;
// - while "connecting" only when nothing is blocked: no lockdown, and no
//   kill switch that has closed (a fresh connect from "disconnected", or
//   a reconnect without the kill switch, where the user accepted fail-open).
//
// Further: Chrome never points at a tunnel port while the state is
// "disconnected" or "error" (a stopped helper's port could be taken by
// another local process), incognito never differs from the regular profile
// when the extension manages it, and whenever an extension configuration is
// in effect in a mode that wants it, WebRTC and network prediction are
// restricted.

import assert from "node:assert/strict";

const BLOCK_PORT = 9;

/** "direct" | "block" | {tunnel: port} for a chrome.proxy value set by the extension. */
export function proxyKind(value) {
  // No value, or the user's own configuration put back: not ours.
  if (!value || ["system", "direct", "auto_detect"].includes(value.mode)) return "direct";
  if (value.mode === "fixed_servers" && value.rules && value.rules.singleProxy) {
    const proxy = value.rules.singleProxy;
    if (proxy.scheme === "http" && proxy.host === "127.0.0.1" && proxy.port === BLOCK_PORT) {
      return "block";
    }
    if (proxy.scheme === "socks5") return { tunnel: proxy.port };
    return "other";
  }
  if (value.mode === "pac_script" && value.pacScript && typeof value.pacScript.data === "string") {
    const data = value.pacScript.data;
    const socks = /SOCKS5 127\.0\.0\.1:(\d+)/.exec(data);
    if (socks) return { tunnel: Number(socks[1]) };
    if (data.includes("PROXY 127.0.0.1:" + BLOCK_PORT)) return "block";
    return "other";
  }
  return "other";
}

function describe(kind) {
  return typeof kind === "string" ? kind : `tunnel:${kind.tunnel}`;
}

function strictPrivacy(settings) {
  return Boolean(settings.lockdown || settings.splitMode !== "sites");
}

/**
 * Assert every fail-closed invariant. `label` names the step for the
 * failure message.
 */
export function assertFailClosed(fake, state, label = "") {
  const where = label ? ` (${label})` : "";
  const vpn = state.vpn;
  const settings = state.settings;
  const regular = proxyKind(fake.proxy.regular);
  const facts =
    `status=${vpn.status} blocked=${vpn.blocked} killSwitch=${settings.killSwitch} ` +
    `lockdown=${settings.lockdown} proxy=${describe(regular)}${where}`;

  if (vpn.status === "connected") {
    assert.ok(vpn.proxy && vpn.proxy.port, "connected without a proxy endpoint: " + facts);
    assert.deepEqual(regular, { tunnel: vpn.proxy.port }, "connected but Chrome is not on that tunnel: " + facts);
    assert.equal(vpn.blocked, false, "connected and blocked at once: " + facts);
    assert.equal(state.proxyApplied, true, "connected without proxyApplied: " + facts);
  }
  if (vpn.blocked) {
    assert.equal(regular, "block", "blocked but Chrome is not blocked: " + facts);
    assert.equal(state.proxyApplied, true, "blocked without proxyApplied: " + facts);
  }
  if (settings.lockdown) {
    assert.notEqual(regular, "direct", "lockdown but Chrome is direct: " + facts);
  }
  if (vpn.status === "connecting" && regular === "direct") {
    assert.ok(!settings.lockdown && !vpn.blocked, "direct while connecting under a block: " + facts);
  }
  if (vpn.status === "disconnected" || vpn.status === "error") {
    assert.equal(
      typeof regular === "object",
      false,
      "Chrome points at a tunnel port while not connected: " + facts
    );
  }
  assert.notEqual(regular, "other", "unexpected proxy configuration: " + facts);
  if (regular !== "direct") {
    assert.equal(state.proxyApplied, true, "an extension proxy is in effect without proxyApplied: " + facts);
  }

  const incognito = fake.proxy.incognito_persistent;
  if (incognito !== undefined) {
    assert.ok(settings.protectIncognito, "incognito proxy set without protectIncognito: " + facts);
    assert.deepEqual(proxyKind(incognito), regular, "incognito differs from the regular profile: " + facts);
  } else if (settings.protectIncognito && state.incognitoProxyApplied) {
    assert.fail("incognitoProxyApplied but no incognito proxy is set: " + facts);
  }

  const privacy = fake.privacy;
  if (privacy) {
    if (regular !== "direct" && strictPrivacy(settings)) {
      assert.equal(
        privacy.webRTCIPHandlingPolicy.regular,
        "disable_non_proxied_udp",
        "WebRTC not restricted while the extension's proxy is in effect: " + facts
      );
      assert.equal(
        privacy.networkPredictionEnabled.regular,
        false,
        "network prediction not off while the extension's proxy is in effect: " + facts
      );
    }
    if (regular === "direct" && !state.proxyApplied) {
      assert.equal(
        privacy.webRTCIPHandlingPolicy.regular,
        undefined,
        "WebRTC policy left behind after the proxy was cleared: " + facts
      );
      assert.equal(
        privacy.networkPredictionEnabled.regular,
        undefined,
        "network prediction left off after the proxy was cleared: " + facts
      );
    }
  }
}
