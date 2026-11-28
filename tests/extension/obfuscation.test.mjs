// Anti-censorship modes: helper capability gating, connect arguments for
// old and new helpers, the status line and progress wording, persisted VPN
// fields and the settings-error messages. Pure modules only.

import { test, describe } from "node:test";
import assert from "node:assert/strict";

import {
  LEGACY_OBFUSCATION_MODES,
  OBFUSCATION_MODES,
  fallbackSentence,
  helperObfuscationMethods,
  helperRunsAuto,
  obfuscationHelp,
  obfuscationPlan,
  supportedObfuscationModes,
} from "../../extension/shared/obfuscation.js";
import {
  DEFAULT_SETTINGS,
  DEFAULT_VPN,
  connectArgs,
  mergeStoredState,
} from "../../extension/background/settings.js";
import {
  connectedNotice,
  connectedVpn,
  helperErrorMessage,
  isSettingsError,
  obfuscationState,
} from "../../extension/background/vpn-state.js";
import {
  AUTO_PLAIN_PHASE_MS,
  connectedDetail,
  connectingDetail,
  obfuscationOptions,
  obfuscationWarning,
  progressText,
  relayDetail,
} from "../../extension/popup/format.js";

const NEW_METHODS = ["auto", "off", "shadowsocks", "udp2tcp", "quic", "lwo"];
const RELAY = { hostname: "aa-one-wg-001", country: "Country A", city: "City A" };
const PROXY = { host: "127.0.0.1", port: 50123 };

describe("helper capabilities", () => {
  test("obfuscation_methods is cleaned; a missing list means an older helper", () => {
    assert.equal(helperObfuscationMethods(undefined), null);
    assert.equal(helperObfuscationMethods("auto"), null);
    assert.deepEqual(helperObfuscationMethods([" Auto", "off", 3, "off", "", "quic"]), ["auto", "off", "quic"]);
    assert.equal(helperRunsAuto(null), false);
    assert.equal(helperRunsAuto(["off", "shadowsocks"]), false);
    assert.equal(helperRunsAuto(NEW_METHODS), true);
  });

  test("an older helper supports only auto, off and shadowsocks", () => {
    assert.deepEqual(supportedObfuscationModes(null), LEGACY_OBFUSCATION_MODES);
    assert.deepEqual(supportedObfuscationModes(NEW_METHODS), OBFUSCATION_MODES);
    // A helper that lists only some of the new methods.
    assert.deepEqual(supportedObfuscationModes(["auto", "off", "shadowsocks", "quic"]), [
      "auto", "off", "shadowsocks", "quic",
    ]);
  });

  test("connect plan per helper", () => {
    assert.deepEqual(obfuscationPlan("auto", null), { kind: "legacy-auto" });
    assert.deepEqual(obfuscationPlan("auto", ["off", "shadowsocks"]), { kind: "legacy-auto" });
    assert.deepEqual(obfuscationPlan("auto", NEW_METHODS), { kind: "helper-auto" });
    assert.deepEqual(obfuscationPlan("off", null), { kind: "single", value: "off" });
    assert.deepEqual(obfuscationPlan("shadowsocks", null), { kind: "single", value: "shadowsocks" });
    for (const mode of ["udp2tcp", "quic", "lwo"]) {
      assert.deepEqual(obfuscationPlan(mode, null), { kind: "unsupported", value: mode }, mode);
      assert.deepEqual(obfuscationPlan(mode, NEW_METHODS), { kind: "single", value: mode }, mode);
    }
    // A corrupted setting behaves like the default.
    assert.deepEqual(obfuscationPlan("bogus", NEW_METHODS), { kind: "helper-auto" });
  });
});

describe("connectArgs and auto", () => {
  const location = { country: "aa", city: "one" };

  test("auto is sent as auto only to a helper that runs it", () => {
    const settings = { ...DEFAULT_SETTINGS, obfuscation: "auto" };
    assert.equal(connectArgs(location, settings).obfuscation, "off");
    assert.equal(connectArgs(location, settings, "auto").obfuscation, "off");
    assert.equal(connectArgs(location, settings, "auto", { helperAuto: true }).obfuscation, "auto");
    assert.equal("handshake_timeout_secs" in connectArgs(location, settings, "auto", { helperAuto: true }), false);
  });

  test("the new methods are passed through", () => {
    for (const mode of ["udp2tcp", "quic", "lwo"]) {
      assert.equal(connectArgs(location, { ...DEFAULT_SETTINGS, obfuscation: mode }).obfuscation, mode);
    }
  });
});

describe("VPN state fields", () => {
  test("connect / status results are mapped and validated", () => {
    assert.deepEqual(
      obfuscationState({ obfuscation: "quic", obfuscation_setting: "auto", obfuscation_port: 443, obfuscation_fallback: true }),
      { obfuscation: "quic", obfuscationSetting: "auto", obfuscationPort: 443, obfuscationFallback: true }
    );
    // Older helpers send only `obfuscation`; junk is dropped.
    assert.deepEqual(obfuscationState({ obfuscation: "shadowsocks" }), {
      obfuscation: "shadowsocks", obfuscationSetting: null, obfuscationPort: null, obfuscationFallback: false,
    });
    assert.deepEqual(
      obfuscationState({ obfuscation: "wireguard", obfuscation_setting: "x", obfuscation_port: 70000, obfuscation_fallback: "yes" }),
      { obfuscation: null, obfuscationSetting: null, obfuscationPort: null, obfuscationFallback: false }
    );
    const vpn = connectedVpn({ relay: RELAY, proxy: PROXY, obfuscation: "udp2tcp", obfuscation_port: 5001, obfuscation_setting: "udp2tcp" });
    assert.equal(vpn.obfuscation, "udp2tcp");
    assert.equal(vpn.obfuscationPort, 5001);
    assert.equal(vpn.obfuscationFallback, false);
  });

  test("the new fields survive a reload", () => {
    const merged = mergeStoredState({
      vpn: {
        ...DEFAULT_VPN,
        status: "connected",
        proxy: PROXY,
        obfuscation: "lwo",
        obfuscationSetting: "auto",
        obfuscationPort: 51820,
        obfuscationFallback: true,
      },
      settings: { ...DEFAULT_SETTINGS, obfuscation: "quic" },
    });
    assert.equal(merged.vpn.obfuscation, "lwo");
    assert.equal(merged.vpn.obfuscationSetting, "auto");
    assert.equal(merged.vpn.obfuscationPort, 51820);
    assert.equal(merged.vpn.obfuscationFallback, true);
    assert.equal(merged.settings.obfuscation, "quic");
  });

  test("state stored before this version loads with the new fields defaulted", () => {
    const vpn = { ...DEFAULT_VPN, status: "connected", proxy: PROXY, obfuscation: "shadowsocks" };
    delete vpn.obfuscationSetting;
    delete vpn.obfuscationPort;
    delete vpn.obfuscationFallback;
    const merged = mergeStoredState({ account: { logged_in: true }, vpn, settings: { obfuscation: "shadowsocks" } });
    assert.equal(merged.vpn.status, "connected");
    assert.equal(merged.vpn.obfuscation, "shadowsocks");
    assert.equal(merged.vpn.obfuscationSetting, null);
    assert.equal(merged.vpn.obfuscationPort, null);
    assert.equal(merged.vpn.obfuscationFallback, false);
    assert.equal(merged.settings.obfuscation, "shadowsocks");
  });

  test("corrupted stored values are dropped", () => {
    const merged = mergeStoredState({
      vpn: { ...DEFAULT_VPN, obfuscation: "SS", obfuscationSetting: 4, obfuscationPort: "443", obfuscationFallback: 1 },
    });
    assert.equal(merged.vpn.obfuscation, null);
    assert.equal(merged.vpn.obfuscationSetting, null);
    assert.equal(merged.vpn.obfuscationPort, null);
    assert.equal(merged.vpn.obfuscationFallback, false);
  });
});

describe("status line", () => {
  const vpn = (extra) => connectedVpn({ relay: RELAY, proxy: PROXY, ...extra });

  test("route suffix names the method in use", () => {
    assert.match(relayDetail(RELAY, null, vpn({ obfuscation: "udp2tcp" })), / · TCP$/);
    assert.match(relayDetail(RELAY, null, vpn({ obfuscation: "quic" })), / · QUIC$/);
    assert.match(relayDetail(RELAY, null, vpn({ obfuscation: "lwo" })), / · LWO$/);
    assert.match(relayDetail(RELAY, null, vpn({ obfuscation: "shadowsocks" })), / · SS$/);
    assert.equal(relayDetail(RELAY, null, vpn({})), "Country A, City A · aa-one-wg-001");
  });

  test("a fallback is spelled out", () => {
    const fell = vpn({ obfuscation: "quic", obfuscation_fallback: true });
    assert.equal(fallbackSentence(fell), "Plain WireGuard was blocked; connected with QUIC.");
    assert.match(connectedDetail(fell), /· QUIC · Plain WireGuard was blocked; connected with QUIC\.$/);
    assert.match(connectedNotice({ relay: RELAY }, fell), /plain WireGuard was blocked, using QUIC/);
    // The race may also win with plain WireGuard on the second relay.
    assert.match(fallbackSentence(vpn({ obfuscation_fallback: true })), /another relay/);
    assert.equal(fallbackSentence(vpn({ obfuscation: "quic" })), null);
    assert.equal(connectedNotice({ relay: RELAY }, vpn({})), "Country A, City A");
  });
});

describe("progress while connecting", () => {
  const start = 1_000_000;

  test("helper-side auto: plain WireGuard first, then the race", () => {
    const progress = { plan: "helper-auto", step: "auto", startedAt: start };
    assert.equal(progressText(progress, start + 4200), "Trying plain WireGuard… 4 s");
    assert.match(
      progressText(progress, start + AUTO_PLAIN_PHASE_MS + 7000),
      /trying anti-censorship methods… 20 s/
    );
  });

  test("older helpers and fixed methods", () => {
    assert.match(progressText({ plan: "legacy-auto", step: "direct", startedAt: start }, start), /direct WireGuard/);
    assert.match(progressText({ plan: "legacy-auto", step: "bridge", startedAt: start }, start + 13000), /Shadowsocks bridge… 13 s/);
    assert.equal(progressText({ plan: "single", step: "single", method: "udp2tcp", startedAt: start }, start + 2000), "Connecting with UDP-over-TCP… 2 s");
    assert.equal(progressText({ plan: "single", step: "single", method: null, startedAt: start }, start), "Connecting with plain WireGuard… 0 s");
    assert.equal(progressText(null, start), null);
  });

  test("the status line says when traffic stays blocked", () => {
    const progress = { plan: "helper-auto", step: "auto", startedAt: start };
    assert.match(connectingDetail(progress, start, { lockdown: true }), /Chrome is blocked until the tunnel is ready/);
    assert.match(connectingDetail(progress, start, { blocked: true }), /kill switch keeps Chrome blocked/);
    assert.equal(connectingDetail(null, start), "Setting up a WireGuard tunnel for this browser.");
    assert.match(connectingDetail(null, start, { attempt: 2 }), /^Attempt 2 of 3\.$/);
  });
});

describe("Anti-censorship select", () => {
  test("an older helper cannot choose the new methods", () => {
    const options = obfuscationOptions({ known: true, obfuscationModes: LEGACY_OBFUSCATION_MODES, helperAuto: false });
    const disabled = options.filter((option) => option.disabled).map((option) => option.value);
    assert.deepEqual(disabled, ["udp2tcp", "quic", "lwo"]);
    assert.match(options.find((option) => option.value === "quic").label, /needs a newer helper/);
    assert.match(options[0].label, /direct, then Shadowsocks/);
  });

  test("a new helper offers everything", () => {
    const options = obfuscationOptions({ known: true, obfuscationModes: NEW_METHODS, helperAuto: true });
    assert.equal(options.some((option) => option.disabled), false);
    assert.deepEqual(options.map((option) => option.value), OBFUSCATION_MODES);
    assert.match(options[0].label, /try every method/);
  });

  test("an undetected helper is not called old", () => {
    const options = obfuscationOptions({ known: false, obfuscationModes: LEGACY_OBFUSCATION_MODES });
    assert.match(options.find((option) => option.value === "lwo").label, /helper not detected/);
    assert.match(obfuscationOptions(null).find((o) => o.value === "lwo").label, /helper not detected/);
  });

  test("a saved mode the helper lacks is flagged", () => {
    const old = { known: true, obfuscationModes: LEGACY_OBFUSCATION_MODES };
    assert.match(obfuscationWarning("quic", old), /does not support QUIC/);
    assert.equal(obfuscationWarning("shadowsocks", old), null);
    assert.equal(obfuscationWarning("quic", { known: false, obfuscationModes: LEGACY_OBFUSCATION_MODES }), null);
  });

  test("every mode has a one-line help", () => {
    for (const mode of OBFUSCATION_MODES) assert.ok(obfuscationHelp(mode).length > 20, mode);
    assert.match(obfuscationHelp("udp2tcp"), /UDP is blocked/);
    assert.match(obfuscationHelp("auto", false), /Shadowsocks bridge/);
    // Current helpers use the relay-hosted service, not bridges.
    assert.match(obfuscationHelp("shadowsocks"), /served by the relay itself/);
  });

  test("a current helper's null bridge and an older helper's bridge target both read cleanly", () => {
    assert.equal(connectedVpn({ relay: { hostname: "aa-one-wg-001" }, bridge: null, obfuscation: "shadowsocks" }).bridge, null);
    const legacy = helperErrorMessage("IP_VERSION_UNAVAILABLE", "x", { family: "ipv6", reason: "address", target: "bridge" });
    assert.match(legacy, /Shadowsocks bridge/);
    const relay = helperErrorMessage("IP_VERSION_UNAVAILABLE", "x", { family: "ipv6", reason: "address", target: "relay" });
    assert.match(relay, /^The selected relay has no IPv6 address\./);
  });
});

describe("settings errors", () => {
  test("anti-censorship errors are settings problems with a way out", () => {
    const unavailable = helperErrorMessage(
      "OBFUSCATION_UNAVAILABLE",
      "No active Mullvad relay in that location offers QUIC obfuscation over IPv4."
    );
    assert.match(unavailable, /^No relay in the selected location offers this anti-censorship method\./);
    assert.match(unavailable, /Choose another location/);
    assert.match(unavailable, /\(No active Mullvad relay in that location offers QUIC obfuscation over IPv4\.\)$/);
    assert.match(helperErrorMessage("UNKNOWN_OBFUSCATION", "Unknown obfuscation mode \"x\"."), /Update the helper/);
    for (const code of [
      "OBFUSCATION_UNAVAILABLE",
      "UNKNOWN_OBFUSCATION",
      "OBFUSCATION_UNSUPPORTED",
      "IP_VERSION_UNAVAILABLE",
      "UNSUPPORTED_IP_VERSION",
    ]) {
      assert.equal(isSettingsError({ code }), true, code);
    }
    for (const code of ["TUNNEL_FAILED", "CREDENTIALS_LOCKED", "TIMEOUT", undefined]) {
      assert.equal(isSettingsError({ code }), false, String(code));
    }
  });
});

describe("IP_VERSION_UNAVAILABLE structured fields", () => {
  test("family and reason win over the English text", () => {
    const text = helperErrorMessage("IP_VERSION_UNAVAILABLE", "Verbindung nicht möglich.", {
      family: "ipv6",
      reason: "no_route",
    });
    assert.match(text, /^This network cannot reach the Mullvad relay over IPv6\./);
    const address = helperErrorMessage("IP_VERSION_UNAVAILABLE", "", { family: "ipv4", reason: "address" });
    assert.match(address, /^The selected relay has no IPv4 address\./);
    // The helper's own reason names ("route" / "address") and its target.
    const bridge = helperErrorMessage("IP_VERSION_UNAVAILABLE", "x", { family: "ipv6", reason: "address", target: "bridge" });
    assert.match(bridge, /^The selected Shadowsocks bridge has no IPv6 address\./);
    const route = helperErrorMessage("IP_VERSION_UNAVAILABLE", "x", { family: "ipv4", reason: "route", target: "relay" });
    assert.match(route, /^This network cannot reach the Mullvad relay over IPv4\./);
  });

  test("without them the message text is parsed as before", () => {
    const text = helperErrorMessage(
      "IP_VERSION_UNAVAILABLE",
      "Cannot connect with IP version ipv6: this computer has no ipv6 route to the relay.",
      { code: "IP_VERSION_UNAVAILABLE" }
    );
    assert.match(text, /^This network cannot reach the Mullvad relay over IPv6\./);
    // Unknown structured values fall back to the text too.
    const odd = helperErrorMessage("IP_VERSION_UNAVAILABLE", "the relay has no ipv4 address", { family: "ipx", reason: "?" });
    assert.match(odd, /^The selected relay has no IPv4 address\./);
  });
});
