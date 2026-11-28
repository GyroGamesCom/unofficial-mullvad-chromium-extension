// VPN state builders and popup display decisions.

import { test, describe } from "node:test";
import assert from "node:assert/strict";

import { DEFAULT_VPN } from "../../extension/background/settings.js";
import {
  connectedVpn,
  disconnectedVpn,
  helperErrorMessage,
  ipVersionState,
  routeLabel,
} from "../../extension/background/vpn-state.js";
import {
  badgeFor,
  dnsBlockingLabel,
  exitCountryCode,
  fingerprintHint,
  fingerprintWarning,
  ipVersionLine,
  ipv6Note,
  isUtcZone,
  profileLabel,
  relayDetail,
  siteScope,
  splitHint,
  timeZoneLine,
} from "../../extension/popup/format.js";

const RESULT = {
  relay: { hostname: "xa-aaa-wg-001", country: "Country A", city: "City A" },
  entry_relay: { hostname: "xb-bbb-wg-002", country: "Country B", city: "City B" },
  multihop: true,
  proxy: { host: "127.0.0.1", port: 1080 },
  quantum_resistant: 1,
  bridge: null,
  obfuscation: "shadowsocks",
  dns_block_mask: "3",
  dns: "10.64.0.1",
  warning: "",
};

describe("vpn-state", () => {
  test("connectedVpn maps the helper result", () => {
    assert.deepEqual(connectedVpn(RESULT), {
      status: "connected",
      relay: RESULT.relay,
      entryRelay: RESULT.entry_relay,
      multihop: true,
      proxy: RESULT.proxy,
      error: null,
      blocked: false,
      reconnectAttempt: 0,
      quantumResistant: true,
      bridge: null,
      obfuscation: "shadowsocks",
      obfuscationSetting: null,
      obfuscationPort: null,
      obfuscationFallback: false,
      dnsBlockMask: 3,
      dns: "10.64.0.1",
      warning: null,
      ipVersion: null,
      tunnelIpv6: null,
    });
  });

  test("connectedVpn records the IP versions the helper reports", () => {
    const vpn = connectedVpn({ ...RESULT, device_ip_version: "ipv6", ip_version_setting: "auto", tunnel_ipv6: true });
    assert.equal(vpn.ipVersion, "ipv6");
    assert.equal(vpn.tunnelIpv6, true);
    assert.deepEqual(ipVersionState({ device_ip_version: "ipv4", tunnel_ipv6: false }), {
      ipVersion: "ipv4",
      tunnelIpv6: false,
    });
    // Older helpers or junk: unknown, never guessed.
    for (const result of [{}, null, { device_ip_version: "auto", tunnel_ipv6: "true" }, { device_ip_version: "IPV6" }]) {
      assert.deepEqual(ipVersionState(result), { ipVersion: null, tunnelIpv6: null });
    }
  });

  test("helperErrorMessage explains IP version errors and passes others through", () => {
    const route = helperErrorMessage(
      "IP_VERSION_UNAVAILABLE",
      "Cannot connect with IP version ipv6: this computer has no ipv6 route to the relay."
    );
    assert.match(route, /^This network cannot reach the Mullvad relay over IPv6\./);
    assert.match(route, /Set "Device IP version" to Automatic in Settings/);
    assert.match(route, /\(Cannot connect with IP version ipv6: this computer has no ipv6 route to the relay\.\)$/);
    const address = helperErrorMessage(
      "IP_VERSION_UNAVAILABLE",
      "Cannot connect with IP version ipv4: the relay has no ipv4 address."
    );
    assert.match(address, /^The selected relay has no IPv4 address\. Choose another location/);
    assert.match(helperErrorMessage("IP_VERSION_UNAVAILABLE", ""), /^Cannot reach the Mullvad relay over the chosen IP version\./);
    assert.match(helperErrorMessage("UNSUPPORTED_IP_VERSION", "Unknown IP version."), /Update the helper/);
    assert.equal(helperErrorMessage("TUNNEL_FAILED", "handshake timed out"), "handshake timed out");
    assert.equal(helperErrorMessage(undefined, undefined), "Native helper error.");
  });

  test("connectedVpn tolerates a minimal result", () => {
    const vpn = connectedVpn({ relay: null, proxy: { port: 1 } });
    assert.equal(vpn.entryRelay, null);
    assert.equal(vpn.multihop, false);
    assert.equal(vpn.dnsBlockMask, 0);
    assert.equal(vpn.blocked, false);
  });

  test("disconnectedVpn is a fresh copy of the default", () => {
    const vpn = disconnectedVpn();
    assert.deepEqual(vpn, DEFAULT_VPN);
    vpn.status = "error";
    assert.equal(DEFAULT_VPN.status, "disconnected");
  });

  test("routeLabel", () => {
    assert.equal(routeLabel(null), "Mullvad");
    assert.equal(routeLabel({}), "Mullvad");
    assert.equal(routeLabel({ relay: RESULT.relay }), "Country A, City A");
    assert.equal(routeLabel(RESULT), "Country B, City B → Country A, City A");
    assert.equal(routeLabel({ relay: { hostname: "xa-aaa-wg-001" } }), "xa-aaa-wg-001");
    assert.equal(routeLabel({ relay: {} }), "Mullvad");
  });
});

describe("popup format", () => {
  test("badgeFor", () => {
    assert.deepEqual(badgeFor("disconnected", true), { text: "LOCK", cls: "error" });
    assert.deepEqual(badgeFor("disconnected", false), { text: "OFF", cls: "off" });
    assert.deepEqual(badgeFor("connected", true), { text: "ON", cls: "on" });
    assert.deepEqual(badgeFor("connecting", false), { text: "…", cls: "connecting" });
    assert.deepEqual(badgeFor("error", false), { text: "!", cls: "error" });
  });

  test("relayDetail", () => {
    const vpn = connectedVpn(RESULT);
    assert.equal(
      relayDetail({ ...RESULT.relay, latency_ms: 12.4 }, RESULT.entry_relay, vpn),
      "Country A, City A · xb-bbb-wg-002 → xa-aaa-wg-001 · 12 ms · PQ · SS · DNS"
    );
    assert.equal(relayDetail(null, null, vpn), "Mullvad relay");
    assert.equal(relayDetail({}, null, null), "Mullvad relay");
  });

  test("ipVersionLine", () => {
    const connected = (extra) => ({ ...connectedVpn(RESULT), ...extra });
    assert.equal(ipVersionLine(connected({ tunnelIpv6: true, ipVersion: "ipv4" }), null), "Sites IPv4 + IPv6 · relay via IPv4");
    assert.equal(ipVersionLine(connected({ tunnelIpv6: false, ipVersion: "ipv6" }), null), "Sites IPv4 only · relay via IPv6");
    assert.equal(ipVersionLine(connected({ tunnelIpv6: null, ipVersion: "ipv4" }), null), "Relay via IPv4");
    assert.equal(ipVersionLine(connected({ tunnelIpv6: null, ipVersion: null }), null), "—");
    assert.equal(ipVersionLine(disconnectedVpn(), { hasIpv6: true }), "IPv4 + IPv6");
    assert.equal(ipVersionLine(disconnectedVpn(), { hasIpv6: false }), "IPv4 only");
    assert.equal(ipVersionLine(disconnectedVpn(), { hasIpv6: null }), "—");
    assert.equal(ipVersionLine(null, undefined), "—");
  });

  test("ipv6Note appears only when the device has no IPv6 address", () => {
    const connected = (tunnelIpv6) => ({ ...connectedVpn(RESULT), tunnelIpv6 });
    assert.equal(ipv6Note(connected(true), { hasIpv6: false }, false), null);
    assert.equal(ipv6Note(connected(null), { hasIpv6: false }, false), null);
    assert.match(ipv6Note(connected(false), null, false), /IPv6-only|only reachable over IPv6/);
    assert.match(ipv6Note(disconnectedVpn(), { hasIpv6: false }, false), /Logging out and in again/);
    assert.match(ipv6Note(disconnectedVpn(), { hasIpv6: false }, true), /belongs to the Mullvad app/);
    assert.equal(ipv6Note(disconnectedVpn(), { hasIpv6: true }, false), null);
    assert.equal(ipv6Note(disconnectedVpn(), { hasIpv6: null }, false), null);
    assert.equal(ipv6Note(disconnectedVpn(), null, false), null);
  });

  test("siteScope with IPv6 rules and a bracketed current host", () => {
    assert.deepEqual(siteScope("[2001:db8::1]", "exclude", ["2001:db8::/32"]), {
      viaVpn: false, canUse: true, canBypass: false,
    });
    assert.deepEqual(siteScope("[2001:db9::1]", "sites", ["2001:db8::/32"]), {
      viaVpn: false, canUse: true, canBypass: false,
    });
  });

  test("profileLabel", () => {
    assert.equal(profileLabel(null), "—");
    assert.equal(profileLabel("default"), "default (legacy)");
    assert.equal(profileLabel("123e4567-e89b"), "123e4567…");
  });

  test("dnsBlockingLabel", () => {
    assert.equal(dnsBlockingLabel({}), "Off");
    assert.equal(dnsBlockingLabel({ blockAds: true, blockSocial: true }), "Ads, Social");
  });

  test("splitHint", () => {
    assert.match(splitHint({ splitMode: "all", sites: [] }), /Whole browser/);
    assert.match(splitHint({ splitMode: "exclude", sites: [] }), /until you add exclusions/);
    assert.match(splitHint({ splitMode: "exclude", sites: ["example.com"] }), /bypass Mullvad/);
    assert.match(splitHint({ splitMode: "sites", sites: [] }), /currently goes direct/);
    assert.match(splitHint({ splitMode: "sites", sites: ["example.com"] }), /Only these domains/);
  });

  test("timeZoneLine: UTC and its aliases, by name", () => {
    assert.equal(timeZoneLine("UTC"), "Browser time zone: UTC");
    for (const zone of ["Etc/UTC", "etc/utc", "GMT", "Etc/GMT", "UCT", "Etc/UCT", "Universal", "ETC/UNIVERSAL",
      "Zulu", "Etc/Zulu", "Greenwich", "Etc/Greenwich", "GMT0", "Etc/GMT0", "Etc/GMT+0", "Etc/GMT-0", "utc"]) {
      assert.equal(isUtcZone(zone), true, zone);
      assert.equal(timeZoneLine(zone), "Browser time zone: UTC", zone);
    }
  });

  test("timeZoneLine: other zones, zero offset or not, are not UTC", () => {
    assert.equal(timeZoneLine("Asia/Kolkata"), "Browser time zone: Asia/Kolkata (not UTC)");
    assert.equal(timeZoneLine("America/New_York"), "Browser time zone: America/New_York (not UTC)");
    for (const zone of ["Africa/Abidjan", "Europe/London", "Etc/GMT+1", "Atlantic/Reykjavik"]) {
      assert.equal(isUtcZone(zone), false, zone);
      assert.equal(timeZoneLine(zone), `Browser time zone: ${zone} (not UTC)`);
    }
  });

  test("timeZoneLine: missing or junk input is unknown", () => {
    for (const zone of [undefined, null, "", "   ", 0, {}, ["UTC"]]) {
      assert.equal(timeZoneLine(zone), "Browser time zone: unknown");
      assert.equal(isUtcZone(zone), false);
    }
  });

  test("siteScope", () => {
    assert.deepEqual(siteScope("example.com", "all", []), {
      viaVpn: true, canUse: false, canBypass: true,
    });
    assert.deepEqual(siteScope("www.example.com", "sites", ["example.com"]), {
      viaVpn: true, canUse: false, canBypass: true,
    });
    assert.deepEqual(siteScope("example.org", "sites", ["example.com"]), {
      viaVpn: false, canUse: true, canBypass: false,
    });
    assert.deepEqual(siteScope("example.com", "exclude", ["example.com"]), {
      viaVpn: false, canUse: true, canBypass: false,
    });
    assert.deepEqual(siteScope("example.org", "exclude", ["example.com"]), {
      viaVpn: true, canUse: false, canBypass: true,
    });
  });
});

describe("fingerprint protection in the popup", () => {
  const RELAY = { hostname: "se-got-wg-001", country: "Country A", city: "City A", location: "se-got" };
  // Injected, so the zones need not be real ones.
  const ZONES = { se: ["Etc/GMT-1"], us: ["America/New_York", "America/Chicago"] };
  const zonesForCountry = (code) => ZONES[code] || [];
  const base = {
    connected: true,
    enabled: false,
    relay: RELAY,
    timeZone: "Etc/GMT-1",
    languages: ["en-US", "en"],
    zonesForCountry,
  };

  test("exitCountryCode reads the location code, else the host name", () => {
    assert.equal(exitCountryCode(RELAY), "se");
    assert.equal(exitCountryCode({ hostname: "se-got-wg-001" }), "se");
    assert.equal(exitCountryCode({ hostname: "x" }), null);
    assert.equal(exitCountryCode(null), null);
  });

  test("no hint when the time zone matches the exit and one language is used", () => {
    assert.equal(fingerprintHint(base), "");
  });

  test("a time zone outside the exit country", () => {
    const hint = fingerprintHint({ ...base, timeZone: "America/New_York" });
    assert.match(hint, /a time zone that may not match the VPN location/);
    assert.match(hint, /UTC and English/);
    assert.ok(!hint.includes("America"), "never names the zone");
  });

  test("more than one base language", () => {
    const hint = fingerprintHint({ ...base, languages: ["en-US", "en", "sv-SE", "sv"] });
    assert.match(hint, /a language list/);
    assert.ok(!/time zone/.test(hint));
    assert.ok(!/\bsv\b|en-US/.test(hint), "never lists the languages");
  });

  test("both at once", () => {
    const hint = fingerprintHint({ ...base, timeZone: "America/New_York", languages: ["en", "sv"] });
    assert.match(hint, /a time zone and a language list/);
  });

  test("the host name stands in for a missing location code", () => {
    const relay = { hostname: "se-got-wg-001" };
    assert.notEqual(fingerprintHint({ ...base, relay, timeZone: "America/New_York" }), "");
  });

  test("an unknown country or an empty zone list is no time-zone reason", () => {
    for (const relay of [{ hostname: "x" }, { hostname: "zz-abc-wg-001" }, null]) {
      assert.equal(fingerprintHint({ ...base, relay, timeZone: "America/New_York" }), "");
    }
  });

  test("only while connected with protection off", () => {
    const loud = { ...base, timeZone: "America/New_York", languages: ["en", "sv"] };
    assert.equal(fingerprintHint({ ...loud, connected: false }), "");
    assert.equal(fingerprintHint({ ...loud, enabled: true }), "");
    assert.equal(fingerprintHint(), "");
  });

  test("fingerprintWarning: missing access or a failed setup while on", () => {
    const on = { fingerprintProtection: true };
    assert.equal(fingerprintWarning(on, { registered: true, access: "all", error: "" }), "");
    assert.match(fingerprintWarning(on, { registered: true, access: "none", error: "" }), /access to all sites/);
    assert.match(fingerprintWarning(on, { registered: true, access: "some", error: "" }), /Only sites/);
    assert.match(
      fingerprintWarning(on, { registered: false, access: "all", error: "page script: failed" }),
      /could not be set up: page script: failed/
    );
    assert.equal(fingerprintWarning({ fingerprintProtection: false }, { access: "none" }), "");
    assert.equal(fingerprintWarning(on, null), "");
  });
});
