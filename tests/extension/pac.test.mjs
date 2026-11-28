// Routing tests for the generated proxy configuration and PAC script.
// A mistake here sends traffic outside the VPN, so these cover the edge
// cases around split modes, LAN bypass, the kill switch and lockdown.

import { test, describe } from "node:test";
import assert from "node:assert/strict";

import {
  BLOCK_PORT,
  PAC_MARKER,
  PROXY_BYPASS,
  blockAllConfig,
  buildPac,
  buildProxyConfig,
  looksLikeOurProxy,
} from "../../extension/background/pac.js";
import { DEFAULT_SETTINGS } from "../../extension/background/settings.js";
import { loadPac } from "./helpers/pac-sandbox.mjs";

const PORT = 40123;
const VPN = "SOCKS5 127.0.0.1:" + PORT;
const BLOCKED = "PROXY 127.0.0.1:9";
const DIRECT = "DIRECT";
const PROXY = { host: "127.0.0.1", port: PORT };

function settings(overrides = {}) {
  return { ...DEFAULT_SETTINGS, sites: [], ...overrides };
}

/** Build the config for `overrides` and return a router for its PAC. */
function pacFor(overrides, { blocked = false, proxy = PROXY } = {}) {
  const config = buildProxyConfig(proxy, blocked, settings(overrides));
  assert.equal(config.mode, "pac_script", "expected a PAC configuration");
  return loadPac(config.pacScript.data);
}

function assertRoutes(pac, expectations) {
  for (const [host, expected] of Object.entries(expectations)) {
    assert.equal(pac.route(host), expected, `route for ${JSON.stringify(host)}`);
  }
  assert.deepEqual(pac.lookups, [], "PAC must never resolve DNS locally");
}

// Hosts that are on a private / local network.
const LAN_HOSTS = [
  "localhost",
  "LOCALHOST",
  "127.0.0.1",
  "127.10.20.30",
  "::1",
  "[::1]",
  "10.0.0.1",
  "10.255.255.255",
  "172.16.0.1",
  "172.31.255.254",
  "192.168.1.20",
  "169.254.10.10",
  "printer",
  "nas.local",
  "nas.local.",
  "local",
  "fd00::1",
  "[fd12:3456::1]",
  "fc00::1",
  "fe80::1",
  "fe9a::1",
  "[feab:1::2]",
  "febf:ffff::1",
  "FE80::1",
  "[fe80::1]",
  "fe80:0:0:0:0:0:0:1",
  "fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
  "0:0:0:0:0:0:0:1",
  "0000:0000:0000:0000:0000:0000:0000:0001",
  // IPv4-mapped forms of private IPv4 ranges, as Chromium passes them
  // (hex tail) and in dotted spelling, with and without brackets.
  "::ffff:c0a8:101",
  "::ffff:192.168.1.1",
  "[::ffff:192.168.1.1]",
  "::ffff:a00:1",
  "::ffff:10.0.0.1",
  "::ffff:ac10:1",
  "::ffff:a9fe:a0a",
  "::ffff:7f00:1",
  "::ffff:127.0.0.1",
  "[::ffff:7f00:1]",
];

// Hosts that look local at a glance but are public and must use the VPN.
const PUBLIC_LOOKALIKES = [
  "example.com",
  "EXAMPLE.COM",
  "example.com.",
  "www.example.org",
  "172.15.255.255",
  "172.32.0.1",
  "192.169.0.1",
  "11.0.0.1",
  "169.255.0.1",
  "128.0.0.1",
  "192.0.2.1",
  "198.51.100.7",
  "203.0.113.9",
  "local.example.com",
  "localhost.example.com",
  "nas.local.example.com",
  "10.0.0.1.example.com",
  "192.168.1.1.example.net",
  "fd.example.com",
  "fc00.example.com",
  "fe80.example.com",
  "fec0::1",
  "fe7f::1",
  "fe8::1",
  "fc::1",
  "fd::1",
  "fe80:db8.example.com",
  "2001:db8::1",
  "[2001:db8::1]",
  "2001:db8::fe80:1",
  "2001:db8::c0a8:101",
  "fbff::1",
  "fe00::1",
  "ff02::1",
  "::",
  "::2",
  "::127.0.0.1",
  "::c0a8:101",
  "::ffff:c000:201",
  "::ffff:192.0.2.1",
  "::ffff:172.32.0.1",
  "::ffff:b00:1",
  "::fffe:c0a8:101",
  "64:ff9b::c0a8:101",
  // Not valid IPv6 literals: never LAN, never direct.
  "fe80::1%en0",
  "[fe80::1%25en0]",
  "fe80::1::2",
  "[fe80::1",
  "fe80::1]",
  "fc00:::1",
  "fd00::1/8",
];

describe("buildProxyConfig without a PAC script", () => {
  test("whole browser, LAN bypass off: fixed SOCKS5 to the helper", () => {
    const config = buildProxyConfig(PROXY, false, settings({ bypassLan: false }));
    assert.deepEqual(config, {
      mode: "fixed_servers",
      rules: {
        singleProxy: { scheme: "socks5", host: "127.0.0.1", port: PORT },
        bypassList: PROXY_BYPASS,
      },
    });
  });

  test("uses the helper's host when it reports one", () => {
    const config = buildProxyConfig(
      { host: "127.0.0.2", port: PORT },
      false,
      settings({ bypassLan: false })
    );
    assert.equal(config.rules.singleProxy.host, "127.0.0.2");
  });

  test("whole browser, kill switch: fixed blocking proxy", () => {
    const config = buildProxyConfig(PROXY, true, settings({ bypassLan: false }));
    assert.deepEqual(config, {
      mode: "fixed_servers",
      rules: {
        singleProxy: { scheme: "http", host: "127.0.0.1", port: BLOCK_PORT },
        bypassList: PROXY_BYPASS,
      },
    });
  });

  test("missing proxy port throws instead of going direct", () => {
    for (const proxy of [null, undefined, {}, { host: "127.0.0.1" }, { port: 0 }]) {
      assert.throws(
        () => buildProxyConfig(proxy, false, settings({ bypassLan: false })),
        /did not return a proxy port/
      );
    }
  });

  test("the bypass list only exempts loopback", () => {
    assert.deepEqual(PROXY_BYPASS, ["localhost", "127.0.0.1", "[::1]"]);
  });

  test("lockdown blocks everything with a fixed proxy", () => {
    assert.deepEqual(blockAllConfig(), {
      mode: "fixed_servers",
      rules: {
        singleProxy: { scheme: "http", host: "127.0.0.1", port: 9 },
        bypassList: PROXY_BYPASS,
      },
    });
  });

  test("whole browser ignores stored site rules when LAN bypass is off", () => {
    const config = buildProxyConfig(
      PROXY,
      false,
      settings({ bypassLan: false, sites: ["example.com"] })
    );
    assert.equal(config.mode, "fixed_servers");
  });
});

describe("PAC: whole browser with LAN bypass", () => {
  test("public hosts go through the VPN, LAN hosts go direct", () => {
    const pac = pacFor({ splitMode: "all", bypassLan: true });
    const expected = {};
    for (const host of LAN_HOSTS) expected[host] = DIRECT;
    for (const host of PUBLIC_LOOKALIKES) expected[host] = VPN;
    assertRoutes(pac, expected);
  });

  test("site rules never send traffic direct in whole-browser mode", () => {
    const pac = pacFor({
      splitMode: "all",
      bypassLan: true,
      sites: ["example.com", "cdn*.example.net", "198.51.100.0/24", "203.0.113.5"],
    });
    assertRoutes(pac, {
      "example.com": VPN,
      "a.example.com": VPN,
      "cdn1.example.net": VPN,
      "198.51.100.7": VPN,
      "203.0.113.5": VPN,
      "example.org": VPN,
    });
  });

  test("every PAC is mandatory, so a broken script fails closed instead of DIRECT", () => {
    for (const blocked of [false, true]) {
      for (const overrides of [
        { bypassLan: true },
        { splitMode: "sites", sites: ["example.com"] },
        { splitMode: "exclude", sites: ["example.com"], bypassLan: false },
      ]) {
        const config = buildProxyConfig(PROXY, blocked, settings(overrides));
        assert.equal(config.pacScript.mandatory, true, JSON.stringify(overrides));
      }
    }
  });

  test("a missing or malformed proxy port falls back to the blocking port, not direct", () => {
    for (const proxy of [{}, null, { host: "127.0.0.1", port: "1080" }, { host: "127.0.0.1", port: 0 }]) {
      const config = buildProxyConfig(proxy, false, settings({ bypassLan: true }));
      const pac = loadPac(config.pacScript.data);
      assertRoutes(pac, { "example.com": BLOCKED, "10.0.0.1": DIRECT });
    }
  });
});

describe("PAC: only selected sites through the VPN", () => {
  const sites = [
    "example.com",
    "cdn*.example.net",
    "198.51.100.0/24",
    "203.0.113.5",
  ];

  test("listed rules use the VPN, everything else goes direct", () => {
    const pac = pacFor({ splitMode: "sites", bypassLan: false, sites });
    assertRoutes(pac, {
      "example.com": VPN,
      "example.com.": VPN,
      "EXAMPLE.COM": VPN,
      "www.example.com": VPN,
      "a.b.example.com": VPN,
      "cdn1.example.net": VPN,
      "cdn.example.net": VPN,
      "198.51.100.0": VPN,
      "198.51.100.255": VPN,
      "203.0.113.5": VPN,
      "example.org": DIRECT,
      "notexample.com": DIRECT,
      "example.com.example.org": DIRECT,
      "198.51.101.1": DIRECT,
      "203.0.113.50": DIRECT,
      "xcdn1.example.net": DIRECT,
    });
  });

  test("LAN bypass wins over a listed rule", () => {
    const pac = pacFor({
      splitMode: "sites",
      bypassLan: true,
      sites: ["192.168.0.0/16", "printer.example.com"],
    });
    assertRoutes(pac, {
      "192.168.1.1": DIRECT,
      "printer.example.com": VPN,
    });
  });

  test("with LAN bypass off a listed private range uses the VPN", () => {
    const pac = pacFor({
      splitMode: "sites",
      bypassLan: false,
      sites: ["10.0.0.0/8"],
    });
    assertRoutes(pac, { "10.1.2.3": VPN, "11.0.0.1": DIRECT });
  });

  test("an empty list sends everything direct", () => {
    const pac = pacFor({ splitMode: "sites", bypassLan: false, sites: [] });
    assertRoutes(pac, { "example.com": DIRECT, "198.51.100.7": DIRECT });
  });
});

describe("PAC: everything except selected sites", () => {
  const sites = [
    "example.com",
    "cdn*.example.net",
    "198.51.100.0/24",
    "203.0.113.5",
  ];

  test("listed rules bypass, everything else uses the VPN", () => {
    const pac = pacFor({ splitMode: "exclude", bypassLan: false, sites });
    assertRoutes(pac, {
      "example.com": DIRECT,
      "www.example.com": DIRECT,
      "cdn7.example.net": DIRECT,
      "198.51.100.7": DIRECT,
      "203.0.113.5": DIRECT,
      // Near misses must stay inside the VPN.
      "badexample.com": VPN,
      "example.com.attacker.example": VPN,
      "example.co": VPN,
      "xample.com": VPN,
      "cdn7.example.net.example.org": VPN,
      "xcdn7.example.net": VPN,
      "198.51.101.7": VPN,
      "203.0.113.50": VPN,
      "203.0.113.4": VPN,
      "example.org": VPN,
      // A hostname is never matched against a CIDR rule (no DNS lookup).
      "host.example.org": VPN,
    });
  });

  test("CIDR boundaries are exact", () => {
    const pac = pacFor({ splitMode: "exclude", bypassLan: false, sites: ["203.0.113.0/25"] });
    assertRoutes(pac, {
      "203.0.113.0": DIRECT,
      "203.0.113.127": DIRECT,
      "203.0.113.128": VPN,
      "203.0.113.255": VPN,
    });
  });

  test("LAN goes direct with bypass on and through the VPN with it off", () => {
    assertRoutes(pacFor({ splitMode: "exclude", bypassLan: true, sites }), {
      "192.168.1.20": DIRECT,
      printer: DIRECT,
      "example.org": VPN,
    });
    assertRoutes(pacFor({ splitMode: "exclude", bypassLan: false, sites }), {
      "192.168.1.20": VPN,
      printer: VPN,
      "nas.local": VPN,
      "example.org": VPN,
    });
  });

  test("an empty exclusion list sends everything through the VPN", () => {
    const pac = pacFor({ splitMode: "exclude", bypassLan: false, sites: [] });
    for (const host of PUBLIC_LOOKALIKES) assert.equal(pac.route(host), VPN, host);
  });

  test("site rules are normalised before they reach the PAC", () => {
    const pac = pacFor({
      splitMode: "exclude",
      bypassLan: false,
      sites: ["https://Example.com:443/path", "*.example.org", "not a rule!", "198.51.100.9/24"],
    });
    assertRoutes(pac, {
      "example.com": DIRECT,
      "example.org": DIRECT,
      "a.example.org": DIRECT,
      "198.51.100.200": DIRECT,
      "rule": VPN,
      "198.51.101.1": VPN,
    });
  });
});

describe("PAC: IPv6 split rules", () => {
  const sites = ["2001:db8::/32", "2001:db9::5", "::ffff:198.51.100.0/120", "203.0.113.0/24"];

  test("exclude: listed IPv6 ranges and addresses bypass, the rest uses the VPN", () => {
    const pac = pacFor({ splitMode: "exclude", bypassLan: false, sites });
    assertRoutes(pac, {
      "2001:db8::1": DIRECT,
      "[2001:db8::1]": DIRECT,
      "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff": DIRECT,
      "2001:0DB8:0000::0001": DIRECT,
      "2001:db9::5": DIRECT,
      "198.51.100.200": DIRECT,
      "::ffff:c633:64c8": DIRECT, // 198.51.100.200, IPv4-mapped
      "::ffff:cb00:7101": DIRECT, // 203.0.113.1, IPv4-mapped
      "2001:db7:ffff:ffff:ffff:ffff:ffff:ffff": VPN,
      "2001:db9::": VPN,
      "2001:db9::4": VPN,
      "2001:db9::5:0": VPN,
      "2001:dba::1": VPN,
      "::cb00:7101": VPN, // IPv4-compatible, not mapped
      "64:ff9b::cb00:7101": VPN,
      "2001:db8::1%en0": VPN,
      "2001:db8::1::": VPN,
      "[2001:db8::1": VPN,
      "2001:db8.example.com": VPN,
      "example.org": VPN,
    });
  });

  test("sites: listed IPv6 rules use the VPN, everything else goes direct", () => {
    const pac = pacFor({ splitMode: "sites", bypassLan: false, sites });
    assertRoutes(pac, {
      "2001:db8::1": VPN,
      "[2001:db8:1::]": VPN,
      "2001:db9::5": VPN,
      "::ffff:c633:6401": VPN,
      "2001:dba::1": DIRECT,
      "example.org": DIRECT,
    });
  });

  test("::/0 covers every IPv6 literal but no IPv4 literal or host name", () => {
    const pac = pacFor({ splitMode: "exclude", bypassLan: false, sites: ["::/0"] });
    assertRoutes(pac, {
      "2001:db8::1": DIRECT,
      "::1": DIRECT,
      "::ffff:c000:201": VPN,
      "192.0.2.1": VPN,
      "example.org": VPN,
    });
  });

  test("whole browser never sends an IPv6 rule direct", () => {
    const pac = pacFor({ splitMode: "all", bypassLan: true, sites });
    assertRoutes(pac, { "2001:db8::1": VPN, "2001:db9::5": VPN, "fe80::1": DIRECT });
  });

  test("LAN bypass wins over an IPv6 rule; with it off a LAN range follows the rules", () => {
    assertRoutes(pacFor({ splitMode: "sites", bypassLan: true, sites: ["fe80::/10", "fd00::/8"] }), {
      "fe80::1": DIRECT,
      "fd00::1": DIRECT,
    });
    assertRoutes(pacFor({ splitMode: "sites", bypassLan: false, sites: ["fe80::/10", "fd00::/8"] }), {
      "fe80::1": VPN,
      "fd00::1": VPN,
      "fc00::1": DIRECT,
      "::ffff:c0a8:101": DIRECT,
    });
    assertRoutes(pacFor({ splitMode: "exclude", bypassLan: false, sites: [] }), {
      "fe80::1": VPN,
      "::1": VPN,
      "::ffff:c0a8:101": VPN,
    });
  });

  test("invalid IPv6 rules never reach the PAC", () => {
    const pac = loadPac(
      buildPac(PORT, ["2001:db8::/129", "fe80::1%en0", "2001:db8::/032", "1::2::3"], false, "exclude", false)
    );
    assertRoutes(pac, { "2001:db8::1": VPN, "fe80::1": VPN, "1::2:3": VPN, "::": VPN });
  });

  test("a blocked exclude config keeps IPv6 exclusions direct and blocks the rest", () => {
    const pac = pacFor({ splitMode: "exclude", bypassLan: true, sites }, { blocked: true });
    assertRoutes(pac, {
      "2001:db8::1": DIRECT,
      "2001:dba::1": BLOCKED,
      "fe80::1": DIRECT,
      "::ffff:c0a8:101": DIRECT,
      "::ffff:c000:201": BLOCKED,
    });
  });
});

describe("PAC: lockdown overrides LAN bypass", () => {
  test("the lockdown config is a fixed blocking proxy that exempts loopback only", () => {
    const config = blockAllConfig();
    assert.equal(config.mode, "fixed_servers");
    assert.equal(config.pacScript, undefined);
    for (const entry of config.rules.bypassList) {
      assert.ok(["localhost", "127.0.0.1", "[::1]"].includes(entry), entry);
    }
  });
});

describe("PAC: kill switch (blocked) configurations", () => {
  test("whole browser + LAN bypass: everything but the LAN is blocked", () => {
    const pac = pacFor({ splitMode: "all", bypassLan: true }, { blocked: true });
    const expected = {};
    for (const host of LAN_HOSTS) expected[host] = DIRECT;
    for (const host of PUBLIC_LOOKALIKES) expected[host] = BLOCKED;
    assertRoutes(pac, expected);
  });

  test("exclude mode: exclusions stay direct, the rest is blocked", () => {
    const pac = pacFor(
      { splitMode: "exclude", bypassLan: false, sites: ["example.com"] },
      { blocked: true }
    );
    assertRoutes(pac, {
      "example.com": DIRECT,
      "a.example.com": DIRECT,
      "badexample.com": BLOCKED,
      "example.org": BLOCKED,
      "10.0.0.1": BLOCKED,
    });
  });

  test("sites mode: listed sites are blocked, the rest stays direct", () => {
    const pac = pacFor(
      { splitMode: "sites", bypassLan: false, sites: ["example.com"] },
      { blocked: true }
    );
    assertRoutes(pac, {
      "example.com": BLOCKED,
      "a.example.com": BLOCKED,
      "example.org": DIRECT,
    });
  });

  test("a blocked PAC never mentions the SOCKS port", () => {
    const config = buildProxyConfig(PROXY, true, settings({ splitMode: "exclude" }));
    assert.ok(!config.pacScript.data.includes("SOCKS5"));
    assert.ok(config.pacScript.data.includes(BLOCKED));
  });
});

describe("buildPac directly", () => {
  test("defines FindProxyForURL and evaluates without DNS", () => {
    const pac = loadPac(buildPac(PORT, ["example.com"], false, "exclude", true));
    assertRoutes(pac, { "example.com": DIRECT, "example.org": VPN });
  });

  test("ignores an invalid CIDR rule instead of matching everything", () => {
    const pac = loadPac(buildPac(PORT, ["198.51.100.0/40"], false, "exclude", false));
    assertRoutes(pac, { "198.51.100.1": VPN, "example.org": VPN });
  });

  test("a /0 exclusion range matches every IPv4 literal but no hostnames", () => {
    const pac = loadPac(buildPac(PORT, ["0.0.0.0/0"], false, "exclude", false));
    assertRoutes(pac, { "198.51.100.1": DIRECT, "example.org": VPN });
  });

  test("an unknown split mode routes everything through the VPN", () => {
    for (const splitMode of ["bogus", undefined, null, "", "SITES"]) {
      const config = buildProxyConfig(PROXY, false, settings({ splitMode, bypassLan: true, sites: ["example.com"] }));
      const pac = loadPac(config.pacScript.data);
      assertRoutes(pac, { "example.com": VPN, "example.org": VPN, "10.0.0.1": DIRECT });
      const raw = loadPac(buildPac(PORT, ["example.com"], false, splitMode, false));
      assertRoutes(raw, { "example.com": VPN, "example.org": VPN });
      const blocked = loadPac(buildPac(PORT, ["example.com"], true, splitMode, false));
      assertRoutes(blocked, { "example.com": BLOCKED, "example.org": BLOCKED });
    }
  });

  test("only 'sites' mode sends unmatched traffic direct", () => {
    assertRoutes(loadPac(buildPac(PORT, [], false, "sites", false)), { "example.org": DIRECT });
    assertRoutes(loadPac(buildPac(PORT, [], false, "exclude", false)), { "example.org": VPN });
    assertRoutes(loadPac(buildPac(PORT, [], false, "all", false)), { "example.org": VPN });
  });

  test("a runtime error inside the PAC returns the VPN route, never DIRECT", () => {
    const pac = loadPac(buildPac(PORT, ["example.com"], false, "sites", true));
    // Chrome always passes a string; force an exception inside the script.
    const throwing = { toString() { throw new Error("boom"); } };
    assert.equal(pac.route(throwing, "https://example.com/"), VPN);
    const blocked = loadPac(buildPac(PORT, [], true, "exclude", true));
    assert.equal(blocked.route(throwing, "https://example.com/"), BLOCKED);
  });

  test("rules are normalised again, so invalid ones cannot reach the PAC", () => {
    const pac = loadPac(buildPac(PORT, ["192.0.2.0/33", "junk"], false, "sites", false));
    assertRoutes(pac, { "192.0.2.0": DIRECT, "junk": DIRECT, "example.org": DIRECT });
  });

  test("the script is plain ES5 and self-contained (embedded IPv6 helpers included)", () => {
    const script = buildPac(PORT, ["2001:db8::/32", "example.com"], false, "exclude", true);
    assert.doesNotMatch(script, /=>|\blet\b|\bconst\b|`|\bexport\b|\bimport\b/);
    assert.match(script, /var ipv6Hex = function ipv6Hex\(text\)/);
    assert.match(script, /var hexPrefixMatch = function hexPrefixMatch\(a, b, prefix\)/);
  });

  test("starts with the marker line", () => {
    assert.ok(buildPac(PORT, [], false, "all", true).startsWith(PAC_MARKER + "\n"));
  });
});

describe("looksLikeOurProxy", () => {
  test("recognises every configuration this extension writes", () => {
    const configs = [
      blockAllConfig(),
      buildProxyConfig(PROXY, false, settings({ bypassLan: false })),
      buildProxyConfig(PROXY, true, settings({ bypassLan: false })),
      buildProxyConfig(PROXY, false, settings({ bypassLan: true })),
      buildProxyConfig(PROXY, true, settings({ splitMode: "exclude", sites: ["example.com"] })),
    ];
    for (const config of configs) assert.equal(looksLikeOurProxy(config, [PROXY]), true);
  });

  test("recognises our PAC and blocking configs without any remembered endpoint", () => {
    for (const config of [
      blockAllConfig(),
      buildProxyConfig(PROXY, true, settings({ bypassLan: false })),
      buildProxyConfig(PROXY, false, settings({ bypassLan: true })),
      buildProxyConfig(PROXY, false, settings({ splitMode: "sites", sites: ["example.com"] })),
    ]) {
      assert.equal(looksLikeOurProxy(config), true, JSON.stringify(config).slice(0, 80));
    }
  });

  test("recognises a stale PAC written by an earlier version (no marker)", () => {
    const current = buildProxyConfig(PROXY, false, settings({ bypassLan: true }));
    const legacy = {
      mode: "pac_script",
      pacScript: {
        data: current.pacScript.data.replace(PAC_MARKER + "\n", ""),
        mandatory: false,
      },
    };
    assert.equal(looksLikeOurProxy(legacy), true);
  });

  test("recognises our own SOCKS5 endpoint only when it was remembered", () => {
    const ours = buildProxyConfig(PROXY, false, settings({ bypassLan: false }));
    assert.equal(looksLikeOurProxy(ours, [{ host: "127.0.0.1", port: 50000 }, PROXY]), true);
    assert.equal(looksLikeOurProxy(ours, [{ host: "127.0.0.1", port: 50000 }]), false);
    assert.equal(looksLikeOurProxy(ours, [{ host: "127.0.0.2", port: PORT }]), false);
    assert.equal(looksLikeOurProxy(ours, [{ host: "127.0.0.1", port: String(PORT) }]), false);
  });

  test("does not claim common user configurations", () => {
    const configs = [
      null,
      { mode: "system" },
      { mode: "direct" },
      { mode: "auto_detect" },
      {
        mode: "fixed_servers",
        rules: { singleProxy: { scheme: "http", host: "proxy.example.com", port: 3128 } },
      },
      {
        mode: "fixed_servers",
        rules: { singleProxy: { scheme: "http", host: "127.0.0.1", port: 8080 } },
      },
      { mode: "pac_script", pacScript: { url: "https://example.com/proxy.pac" } },
      {
        mode: "pac_script",
        pacScript: { data: "function FindProxyForURL(u, h) { return 'PROXY proxy.example.com:3128'; }" },
      },
    ];
    for (const config of configs) assert.equal(looksLikeOurProxy(config), false, JSON.stringify(config));
  });

  test("does not claim a user's own local SOCKS5 proxy", () => {
    const user = {
      mode: "fixed_servers",
      rules: { singleProxy: { scheme: "socks5", host: "127.0.0.1", port: 1080 } },
    };
    assert.equal(looksLikeOurProxy(user), false);
    assert.equal(looksLikeOurProxy(user, [PROXY]), false);
    const userPac = {
      mode: "pac_script",
      pacScript: { data: "function FindProxyForURL(url, host) { return 'SOCKS5 127.0.0.1:1080'; }" },
    };
    assert.equal(looksLikeOurProxy(userPac, [PROXY]), false);
  });
});
