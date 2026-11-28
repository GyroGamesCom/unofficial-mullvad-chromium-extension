// Split-tunnel rule parsing, validation and matching.

import { test, describe } from "node:test";
import assert from "node:assert/strict";

import {
  cleanHost,
  formatIpv6,
  globToRegex,
  hexPrefixMatch,
  hostAddress,
  ipv6Hex,
  normalizeIpv6Cidr,
  ruleSpec,
  intToIpv4,
  ipv4ToInt,
  normalizeCidr,
  invalidSitesMessage,
  normalizeSites,
  parseSites,
  planSitePreference,
  siteCovered,
  siteMatches,
  siteUnchangedMessage,
} from "../../extension/shared/sites.js";
import { buildPac } from "../../extension/background/pac.js";
import { loadPac } from "./helpers/pac-sandbox.mjs";

describe("ipv4ToInt / intToIpv4", () => {
  test("parses valid dotted quads", () => {
    assert.equal(ipv4ToInt("0.0.0.0"), 0);
    assert.equal(ipv4ToInt("255.255.255.255"), 0xffffffff);
    assert.equal(ipv4ToInt("192.0.2.1"), 0xc0000201);
    assert.equal(ipv4ToInt("010.000.002.001"), ipv4ToInt("10.0.2.1"));
  });

  test("rejects anything that is not a dotted quad", () => {
    for (const value of [
      "", "1.2.3", "1.2.3.4.5", "256.0.0.1", "1.2.3.-4", "1.2.3.4 ", " 1.2.3.4",
      "1.2.3.0x1", "1.2.3.1000", "a.b.c.d", "1..2.3", "::1", null, undefined, 16909060,
    ]) {
      assert.equal(ipv4ToInt(value), null, JSON.stringify(value));
    }
  });

  test("round-trips", () => {
    for (const ip of ["0.0.0.0", "192.0.2.255", "198.51.100.7", "255.255.255.255"]) {
      assert.equal(intToIpv4(ipv4ToInt(ip)), ip);
    }
  });
});

describe("normalizeCidr", () => {
  test("canonicalises the network address", () => {
    assert.deepEqual(normalizeCidr("198.51.100.77/24"), {
      cidr: "198.51.100.0/24",
      network: "198.51.100.0",
      mask: "255.255.255.0",
    });
    assert.deepEqual(normalizeCidr("203.0.113.5/32"), {
      cidr: "203.0.113.5/32",
      network: "203.0.113.5",
      mask: "255.255.255.255",
    });
    assert.deepEqual(normalizeCidr("192.0.2.1/0"), {
      cidr: "0.0.0.0/0",
      network: "0.0.0.0",
      mask: "0.0.0.0",
    });
    assert.equal(normalizeCidr("10.20.30.40/12").cidr, "10.16.0.0/12");
  });

  test("rejects invalid ranges", () => {
    for (const value of [
      "198.51.100.0/33", "198.51.100.0/", "198.51.100.0/-1", "198.51.100/24",
      "256.0.0.0/8", "198.51.100.0/024", "198.51.100.0/24 ", "example.com/24",
      "198.51.100.0/08", "198.51.100.0/00", "198.51.100.0/1x", null, 42,
    ]) {
      assert.equal(normalizeCidr(value), null, value);
    }
  });
});

describe("ipv6Hex / formatIpv6", () => {
  test("parses every valid spelling to 32 hex digits", () => {
    const cases = {
      "::": "0".repeat(32),
      "::1": "0".repeat(31) + "1",
      "2001:db8::1": "20010db8" + "0".repeat(23) + "1",
      "2001:0db8:0000:0000:0000:0000:0000:0001": "20010db8" + "0".repeat(23) + "1",
      "2001:db8:0:0:0:0:0:1": "20010db8" + "0".repeat(23) + "1",
      "2001:db8::": "20010db8" + "0".repeat(24),
      "1:2:3:4:5:6:7::": "0001000200030004000500060007" + "0000",
      "::2:3:4:5:6:7:8": "0000000200030004000500060007" + "0008",
      "::ffff:192.0.2.1": "00000000000000000000ffffc0000201",
      "64:ff9b::198.51.100.7": "0064ff9b0000000000000000c6336407",
      "1:2:3:4:5:6:192.0.2.1": "000100020003000400050006c0000201",
    };
    for (const [text, hex] of Object.entries(cases)) assert.equal(ipv6Hex(text), hex, text);
  });

  test("rejects malformed addresses and zone ids", () => {
    for (const value of [
      "", ":", ":::", "1::2::3", "1:2:3:4:5:6:7", "1:2:3:4:5:6:7:8:9", "1:2:3:4:5:6:7::8",
      "12345::1", "g::1", ":1::", "1:::2", "::1:", "fe80::1%en0", "fe80::1%25en0",
      "[::1]", "::1/128", "1.2.3.4::", "::192.0.2.256", "::192.0.2", "::1.2.3.4:5",
      "::ffff:1.2.3.4.5", " ::1", "::1 ", "2001:DB8::1", null, undefined, 1,
    ]) {
      assert.equal(ipv6Hex(value), null, JSON.stringify(value));
    }
  });

  test("formats per RFC 5952 (lowercase, no leading zeros, longest :: first)", () => {
    const cases = {
      "2001:0db8:0000:0000:0000:0000:0000:0001": "2001:db8::1",
      "2001:db8:0:1:1:1:1:1": "2001:db8:0:1:1:1:1:1",
      "2001:0:0:1:0:0:0:1": "2001:0:0:1::1",
      "2001:db8:0:0:1:0:0:1": "2001:db8::1:0:0:1",
      "0:0:0:0:0:0:0:0": "::",
      "0:0:0:0:0:0:0:1": "::1",
      "1:0:0:0:0:0:0:0": "1::",
      "fe80:0000:0000:0000:0204:61ff:fe9d:f156": "fe80::204:61ff:fe9d:f156",
    };
    for (const [text, expected] of Object.entries(cases)) {
      assert.equal(formatIpv6(ipv6Hex(text)), expected, text);
    }
  });

  test("hexPrefixMatch compares the first bits only", () => {
    const a = ipv6Hex("2001:db8::1");
    assert.equal(hexPrefixMatch(a, ipv6Hex("2001:db8::"), 32), true);
    assert.equal(hexPrefixMatch(a, ipv6Hex("2001:db9::"), 32), false);
    assert.equal(hexPrefixMatch(a, ipv6Hex("2001:db9::"), 31), true);
    assert.equal(hexPrefixMatch(a, ipv6Hex("2001:dba::"), 31), false);
    assert.equal(hexPrefixMatch(a, ipv6Hex("2001:db9::"), 28), true);
    assert.equal(hexPrefixMatch(a, ipv6Hex("::"), 0), true);
    assert.equal(hexPrefixMatch(a, a, 128), true);
    assert.equal(hexPrefixMatch(a, ipv6Hex("2001:db8::2"), 128), false);
    assert.equal(hexPrefixMatch(a, ipv6Hex("2001:db8::2"), 126), true);
    assert.equal(hexPrefixMatch(ipv6Hex("fe80::1"), ipv6Hex("febf::"), 10), true);
    assert.equal(hexPrefixMatch(ipv6Hex("fec0::1"), ipv6Hex("fe80::"), 10), false);
  });

  test("hostAddress treats IPv4-mapped IPv6 as IPv4", () => {
    assert.deepEqual(hostAddress("::ffff:c0a8:101"), { family: 4, text: "192.168.1.1" });
    assert.deepEqual(hostAddress("[::ffff:192.168.1.1]"), { family: 4, text: "192.168.1.1" });
    assert.deepEqual(hostAddress("2001:db8::1"), { family: 6, hex: ipv6Hex("2001:db8::1") });
    assert.deepEqual(hostAddress("192.0.2.1"), { family: 4, text: "192.0.2.1" });
    assert.equal(hostAddress("example.com"), null);
    assert.equal(hostAddress("fe80::1%en0"), null);
  });
});

describe("normalizeIpv6Cidr", () => {
  test("clears host bits and canonicalises", () => {
    assert.deepEqual(normalizeIpv6Cidr("2001:DB8:1234::5/32"), {
      cidr: "2001:db8::/32",
      network: "20010db8" + "0".repeat(24),
      prefix: 32,
    });
    assert.equal(normalizeIpv6Cidr("2001:db8:ffff::/35").cidr, "2001:db8:e000::/35");
    assert.equal(normalizeIpv6Cidr("2001:db8::1/128").cidr, "2001:db8::1/128");
    assert.equal(normalizeIpv6Cidr("2001:db8::1/0").cidr, "::/0");
  });

  test("rejects invalid ranges", () => {
    for (const value of [
      "2001:db8::/129", "2001:db8::/032", "2001:db8::/", "2001:db8::/-1", "2001:db8::/1x",
      "2001:db8::/00", "fe80::%en0/64", "2001:db8::/32 ", "[2001:db8::]/32", "example.com/32", null,
    ]) {
      assert.equal(normalizeIpv6Cidr(value), null, String(value));
    }
  });
});

describe("normalizeSites", () => {
  test("accepts plain domains and lowercases them", () => {
    assert.deepEqual(normalizeSites(["Example.COM", "sub.example.org"]), [
      "example.com",
      "sub.example.org",
    ]);
  });

  test("accepts a newline-separated string, commas and spaces", () => {
    assert.deepEqual(
      normalizeSites("example.com, example.org\r\nexample.net  example.info\n\n"),
      ["example.com", "example.org", "example.net", "example.info"]
    );
  });

  test("strips comments", () => {
    assert.deepEqual(
      normalizeSites("# full line comment\nexample.com # trailing\n  #indented\nexample.org#tight"),
      ["example.com", "example.org"]
    );
  });

  test("strips scheme, path, port and a trailing dot", () => {
    assert.deepEqual(
      normalizeSites([
        "https://example.com/some/path?q=1",
        "http://example.org:8080",
        "example.net:443",
        "example.info.",
        "socks5h://example.edu",
      ]),
      ["example.com", "example.org", "example.net", "example.info", "example.edu"]
    );
  });

  test("'*.example.com' is stored as 'example.com' (covers subdomains)", () => {
    assert.deepEqual(normalizeSites(["*.example.com"]), ["example.com"]);
    assert.deepEqual(normalizeSites(["*.example.com", "example.com"]), ["example.com"]);
  });

  test("keeps general wildcards", () => {
    assert.deepEqual(normalizeSites(["cdn*.example.net", "*.*.example.org", "api-*.example.com"]), [
      "cdn*.example.net",
      "*.*.example.org",
      "api-*.example.com",
    ]);
  });

  test("rejects malformed wildcards", () => {
    assert.deepEqual(normalizeSites(["*", "*.", "*example", "example..*.com", ".*.example.com"]), []);
  });

  test("accepts IPv4 addresses and canonicalises leading zeros", () => {
    assert.deepEqual(normalizeSites(["192.0.2.1", "198.051.100.007"]), [
      "192.0.2.1",
      "198.51.100.7",
    ]);
  });

  test("accepts CIDR ranges and canonicalises the network address", () => {
    assert.deepEqual(normalizeSites(["198.51.100.99/24", "203.0.113.0/28", "192.0.2.7/32"]), [
      "198.51.100.0/24",
      "203.0.113.0/28",
      "192.0.2.7/32",
    ]);
  });

  test("de-duplicates after normalisation", () => {
    assert.deepEqual(
      normalizeSites(["example.com", "EXAMPLE.com", "https://example.com/", "198.51.100.1/24", "198.51.100.200/24"]),
      ["example.com", "198.51.100.0/24"]
    );
  });

  test("drops invalid input", () => {
    assert.deepEqual(
      normalizeSites([
        "", "   ", "localhost", "intranet", "example", ".example.com", "example.com..",
        "exa mple", "exa_mple.com", "example.c", "-", "...", "http://", "256.1.1.1", "ex!ample.com", "例え.テスト",
      ]),
      []
    );
  });

  test("tolerates non-string and empty input", () => {
    assert.deepEqual(normalizeSites(undefined), []);
    assert.deepEqual(normalizeSites(null), []);
    assert.deepEqual(normalizeSites(""), []);
    assert.deepEqual(normalizeSites([null, undefined, 42, "example.com"]), ["example.com"]);
  });

  test("accepts punycode and numeric TLD labels", () => {
    assert.deepEqual(normalizeSites(["xn--bcher-kva.example", "example.xn--p1ai"]), [
      "xn--bcher-kva.example",
      "example.xn--p1ai",
    ]);
  });

  test("is idempotent", () => {
    const input = "https://Example.com/x\n*.example.org\ncdn*.example.net\n198.51.100.9/24\n192.0.2.1";
    const once = normalizeSites(input);
    assert.deepEqual(normalizeSites(once), once);
  });

  test("accepts IPv6 addresses and ranges in canonical form", () => {
    assert.deepEqual(
      normalizeSites([
        "2001:DB8::1",
        "2001:0db8:0000:0000:0000:0000:0000:0002",
        "[2001:db8::3]",
        "[2001:db8::4]:443",
        "https://[2001:DB8::5]:8443/path?q=1",
        "2001:db8:1234::/32",
        "fe80::/10",
        "::/0",
        "2001:db8::6/128",
      ]),
      [
        "2001:db8::1",
        "2001:db8::2",
        "2001:db8::3",
        "2001:db8::4",
        "2001:db8::5",
        "2001:db8::/32",
        "fe80::/10",
        "::/0",
        "2001:db8::6/128",
      ]
    );
  });

  test("IPv4-mapped IPv6 rules become the IPv4 rule they name", () => {
    assert.deepEqual(
      normalizeSites(["::ffff:192.0.2.1", "::FFFF:C633:6407", "::ffff:203.0.113.9/120", "::ffff:0:0/96"]),
      ["192.0.2.1", "198.51.100.7", "203.0.113.0/24", "0.0.0.0/0"]
    );
    // An IPv4-mapped address with a prefix shorter than /96 is ambiguous
    // ("::ffff:192.0.2.0/24" is ::/24 as IPv6): refused, not guessed.
    for (const rule of ["::ffff:192.0.2.0/24", "::ffff:0:0/95"]) {
      assert.deepEqual(parseSites([rule]), { sites: [], invalid: [rule] }, rule);
    }
  });

  test("never turns a malformed IPv6 rule into something else", () => {
    for (const rule of [
      "2001:db8::/129", "2001:db8::/032", "2001:db8::/", "2001:db8::/1x", "2001:db8::1/64/8",
      "fe80::1%en0", "fe80::1%25en0", "[fe80::1%en0]", "2001:db8::1::2", "2001:db8:::1",
      "[2001:db8::1", "[2001:db8::1]x", "[2001:db8::]/32", "http://2001:db8::1/",
      "12345::1", "2001:db8::g", "1:2:3:4:5:6:7:8:9",
    ]) {
      assert.deepEqual(parseSites([rule]), { sites: [], invalid: [rule] }, rule);
    }
  });

  test("a host with one colon is still host:port", () => {
    assert.deepEqual(normalizeSites(["cafe.bad:8080", "example.com:443"]), ["cafe.bad", "example.com"]);
  });

  test("de-duplicates IPv6 spellings and is idempotent", () => {
    const input = ["2001:db8::1", "2001:0DB8:0::1", "[2001:db8::1]", "2001:db8::77/32", "2001:db8::/32"];
    const once = normalizeSites(input);
    assert.deepEqual(once, ["2001:db8::1", "2001:db8::/32"]);
    assert.deepEqual(normalizeSites(once), once);
  });

  test("rejects a CIDR with an out-of-range prefix", () => {
    assert.deepEqual(normalizeSites(["192.0.2.0/33"]), []);
  });

  test("never turns a malformed CIDR into a single address", () => {
    for (const rule of [
      "192.0.2.0/33", "192.0.2.0/024", "192.0.2.0/", "192.0.2.0/-1", "192.0.2.0/24/8",
      "192.0.2.1/index.html", "192.0.2.0/08",
    ]) {
      assert.deepEqual(parseSites([rule]), { sites: [], invalid: [rule] }, rule);
    }
    // A URL with a scheme is still reduced to its host.
    assert.deepEqual(parseSites(["http://192.0.2.1/index.html"]), { sites: ["192.0.2.1"], invalid: [] });
  });
});

describe("parseSites / invalidSitesMessage", () => {
  test("reports every invalid token once, in input order, with its original spelling", () => {
    const result = parseSites("example.com, Junk\n192.0.2.0/33 # comment\njunk  198.51.100.0/24\nJunk");
    assert.deepEqual(result.sites, ["example.com", "198.51.100.0/24"]);
    assert.deepEqual(result.invalid, ["Junk", "192.0.2.0/33", "junk"]);
  });

  test("comments and blank lines are not invalid", () => {
    assert.deepEqual(parseSites("# only a comment\n\n   \n"), { sites: [], invalid: [] });
  });

  test("non-string list entries are invalid", () => {
    assert.deepEqual(parseSites(["example.com", 42, null]).invalid, ["42"]);
  });

  test("message names the rules and is null when everything is valid", () => {
    assert.equal(invalidSitesMessage([]), null);
    assert.equal(invalidSitesMessage(undefined), null);
    assert.match(invalidSitesMessage(["192.0.2.0/33"]), /this rule is not valid: "192\.0\.2\.0\/33"/);
    const many = invalidSitesMessage(["a", "b", "c", "d", "e", "f", "g"]);
    assert.match(many, /these rules are not valid: "a", "b", "c", "d", "e" and 2 more/);
  });
});

describe("siteMatches / siteCovered", () => {
  test("domain rules match the domain and its subdomains only", () => {
    assert.equal(siteMatches("example.com", "example.com"), true);
    assert.equal(siteMatches("a.b.example.com", "example.com"), true);
    assert.equal(siteMatches("Example.COM.", "example.com"), true);
    assert.equal(siteMatches("badexample.com", "example.com"), false);
    assert.equal(siteMatches("example.com.example.org", "example.com"), false);
    assert.equal(siteMatches("com", "example.com"), false);
  });

  test("glob rules", () => {
    assert.equal(siteMatches("cdn1.example.net", "cdn*.example.net"), true);
    assert.equal(siteMatches("cdn.example.net", "cdn*.example.net"), true);
    assert.equal(siteMatches("xcdn.example.net", "cdn*.example.net"), false);
    assert.equal(siteMatches("cdnXexampleYnet", "cdn*.example.net"), false);
  });

  test("IP and CIDR rules", () => {
    assert.equal(siteMatches("203.0.113.5", "203.0.113.5"), true);
    assert.equal(siteMatches("203.0.113.50", "203.0.113.5"), false);
    assert.equal(siteMatches("198.51.100.200", "198.51.100.0/24"), true);
    assert.equal(siteMatches("198.51.101.1", "198.51.100.0/24"), false);
    assert.equal(siteMatches("example.com", "198.51.100.0/24"), false);
    assert.equal(siteMatches("198.51.100.1", "198.51.100.0/99"), false);
  });

  test("IPv6 address and range rules", () => {
    assert.equal(siteMatches("2001:db8::1", "2001:db8::1"), true);
    assert.equal(siteMatches("[2001:db8::1]", "2001:db8::1"), true);
    assert.equal(siteMatches("2001:DB8:0:0::1", "2001:db8::1"), true);
    assert.equal(siteMatches("2001:db8::2", "2001:db8::1"), false);
    assert.equal(siteMatches("2001:db8:ffff::1", "2001:db8::/32"), true);
    assert.equal(siteMatches("2001:db9::1", "2001:db8::/32"), false);
    assert.equal(siteMatches("example.com", "2001:db8::/32"), false);
    assert.equal(siteMatches("192.0.2.1", "::/0"), false);
    assert.equal(siteMatches("2001:db8::1", "192.0.2.0/24"), false);
    assert.equal(siteMatches("fe80::1%en0", "fe80::/10"), false);
  });

  test("an IPv4-mapped host is matched as IPv4", () => {
    assert.equal(siteMatches("::ffff:c000:201", "192.0.2.0/24"), true);
    assert.equal(siteMatches("[::ffff:192.0.2.1]", "192.0.2.1"), true);
    assert.equal(siteMatches("::ffff:c000:201", "::/0"), false);
  });

  test("empty values never match", () => {
    assert.equal(siteMatches("", "example.com"), false);
    assert.equal(siteMatches("example.com", ""), false);
    assert.equal(siteMatches(null, null), false);
  });

  test("siteCovered returns the first matching rule", () => {
    const sites = ["example.org", "example.com", "cdn*.example.net"];
    assert.equal(siteCovered("www.example.com", sites), "example.com");
    assert.equal(siteCovered("cdn9.example.net", sites), "cdn*.example.net");
    assert.equal(siteCovered("example.info", sites), undefined);
    assert.equal(siteCovered("example.com", undefined), undefined);
  });

  test("globToRegex escapes regex metacharacters", () => {
    assert.equal(globToRegex("a+b.example.com").test("a+b.example.com"), true);
    assert.equal(globToRegex("a+b.example.com").test("aab.example.com"), false);
    assert.equal(globToRegex("(x)*.example.com").test("(x)1.example.com"), true);
  });

  test("popup matching agrees with PAC routing", () => {
    // The popup and context menu decide "is this site via VPN?" with
    // siteMatches; Chrome decides with the PAC script. They must agree.
    const rules = ["example.com", "cdn*.example.net", "198.51.100.0/24", "203.0.113.5", "*.*.example.org"];
    const hosts = [
      "example.com", "www.example.com", "badexample.com", "example.com.example.org",
      "cdn.example.net", "cdn7.example.net", "xcdn7.example.net", "198.51.100.1",
      "198.51.101.1", "203.0.113.5", "203.0.113.55", "a.b.example.org", "b.example.org",
      "example.org", "EXAMPLE.COM", "example.com.",
    ];
    const pac = loadPac(buildPac(1080, rules, false, "exclude", false));
    for (const host of hosts) {
      const covered = Boolean(siteCovered(host, rules));
      const direct = pac.route(host) === "DIRECT";
      assert.equal(direct, covered, `disagreement for ${host}`);
    }
    assert.deepEqual(pac.lookups, []);
  });

  test("popup matching agrees with PAC routing for IPv6", () => {
    const rules = normalizeSites([
      "2001:db8::/32", "2001:db8:ffff::1", "fe80::/10", "203.0.113.0/24",
      "::ffff:198.51.100.7", "2001:db8:8000::/33", "::/127",
    ]);
    const hosts = [
      "2001:db8::1", "[2001:db8::1]", "2001:DB8::1", "2001:0db8:0:0:0:0:0:1", "2001:db9::1",
      "2001:db7:ffff:ffff:ffff:ffff:ffff:ffff", "2001:db8:ffff::1", "2001:db8:ffff::2",
      "fe80::1", "febf::1", "fec0::1", "::ffff:cb00:7101", "::ffff:203.0.113.1",
      "[::ffff:203.0.113.1]", "::ffff:c633:6407", "::ffff:c633:6408", "198.51.100.7",
      "::", "::1", "::2", "::cb00:7101", "fe80::1%en0", "[fe80::1", "2001:db8::1::",
      "2001:db8.example.com", "example.com", "203.0.113.9", "203.0.112.9",
    ];
    for (const mode of ["exclude", "sites"]) {
      const pac = loadPac(buildPac(1080, rules, false, mode, false));
      for (const host of hosts) {
        const covered = Boolean(siteCovered(host, rules));
        const matched = pac.route(host) === (mode === "exclude" ? "DIRECT" : "SOCKS5 127.0.0.1:1080");
        assert.equal(matched, covered, `${mode}: disagreement for ${host}`);
      }
      assert.deepEqual(pac.lookups, []);
    }
  });

  test("popup and PAC agree on random IPv6 addresses and ranges", () => {
    // Deterministic pseudo-random input, so a failure can be reproduced.
    let seed = 0x2001db8;
    const next = () => {
      seed = (Math.imul(seed, 1103515245) + 12345) >>> 0;
      return seed >>> 8;
    };
    const group = () => (next() % 4 === 0 ? 0 : next() & 0xffff).toString(16);
    const address = () => Array.from({ length: 8 }, group).join(":");
    for (let round = 0; round < 40; round += 1) {
      const base = address();
      const rules = normalizeSites([`${base}/${next() % 129}`, address()]);
      assert.equal(rules.length >= 1, true);
      const pac = loadPac(buildPac(1080, rules, false, "exclude", false));
      const hosts = [base, address()];
      // Flip single bits of the base address around the prefix boundary.
      const hex = ipv6Hex(base);
      for (let i = 0; i < 4; i += 1) {
        const nibble = next() % 32;
        const flipped = hex.slice(0, nibble) + (parseInt(hex[nibble], 16) ^ (1 << (next() % 4))).toString(16) + hex.slice(nibble + 1);
        hosts.push(formatIpv6(flipped), flipped.match(/.{4}/g).join(":"));
      }
      for (const host of hosts) {
        assert.equal(pac.route(host) === "DIRECT", Boolean(siteCovered(host, rules)), `${host} vs ${rules}`);
      }
    }
  });

  test("ruleSpec classifies every kind of rule", () => {
    assert.deepEqual(ruleSpec("example.com"), { type: "domain", value: "example.com" });
    assert.deepEqual(ruleSpec("cdn*.example.net"), { type: "glob", value: "cdn*.example.net" });
    assert.deepEqual(ruleSpec("192.0.2.1"), { type: "ip", value: "192.0.2.1" });
    assert.deepEqual(ruleSpec("198.51.100.0/24"), { type: "cidr", network: "198.51.100.0", mask: "255.255.255.0" });
    assert.deepEqual(ruleSpec("2001:db8::/32"), { type: "cidr6", network: ipv6Hex("2001:db8::"), prefix: 32 });
    assert.deepEqual(ruleSpec("2001:db8::1"), { type: "cidr6", network: ipv6Hex("2001:db8::1"), prefix: 128 });
    assert.equal(ruleSpec("2001:db8::/129"), null);
    assert.equal(ruleSpec(""), null);
  });
});

describe("cleanHost", () => {
  test("reduces a page host to a single rule", () => {
    assert.equal(cleanHost("www.example.com"), "example.com");
    assert.equal(cleanHost("WWW.Example.com."), "example.com");
    assert.equal(cleanHost("https://www.example.com:8443/path"), "example.com");
    assert.equal(cleanHost("sub.example.com"), "sub.example.com");
    assert.equal(cleanHost("198.51.100.7"), "198.51.100.7");
  });

  test("keeps IPv6 literal hosts (as URL.hostname gives them, in brackets)", () => {
    assert.equal(cleanHost("[2001:db8::1]"), "2001:db8::1");
    assert.equal(cleanHost("[2001:DB8:0::1]"), "2001:db8::1");
    assert.equal(cleanHost("https://[2001:db8::1]:8443/path"), "2001:db8::1");
    assert.equal(cleanHost("2001:db8::1"), "2001:db8::1");
    assert.equal(cleanHost("[::ffff:192.0.2.1]"), "192.0.2.1");
  });

  test("returns null for hosts that cannot be a rule", () => {
    for (const host of ["", "localhost", "intranet", "[2001:db8::1", "fe80::1%en0", null, undefined]) {
      assert.equal(cleanHost(host), null, String(host));
    }
  });
});

describe("planSitePreference", () => {
  const plan = (host, viaVpn, mode, sites) => planSitePreference(host, viaVpn, mode, sites);

  test("bypassing a subdomain never removes the covering parent-domain rule", () => {
    const result = plan("sub.example.com", false, "sites", ["example.com", "example.org"]);
    assert.deepEqual(result, { changed: false, reason: "covered_by_rule", rule: "example.com" });
  });

  test("bypassing a host with its own exact rule removes only that rule", () => {
    assert.deepEqual(plan("sub.example.com", false, "sites", ["sub.example.com", "example.org"]), {
      changed: true, mode: "sites", sites: ["example.org"],
    });
    assert.deepEqual(plan("www.example.com", false, "sites", ["example.com"]), {
      changed: true, mode: "sites", sites: [],
    });
  });

  test("an exact rule plus a broader one: nothing is removed", () => {
    assert.deepEqual(plan("sub.example.com", false, "sites", ["sub.example.com", "example.com"]), {
      changed: false, reason: "covered_by_rule", rule: "example.com",
    });
  });

  test("glob and CIDR coverage are reported, not removed", () => {
    assert.deepEqual(plan("cdn1.example.net", false, "sites", ["cdn*.example.net"]), {
      changed: false, reason: "covered_by_rule", rule: "cdn*.example.net",
    });
    assert.deepEqual(plan("198.51.100.7", false, "sites", ["198.51.100.0/24"]), {
      changed: false, reason: "covered_by_rule", rule: "198.51.100.0/24",
    });
  });

  test("IPv6 hosts: exact rules are removed, ranges are reported", () => {
    assert.deepEqual(plan("[2001:db8::1]", false, "sites", ["2001:db8::1", "example.org"]), {
      changed: true, mode: "sites", sites: ["example.org"],
    });
    assert.deepEqual(plan("[2001:db8::1]", false, "sites", ["2001:db8::/32"]), {
      changed: false, reason: "covered_by_rule", rule: "2001:db8::/32",
    });
    assert.deepEqual(plan("[2001:db8::1]", false, "all", []), {
      changed: true, mode: "exclude", sites: ["2001:db8::1"],
    });
  });

  test("using the VPN for a subdomain of an excluded domain is symmetric", () => {
    assert.deepEqual(plan("sub.example.com", true, "exclude", ["example.com"]), {
      changed: false, reason: "covered_by_rule", rule: "example.com",
    });
    assert.deepEqual(plan("sub.example.com", true, "exclude", ["sub.example.com", "example.org"]), {
      changed: true, mode: "exclude", sites: ["example.org"],
    });
  });

  test("adding rules", () => {
    assert.deepEqual(plan("sub.example.com", true, "sites", ["example.org"]), {
      changed: true, mode: "sites", sites: ["example.org", "sub.example.com"],
    });
    assert.deepEqual(plan("sub.example.com", false, "exclude", []), {
      changed: true, mode: "exclude", sites: ["sub.example.com"],
    });
  });

  test("no-op cases", () => {
    assert.equal(plan("example.com", true, "all", []).reason, "already_vpn");
    assert.equal(plan("sub.example.com", true, "sites", ["example.com"]).reason, "already_vpn");
    assert.equal(plan("example.org", true, "exclude", ["example.com"]).reason, "already_vpn");
    assert.equal(plan("example.org", false, "sites", ["example.com"]).reason, "already_direct");
    assert.equal(plan("sub.example.com", false, "exclude", ["example.com"]).reason, "already_direct");
    assert.equal(plan("localhost", false, "all", []).reason, "invalid");
  });

  test("whole browser: bypass switches to exclude with just this host", () => {
    assert.deepEqual(plan("www.example.com", false, "all", []), {
      changed: true, mode: "exclude", sites: ["example.com"],
    });
  });

  test("whole browser with leftover rules: refuses instead of bypassing them all", () => {
    // The leftover list may be an old include list; switching to exclude
    // would send all of it outside the VPN.
    assert.deepEqual(plan("example.org", false, "all", ["example.com", "example.net"]), {
      changed: false, reason: "mode_has_rules", count: 2,
    });
  });

  test("an unknown mode is treated like whole browser", () => {
    assert.equal(plan("example.com", true, "bogus", []).reason, "already_vpn");
    assert.equal(plan("example.com", false, "bogus", []).mode, "exclude");
  });

  test("never mutates the input list", () => {
    const sites = ["sub.example.com"];
    plan("sub.example.com", false, "sites", sites);
    plan("other.example.com", true, "sites", sites);
    assert.deepEqual(sites, ["sub.example.com"]);
  });
});

describe("siteUnchangedMessage", () => {
  test("explains each outcome", () => {
    assert.equal(siteUnchangedMessage({ reason: "already_vpn" }, "This site"), "This site already uses the VPN.");
    assert.equal(siteUnchangedMessage({ reason: "already_direct" }, "example.com"), "example.com already bypasses the VPN.");
    assert.match(siteUnchangedMessage({ reason: "covered_by_rule", rule: "example.com" }, "This site"), /covered by the rule "example\.com"/);
    assert.match(siteUnchangedMessage({ reason: "mode_has_rules", count: 1 }, "x"), /the 1 saved rule outside/);
    assert.match(siteUnchangedMessage({ reason: "not_logged_in" }, "x"), /Log in/);
    assert.match(siteUnchangedMessage({ reason: "invalid" }, "x"), /domain name/);
    assert.match(siteUnchangedMessage({}, "x"), /Could not update/);
  });
});
