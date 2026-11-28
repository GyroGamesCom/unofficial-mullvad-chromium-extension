// Settings defaults, stored-state normalisation and validation.

import { test, describe } from "node:test";
import assert from "node:assert/strict";

import {
  DEFAULT_SETTINGS,
  DEFAULT_STATE,
  DEFAULT_VPN,
  applySettingsPatch,
  connectArgs,
  dnsBlockMask,
  isLegacyState,
  isValidProfileId,
  mergeStoredState,
  normalizeSettings,
  rememberOwnProxy,
  validateSettingsPatch,
  OWN_PROXY_HISTORY,
} from "../../extension/background/settings.js";
import { buildProxyConfig } from "../../extension/background/pac.js";
import { TUNNEL_SETTING_KEYS, patchAffectsTunnel } from "../../extension/shared/settings.js";

describe("defaults", () => {
  test("fail-safe defaults", () => {
    assert.equal(DEFAULT_SETTINGS.killSwitch, true);
    assert.equal(DEFAULT_SETTINGS.lockdown, false);
    assert.equal(DEFAULT_SETTINGS.splitMode, "all");
    assert.equal(DEFAULT_SETTINGS.bypassLan, true);
    assert.deepEqual(DEFAULT_SETTINGS.sites, []);
    assert.equal(DEFAULT_VPN.status, "disconnected");
    assert.equal(DEFAULT_VPN.blocked, false);
    assert.equal(DEFAULT_STATE.proxyApplied, false);
  });

  test("the stored-state shape is unchanged", () => {
    assert.deepEqual(Object.keys(DEFAULT_STATE).sort(), [
      "account", "incognitoError", "incognitoProxyApplied", "location",
      "ownProxies", "proxyApplied", "savedIncognitoProxy", "savedProxy", "settings", "vpn",
    ]);
    assert.deepEqual(Object.keys(DEFAULT_SETTINGS).sort(), [
      "autoConnect", "autoReconnect", "blockAds", "blockAdult", "blockGambling",
      "blockMalware", "blockSocial", "blockTrackers", "bypassLan", "deviceIpVersion",
      "entryCity", "entryCountry", "fingerprintProtection", "killSwitch", "lockdown", "multihop",
      "notifications", "obfuscation", "preferLocal", "protectIncognito",
      "quantumResistant", "sites", "splitMode",
    ]);
  });
});

describe("mergeStoredState", () => {
  test("an empty stored object yields the defaults", () => {
    assert.deepEqual(mergeStoredState({}), DEFAULT_STATE);
  });

  test("fills missing nested fields from the defaults", () => {
    const merged = mergeStoredState({
      account: { logged_in: true },
      location: { country: "xa" },
      vpn: { status: "connected", proxy: { host: "127.0.0.1", port: 1080 } },
      settings: { killSwitch: false },
    });
    assert.deepEqual(merged.location, { country: "xa", city: "auto" });
    assert.equal(merged.vpn.status, "connected");
    assert.equal(merged.vpn.dnsBlockMask, 0);
    assert.equal(merged.settings.killSwitch, false);
    assert.equal(merged.settings.splitMode, "all");
    assert.equal(merged.settings.bypassLan, true);
    assert.equal(merged.proxyApplied, false);
    assert.deepEqual(merged.account, { logged_in: true });
  });

  test("normalises stored site rules", () => {
    const merged = mergeStoredState({
      settings: { sites: ["HTTPS://Example.com/x", "*.example.org", "junk", "198.51.100.5/24"] },
    });
    assert.deepEqual(merged.settings.sites, ["example.com", "example.org", "198.51.100.0/24"]);
  });

  test("handles null nested objects", () => {
    const merged = mergeStoredState({ location: null, vpn: null, settings: null });
    assert.deepEqual(merged.location, DEFAULT_STATE.location);
    assert.deepEqual(merged.vpn, DEFAULT_VPN);
    assert.deepEqual(merged.settings, DEFAULT_SETTINGS);
  });

  test("does not mutate the defaults", () => {
    const before = structuredClone(DEFAULT_STATE);
    const merged = mergeStoredState({ settings: { sites: ["example.com"] } });
    merged.settings.sites.push("example.org");
    merged.location.country = "xa";
    merged.vpn.status = "error";
    assert.deepEqual(DEFAULT_STATE, before);
    assert.deepEqual(DEFAULT_SETTINGS.sites, []);
  });

  test("state stored by the current version loads unchanged", () => {
    const stored = {
      account: { logged_in: true, device_name: "Example Device" },
      location: { country: "xa", city: "aaa" },
      vpn: {
        ...DEFAULT_VPN,
        status: "connected",
        relay: { hostname: "xa-aaa-wg-001", country: "Xa", city: "Aaa" },
        proxy: { host: "127.0.0.1", port: 50123 },
      },
      settings: {
        ...DEFAULT_SETTINGS,
        killSwitch: false,
        lockdown: true,
        splitMode: "exclude",
        sites: ["example.com", "198.51.100.0/24"],
        obfuscation: "shadowsocks",
        entryCountry: "xb",
      },
      proxyApplied: true,
      savedProxy: { mode: "system" },
      incognitoProxyApplied: false,
      savedIncognitoProxy: null,
      incognitoError: null,
    };
    const merged = mergeStoredState(structuredClone(stored));
    assert.deepEqual(merged, { ...stored, ownProxies: [] });
  });
});

describe("mergeStoredState validation (fail closed)", () => {
  test("an unknown split mode falls back to whole-browser routing", () => {
    for (const splitMode of ["bogus", "", null, 1, true, ["sites"], "SITES"]) {
      const merged = mergeStoredState({ settings: { splitMode, sites: ["example.com"] } });
      assert.equal(merged.settings.splitMode, "all", JSON.stringify(splitMode));
    }
  });

  test("booleans must be booleans; otherwise the default is used", () => {
    const merged = mergeStoredState({
      settings: {
        killSwitch: "false", lockdown: "true", bypassLan: 0, notifications: null,
        autoConnect: false, protectIncognito: true,
      },
    });
    assert.equal(merged.settings.killSwitch, true);
    assert.equal(merged.settings.lockdown, false);
    assert.equal(merged.settings.bypassLan, true);
    assert.equal(merged.settings.notifications, true);
    assert.equal(merged.settings.autoConnect, false);
    assert.equal(merged.settings.protectIncognito, true);
  });

  test("state stored before IPv6 support loads, gaining the new fields", () => {
    const vpn = { ...DEFAULT_VPN, status: "connected", proxy: { host: "127.0.0.1", port: 50123 } };
    delete vpn.ipVersion;
    delete vpn.tunnelIpv6;
    const merged = mergeStoredState({
      account: { logged_in: true },
      vpn,
      settings: { ...DEFAULT_SETTINGS, deviceIpVersion: "ipv4", splitMode: "exclude", sites: ["example.com", "198.51.100.0/24"] },
    });
    assert.equal(merged.vpn.status, "connected");
    assert.equal(merged.vpn.ipVersion, null);
    assert.equal(merged.vpn.tunnelIpv6, null);
    assert.equal(merged.settings.deviceIpVersion, "ipv4");
    assert.deepEqual(merged.settings.sites, ["example.com", "198.51.100.0/24"]);
  });

  test("IPv6 settings, rules and connection details survive a reload", () => {
    const merged = mergeStoredState({
      vpn: { ...DEFAULT_VPN, ipVersion: "ipv6", tunnelIpv6: true },
      settings: { ...DEFAULT_SETTINGS, deviceIpVersion: "ipv6", sites: ["2001:db8::/32", "2001:db8::1"] },
    });
    assert.equal(merged.settings.deviceIpVersion, "ipv6");
    assert.deepEqual(merged.settings.sites, ["2001:db8::/32", "2001:db8::1"]);
    assert.equal(merged.vpn.ipVersion, "ipv6");
    assert.equal(merged.vpn.tunnelIpv6, true);
  });

  test("corrupted IP version fields in the stored VPN state are dropped", () => {
    for (const [ipVersion, tunnelIpv6] of [["auto", "yes"], ["IPv6", 1], [6, null], [{}, undefined]]) {
      const merged = mergeStoredState({ vpn: { ...DEFAULT_VPN, ipVersion, tunnelIpv6 } });
      assert.equal(merged.vpn.ipVersion, null);
      assert.equal(merged.vpn.tunnelIpv6, null);
    }
  });

  test("enums and relay codes are validated", () => {
    const merged = mergeStoredState({
      settings: { obfuscation: "obfs4", deviceIpVersion: "ipv5", entryCountry: "../x", entryCity: 7 },
      location: { country: "x y", city: {} },
    });
    assert.equal(merged.settings.obfuscation, "auto");
    assert.equal(merged.settings.deviceIpVersion, "auto");
    assert.equal(merged.settings.entryCountry, "auto");
    assert.equal(merged.settings.entryCity, "auto");
    assert.deepEqual(merged.location, { country: "auto", city: "auto" });
  });

  test("unknown setting keys are dropped", () => {
    const merged = mergeStoredState({ settings: { surprise: true, __proto__x: 1 } });
    assert.deepEqual(Object.keys(merged.settings).sort(), Object.keys(DEFAULT_SETTINGS).sort());
  });

  test("a corrupted site list never sends everything direct", () => {
    const included = mergeStoredState({ settings: { splitMode: "sites", sites: "example.com" } });
    assert.equal(included.settings.splitMode, "all");
    assert.deepEqual(included.settings.sites, []);
    const excluded = mergeStoredState({ settings: { splitMode: "exclude", sites: { a: 1 } } });
    assert.equal(excluded.settings.splitMode, "exclude");
    assert.deepEqual(excluded.settings.sites, []);
  });

  test("invalid stored rules are dropped, valid ones kept", () => {
    const merged = mergeStoredState({
      settings: { splitMode: "sites", sites: ["example.com", 42, "192.0.2.0/33", null] },
    });
    assert.equal(merged.settings.splitMode, "sites");
    assert.deepEqual(merged.settings.sites, ["example.com"]);
  });

  test("normalizeSettings tolerates non-objects", () => {
    for (const value of [undefined, null, "x", 3, []]) {
      assert.deepEqual(normalizeSettings(value), DEFAULT_SETTINGS);
    }
  });

  test("an unknown vpn status is treated as a failed tunnel under the kill switch", () => {
    const merged = mergeStoredState({ vpn: { status: "weird", blocked: false } });
    assert.equal(merged.vpn.status, "error");
    assert.equal(merged.vpn.blocked, true);
  });

  test("a non-loopback or malformed vpn proxy is dropped", () => {
    for (const proxy of [
      { host: "203.0.113.9", port: 1080 },
      { host: "127.0.0.1", port: "1080" },
      { host: "127.0.0.1", port: 0 },
      { host: "127.0.0.1", port: 70000 },
      "127.0.0.1:1080",
    ]) {
      const merged = mergeStoredState({ vpn: { status: "error", proxy } });
      assert.equal(merged.vpn.proxy, null, JSON.stringify(proxy));
    }
  });

  test("'connected' without a usable proxy is reconciled as an error", () => {
    const merged = mergeStoredState({ vpn: { status: "connected", proxy: null } });
    assert.equal(merged.vpn.status, "error");
    assert.equal(merged.vpn.blocked, true);
  });

  test("a saved 'previous' proxy that is really ours is never restored", () => {
    const own = { host: "127.0.0.1", port: 50123 };
    const merged = mergeStoredState({
      ownProxies: [own],
      savedProxy: buildProxyConfig(own, false, { ...DEFAULT_SETTINGS, bypassLan: false }),
      savedIncognitoProxy: buildProxyConfig(own, true, DEFAULT_SETTINGS),
    });
    assert.equal(merged.savedProxy, null);
    assert.equal(merged.savedIncognitoProxy, null);
  });

  test("the user's own local SOCKS proxy is kept as the saved proxy", () => {
    const user = {
      mode: "fixed_servers",
      rules: { singleProxy: { scheme: "socks5", host: "127.0.0.1", port: 1080 } },
    };
    const merged = mergeStoredState({ ownProxies: [{ host: "127.0.0.1", port: 50123 }], savedProxy: user });
    assert.deepEqual(merged.savedProxy, user);
  });

  test("flags and proxies of the wrong type are reset", () => {
    const merged = mergeStoredState({
      proxyApplied: "yes", savedProxy: "system", incognitoError: 5, account: "x",
      ownProxies: "nope",
    });
    assert.equal(merged.proxyApplied, false);
    assert.equal(merged.savedProxy, null);
    assert.equal(merged.incognitoError, null);
    assert.equal(merged.account, null);
    assert.deepEqual(merged.ownProxies, []);
  });
});

describe("rememberOwnProxy", () => {
  test("most recent first, de-duplicated, capped, invalid entries dropped", () => {
    let list = rememberOwnProxy(undefined, { host: "127.0.0.1", port: 50001 });
    list = rememberOwnProxy(list, { host: "127.0.0.1", port: 50002 });
    list = rememberOwnProxy(list, { host: "127.0.0.1", port: 50001 });
    assert.deepEqual(list, [
      { host: "127.0.0.1", port: 50001 },
      { host: "127.0.0.1", port: 50002 },
    ]);
    for (let port = 51000; port < 51020; port++) {
      list = rememberOwnProxy(list, { host: "127.0.0.1", port });
    }
    assert.equal(list.length, OWN_PROXY_HISTORY);
    assert.equal(list[0].port, 51019);
    assert.deepEqual(rememberOwnProxy([{ host: "203.0.113.1", port: 1 }, null], null), []);
  });
});

describe("applySettingsPatch", () => {
  const base = { ...DEFAULT_SETTINGS, sites: ["example.com"] };

  test("merges the patch without mutating the current settings", () => {
    const snapshot = structuredClone(base);
    const next = applySettingsPatch(base, { killSwitch: false, splitMode: "exclude" });
    assert.equal(next.killSwitch, false);
    assert.equal(next.splitMode, "exclude");
    assert.deepEqual(next.sites, ["example.com"]);
    assert.deepEqual(base, snapshot);
  });

  test("normalises sites from a textarea string", () => {
    const next = applySettingsPatch(base, { sites: "Example.org # comment\n*.example.net\n\n# note" });
    assert.deepEqual(next.sites, ["example.org", "example.net"]);
  });

  test("rejects the whole rule list when any rule is invalid, naming it", () => {
    assert.throws(
      () => applySettingsPatch(base, { sites: "example.org\nbad\n192.0.2.0/33" }),
      (error) => /Not saved/.test(error.message) && /"bad"/.test(error.message) && /"192\.0\.2\.0\/33"/.test(error.message)
    );
    assert.throws(() => applySettingsPatch(base, { sites: ["example.org", "198.51.100.0/024"] }), /198\.51\.100\.0\/024/);
  });

  test("normalises sites from an array", () => {
    const next = applySettingsPatch(base, { sites: ["https://example.org/x"] });
    assert.deepEqual(next.sites, ["example.org"]);
  });

  test("accepts every valid enumerated value", () => {
    for (const splitMode of ["all", "sites", "exclude"]) {
      assert.equal(applySettingsPatch(base, { splitMode }).splitMode, splitMode);
    }
    for (const obfuscation of ["auto", "off", "shadowsocks", "udp2tcp", "quic", "lwo"]) {
      assert.equal(applySettingsPatch(base, { obfuscation }).obfuscation, obfuscation);
    }
    for (const deviceIpVersion of ["auto", "ipv4", "ipv6"]) {
      assert.equal(applySettingsPatch(base, { deviceIpVersion }).deviceIpVersion, deviceIpVersion);
    }
  });

  test("rejects unknown enumerated values", () => {
    assert.throws(() => applySettingsPatch(base, { splitMode: "none" }), /Unknown proxy mode/);
    assert.throws(() => applySettingsPatch(base, { splitMode: undefined }), /Unknown proxy mode/);
    for (const obfuscation of ["obfs4", "UDP2TCP", "tcp", "", null, 3]) {
      assert.throws(() => applySettingsPatch(base, { obfuscation }), /Unknown obfuscation/, String(obfuscation));
    }
    for (const deviceIpVersion of ["ipv5", "IPv6", "", null, 6]) {
      assert.throws(() => applySettingsPatch(base, { deviceIpVersion }), /Unknown device IP/, String(deviceIpVersion));
    }
  });

  test("rejects a patch onto settings that are already invalid", () => {
    assert.throws(
      () => applySettingsPatch({ ...base, splitMode: "bogus" }, { killSwitch: true }),
      /Unknown proxy mode/
    );
  });
});

describe("validateSettingsPatch / updateSettings whitelist", () => {
  const base = { ...DEFAULT_SETTINGS };

  test("rejects unknown keys", () => {
    assert.throws(() => applySettingsPatch(base, { killswitch: false }), /Unknown setting: killswitch/);
    assert.throws(() => applySettingsPatch(base, { savedProxy: null }), /Unknown setting/);
    assert.throws(() => applySettingsPatch(base, JSON.parse('{"__proto__": {"killSwitch": false}}')), /Unknown setting/);
  });

  test("booleans must be real booleans ('false' is not false)", () => {
    for (const value of ["false", "true", 0, 1, null, undefined, {}]) {
      assert.throws(
        () => applySettingsPatch(base, { killSwitch: value }),
        /must be true or false/,
        JSON.stringify(value)
      );
    }
    assert.equal(applySettingsPatch(base, { killSwitch: false }).killSwitch, false);
  });

  test("relay codes and rule lists are type-checked", () => {
    assert.throws(() => applySettingsPatch(base, { entryCountry: "a b" }), /Unknown relay location/);
    assert.throws(() => applySettingsPatch(base, { entryCity: 3 }), /Unknown relay location/);
    assert.equal(applySettingsPatch(base, { entryCountry: "xa" }).entryCountry, "xa");
    assert.throws(() => applySettingsPatch(base, { sites: 42 }), /must be text/);
    assert.throws(() => applySettingsPatch(base, { sites: ["example.com", 42] }), /must be text/);
  });

  test("the patch itself must be an object", () => {
    for (const patch of [null, "x", [], 3]) {
      assert.throws(() => validateSettingsPatch(patch), /must be an object/);
    }
  });
});

describe("dnsBlockMask", () => {
  test("maps each content blocker to its bit", () => {
    assert.equal(dnsBlockMask({}), 0);
    assert.equal(dnsBlockMask({ blockAds: true }), 1);
    assert.equal(dnsBlockMask({ blockTrackers: true }), 2);
    assert.equal(dnsBlockMask({ blockMalware: true }), 4);
    assert.equal(dnsBlockMask({ blockAdult: true }), 8);
    assert.equal(dnsBlockMask({ blockGambling: true }), 16);
    assert.equal(dnsBlockMask({ blockSocial: true }), 32);
    assert.equal(
      dnsBlockMask({
        blockAds: true, blockTrackers: true, blockMalware: true,
        blockAdult: true, blockGambling: true, blockSocial: true,
      }),
      63
    );
  });
});

describe("connectArgs", () => {
  const location = { country: "xa", city: "aaa" };

  test("maps settings to the helper protocol", () => {
    assert.deepEqual(connectArgs(location, { ...DEFAULT_SETTINGS, blockAds: true }), {
      country: "xa",
      city: "aaa",
      prefer_local: true,
      quantum_resistant: true,
      multihop: false,
      entry_country: "auto",
      entry_city: "auto",
      obfuscation: "off",
      device_ip_version: "auto",
      dns_block_mask: 1,
    });
  });

  test("'auto' obfuscation is sent as 'off'; overrides win", () => {
    const settings = { ...DEFAULT_SETTINGS, obfuscation: "auto" };
    assert.equal(connectArgs(location, settings).obfuscation, "off");
    assert.equal(connectArgs(location, settings, "shadowsocks").obfuscation, "shadowsocks");
    assert.equal(
      connectArgs(location, { ...settings, obfuscation: "shadowsocks" }).obfuscation,
      "shadowsocks"
    );
  });

  test("fills missing optional settings", () => {
    const args = connectArgs(location, { obfuscation: "" });
    assert.equal(args.entry_country, "auto");
    assert.equal(args.entry_city, "auto");
    assert.equal(args.device_ip_version, "auto");
    assert.equal(args.obfuscation, "off");
    assert.equal(args.prefer_local, false);
  });
});

describe("profile id helpers", () => {
  test("isValidProfileId", () => {
    assert.equal(isValidProfileId("default"), true);
    assert.equal(isValidProfileId("123e4567-e89b-12d3-a456-426614174000"), true);
    assert.equal(isValidProfileId("a".repeat(64)), true);
    for (const value of ["", "a".repeat(65), "../x", "a b", "a/b", null, 42, undefined]) {
      assert.equal(isValidProfileId(value), false, String(value));
    }
  });

  test("isLegacyState", () => {
    assert.equal(isLegacyState(undefined), false);
    assert.equal(isLegacyState({}), false);
    assert.equal(isLegacyState({ vpn: { status: "disconnected" } }), false);
    assert.equal(isLegacyState({ account: { logged_in: true } }), true);
    assert.equal(isLegacyState({ vpn: { status: "error" } }), true);
  });
});

describe("patchAffectsTunnel", () => {
  test("tunnel settings trigger a reconnect", () => {
    for (const key of TUNNEL_SETTING_KEYS) {
      assert.equal(patchAffectsTunnel({ [key]: true }, { country: "xa" }), true, key);
    }
  });

  test("proxy-only settings do not", () => {
    for (const key of ["killSwitch", "lockdown", "splitMode", "sites", "bypassLan", "notifications", "autoConnect"]) {
      assert.equal(patchAffectsTunnel({ [key]: true }, { country: "auto" }), false, key);
    }
  });

  test("preferLocal only matters for an automatic location", () => {
    assert.equal(patchAffectsTunnel({ preferLocal: false }, { country: "auto" }), true);
    assert.equal(patchAffectsTunnel({ preferLocal: false }, { country: "xa" }), false);
    assert.equal(patchAffectsTunnel({ preferLocal: false }, null), false);
  });
});
