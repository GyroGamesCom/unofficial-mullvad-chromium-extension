/**
 * Chrome proxy configuration and PAC script generation.
 *
 * Pure: no chrome.* access, so routing can be unit-tested in Node.
 *
 * Blocking works by pointing Chrome at 127.0.0.1:9 (the discard port), where
 * nothing listens, so requests fail instead of leaving the VPN.
 */

import {
  IPV4_MAPPED_PREFIX,
  hexPrefixMatch,
  ipv6Hex,
  normalizeSites,
  ruleSpec,
} from "../shared/sites.js";

export const PROXY_BYPASS = ["localhost", "127.0.0.1", "[::1]"];
export const BLOCK_PORT = 9;

/** First line of every PAC script this extension writes. */
export const PAC_MARKER = "// mullvad-browser-extension: generated PAC";

/** A {host, port} loopback endpoint, as the helper reports its SOCKS5 proxy. */
export function isProxyEndpoint(value) {
  return Boolean(
    value &&
      typeof value === "object" &&
      typeof value.host === "string" &&
      (value.host === "localhost" ||
        /^127\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(value.host)) &&
      Number.isInteger(value.port) &&
      value.port > 0 &&
      value.port <= 65535
  );
}

/** Block every request (lockdown mode). */
export function blockAllConfig() {
  return {
    mode: "fixed_servers",
    rules: {
      singleProxy: { scheme: "http", host: "127.0.0.1", port: BLOCK_PORT },
      bypassList: PROXY_BYPASS,
    },
  };
}

/**
 * Generate the PAC script. Fails closed: only "sites" (only selected
 * domains) sends unmatched traffic DIRECT and only "exclude" sends matched
 * traffic DIRECT; any other mode, including an unknown one, routes every
 * request through the VPN (or the blocking port). A runtime error inside
 * FindProxyForURL also returns the VPN/blocking route.
 */
export function buildPac(port, sites, blocked, mode, bypassLan) {
  const safePort = Number.isInteger(port) && port > 0 && port <= 65535 ? port : BLOCK_PORT;
  const viaVpn = blocked || safePort === BLOCK_PORT
    ? "PROXY 127.0.0.1:" + BLOCK_PORT
    : "SOCKS5 127.0.0.1:" + safePort;
  const matchResult = mode === "exclude" ? "DIRECT" : viaVpn;
  const fallback = mode === "sites" ? "DIRECT" : viaVpn;
  const rules = normalizeSites(sites || []).map(ruleSpec).filter(Boolean);
  return [
    PAC_MARKER,
    // Chromium passes IPv6 literal hosts without brackets
    // (GURL::HostNoBrackets) and in canonical form (lowercase, compressed,
    // an IPv4 tail rewritten as hex). Brackets and other spellings are still
    // accepted here in case a caller passes them.
    "var ipv6Hex = " + ipv6Hex.toString() + ";",
    "var hexPrefixMatch = " + hexPrefixMatch.toString() + ";",
    'var IPV4_MAPPED = "' + IPV4_MAPPED_PREFIX + '";',
    "function hexToIpv4(hex) {",
    "  var out = [];",
    "  for (var i = 0; i < 8; i += 2) out.push(parseInt(hex.slice(i, i + 2), 16));",
    '  return out.join(".");',
    "}",
    "// {host, v6}: brackets removed; an IPv4-mapped IPv6 host becomes its IPv4",
    "// address; v6 is the 32-hex-digit address of any other IPv6 literal.",
    "function parseHost(host) {",
    '  if (host.charAt(host.length - 1) === ".") host = host.slice(0, -1);',
    '  if (host.charAt(0) === "[" && host.charAt(host.length - 1) === "]") host = host.slice(1, -1);',
    "  var v6 = null;",
    '  if (host.indexOf(":") !== -1) {',
    "    v6 = ipv6Hex(host);",
    "    if (v6 !== null && v6.slice(0, 24) === IPV4_MAPPED) {",
    "      host = hexToIpv4(v6.slice(24));",
    "      v6 = null;",
    "    }",
    "  }",
    "  return { host: host, v6: v6 };",
    "}",
    "function isLocalHost(host) {",
    "  var parsed = parseHost(host);",
    "  host = parsed.host;",
    '  if (host.indexOf(":") !== -1) {',
    "    // IPv6 that is not IPv4-mapped: ::1, fe80::/10 (link-local) and",
    "    // fc00::/7 (unique local). Anything unparseable is not local.",
    "    var v6 = parsed.v6;",
    "    if (v6 === null) return false;",
    '    if (v6 === "00000000000000000000000000000001") return true;',
    '    if (hexPrefixMatch(v6, "fe800000000000000000000000000000", 10)) return true;',
    '    return hexPrefixMatch(v6, "fc000000000000000000000000000000", 7);',
    "  }",
    '  if (host === "localhost" || host === "127.0.0.1") return true;',
    '  if (host === "local" || dnsDomainIs(host, ".local") || shExpMatch(host, "*.local")) return true;',
    '  if (isPlainHostName(host)) return true;',
    '  if (/^\\d{1,3}(\\.\\d{1,3}){3}$/.test(host)) {',
    '    if (isInNet(host, "10.0.0.0", "255.0.0.0")) return true;',
    '    if (isInNet(host, "172.16.0.0", "255.240.0.0")) return true;',
    '    if (isInNet(host, "192.168.0.0", "255.255.0.0")) return true;',
    '    if (isInNet(host, "169.254.0.0", "255.255.0.0")) return true;',
    '    if (isInNet(host, "127.0.0.0", "255.0.0.0")) return true;',
    "  }",
    "  return false;",
    "}",
    "function FindProxyForURL(url, host) {",
    "  try {",
    "    return routeHost(String(host));",
    "  } catch (e) {",
    '    return "' + viaVpn + '";',
    "  }",
    "}",
    "function routeHost(host) {",
    "  host = host.toLowerCase();",
    "  var rules = " + JSON.stringify(rules) + ";",
    "  var bypassLan = " + (bypassLan ? "true" : "false") + ";",
    '  if (bypassLan && isLocalHost(host)) return "DIRECT";',
    "  var parsed = parseHost(host);",
    "  host = parsed.host;",
    "  var v6 = parsed.v6;",
    '  var v4 = /^\\d{1,3}(\\.\\d{1,3}){3}$/.test(host);',
    "  for (var i = 0; i < rules.length; i++) {",
    "    var r = rules[i];",
    '    if (r.type === "domain") {',
    '      if (host === r.value || host.slice(-(r.value.length + 1)) === "." + r.value) return "' + matchResult + '";',
    '    } else if (r.type === "glob") {',
    '      if (shExpMatch(host, r.value)) return "' + matchResult + '";',
    '    } else if (r.type === "cidr") {',
    '      if (v4 && isInNet(host, r.network, r.mask)) return "' + matchResult + '";',
    '    } else if (r.type === "ip") {',
    '      if (host === r.value) return "' + matchResult + '";',
    '    } else if (r.type === "cidr6") {',
    '      if (v6 !== null && hexPrefixMatch(v6, r.network, r.prefix)) return "' + matchResult + '";',
    "    }",
    "  }",
    '  return "' + fallback + '";',
    "}",
  ].join("\n");
}

/**
 * The chrome.proxy value for the current settings.
 *
 * @param proxy    {host, port} of the helper's SOCKS5 proxy (ignored when blocked)
 * @param blocked  true for the kill switch: route "via VPN" traffic to the
 *                 blocking port instead of the tunnel
 * @param settings the extension settings (splitMode, sites, bypassLan)
 */
export function buildProxyConfig(proxy, blocked, settings) {
  const mode = settings.splitMode;
  const split = mode === "sites" || mode === "exclude";
  const sites = normalizeSites(settings.sites);
  const bypassLan = Boolean(settings.bypassLan);

  if (split || bypassLan) {
    return {
      mode: "pac_script",
      pacScript: {
        data: buildPac(
          isProxyEndpoint(proxy) ? proxy.port : BLOCK_PORT,
          sites,
          blocked,
          mode,
          bypassLan
        ),
        // Without "mandatory", Chrome falls back to DIRECT when the PAC
        // script cannot be evaluated. This config is only in effect while
        // the VPN (or its kill switch / lockdown) is meant to be active; it
        // is cleared or the user's own settings are restored otherwise.
        mandatory: true,
      },
    };
  }

  if (blocked) {
    return {
      mode: "fixed_servers",
      rules: {
        singleProxy: { scheme: "http", host: "127.0.0.1", port: 9 },
        bypassList: PROXY_BYPASS,
      },
    };
  }

  if (!proxy || !proxy.port) throw new Error("The helper did not return a proxy port.");
  return {
    mode: "fixed_servers",
    rules: {
      singleProxy: {
        scheme: "socks5",
        host: proxy.host || "127.0.0.1",
        port: proxy.port,
      },
      bypassList: PROXY_BYPASS,
    },
  };
}

/**
 * True when a chrome.proxy value was written by this extension.
 *
 * - the blocking proxy (http 127.0.0.1:9) is always ours;
 * - a PAC script is ours when it carries PAC_MARKER, or the signature of
 *   the scripts written by earlier versions (which had no marker);
 * - a SOCKS5 proxy is ours only when its endpoint is one we recorded
 *   (`ownProxies`, a list of {host, port}) before applying it. Any other
 *   local SOCKS5 proxy (an SSH tunnel, say) belongs to the user.
 */
export function looksLikeOurProxy(value, ownProxies = []) {
  if (!value || typeof value !== "object") return false;
  if (value.mode === "fixed_servers" && value.rules && value.rules.singleProxy) {
    const proxy = value.rules.singleProxy;
    if (proxy.host === "127.0.0.1" && proxy.scheme === "http" && proxy.port === BLOCK_PORT) {
      return true;
    }
    if (proxy.scheme !== "socks5") return false;
    return (ownProxies || []).some(
      (own) =>
        isProxyEndpoint(own) &&
        own.host === proxy.host &&
        own.port === proxy.port
    );
  }
  if (value.mode === "pac_script" && value.pacScript && typeof value.pacScript.data === "string") {
    const data = value.pacScript.data;
    if (data.startsWith(PAC_MARKER)) return true;
    return (
      data.includes("function FindProxyForURL(url, host)") &&
      data.includes("function isLocalHost(host)") &&
      data.includes("var bypassLan = ") &&
      data.includes("127.0.0.1:")
    );
  }
  return false;
}
