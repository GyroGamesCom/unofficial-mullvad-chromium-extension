/**
 * Split-tunnel rule parsing and matching.
 *
 * Pure functions only: no chrome.* access, so this module is shared by the
 * service worker and the popup and can be unit-tested in Node.
 *
 * A rule is one of:
 *   - a domain ("example.com", also matches every subdomain)
 *   - a glob containing "*" ("cdn*.example.com"); "*.example.com" is stored
 *     as the plain domain "example.com"
 *   - an IPv4 address ("192.0.2.10")
 *   - an IPv4 CIDR range ("198.51.100.0/24")
 *   - an IPv6 address ("2001:db8::1", stored in RFC 5952 form)
 *   - an IPv6 CIDR range ("2001:db8::/32")
 *
 * IPv4-mapped IPv6 addresses (::ffff:192.0.2.1) name an IPv4 destination,
 * so both rules and hosts in that form are treated as the IPv4 address.
 *
 * The generated PAC script (background/pac.js) embeds ipv6Hex and
 * hexPrefixMatch from this file verbatim, so the popup and Chrome parse and
 * match IPv6 addresses with the same code. Keep both functions
 * self-contained (no references to anything outside their own body).
 */

export function ipv4ToInt(value) {
  if (typeof value !== "string") return null;
  const parts = value.split(".");
  if (parts.length !== 4) return null;
  let result = 0;
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null;
    const octet = Number(part);
    if (octet > 255) return null;
    result = result * 256 + octet;
  }
  return result >>> 0;
}

export function intToIpv4(value) {
  return [24, 16, 8, 0]
    .map((shift) => (value >>> shift) & 255)
    .join(".");
}

/**
 * Parse "a.b.c.d/prefix". The prefix must be 0-32 written without leading
 * zeros ("/024" is rejected, not read as 24). Returns null when invalid.
 */
export function normalizeCidr(value) {
  if (typeof value !== "string") return null;
  const match = /^(\d{1,3}(?:\.\d{1,3}){3})\/(0|[1-9]\d?)$/.exec(value);
  if (!match) return null;
  const ip = ipv4ToInt(match[1]);
  const prefix = Number(match[2]);
  if (ip === null || prefix < 0 || prefix > 32) return null;
  const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
  const network = (ip & mask) >>> 0;
  return {
    cidr: `${intToIpv4(network)}/${prefix}`,
    network: intToIpv4(network),
    mask: intToIpv4(mask),
  };
}

/**
 * Parse an IPv6 address (lowercase, no brackets) to 32 lowercase hex digits,
 * or null when it is not a valid IPv6 address. Groups have 1-4 hex digits,
 * "::" may appear once, a dotted IPv4 tail is allowed only as the last 32
 * bits, and zone ids ("%en0") are rejected.
 *
 * Embedded in the PAC script: ES5 only, self-contained.
 */
export function ipv6Hex(text) {
  if (typeof text !== "string" || !/^[0-9a-f:.]+$/.test(text)) return null;
  var halves = text.split("::");
  if (halves.length > 2) return null;
  var parse = function (part, last) {
    if (part === "") return [];
    var list = part.split(":");
    var out = [];
    for (var i = 0; i < list.length; i++) {
      var group = list[i];
      if (last && i === list.length - 1 && group.indexOf(".") !== -1) {
        var quad = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(group);
        if (!quad) return null;
        var hex = "";
        for (var j = 1; j <= 4; j++) {
          var octet = Number(quad[j]);
          if (octet > 255) return null;
          hex += (octet < 16 ? "0" : "") + octet.toString(16);
        }
        out.push(hex.slice(0, 4), hex.slice(4));
      } else {
        if (!/^[0-9a-f]{1,4}$/.test(group)) return null;
        out.push(("000" + group).slice(-4));
      }
    }
    return out;
  };
  var head = parse(halves[0], halves.length === 1);
  var tail = halves.length === 2 ? parse(halves[1], true) : [];
  if (!head || !tail) return null;
  var count = head.length + tail.length;
  if (halves.length === 2 ? count > 7 : count !== 8) return null;
  var fill = [];
  for (var k = count; k < 8; k++) fill.push("0000");
  return head.concat(fill, tail).join("");
}

/**
 * True when the first `prefix` bits of two 32-hex-digit addresses are equal.
 *
 * Embedded in the PAC script: ES5 only, self-contained.
 */
export function hexPrefixMatch(a, b, prefix) {
  var nibbles = Math.floor(prefix / 4);
  if (a.slice(0, nibbles) !== b.slice(0, nibbles)) return false;
  var bits = prefix % 4;
  if (!bits) return true;
  var mask = (0xf << (4 - bits)) & 0xf;
  return (
    (parseInt(a.charAt(nibbles), 16) & mask) ===
    (parseInt(b.charAt(nibbles), 16) & mask)
  );
}

/** The first 96 bits of every IPv4-mapped IPv6 address (::ffff:0:0/96). */
export const IPV4_MAPPED_PREFIX = "00000000000000000000ffff";

/** "c0000201" -> "192.0.2.1". */
export function hexToIpv4(hex) {
  return [0, 2, 4, 6].map((i) => parseInt(hex.slice(i, i + 2), 16)).join(".");
}

/** 32 hex digits -> RFC 5952 text (lowercase, no leading zeros, longest "::"). */
export function formatIpv6(hex) {
  const groups = [];
  for (let i = 0; i < 32; i += 4) groups.push(parseInt(hex.slice(i, i + 4), 16));
  // Longest run of two or more zero groups; the first one wins a tie.
  let best = { start: -1, length: 0 };
  let run = null;
  groups.forEach((value, index) => {
    if (value === 0) {
      run = run || { start: index, length: 0 };
      run.length += 1;
      if (run.length > best.length) best = { ...run };
    } else {
      run = null;
    }
  });
  const text = (list) => list.map((value) => value.toString(16)).join(":");
  if (best.length < 2) return text(groups);
  return (
    text(groups.slice(0, best.start)) +
    "::" +
    text(groups.slice(best.start + best.length))
  );
}

/** Clear every bit after the first `prefix` bits of a 32-hex-digit address. */
function maskHex(hex, prefix) {
  let out = "";
  for (let i = 0; i < 32; i += 1) {
    const keep = Math.max(0, Math.min(4, prefix - i * 4));
    const mask = (0xf << (4 - keep)) & 0xf;
    out += (parseInt(hex.charAt(i), 16) & mask).toString(16);
  }
  return out;
}

/**
 * Parse "address/prefix" for IPv6. The prefix must be 0-128 written without
 * leading zeros. Returns {cidr, network (32 hex digits), prefix} with the
 * host bits cleared, or null when invalid. IPv4-mapped ranges are not
 * special here; see parseSites.
 */
export function normalizeIpv6Cidr(value) {
  if (typeof value !== "string") return null;
  const match = /^([0-9a-f:.]+)\/(0|[1-9]\d{0,2})$/.exec(value.toLowerCase());
  if (!match) return null;
  const hex = ipv6Hex(match[1]);
  const prefix = Number(match[2]);
  if (hex === null || prefix > 128) return null;
  const network = maskHex(hex, prefix);
  return { cidr: `${formatIpv6(network)}/${prefix}`, network, prefix };
}

/**
 * The address a host names, for rule matching: {family: 4, text: "a.b.c.d"},
 * {family: 6, hex}, or null for a host name. Accepts brackets around IPv6
 * and treats IPv4-mapped IPv6 as IPv4. `host` must be lowercase.
 */
export function hostAddress(host) {
  let value = String(host || "");
  if (value.startsWith("[") && value.endsWith("]")) value = value.slice(1, -1);
  if (value.includes(":")) {
    const hex = ipv6Hex(value);
    if (hex === null) return null;
    if (hex.startsWith(IPV4_MAPPED_PREFIX)) {
      return { family: 4, text: hexToIpv4(hex.slice(24)) };
    }
    return { family: 6, hex };
  }
  return ipv4ToInt(value) !== null ? { family: 4, text: value } : null;
}

/**
 * Canonical rule for an IPv6 literal or range with the given 32-hex-digit
 * address and prefix (null for a single address). IPv4-mapped values become
 * the IPv4 rule they stand for.
 */
function canonicalIpv6Rule(hex, prefix) {
  if (hex.startsWith(IPV4_MAPPED_PREFIX) && (prefix === null || prefix >= 96)) {
    const ipv4 = hexToIpv4(hex.slice(24));
    return prefix === null ? ipv4 : normalizeCidr(`${ipv4}/${prefix - 96}`).cidr;
  }
  if (prefix === null) return formatIpv6(hex);
  return normalizeIpv6Cidr(`${formatIpv6(hex)}/${prefix}`).cidr;
}

/**
 * Parse a token that is meant as an IPv6 literal or range. `token` is
 * lowercase; `hadScheme` says a URL scheme was stripped from it. Returns
 * {site} for a valid rule, {invalid: true} for a broken IPv6 token, or null
 * when the token is not IPv6 at all (a host name, "host:port", IPv4).
 *
 * Accepted: "2001:db8::1", "2001:db8::/32", "[2001:db8::1]",
 * "[2001:db8::1]:443", and with a scheme "https://[2001:db8::1]:8443/path".
 */
function parseIpv6Token(token, hadScheme) {
  let address;
  let prefix = null;
  if (token.startsWith("[")) {
    const end = token.indexOf("]");
    if (end === -1) return { invalid: true };
    address = token.slice(1, end);
    let after = token.slice(end + 1);
    const port = /^:\d{1,5}/.exec(after);
    if (port) after = after.slice(port[0].length);
    if (after && !(hadScheme && /^[/?#]/.test(after))) return { invalid: true };
  } else {
    const authority = token.split(/[/?#]/)[0];
    // "host:port" has one colon; every IPv6 address has at least two.
    if ((authority.match(/:/g) || []).length < 2) return null;
    // An IPv6 address in a URL must be in brackets.
    if (hadScheme) return { invalid: true };
    const slash = token.indexOf("/");
    if (slash === -1) {
      address = token;
    } else {
      address = token.slice(0, slash);
      const bits = token.slice(slash + 1);
      if (!/^(0|[1-9]\d{0,2})$/.test(bits) || Number(bits) > 128) return { invalid: true };
      prefix = Number(bits);
    }
  }
  const hex = ipv6Hex(address);
  if (hex === null) return { invalid: true };
  // "::ffff:192.0.2.0/24" almost certainly means the IPv4 /24, but as IPv6
  // it is ::/24. Refuse the ambiguity instead of guessing.
  if (hex.startsWith(IPV4_MAPPED_PREFIX) && prefix !== null && prefix < 96) {
    return { invalid: true };
  }
  return { site: canonicalIpv6Rule(hex, prefix) };
}

/**
 * How a canonical rule matches (shared by siteMatches and the PAC builder):
 *   {type: "domain", value} | {type: "glob", value} | {type: "ip", value}
 *   | {type: "cidr", network, mask} | {type: "cidr6", network, prefix}
 * An IPv6 address is a /128 range. Returns null for an invalid rule.
 */
export function ruleSpec(site) {
  if (typeof site !== "string" || !site) return null;
  if (site.includes(":")) {
    const cidr = normalizeIpv6Cidr(site.includes("/") ? site : site + "/128");
    return cidr ? { type: "cidr6", network: cidr.network, prefix: cidr.prefix } : null;
  }
  if (site.includes("/")) {
    const cidr = normalizeCidr(site);
    return cidr ? { type: "cidr", network: cidr.network, mask: cidr.mask } : null;
  }
  if (site.includes("*")) return { type: "glob", value: site };
  if (ipv4ToInt(site) !== null) return { type: "ip", value: site };
  return { type: "domain", value: site };
}

export function globToRegex(pattern) {
  const escaped = pattern
    .replace(/[.*+?^${}()|[\]\\]/g, "\\$&")
    .replace(/\\\*/g, ".*");
  return new RegExp("^" + escaped + "$", "i");
}

/**
 * Does `rule` cover `host`? Mirrors routeHost() in the generated PAC script
 * (background/pac.js); a test checks that both give the same answer.
 */
export function siteMatches(host, rule) {
  const value = normalizeSites([String(rule || "")])[0];
  let target = String(host || "")
    .trim()
    .toLowerCase()
    .replace(/\.$/, "");
  if (!value || !target) return false;
  if (target.startsWith("[") && target.endsWith("]")) target = target.slice(1, -1);
  const address = hostAddress(target);
  // An IPv4-mapped IPv6 host is matched as its IPv4 address.
  if (address && address.family === 4) target = address.text;
  const spec = ruleSpec(value);
  if (!spec) return false;
  switch (spec.type) {
    case "cidr6":
      return Boolean(address && address.family === 6 && hexPrefixMatch(address.hex, spec.network, spec.prefix));
    case "cidr": {
      if (!/^\d{1,3}(\.\d{1,3}){3}$/.test(target)) return false;
      const ip = ipv4ToInt(target);
      if (ip === null) return false;
      const mask = ipv4ToInt(spec.mask);
      return ((ip & mask) >>> 0) === ((ipv4ToInt(spec.network) & mask) >>> 0);
    }
    case "ip":
      return target === spec.value;
    case "glob":
      return globToRegex(spec.value).test(target);
    default:
      return target === spec.value || target.endsWith("." + spec.value);
  }
}

export function siteCovered(host, sites) {
  return (sites || []).find((rule) => siteMatches(host, rule));
}

/** True for a token that is meant as an IPv4 CIDR range ("a.b.c.d/..."). */
function looksLikeCidr(token) {
  return /^\d{1,3}(?:\.\d{1,3}){3}\//.test(token);
}

/**
 * Parse user input (an array of lines, or one newline-separated string).
 * Text after "#" is a comment; tokens may be separated by whitespace or
 * commas. Returns the de-duplicated canonical rules and the tokens that are
 * not valid rules (in input order, de-duplicated).
 */
export function parseSites(input) {
  const lineInput = Array.isArray(input)
    ? input
    : String(input || "").split(/\r?\n/);
  const sites = [];
  const invalid = [];
  const reject = (token) => {
    if (!invalid.includes(token)) invalid.push(token);
  };
  for (const rawLine of lineInput) {
    if (rawLine !== null && rawLine !== undefined && typeof rawLine !== "string") {
      // Stored lists are arrays of strings; anything else is not a rule.
      reject(String(rawLine));
      continue;
    }
    const line = String(rawLine || "").split("#")[0].trim();
    if (!line) continue;
    for (const token of line.split(/[\s,]+/)) {
      let site = token.trim().toLowerCase();
      if (!site) continue;
      if (looksLikeCidr(site)) {
        // Never fall through to the URL path below: "192.0.2.0/33" must not
        // silently become the single address 192.0.2.0.
        const cidr = normalizeCidr(site);
        if (!cidr) {
          reject(token.trim());
          continue;
        }
        if (!sites.includes(cidr.cidr)) sites.push(cidr.cidr);
        continue;
      }
      const withoutScheme = site.replace(/^[a-z][a-z0-9+.-]*:\/\//, "");
      const ipv6 = parseIpv6Token(withoutScheme, withoutScheme !== site);
      if (ipv6) {
        // Never fall through to the host-name path below: "2001:db8::/129"
        // must not become the host "2001".
        if (ipv6.invalid) {
          reject(token.trim());
          continue;
        }
        if (!sites.includes(ipv6.site)) sites.push(ipv6.site);
        continue;
      }
      site = withoutScheme.split("/")[0].split(":")[0].replace(/\.$/, "");
      if (site.startsWith("*.") && !site.slice(2).includes("*")) {
        site = site.slice(2);
      }
      const ip = ipv4ToInt(site);
      let valid;
      if (ip !== null) {
        site = intToIpv4(ip);
        valid = true;
      } else if (site.includes("*")) {
        valid =
          /^[a-z0-9.*-]+\.[a-z0-9.*-]+$/.test(site) &&
          !site.includes("..") &&
          !site.startsWith(".") &&
          !site.endsWith(".");
      } else {
        valid =
          /^[a-z0-9.-]+\.[a-z0-9-]{2,}$/.test(site) &&
          !site.includes("..") &&
          !site.startsWith(".") &&
          !site.endsWith(".");
      }
      if (!valid) {
        reject(token.trim());
        continue;
      }
      if (!sites.includes(site)) sites.push(site);
    }
  }
  return { sites, invalid };
}

/**
 * Like parseSites, but returns only the valid rules. Used where invalid
 * input is dropped (stored state, the PAC builder); user input goes through
 * parseSites so invalid rules can be reported.
 */
export function normalizeSites(input) {
  return parseSites(input).sites;
}

/** Human-readable error for invalid rules, or null when there are none. */
export function invalidSitesMessage(invalid) {
  if (!invalid || !invalid.length) return null;
  const shown = invalid.slice(0, 5).map((token) => `"${token}"`).join(", ");
  const more = invalid.length > 5 ? ` and ${invalid.length - 5} more` : "";
  return (
    `Not saved: ${invalid.length === 1 ? "this rule is" : "these rules are"} ` +
    `not valid: ${shown}${more}. Fix or remove ${invalid.length === 1 ? "it" : "them"} and save again.`
  );
}

/** Reduce a page host (or URL) to the single rule the context menu adds. */
export function cleanHost(host) {
  let value = String(host || "").trim().toLowerCase();
  value = value.replace(/^[a-z][a-z0-9+.-]*:\/\//, "");
  value = value.split(/[/?#]/)[0];
  if (value.startsWith("[")) {
    // An IPv6 literal as a URL has it: "[2001:db8::1]" (maybe with a port).
    const end = value.indexOf("]");
    if (end === -1) return null;
    value = value.slice(0, end + 1);
  } else if ((value.match(/:/g) || []).length < 2) {
    value = value.split(":")[0].replace(/\.$/, "");
    value = value.replace(/^www\./, "");
  }
  const normalized = normalizeSites([value]);
  return normalized.length ? normalized[0] : null;
}

/**
 * Decide how to route one host through (`viaVpn`) or around the VPN with the
 * smallest change to the rule list. Used by the context menu and the popup's
 * current-site box.
 *
 * Only a rule for exactly this host is ever removed. When the host is
 * covered by a broader rule (a parent domain, a glob or a CIDR range), that
 * rule is left alone and the result says which rule covers the host, so the
 * user can edit it deliberately instead of silently changing the routing of
 * a whole domain.
 *
 * Returns {changed: false, reason, rule?, count?} or
 * {changed: true, mode, sites}.
 */
export function planSitePreference(host, viaVpn, mode, sites) {
  const clean = cleanHost(host);
  if (!clean) return { changed: false, reason: "invalid" };
  const list = normalizeSites(sites || []);
  const covering = list.filter((rule) => siteMatches(clean, rule));
  const broader = covering.find((rule) => rule !== clean);
  const without = list.filter((rule) => rule !== clean);

  // "Matched rules" are the ones whose routing differs from the default.
  const matchedUsesVpn = mode === "sites";
  if (mode !== "sites" && mode !== "exclude") {
    // Whole browser (or an unknown mode, which routes like it).
    if (viaVpn) return { changed: false, reason: "already_vpn" };
    if (list.length) {
      // Switching to "exclude" would also send every saved rule (which may
      // be an old include list) outside the VPN.
      return { changed: false, reason: "mode_has_rules", count: list.length };
    }
    return { changed: true, mode: "exclude", sites: [clean] };
  }

  const wantMatched = viaVpn === matchedUsesVpn;
  if (wantMatched) {
    if (covering.length) {
      return { changed: false, reason: viaVpn ? "already_vpn" : "already_direct" };
    }
    return { changed: true, mode, sites: [...list, clean] };
  }
  if (!covering.length) {
    return { changed: false, reason: viaVpn ? "already_vpn" : "already_direct" };
  }
  if (broader) return { changed: false, reason: "covered_by_rule", rule: broader };
  return { changed: true, mode, sites: without };
}

/**
 * Text for a planSitePreference / setSite result that changed nothing.
 * `subject` is how the site is named ("This site", or the host name).
 */
export function siteUnchangedMessage(result, subject) {
  switch (result && result.reason) {
    case "already_vpn":
      return `${subject} already uses the VPN.`;
    case "already_direct":
      return `${subject} already bypasses the VPN.`;
    case "covered_by_rule":
      return (
        `${subject} is covered by the rule "${result.rule}". Edit that rule ` +
        "in the split tunneling settings to change it; it also applies to other sites."
      );
    case "mode_has_rules":
      return (
        "Bypassing this site would switch to \"Whole browser except selected domains\" " +
        `and also send the ${result.count} saved rule${result.count === 1 ? "" : "s"} ` +
        "outside the VPN. Review the rules and choose the proxy scope in settings instead."
      );
    case "not_logged_in":
      return "Log in to the extension first.";
    case "invalid":
      return "This page does not have a usable domain name.";
    default:
      return "Could not update this site's VPN scope.";
  }
}
