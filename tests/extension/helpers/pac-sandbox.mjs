// Evaluate a generated PAC script in an isolated node:vm context with the
// standard PAC helper functions, implemented the way Chromium's PAC library
// implements them. dnsResolve / myIpAddress record their calls instead of
// resolving, so tests can assert that routing never triggers a DNS lookup
// outside the tunnel.
//
// Chromium (services/proxy_resolver/proxy_resolver_v8.cc) calls
// FindProxyForURL(url, host) with host = GURL::HostNoBrackets(), so an IPv6
// literal arrives without brackets, in canonical form. isPlainHostName is
// native there: true when the host has no "." and is not an IP literal
// (so "fe80::1%en0", which is not a literal, counts as a plain host name).

import net from "node:net";
import vm from "node:vm";

const PAC_LIBRARY = String.raw`
function isPlainHostName(host) {
  return host.indexOf('.') == -1 && !__isIpLiteral(host);
}
function dnsDomainIs(host, domain) {
  return host.length >= domain.length &&
    host.substring(host.length - domain.length) == domain;
}
function localHostOrDomainIs(host, hostdom) {
  return host == hostdom || hostdom.lastIndexOf(host + '.', 0) == 0;
}
function shExpMatch(url, pattern) {
  pattern = pattern.replace(/\./g, '\\.');
  pattern = pattern.replace(/\*/g, '.*');
  pattern = pattern.replace(/\?/g, '.');
  var newRe = new RegExp('^' + pattern + '$');
  return newRe.test(url);
}
function convert_addr(ipchars) {
  var bytes = ipchars.split('.');
  var result = ((bytes[0] & 0xff) << 24) |
               ((bytes[1] & 0xff) << 16) |
               ((bytes[2] & 0xff) <<  8) |
                (bytes[3] & 0xff);
  return result;
}
function isInNet(ipaddr, pattern, maskstr) {
  var test = /^(\d{1,4})\.(\d{1,4})\.(\d{1,4})\.(\d{1,4})$/.exec(ipaddr);
  if (test == null) {
    ipaddr = dnsResolve(ipaddr);
    if (ipaddr == null)
      return false;
  } else if (test[1] > 255 || test[2] > 255 ||
             test[3] > 255 || test[4] > 255) {
    return false;
  }
  var host = convert_addr(ipaddr);
  var pat  = convert_addr(pattern);
  var mask = convert_addr(maskstr);
  return ((host & mask) == (pat & mask));
}
function isResolvable(host) { return dnsResolve(host) != null; }
function dnsResolve(host) { __record('dnsResolve', host); return null; }
function myIpAddress() { __record('myIpAddress', ''); return '127.0.0.1'; }
`;

export function loadPac(script) {
  const lookups = [];
  const context = vm.createContext({
    __record: (fn, host) => lookups.push(fn + "(" + host + ")"),
    __isIpLiteral: (host) => !String(host).includes("%") && net.isIP(String(host)) !== 0,
  });
  vm.runInContext(PAC_LIBRARY, context, { filename: "pac-library.js" });
  vm.runInContext(script, context, { filename: "generated.pac" });
  if (typeof context.FindProxyForURL !== "function") {
    throw new Error("PAC script does not define FindProxyForURL");
  }
  return {
    lookups,
    /** Route a host the way Chrome calls the PAC script. */
    route(host, url) {
      return context.FindProxyForURL(url || "https://" + host + "/", host);
    },
  };
}
