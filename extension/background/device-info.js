/**
 * What the helper's `diagnose` reports about the WireGuard device: whether
 * it has an IPv6 tunnel address. Without one, the tunnel is IPv4-only and
 * IPv6-only sites cannot load until the device is re-created.
 *
 * In memory only: the popup asks for `diagnose` every time it opens. No
 * chrome.* access, so it can be unit-tested in Node.
 */

/** true / false once known; null when unknown (no device yet, old helper). */
let deviceHasIpv6 = null;

/** Record a `diagnose` result. Returns true when the public state changed. */
export function noteDiagnose(result) {
  if (!result || typeof result !== "object") return false;
  const device = result.device && typeof result.device === "object" ? result.device : {};
  // The helper reports false while no device exists ("created on first
  // connect"); that is not a device without IPv6.
  const hasDevice = Boolean(device.id || device.name);
  const next =
    hasDevice && typeof result.device_has_ipv6 === "boolean" ? result.device_has_ipv6 : null;
  const changed = next !== deviceHasIpv6;
  deviceHasIpv6 = next;
  return changed;
}

/** For publicState(): `{hasIpv6}`. */
export function deviceInfoPublicState() {
  return { hasIpv6: deviceHasIpv6 };
}

/** Forget everything (tests, logout). */
export function resetDeviceInfo() {
  deviceHasIpv6 = null;
}
