/**
 * Settings knowledge shared by the service worker and the popup.
 * Pure: no chrome.* access.
 */

/** Settings that change the WireGuard tunnel itself and need a reconnect. */
export const TUNNEL_SETTING_KEYS = [
  "multihop",
  "entryCountry",
  "entryCity",
  "obfuscation",
  "quantumResistant",
  "deviceIpVersion",
  "blockAds",
  "blockTrackers",
  "blockMalware",
  "blockGambling",
  "blockAdult",
  "blockSocial",
];

/**
 * True when applying `patch` changes the tunnel. "preferLocal" only matters
 * while the exit location is automatic.
 */
export function patchAffectsTunnel(patch, location) {
  const tunnelSettings = new Set(TUNNEL_SETTING_KEYS);
  if (Object.keys(patch).some((key) => tunnelSettings.has(key))) return true;
  return Boolean(
    "preferLocal" in patch && location && location.country === "auto"
  );
}
