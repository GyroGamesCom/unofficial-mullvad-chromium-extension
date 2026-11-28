/**
 * Page context menu: route the current site through or around the VPN.
 */

import { siteUnchangedMessage } from "../shared/sites.js";
import { setSitePreference } from "./preferences.js";
import { ensureStateLoaded } from "./store.js";
import { notify } from "./ui.js";

export function setupContextMenus() {
  const ignore = () => {
    void chrome.runtime.lastError;
  };
  chrome.contextMenus.create(
    {
      id: "mullvad-bypass-site",
      title: "Mullvad: keep this site outside the VPN",
      contexts: ["page"],
      documentUrlPatterns: ["http://*/*", "https://*/*"],
    },
    ignore
  );
  chrome.contextMenus.create(
    {
      id: "mullvad-use-site",
      title: "Mullvad: route this site through the VPN",
      contexts: ["page"],
      documentUrlPatterns: ["http://*/*", "https://*/*"],
    },
    ignore
  );
}

/** chrome.contextMenus.onClicked listener. */
export async function onContextMenuClicked(info, tab) {
  const raw = info.pageUrl || (tab && tab.url) || "";
  let host = "";
  try {
    const url = new URL(raw);
    if (url.protocol !== "http:" && url.protocol !== "https:") return;
    host = url.hostname;
  } catch (error) {
    return;
  }
  const viaVpn = info.menuItemId === "mullvad-use-site";
  try {
    await ensureStateLoaded();
    const result = await setSitePreference(host, viaVpn);
    if (result.changed) {
      notify(
        "Mullvad site scope",
        viaVpn
          ? host + " now uses the VPN."
          : host + " now bypasses the VPN."
      );
    } else {
      notify("Mullvad site scope", siteUnchangedMessage(result, host));
    }
  } catch (error) {
    notify("Mullvad site scope", error.message || String(error));
  }
}
