/**
 * Popup UI for the Unofficial Mullvad Browser VPN (ES module entry point).
 *
 * Module layout (extension/popup/):
 *   store.js         popup-local state (live bindings + setters)
 *   rpc.js           request/response messaging with the service worker
 *   dom.js           element lookup, error banner, notice
 *   format.js        pure display decisions (labels, badge, site scope)
 *   render.js        rendering from state, refresh from the worker
 *   devices-view.js  device list rendering
 *   devices.js       loading and revoking devices
 *   transfer-view.js transfer view rendering ("Send this device…")
 *   transfer.js      transfer actions, broadcasts and resume on open
 *   servers.js       relay list and location selects
 *   actions.js       user actions
 *   bind.js          DOM and broadcast event wiring
 */

import {
  detectCurrentDomain,
  detectPlatform,
  loadCredentialStorage,
  showHelperInfo,
} from "./popup/actions.js";
import { bind } from "./popup/bind.js";
import { $, showError } from "./popup/dom.js";
import { refreshFromBackground, render } from "./popup/render.js";
import { send } from "./popup/rpc.js";
import { loadServers } from "./popup/servers.js";
import { setCurrentDomain, setState, state } from "./popup/store.js";
import { resumeTransfer } from "./popup/transfer.js";

async function init() {
  $("version").textContent = "v" + chrome.runtime.getManifest().version;
  bind();
  await detectPlatform();
  await showHelperInfo();
  try {
    const response = await send("getState");
    setState(response.state);
    setCurrentDomain(await detectCurrentDomain());
    render();
    // A transfer runs in the helper and outlives the popup: show it again.
    // Not awaited: the answer can take seconds while a device is stored.
    resumeTransfer();
    if (!state.account) return;

    try {
      const synced = await send("sync");
      if (synced && synced.state) setState(synced.state);
    } catch (error) {
      // The helper may not be installed yet; other calls will surface it.
    }
    try {
      await send("account");
    } catch (error) {
      // Best effort; the cached account information is still shown.
    }
    await refreshFromBackground();
    await loadServers(false);
    render();
    await loadCredentialStorage({ needDevice: true });
  } catch (error) {
    showError(
      "Could not talk to the extension background. Reload the extension. " +
        error.message
    );
  }
}

init();
