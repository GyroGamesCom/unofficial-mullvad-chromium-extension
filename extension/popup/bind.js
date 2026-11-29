/**
 * Wires DOM events and service-worker broadcasts to popup actions.
 */

import {
  doConnect,
  exportSites,
  importSites,
  onDetectAccount,
  onDiagnose,
  onLogin,
  onAllowSiteAccess,
  onLogout,
  onRetryCredentials,
  onToggle,
  onUseAppDevice,
  saveLocation,
  saveSettings,
  saveSites,
  setFingerprintProtection,
  setSitePreference,
} from "./actions.js";
import { loadDevices } from "./devices.js";
import { $, showError, showNotice } from "./dom.js";
import { render } from "./render.js";
import {
  closeTransfer,
  confirmCode,
  onTransferBroadcast,
  openSend,
  retryTransfer,
  startReceive,
  startSend,
} from "./transfer.js";
import {
  buildCountryOptions,
  buildEntryCountryOptions,
  loadServers,
  populateCities,
  populateEntryCities,
} from "./servers.js";
import { devices, servers, setState, state } from "./store.js";

export function bind() {
  $("loginButton").addEventListener("click", onLogin);
  $("detectAccount").addEventListener("click", onDetectAccount);
  $("useAppDevice").addEventListener("click", onUseAppDevice);
  $("copyImportCommand").addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText($("importCommand").textContent);
      $("copyImportCommand").textContent = "Copied";
      setTimeout(() => ($("copyImportCommand").textContent = "Copy command"), 1200);
    } catch (error) {
      showError("Could not copy the command: " + error.message, "loginError");
    }
  });
  $("accountInput").addEventListener("keydown", (event) => {
    if (event.key === "Enter") onLogin();
  });
  $("logoutButton").addEventListener("click", onLogout);
  $("sendDevice").addEventListener("click", openSend);
  $("receiveDevice").addEventListener("click", startReceive);
  $("transferStart").addEventListener("click", startSend);
  $("transferConfirm").addEventListener("click", confirmCode);
  $("transferRetry").addEventListener("click", retryTransfer);
  $("transferDone").addEventListener("click", closeTransfer);
  $("transferCancel").addEventListener("click", closeTransfer);
  $("toggleButton").addEventListener("click", onToggle);
  $("retryButton").addEventListener("click", doConnect);
  $("credentialsRetry").addEventListener("click", onRetryCredentials);
  $("countrySelect").addEventListener("change", async () => {
    const country = $("countrySelect").value;
    $("citySelect").value = "auto";
    if (state) state.location = { country, city: "auto" };
    populateCities();
    await saveLocation();
  });
  $("citySelect").addEventListener("change", () => {
    if (state) state.location.city = $("citySelect").value;
    saveLocation();
  });
  $("serverSearch").addEventListener("input", () => {
    buildCountryOptions();
    buildEntryCountryOptions();
  });
  $("refreshServers").addEventListener("click", () => loadServers(true));

  $("killSwitch").addEventListener("change", () =>
    saveSettings({ killSwitch: $("killSwitch").checked })
  );
  $("lockdown").addEventListener("change", async () => {
    const enabled = $("lockdown").checked;
    await saveSettings({ lockdown: enabled });
    if (enabled && state && state.vpn.status !== "connected") {
      showNotice(
        "Lockdown mode is on; Chrome is blocked until the VPN connects."
      );
    }
  });
  $("disableLockdown").addEventListener("click", () =>
    saveSettings({ lockdown: false })
  );
  $("autoReconnect").addEventListener("change", () =>
    saveSettings({ autoReconnect: $("autoReconnect").checked })
  );
  $("autoConnect").addEventListener("change", () =>
    saveSettings({ autoConnect: $("autoConnect").checked })
  );
  $("preferLocal").addEventListener("change", async () => {
    await saveSettings({ preferLocal: $("preferLocal").checked });
    if (servers) {
      buildCountryOptions();
      buildEntryCountryOptions();
    }
  });
  $("multihop").addEventListener("change", async () => {
    await saveSettings({ multihop: $("multihop").checked });
    if (servers) buildEntryCountryOptions();
  });
  $("entryCountrySelect").addEventListener("change", async () => {
    await saveSettings({
      entryCountry: $("entryCountrySelect").value,
      entryCity: "auto",
    });
    populateEntryCities();
  });
  $("entryCitySelect").addEventListener("change", () =>
    saveSettings({ entryCity: $("entryCitySelect").value })
  );
  $("quantumResistant").addEventListener("change", () =>
    saveSettings({ quantumResistant: $("quantumResistant").checked })
  );
  $("obfuscation").addEventListener("change", () =>
    saveSettings({ obfuscation: $("obfuscation").value })
  );
  $("deviceIpVersion").addEventListener("change", () =>
    saveSettings({ deviceIpVersion: $("deviceIpVersion").value })
  );
  $("blockAds").addEventListener("change", () =>
    saveSettings({ blockAds: $("blockAds").checked })
  );
  $("blockTrackers").addEventListener("change", () =>
    saveSettings({ blockTrackers: $("blockTrackers").checked })
  );
  $("blockMalware").addEventListener("change", () =>
    saveSettings({ blockMalware: $("blockMalware").checked })
  );
  $("blockGambling").addEventListener("change", () =>
    saveSettings({ blockGambling: $("blockGambling").checked })
  );
  $("blockAdult").addEventListener("change", () =>
    saveSettings({ blockAdult: $("blockAdult").checked })
  );
  $("blockSocial").addEventListener("change", () =>
    saveSettings({ blockSocial: $("blockSocial").checked })
  );
  $("notifications").addEventListener("change", () =>
    saveSettings({ notifications: $("notifications").checked })
  );
  $("bypassLan").addEventListener("change", () =>
    saveSettings({ bypassLan: $("bypassLan").checked })
  );
  $("protectIncognito").addEventListener("change", () =>
    saveSettings({ protectIncognito: $("protectIncognito").checked })
  );
  // The permission request inside must stay the first call (user gesture).
  $("fingerprintProtection").addEventListener("change", () =>
    setFingerprintProtection($("fingerprintProtection").checked)
  );
  $("fingerprintAllow").addEventListener("click", onAllowSiteAccess);
  $("disableFingerprint").addEventListener("click", () =>
    setFingerprintProtection(false)
  );
  $("splitMode").addEventListener("change", async () => {
    const mode = $("splitMode").value;
    $("sitesField").hidden = mode === "all";
    $("saveSites").hidden = mode === "all";
    await saveSettings({ splitMode: mode });
  });
  $("siteUseVpn").addEventListener("click", () => setSitePreference(true));
  $("siteBypassVpn").addEventListener("click", () => setSitePreference(false));
  $("saveSites").addEventListener("click", () => saveSites($("sitesInput").value));
  $("exportSites").addEventListener("click", exportSites);
  $("importSites").addEventListener("click", () => $("importSitesFile").click());
  $("importSitesFile").addEventListener("change", () =>
    importSites($("importSitesFile").files[0])
  );
  $("sitesInput").addEventListener("keydown", (event) => {
    if ((event.metaKey || event.ctrlKey) && event.key === "Enter") {
      saveSites($("sitesInput").value);
    }
  });

  $("devicesDetails").addEventListener("toggle", () => {
    if ($("devicesDetails").open) loadDevices();
  });
  $("manageDevices").addEventListener("click", () => {
    $("devicesDetails").open = true;
    loadDevices();
  });

  $("diagnoseDetails").addEventListener("toggle", () => onDiagnose(false));
  $("copyDiagnose").addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText($("diagnoseOutput").textContent);
      $("copyDiagnose").textContent = "Copied";
      setTimeout(() => ($("copyDiagnose").textContent = "Copy diagnostics"), 1200);
    } catch (error) {
      showError("Could not copy diagnostics: " + error.message);
    }
  });

  chrome.runtime.onMessage.addListener((message) => {
    if (message && message.type === "state" && message.state) {
      setState(message.state);
      render();
      if ($("devicesDetails").open && !devices) loadDevices();
    } else if (message && message.type === "transfer") {
      // The service worker's latest transfer status (it polls the helper).
      onTransferBroadcast(message.transfer);
    }
  });
}
