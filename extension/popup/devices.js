/**
 * Loading and revoking account devices.
 */

import { renderDevices } from "./devices-view.js";
import { $, showError } from "./dom.js";
import { refreshFromBackground, setBusy } from "./render.js";
import { send } from "./rpc.js";
import { devices, setDevices, state } from "./store.js";

export async function loadDevices() {
  if (!state || !state.account) return;
  $("deviceList").textContent = "Loading…";
  try {
    const response = await send("devices");
    setDevices(response.devices);
    renderDevices(devices, revokeDevice);
  } catch (error) {
    $("deviceList").textContent = "Could not load devices: " + error.message;
  }
}

async function revokeDevice(device) {
  const label = device.name || device.id;
  if (
    !confirm(
      `Revoke "${label}"?\n\n` +
        "That device will lose access to the account. This cannot be undone."
    )
  ) {
    return;
  }
  setBusy(true);
  try {
    const response = await send("revokeDevice", { id: device.id });
    await refreshFromBackground();
    setDevices(null);
    if ($("devicesDetails").open) await loadDevices();
    if (response.result && response.result.was_extension_device) {
      showError(
        "The extension's device was revoked. It will be recreated on the next connect."
      );
    }
  } catch (error) {
    showError(error.message);
  } finally {
    setBusy(false);
  }
}
