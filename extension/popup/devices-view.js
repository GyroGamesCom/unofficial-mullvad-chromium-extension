/**
 * Device list rendering. `onRevoke(device)` is called by each Revoke button.
 */

import { $ } from "./dom.js";
import { formatDate } from "./format.js";

export function renderDevices(list, onRevoke) {
  const container = $("deviceList");
  container.textContent = "";
  if (list === null) {
    container.textContent = "Open to load devices.";
    return;
  }
  if (!list.length) {
    container.textContent = "No devices on the account.";
    return;
  }
  for (const device of list) {
    const row = document.createElement("div");
    row.className = "deviceRow";

    const info = document.createElement("div");
    info.className = "deviceInfo";
    const name = document.createElement("strong");
    name.textContent = device.name || device.id;
    if (device.is_extension_device) {
      const badge = document.createElement("span");
      badge.className = "deviceBadge";
      badge.textContent = "this extension";
      name.appendChild(badge);
    }
    const meta = document.createElement("small");
    meta.textContent = device.created
      ? "Created " + formatDate(device.created)
      : "Unknown creation date";
    info.appendChild(name);
    info.appendChild(meta);

    const revoke = document.createElement("button");
    revoke.className = "link danger";
    revoke.textContent = "Revoke";
    revoke.addEventListener("click", () => onRevoke(device));

    row.appendChild(info);
    row.appendChild(revoke);
    container.appendChild(row);
  }
}
