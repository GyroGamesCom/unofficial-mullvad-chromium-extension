/**
 * Toolbar badge and desktop notifications.
 */

import { state } from "./store.js";

export function setBadge(kind) {
  if (kind === "disconnected" && state.settings.lockdown) {
    chrome.action.setBadgeText({ text: "LOCK" });
    chrome.action.setBadgeBackgroundColor({ color: "#b71c1c" });
    chrome.action.setTitle({ title: "Mullvad: lockdown mode, traffic blocked" });
    return;
  }
  const table = {
    connected: { text: "ON", color: "#1b5e20", title: "Mullvad: protected" },
    connecting: { text: "…", color: "#8a6d00", title: "Mullvad: connecting" },
    error: { text: "!", color: "#b71c1c", title: "Mullvad: error" },
    disconnected: { text: "OFF", color: "#424242", title: "Mullvad: not protected" },
  };
  const entry = table[kind] || table.disconnected;
  chrome.action.setBadgeText({ text: entry.text });
  chrome.action.setBadgeBackgroundColor({ color: entry.color });
  chrome.action.setTitle({ title: entry.title });
}

export function notify(title, message) {
  if (!state.settings.notifications) return;
  try {
    chrome.notifications.create({
      type: "basic",
      iconUrl: "icons/icon128.png",
      title,
      message,
      priority: 1,
    });
  } catch (error) {
    console.warn("notification failed", error);
  }
}
