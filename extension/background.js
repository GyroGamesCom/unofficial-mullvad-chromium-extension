/**
 * Background service worker (ES module) for the Unofficial Mullvad Browser
 * VPN extension.
 *
 * The VPN runs in the native helper `mullvad-browser-host`, a Rust binary
 * that runs userspace WireGuard and exposes a local SOCKS5 proxy. This worker
 * talks to it over native messaging, holds the port open (which also keeps
 * the service worker alive), points Chrome at the proxy, enforces the
 * optional kill switch and lockdown mode, and reconnects after failures.
 *
 * Module layout (extension/background/):
 *   settings.js, pac.js, backoff.js, vpn-state.js   pure logic, no chrome.*
 *   store.js        persisted state, profile id, popup broadcast
 *   native.js       native messaging client
 *   privacy.js      WebRTC / network prediction policy
 *   proxy.js        apply / block / restore chrome.proxy settings
 *   lockdown.js     proxy state while disconnected
 *   session.js      in-memory reconnect bookkeeping
 *   connection.js   connect / reconnect / sync state machine
 *   account.js      login, logout, devices, relay list
 *   preferences.js  settings, location, per-site scope
 *   fingerprint.js  fingerprint protection: page script and header rule
 *   fingerprint-status.js  its in-memory status for the popup
 *   context-menus.js, router.js, lifecycle.js   event handlers
 *
 * content/fingerprint.js is not part of the worker: it is the page script
 * that fingerprint.js registers while fingerprint protection is on.
 *
 * MV3 requires every event listener to be registered synchronously on the
 * first evaluation of the worker, so all of them are added here, at top
 * level, and nowhere else.
 */

import { onContextMenuClicked } from "./background/context-menus.js";
import { handleNativeDisconnect } from "./background/connection.js";
import {
  init,
  onAlarm,
  onInstalled,
  onPermissionsChanged,
  onStartup,
  onSuspend,
} from "./background/lifecycle.js";
import { setNativeDisconnectHandler } from "./background/native.js";
import { onRuntimeMessage } from "./background/router.js";

setNativeDisconnectHandler(handleNativeDisconnect);

chrome.contextMenus.onClicked.addListener(onContextMenuClicked);
chrome.runtime.onMessage.addListener(onRuntimeMessage);
chrome.runtime.onInstalled.addListener(onInstalled);
chrome.runtime.onStartup.addListener(onStartup);
chrome.alarms.onAlarm.addListener(onAlarm);
chrome.runtime.onSuspend.addListener(onSuspend);
chrome.permissions.onAdded.addListener(onPermissionsChanged);
chrome.permissions.onRemoved.addListener(onPermissionsChanged);

void init();
