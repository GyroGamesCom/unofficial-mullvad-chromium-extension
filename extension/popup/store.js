/**
 * Popup-local state. Exports are live bindings: read them directly, change
 * them through the setters.
 */

/** Last public state received from the service worker. */
export let state = null;
/** Relay list from the helper, or null until loaded. */
export let servers = null;
/** Account devices, or null until the devices section is opened. */
export let devices = null;
export let busy = false;
/** Host of the active tab (without "www."), or null. */
export let currentDomain = null;

export function setState(value) {
  state = value;
}
export function setServers(value) {
  servers = value;
}
export function setDevices(value) {
  devices = value;
}
export function setBusyFlag(value) {
  busy = value;
}
export function setCurrentDomain(value) {
  currentDomain = value;
}

/**
 * The transfer view ("Send this device to another computer"), or null
 * while it is not shown: `{role, intro, status, error, pending}` (see
 * transfer.js).
 */
export let transferUi = null;
export function setTransferUi(value) {
  transferUi = value;
}
