/**
 * "Send this device to another computer": the helper's transfer status,
 * the label a computer is announced with, error texts and the popup's
 * display decisions. Pure: no DOM or chrome.* access.
 *
 * The helpers of the two computers do the work and move the secrets
 * between themselves, encrypted; the extension only starts, steers and
 * shows a session. The helper commands (`transfer_receive`,
 * `transfer_send`, `transfer_pick`, `transfer_confirm`, `transfer_cancel`,
 * `transfer_status`) all answer with a status object:
 *
 *   role           "idle" | "send" | "receive"
 *   phase          "idle" | "discovering" | "waiting" | "connecting" |
 *                  "verify" | "transferring" | "done" | "failed"
 *   name           how this computer is announced, or null
 *   peers          [{id, name}] (send + discovering), else []
 *   peer           {name} once connected, or null
 *   code           "123 456" in the verify phase, or null
 *   confirmed      this side already confirmed the code
 *   expires_in_ms  time left in the session, or null
 *   error          {code, message} in the failed phase, or null
 *   account        the `login` payload (receive + done only), or null
 */

/** The `transfer` version in `ping` this extension was written for. */
export const TRANSFER_PROTOCOL = 1;

export const ROLES = ["idle", "send", "receive"];
export const PHASES = [
  "idle",
  "discovering",
  "waiting",
  "connecting",
  "verify",
  "transferring",
  "done",
  "failed",
];

/** Phases in which the popup asks for the status about once a second. */
export const ACTIVE_PHASES = ["discovering", "waiting", "connecting", "verify", "transferring"];

/** How often the popup asks for the status while a session runs, in ms. */
export const POLL_MS = 1000;

/** Longest label sent to the helper, in characters. */
export const MAX_LABEL = 40;

export const IDLE_STATUS = Object.freeze({
  role: "idle",
  phase: "idle",
  name: null,
  peers: [],
  peer: null,
  code: null,
  confirmed: false,
  expiresInMs: null,
  error: null,
});

const text = (value, max = 120) =>
  typeof value === "string" && value.trim() ? value.trim().slice(0, max) : null;

/**
 * The helper's status object in the form the extension uses (camelCase
 * `expiresInMs`, every field present and of the right type). Unknown roles
 * or phases make it idle. The `account` payload is kept only for a
 * finished receive, where the service worker applies it.
 */
export function normalizeTransferStatus(raw) {
  if (!raw || typeof raw !== "object") return { ...IDLE_STATUS, peers: [] };
  const role = ROLES.includes(raw.role) ? raw.role : "idle";
  const phase = PHASES.includes(raw.phase) ? raw.phase : "idle";
  if (role === "idle" || phase === "idle") return { ...IDLE_STATUS, peers: [], name: text(raw.name) };
  const peers = Array.isArray(raw.peers)
    ? raw.peers
        .filter((peer) => peer && typeof peer === "object" && text(peer.id, 200))
        .map((peer) => ({ id: String(peer.id), name: text(peer.name) || "Unnamed computer" }))
    : [];
  const peer = raw.peer && typeof raw.peer === "object" && text(raw.peer.name) ? { name: text(raw.peer.name) } : null;
  const expires =
    typeof raw.expires_in_ms === "number" && Number.isFinite(raw.expires_in_ms)
      ? Math.max(0, Math.round(raw.expires_in_ms))
      : null;
  const error =
    raw.error && typeof raw.error === "object"
      ? {
          code: typeof raw.error.code === "string" ? raw.error.code : "TRANSFER_FAILED",
          message: typeof raw.error.message === "string" ? raw.error.message : "",
        }
      : null;
  const status = {
    role,
    phase,
    name: text(raw.name),
    peers: role === "send" && phase === "discovering" ? peers : [],
    peer,
    code: phase === "verify" ? text(raw.code, 20) : null,
    confirmed: raw.confirmed === true,
    expiresInMs: expires,
    error: phase === "failed" ? error || { code: "TRANSFER_FAILED", message: "" } : null,
  };
  if (role === "receive" && phase === "done" && raw.account && typeof raw.account === "object") {
    status.account = raw.account;
  }
  return status;
}

/** True when `status` is a finished receive (the account is to be applied). */
export function isReceiveDone(status) {
  return Boolean(status && status.role === "receive" && status.phase === "done");
}

/** True when `status` is a finished send. */
export function isSendDone(status) {
  return Boolean(status && status.role === "send" && status.phase === "done");
}

/** True while a session runs (the popup keeps asking for the status). */
export function transferActive(status) {
  return Boolean(status && status.role !== "idle" && ACTIVE_PHASES.includes(status.phase));
}

const BRANDS = [
  ["Brave", "Brave"],
  ["Microsoft Edge", "Edge"],
  ["Opera", "Opera"],
  ["Vivaldi", "Vivaldi"],
  ["Google Chrome", "Chrome"],
  ["Chromium", "Chromium"],
];

const OS_NAMES = { macos: "macOS", linux: "Linux", windows: "Windows" };

/**
 * The short, non-identifying label this computer is announced with, such
 * as "Brave on macOS". `brands` is `navigator.userAgentData.brands`
 * (`[{brand, version}]`), `platform` "macos" | "linux" | "windows" | null.
 * Never a host or user name.
 */
export function transferLabel(brands, platform) {
  const names = Array.isArray(brands)
    ? brands.map((item) => (item && typeof item.brand === "string" ? item.brand : ""))
    : [];
  let browser = "Browser";
  for (const [brand, short] of BRANDS) {
    if (names.includes(brand)) {
      browser = short;
      break;
    }
  }
  const os = OS_NAMES[platform];
  return (os ? `${browser} on ${os}` : browser).slice(0, MAX_LABEL);
}

/** "4:05 left" for the time left in a session, or "" when unknown. */
export function remainingText(ms) {
  if (typeof ms !== "number" || !Number.isFinite(ms) || ms < 0) return "";
  const seconds = Math.ceil(ms / 1000);
  const minutes = Math.floor(seconds / 60);
  return `${minutes}:${String(seconds % 60).padStart(2, "0")} left`;
}

/** True for the account payload of app-device mode (the desktop app's device). */
export function isAppDeviceAccount(account) {
  return Boolean(account && account.source === "mullvad-app");
}

/**
 * What the computer that received a device shows when the device's key
 * changed on the computer it came from (helper error and account flag
 * `SHARED_DEVICE_CHANGED` / `device_changed`).
 */
export const SHARED_DEVICE_CHANGED_TEXT =
  "The device this computer received has a new key on the computer it came from, so it no longer works here. Log out here (that only removes it from this computer), then send it from the other computer again.";

/**
 * The note in the account box about a device used by two computers, or ""
 * for a device only this computer uses. `account` is the account payload:
 * `device_imported` on the computer that received the device (logging out
 * there only forgets it locally), `device_shared` on both,
 * `device_desktop_app` when the received device is a desktop app's device
 * there and `device_changed` once its key changed there. In app-device mode
 * (`source: "mullvad-app"`) `device_shared` means the desktop app's device
 * was sent to another computer.
 */
export function deviceSharedText(account) {
  if (!account) return "";
  if (isAppDeviceAccount(account)) {
    return account.device_shared
      ? "The desktop app's device was also sent to another computer. It works there until the app replaces its key; then send it again."
      : "";
  }
  if (account.device_imported) {
    if (account.device_changed) return SHARED_DEVICE_CHANGED_TEXT;
    if (account.device_desktop_app) {
      return "This is the Mullvad desktop app's device on another computer. Logging out here removes it from this computer only. When the app there replaces its key, this computer needs it sent again.";
    }
    return "This device was sent from another computer. Logging out here removes it from this computer only; the other computer keeps using it.";
  }
  if (account.device_shared) {
    return "Another computer uses this device too. Logging out or revoking the device here also disconnects it.";
  }
  return "";
}

/** The logout confirmation for the account box's logout button. */
export function logoutQuestion(account) {
  if (isAppDeviceAccount(account)) {
    return account.device_shared
      ? "Stop using the Mullvad app device? The app's device will stay registered, and the other computer you sent it to keeps using it."
      : "Stop using the Mullvad app device? The app's device will stay registered.";
  }
  if (account && account.device_imported) {
    return "Log out on this computer?\n\nThis device was sent from another computer. It is removed from this computer only; the other computer keeps using it.";
  }
  if (account && account.device_shared) {
    return "Log out and revoke this extension's Mullvad device?\n\nAnother computer uses this device too and loses its connection.";
  }
  return "Log out and revoke this extension's Mullvad device?";
}

/** The text update hint shown when the helper has no transfer commands. */
export const UPDATE_HELPER_TEXT =
  "The installed helper cannot move a device between computers. Update the helper on this computer to use this.";

/**
 * Plain text for a transfer error code (from a failed status or a command
 * error). `role` words a few of them for the side that sees them.
 */
export function transferErrorText(code, message, role = null) {
  switch (code) {
    case "TRANSFER_TIMEOUT":
      return "Time ran out. Start again on both computers.";
    case "TRANSFER_REJECTED":
      return "The transfer was cancelled on the other computer. Nothing was sent.";
    case "TRANSFER_PEER_GONE":
      return "The connection to the other computer was lost. Check that both are on the same network, then try again.";
    case "TRANSFER_PROTOCOL":
      return "The other computer answered in a way this helper does not understand. Update the helper on both computers, then try again.";
    case "TRANSFER_IMPORT_FAILED":
      return role === "receive"
        ? "This computer could not save the account and device. Try again."
        : "The other computer could not save the account and device. Try again.";
    case "TRANSFER_LOGGED_IN":
      return "This computer is already logged in. Log out first to receive a device.";
    case "TRANSFER_NOT_AVAILABLE":
      // The helper says why (no device yet, or what the desktop app reported).
      return (typeof message === "string" && message) || "There is no device on this computer to send yet. Connect once, then try again.";
    case "TRANSFER_UNSUPPORTED":
    case "UNKNOWN_COMMAND":
      return UPDATE_HELPER_TEXT;
    case "TRANSFER_STOPPED":
      return "The transfer stopped. Start again on both computers.";
    case "TRANSFER_INVALID_STATE":
      return "The transfer had already moved on. This is where it is now.";
    case "TRANSFER_NETWORK":
      return "This computer could not open a network port for the transfer. Check the network connection and the firewall, then try again.";
    case "TRANSFER_PICK_GONE":
      return "That computer is no longer waiting. Pick it again when it shows up in the list.";
    case "INVALID_INPUT":
      return "Pick a computer from the list.";
    default:
      return (typeof message === "string" && message) || "The transfer did not work. Try again.";
  }
}

const RECEIVE_HINT =
  "On the computer that is logged in, open this extension and click Send this device to another computer, then pick this computer.";

const EMPTY_HINT =
  "No computer found yet. On the other computer, open this extension and click Receive from another computer. " +
  "Both computers must be on the same local network. A firewall there may ask whether to allow the helper; allow it.";

/**
 * What the transfer view shows, from the popup's transfer state `ui`:
 * `{role, intro, status, error, notice, account}` where `intro` is the
 * local "before sending" step, `status` the latest normalized status (or
 * null), `error` a local command error `{code, message}` (or null),
 * `notice` a short note about a step that had moved on (`{code, message}`,
 * or null) and `account` this computer's account (or null).
 *
 * Returns {title, text, peers, hint, code, codeLabel, consequences,
 * actions: {start, confirm, retry, done, cancel}, cancelLabel, error,
 * time, deviceConsequence, serverConsequence, logoutConsequence}.
 * `consequences` shows the list of what sending means (the three entries
 * in popup.html, in that order; worded for the desktop app's device in
 * app-device mode); `peers` is the list to pick from, or null.
 */
export function transferViewModel(ui) {
  const role = (ui && ui.role) || "send";
  const status = (ui && ui.status) || null;
  const view = {
    title: role === "receive" ? "Receive from another computer" : "Send this device to another computer",
    text: "",
    peers: null,
    hint: "",
    code: null,
    codeLabel: "",
    consequences: false,
    deviceConsequence: "Both computers then use one Mullvad device and one account.",
    serverConsequence:
      "If both connect to the same server at the same time, the connections interrupt each other. Choose different locations.",
    logoutConsequence: "",
    actions: { start: false, confirm: false, retry: false, done: false, cancel: true },
    cancelLabel: "Cancel",
    error: null,
    time: "",
  };
  const peerName = (status && status.peer && status.peer.name) || "the other computer";

  if (ui && ui.error) {
    view.error = transferErrorText(ui.error.code, ui.error.message, role);
  }

  if (ui && ui.intro) {
    view.consequences = true;
    view.actions.start = true;
    if (isAppDeviceAccount(ui.account)) {
      view.text =
        "The other computer gets this account and the Mullvad desktop app's device, without typing anything. Both computers must be on the same local network.";
      view.deviceConsequence = "The desktop app, this browser and the other computer then use one Mullvad device.";
      view.serverConsequence =
        "Keep only one of the three connected to the same server at a time, or the connections interrupt each other. Choose different locations.";
      view.logoutConsequence =
        "The desktop app replaces its device key on its own every so often. The other computer then stops working until you send the device again.";
      return view;
    }
    view.text =
      "The other computer gets this account and this WireGuard device, without typing anything. Both computers must be on the same local network.";
    view.logoutConsequence =
      ui.account && ui.account.device_imported
        ? "This device came from another computer. Revoking it in the device list cuts off every computer that uses it."
        : "Logging out or revoking the device on this computer also cuts off the other one.";
    return view;
  }

  if (!status || status.phase === "idle") {
    // Nothing runs (yet): a start that failed, or a session that ended.
    view.text = view.error ? "" : "Starting…";
    view.actions.retry = Boolean(view.error);
    view.cancelLabel = view.error ? "Close" : "Cancel";
    return view;
  }

  view.time = ACTIVE_PHASES.includes(status.phase) ? remainingText(status.expiresInMs) : "";
  switch (status.phase) {
    case "waiting":
      view.text =
        (status.name ? `Waiting for the other computer. This computer is visible as ${status.name}. ` : "Waiting for the other computer. ") +
        RECEIVE_HINT;
      view.hint =
        "Your system may ask whether to allow incoming connections for the helper; allow it, or the other computer cannot reach this one.";
      break;
    case "discovering":
      view.title = "Pick the other computer";
      view.text = status.name ? `This computer is visible as ${status.name}.` : "";
      view.peers = status.peers;
      view.hint = status.peers.length ? "" : EMPTY_HINT;
      break;
    case "connecting":
      view.text = `Connecting to ${peerName}…`;
      break;
    case "verify":
      view.title = "Check the code";
      view.code = status.code;
      view.codeLabel = status.code ? "Code " + status.code.replace(/\D/g, "").split("").join(" ") : "";
      if (status.confirmed) {
        view.text = `Waiting for ${peerName} to confirm…`;
      } else {
        view.text = `Check that ${peerName} shows the same code, then confirm on both computers.`;
        view.actions.confirm = true;
      }
      break;
    case "transferring":
      view.text = role === "receive" ? `Receiving the account and device from ${peerName}…` : `Sending to ${peerName}…`;
      view.actions.cancel = false;
      break;
    case "done":
      view.title = "Done";
      view.text =
        role === "receive"
          ? `This computer now uses the same Mullvad account and device as ${peerName}. Choose a different location than the other computer.`
          : `${peerName === "the other computer" ? "The other computer" : peerName} now uses this account and device. Choose different locations on the two computers.`;
      if (role === "receive" && ui.account && ui.account.device_desktop_app) {
        view.text += " It is the Mullvad desktop app's device there: when the app replaces its key, send it again.";
      }
      view.actions.done = true;
      view.actions.cancel = false;
      break;
    case "failed":
      view.title = "Transfer failed";
      view.error = transferErrorText(status.error && status.error.code, status.error && status.error.message, role);
      view.actions.retry = true;
      view.cancelLabel = "Close";
      break;
    default:
      break;
  }
  if (ui && ui.notice) {
    const note = transferErrorText(ui.notice.code, ui.notice.message, role);
    view.hint = view.hint ? `${note} ${view.hint}` : note;
  }
  return view;
}
