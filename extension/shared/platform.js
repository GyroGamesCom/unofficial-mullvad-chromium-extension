/**
 * Platform-dependent wording, shared by the service worker and the popup.
 * Pure: no chrome.* access.
 *
 * The platform comes from the helper's `ping` (`platform`: "macos",
 * "linux" or "windows"). Before the helper has answered (or when it is not
 * installed at all) the browser's own `chrome.runtime.getPlatformInfo()`
 * is used instead. When neither is known the wording stays neutral.
 */

export const PLATFORMS = ["macos", "linux", "windows"];

/** "macos" | "linux" | "windows" | null from a helper-reported value. */
export function normalizePlatform(value) {
  if (typeof value !== "string") return null;
  const lower = value.trim().toLowerCase();
  if (PLATFORMS.includes(lower)) return lower;
  if (lower === "darwin" || lower === "mac") return "macos";
  if (lower === "win") return "windows";
  return null;
}

/** Platform from `chrome.runtime.getPlatformInfo().os`, or null. */
export function platformFromBrowserOs(os) {
  if (os === "mac") return "macos";
  if (os === "win") return "windows";
  if (os === "linux") return "linux";
  return null; // ChromeOS, Android, BSD, unknown: no helper for these
}

/** The helper's platform when known, else the browser's, else null. */
export function resolvePlatform(helperPlatform, browserPlatform) {
  return normalizePlatform(helperPlatform) || normalizePlatform(browserPlatform) || null;
}

/** "this Mac" on macOS, "this computer" everywhere else. */
export function computerName(platform) {
  return platform === "macos" ? "this Mac" : "this computer";
}

/**
 * Installer file names at the top of each platform's release download
 * (scripts/package-release.sh copies release/macos/install.command,
 * release/linux/install.sh and release/windows/install.cmd there), and the
 * developer installer of a source checkout.
 */
export const INSTALLERS = {
  macos: "install.command",
  linux: "install.sh",
  windows: "install.cmd",
};

const SOURCE_INSTALLERS = {
  macos: "native/install.sh",
  linux: "native/install.sh",
  windows: "native/install.ps1",
};

/** How to install the helper, as one sentence. */
export function installHint(platform) {
  const installer = INSTALLERS[platform];
  if (installer) {
    return (
      `Install it: run ${installer} from the release download ` +
      `(from source: ${SOURCE_INSTALLERS[platform]}), then reload the extension.`
    );
  }
  return (
    "Install it with the installer from the release download (install.command on " +
    "macOS, install.sh on Linux, install.cmd on Windows), then reload the extension."
  );
}

/** Text shown when the helper cannot be started or is not installed. */
export function helperMissingText(platform) {
  return "The native helper is not installed or could not be started. " + installHint(platform);
}

/** Who asks for authorization when the app's root-only key is read. */
export function authorizationPrompt(platform) {
  if (platform === "macos") return "macOS may ask for authorization";
  if (platform === "windows") return "Windows may ask for administrator permission";
  if (platform === "linux") return "your system may ask for an administrator password";
  return "your system may ask for administrator authorization";
}

/** Button text while the system authorization prompt is open. */
export function waitingForAuthorizationText(platform) {
  return platform === "macos" ? "Waiting for macOS…" : "Waiting for authorization…";
}

/** Experimental app-device warning for the account box. */
export function appDeviceWarningText(platform, appConnected) {
  if (appConnected) {
    return (
      "The Mullvad app is currently connected. Disconnect it before using this VPN here. " +
      "This mode is experimental and shares the app's device key."
    );
  }
  const who =
    platform === "macos"
      ? "macOS"
      : platform === "windows"
        ? "Windows"
        : "the system";
  return (
    "Experimental: this VPN uses the Mullvad desktop app's device key. Keep the app " +
    "disconnected while connected here. After key rotation the next connect asks " +
    `${who} for authorization automatically.`
  );
}

/** Browser profile ids the helper accepts (see state::is_valid_profile_id). */
const PROFILE_ID = /^[A-Za-z0-9_-]{1,64}$/;

/**
 * Where the installers put the import script (native/import_app_device.sh
 * in the release download, copied next to the helper):
 * - macOS: ~/Library/Application Support/MullvadBrowserVPN/native/
 *   (release/macos/install.command, native/install.sh)
 * - Linux: ${XDG_DATA_HOME:-~/.local/share}/MullvadBrowserVPN/native/
 *   (release/linux/install.sh); a POSIX sh script there
 * Windows has no app-device mode, so no import script.
 */
const IMPORT_SCRIPTS = {
  macos: 'bash "$HOME/Library/Application Support/MullvadBrowserVPN/native/import_app_device.sh"',
  linux: 'sh "${XDG_DATA_HOME:-$HOME/.local/share}/MullvadBrowserVPN/native/import_app_device.sh"',
};

/**
 * The fallback command for importing the app's device by hand, or null
 * when there is none for this platform (Windows) or the platform is not
 * known yet. `profileId` is this browser profile's id: without
 * `--profile` the script imports into the "default" profile only, which
 * the helper of any other profile never reads.
 */
export function importCommand(platform, profileId = null) {
  const script = IMPORT_SCRIPTS[platform];
  if (!script) return null;
  if (typeof profileId === "string" && profileId !== "default" && PROFILE_ID.test(profileId)) {
    return `${script} --profile ${profileId}`;
  }
  return script;
}

/**
 * Whether the helper supports the Mullvad-app device mode. Newer helpers
 * list their features in `ping` (`features`: a list of names such as
 * "app_device", or an object of booleans); older helpers send no list and
 * only exist for macOS, where the mode is available.
 */
export function appDeviceSupported(features, platform) {
  if (Array.isArray(features)) return features.includes("app_device");
  if (features && typeof features === "object") return features.app_device === true;
  return platform === "macos" || !platform;
}

/** Why app-device mode is not offered, for the login view. */
export function appDeviceUnsupportedText(platform) {
  const where =
    platform === "linux" ? "on Linux" : platform === "windows" ? "on Windows" : "on this computer";
  return (
    `Using the Mullvad desktop app's device is not supported ${where} by the installed ` +
    "helper. Log in with your account number instead."
  );
}
