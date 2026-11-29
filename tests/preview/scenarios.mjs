// Canned popup states for the preview harness (see README.md here).
//
// Plain data only: no functions, no dates computed at load time. Every
// value is fictional: places are "Exampleland" and friends, relays use the
// aa- / bb- fake prefixes, addresses come from the documentation ranges
// (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24, 2001:db8::/32) or
// loopback, and the account is shown masked with zeros. Version numbers
// are not here: fake-chrome.js reads them from the real manifest and helper.
//
// A scenario is merged over BASE (objects are merged key by key, anything
// else replaces). Preview-only keys:
//   description   one line for the index page
//   open          ids of <details> elements to open after rendering
//   currentUrl    URL of the "active tab" (null: no site box)
//   helperMissing true: the helper does not answer (ping, sync, diagnose)
//   progressAgeMs for a connecting state: how long the attempt has run
//   timeZone      the time zone the popup sees (Intl), so the preview does
//                 not depend on the machine's zone
//   transfer      the "Send this device to another computer" session the
//                 popup finds when it opens (the service worker's status,
//                 see extension/shared/transfer.js), or null for none
//   click         ids of buttons to click after rendering

export const EXIT_IPV4 = "203.0.113.42";
export const EXIT_IPV6 = "2001:db8::42";

const EXIT_RELAY = {
  hostname: "aa-one-wg-001",
  country: "Exampleland",
  city: "Sample City",
  country_code: "aa",
  city_code: "smp",
  ipv4_addr_in: EXIT_IPV4,
  ipv6_addr_in: EXIT_IPV6,
};

const ENTRY_RELAY = {
  hostname: "bb-two-wg-002",
  country: "Otherland",
  city: "Test Town",
  country_code: "bb",
  city_code: "tst",
  ipv4_addr_in: "198.51.100.7",
  ipv6_addr_in: "2001:db8::7",
};

const CONNECTED_VPN = {
  status: "connected",
  relay: EXIT_RELAY,
  entryRelay: null,
  multihop: false,
  bridge: null,
  obfuscation: null,
  obfuscationSetting: "auto",
  obfuscationPort: null,
  obfuscationFallback: false,
  dnsBlockMask: 0,
  dns: "192.0.2.53",
  proxy: { host: "127.0.0.1", port: 50123 },
  error: null,
  blocked: false,
  reconnectAttempt: 0,
  quantumResistant: true,
  warning: null,
  ipVersion: "ipv4",
  tunnelIpv6: true,
};

export const BASE = {
  state: {
    account: {
      logged_in: true,
      masked_account: "0000 **** **** 0000",
      device_name: "Example Device",
      device_count: 2,
      max_devices: 5,
      has_extension_device: true,
      account_expiry: "2030-01-01T00:00:00Z",
    },
    location: { country: "aa", city: "smp" },
    vpn: {
      status: "disconnected",
      relay: null,
      entryRelay: null,
      multihop: false,
      bridge: null,
      obfuscation: null,
      obfuscationSetting: null,
      obfuscationPort: null,
      obfuscationFallback: false,
      dnsBlockMask: 0,
      dns: null,
      proxy: null,
      error: null,
      blocked: false,
      reconnectAttempt: 0,
      quantumResistant: false,
      warning: null,
      ipVersion: null,
      tunnelIpv6: null,
    },
    settings: {
      killSwitch: true,
      lockdown: false,
      autoReconnect: true,
      autoConnect: true,
      preferLocal: true,
      quantumResistant: true,
      multihop: false,
      entryCountry: "auto",
      entryCity: "auto",
      obfuscation: "auto",
      deviceIpVersion: "auto",
      blockAds: false,
      blockTrackers: false,
      blockMalware: false,
      blockGambling: false,
      blockAdult: false,
      blockSocial: false,
      notifications: true,
      splitMode: "all",
      sites: [],
      bypassLan: true,
      protectIncognito: false,
      fingerprintProtection: false,
    },
    incognitoError: null,
    profileId: "00000000-0000-4000-8000-000000000000",
    credentials: {
      locked: false,
      message: null,
      // `backend` / `preferred` are filled in for the chosen platform.
      storage: { state: "ok", locked: false, detail: null, warning: null },
      storageFromStatus: true,
    },
    device: { hasIpv6: true },
    fingerprint: { registered: false, access: "none", error: "" },
    // `version` and `platform` are filled in by fake-chrome.js.
    helper: {
      known: true,
      obfuscationMethods: ["auto", "off", "shadowsocks", "udp2tcp", "quic", "lwo"],
      obfuscationModes: ["auto", "off", "shadowsocks", "udp2tcp", "quic", "lwo"],
      helperAuto: true,
      appDevice: true,
      transfer: true,
    },
    progress: null,
  },
  servers: {
    countries: [
      {
        code: "aa",
        name: "Exampleland",
        relay_count: 12,
        cities: [
          { code: "smp", name: "Sample City", relay_count: 8 },
          { code: "dmo", name: "Demo Harbour", relay_count: 4 },
        ],
      },
      {
        code: "bb",
        name: "Otherland",
        relay_count: 6,
        cities: [{ code: "tst", name: "Test Town", relay_count: 6 }],
      },
      {
        code: "cc",
        name: "Placeholder Republic",
        relay_count: 3,
        cities: [{ code: "mck", name: "Mock Bay", relay_count: 3 }],
      },
    ],
  },
  devices: [
    { id: "device-0001", name: "Example Device", created: "2026-01-01T00:00:00Z", is_extension_device: true },
    { id: "device-0002", name: "Sample Device", created: "2025-06-01T00:00:00Z", is_extension_device: false },
  ],
  open: [],
  click: [],
  transfer: null,
  currentUrl: "https://www.example.com/",
  helperMissing: false,
  progressAgeMs: 0,
  timeZone: "UTC",
};

// "Send this device to another computer". Computer names are the
// helper's: the label the extension sends plus a short random tag.
const TRANSFER = {
  role: "send",
  phase: "discovering",
  name: "Brave on macOS · 4F2A",
  peers: [],
  peer: null,
  code: null,
  confirmed: false,
  expiresInMs: 263000,
  error: null,
};

const LOGGED_OUT = {
  account: null,
  vpn: { status: "disconnected" },
};

export const SCENARIOS = {
  connected: {
    description: "Connected, single hop, plain WireGuard",
    state: { vpn: CONNECTED_VPN },
  },
  disconnected: {
    description: "Logged in, VPN off",
    state: {},
  },
  "connecting-auto": {
    description: "Connecting with Automatic anti-censorship, past the plain WireGuard step",
    state: { vpn: { status: "connecting", relay: EXIT_RELAY } },
    progressAgeMs: 21000,
  },
  "fallback-quic": {
    description: "Connected after Automatic fell back to QUIC",
    state: {
      vpn: {
        ...CONNECTED_VPN,
        obfuscation: "quic",
        obfuscationSetting: "auto",
        obfuscationPort: 443,
        obfuscationFallback: true,
      },
    },
  },
  multihop: {
    description: "Connected through an entry and an exit relay",
    state: {
      location: { country: "aa", city: "smp" },
      settings: { multihop: true, entryCountry: "bb", entryCity: "tst" },
      vpn: { ...CONNECTED_VPN, multihop: true, entryRelay: ENTRY_RELAY },
    },
  },
  "credentials-locked": {
    description: "Kill switch closed while the saved keys wait for the system prompt",
    state: {
      vpn: {
        status: "error",
        relay: EXIT_RELAY,
        blocked: true,
        error: "Allow access in the system keychain prompt, then retry.",
      },
      credentials: {
        locked: true,
        message: "The helper is waiting for access to the credential store.",
        storage: { state: "locked", locked: true },
      },
    },
  },
  "helper-missing": {
    description: "First start: helper not installed, login view",
    state: {
      account: null,
      helper: { known: false, obfuscationMethods: null, obfuscationModes: ["auto", "off", "shadowsocks"], helperAuto: false },
      credentials: { storage: null, storageFromStatus: false },
      device: { hasIpv6: null },
    },
    helperMissing: true,
    currentUrl: null,
  },
  "settings-open": {
    description: "Connected, with the Settings section open",
    state: { vpn: CONNECTED_VPN },
    open: ["settingsDetails"],
  },
  "split-rules": {
    description: "Only selected domains use the VPN; Settings open on the rules",
    state: {
      vpn: CONNECTED_VPN,
      settings: {
        splitMode: "sites",
        sites: ["example.com", "*.example.org", "ads*.example.net", "192.0.2.0/24", "2001:db8::/32"],
      },
    },
    open: ["settingsDetails"],
  },
  "transfer-receive-waiting": {
    description: "Logged out, waiting to receive a device from another computer",
    state: LOGGED_OUT,
    transfer: { ...TRANSFER, role: "receive", phase: "waiting", name: "Chrome on Linux · 9C1B" },
    currentUrl: null,
  },
  "transfer-send-intro": {
    description: "Before sending this device: what it means",
    state: {},
    click: ["sendDevice"],
  },
  "transfer-send-empty": {
    description: "Looking for the other computer, none found yet",
    state: {},
    transfer: TRANSFER,
  },
  "transfer-send-peers": {
    description: "Pick the other computer from the list",
    state: {},
    transfer: {
      ...TRANSFER,
      peers: [
        { id: "peer-0001", name: "Chrome on Linux · 9C1B" },
        { id: "peer-0002", name: "Edge on Windows · 7D30" },
      ],
    },
  },
  "transfer-verify": {
    description: "Both computers show the same code",
    state: {},
    transfer: { ...TRANSFER, phase: "verify", peer: { name: "Chrome on Linux · 9C1B" }, code: "482 913", expiresInMs: 221000 },
  },
  "transfer-verify-confirmed": {
    description: "Code confirmed here, waiting for the other computer",
    state: LOGGED_OUT,
    transfer: {
      ...TRANSFER,
      role: "receive",
      phase: "verify",
      name: "Chrome on Linux · 9C1B",
      peer: { name: "Brave on macOS · 4F2A" },
      code: "482 913",
      confirmed: true,
      expiresInMs: 208000,
    },
    currentUrl: null,
  },
  "transfer-done": {
    description: "Received: this computer now uses the same account and device",
    state: { account: { device_shared: true } },
    transfer: {
      ...TRANSFER,
      role: "receive",
      phase: "done",
      name: "Chrome on Linux · 9C1B",
      peer: { name: "Brave on macOS · 4F2A" },
      expiresInMs: null,
      accountApplied: true,
    },
  },
  "transfer-failed": {
    description: "The transfer timed out",
    state: {},
    transfer: {
      ...TRANSFER,
      phase: "failed",
      peer: { name: "Chrome on Linux · 9C1B" },
      expiresInMs: null,
      error: { code: "TRANSFER_TIMEOUT", message: "The session expired." },
    },
  },
  "device-shared": {
    description: "Logged in on the computer a shared device was sent from",
    state: { account: { device_shared: true, device_imported: false } },
  },
  "device-imported": {
    description: "Logged in with a device received from another computer",
    state: { account: { device_shared: true, device_imported: true } },
  },
  "transfer-send-intro-app": {
    description: "Before sending the desktop app's device from app-device mode",
    state: {
      account: {
        source: "mullvad-app",
        masked_account: "Mullvad app device",
        device_name: "Quick Heron",
        device_shared: false,
        device_imported: false,
        app_connected: false,
      },
    },
    click: ["sendDevice"],
  },
  "device-imported-changed": {
    description: "A received desktop app device whose key changed on the other computer",
    state: {
      account: { device_shared: true, device_imported: true, device_desktop_app: true, device_changed: true },
    },
  },
  "transfer-old-helper": {
    description: "Login view with a helper that cannot receive a device",
    state: { ...LOGGED_OUT, helper: { transfer: false } },
    currentUrl: null,
  },
};

/** Platforms the popup words differently; the first is the default. */
export const PLATFORMS = ["macos", "linux", "windows"];
