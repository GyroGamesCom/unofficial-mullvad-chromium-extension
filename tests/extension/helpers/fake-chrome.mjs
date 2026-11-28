// A small fake of the chrome.* APIs the service worker uses, including a
// scriptable native messaging port. Install it on globalThis before
// importing any extension/background module (each test file runs in its own
// process, so module state is per file).

export function deferred() {
  let resolve;
  let reject;
  const promise = new Promise((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

/**
 * Let pending promise callbacks run. Uses setImmediate, so it also works
 * while node:test's mock timers replace setTimeout.
 */
export async function settle(rounds = 10) {
  for (let i = 0; i < rounds; i += 1) {
    await new Promise((resolve) => setImmediate(resolve));
  }
}

function event() {
  const listeners = [];
  return {
    listeners,
    addListener: (fn) => listeners.push(fn),
    removeListener: (fn) => {
      const index = listeners.indexOf(fn);
      if (index !== -1) listeners.splice(index, 1);
    },
  };
}

/**
 * Build and install a fake `chrome` global.
 *
 * - `fake.storage` is the chrome.storage.local contents (structured clones).
 * - `fake.proxy` holds the regular / incognito proxy values set by the
 *   extension; `fake.userProxy` is what Chrome reports when the extension
 *   controls nothing. `get` reports `levelOfControl` like Chrome does.
 * - `fake.native` scripts the helper: `fake.native.handler(message)` returns
 *   a reply object (or a promise of one) or undefined for no reply;
 *   `fake.native.sent` records every posted request; `fake.native.reply()`
 *   pushes an arbitrary message to the extension.
 * - `fake.proxyGate` (a promise or null) delays proxy.settings.set.
 * - `fake.privacy` holds the chrome.privacy.network values (see below);
 *   `fake.resetBrowser()` forgets proxy and privacy values.
 */
export function installFakeChrome() {
  const fake = {
    storage: {},
    // A browser session that is already running (its first worker has
    // handled the start-up); tests of the start-up itself empty it.
    sessionStorage: { sessionStarted: true },
    proxy: {},
    userProxy: null,
    proxyGate: null,
    calls: [],
    notifications: [],
    broadcasts: [],
    native: {
      sent: [],
      handler: null,
      port: null,
      connects: 0,
      reply(message) {
        for (const fn of fake.native.port.onMessage.listeners) fn(message);
      },
      disconnect() {
        const port = fake.native.port;
        fake.native.port = null;
        for (const fn of port.onDisconnect.listeners) fn();
      },
    },
  };

  // chrome.privacy values set by the extension, per setting and scope
  // (`fake.privacy.webRTCIPHandlingPolicy.regular`, ...). A cleared value
  // is absent.
  fake.privacy = { webRTCIPHandlingPolicy: {}, networkPredictionEnabled: {} };
  const privacySetting = (name) => ({
    set: async (details) => {
      fake.privacy[name][details.scope] = details.value;
    },
    clear: async (details) => {
      delete fake.privacy[name][details.scope];
    },
    get: async () => ({}),
  });

  globalThis.chrome = {
    runtime: {
      lastError: undefined,
      id: "test-extension",
      onMessage: event(),
      onInstalled: event(),
      onStartup: event(),
      onSuspend: event(),
      getManifest: () => ({ version: "0.0.0" }),
      sendMessage(message) {
        fake.broadcasts.push(message);
        return Promise.resolve();
      },
      connectNative() {
        fake.native.connects += 1;
        const port = {
          onMessage: event(),
          onDisconnect: event(),
          postMessage(message) {
            fake.native.sent.push(message);
            const handler = fake.native.handler;
            if (!handler) return;
            Promise.resolve()
              .then(() => handler(message))
              .then((reply) => {
                if (reply !== undefined && fake.native.port === port) fake.native.reply(reply);
              });
          },
          disconnect() {},
        };
        fake.native.port = port;
        return port;
      },
    },
    storage: {
      // In memory, like Chrome's: `fake.sessionStorage`.
      session: {
        async get(keys) {
          const list = typeof keys === "string" ? [keys] : Array.isArray(keys) ? keys : Object.keys(fake.sessionStorage);
          const out = {};
          for (const key of list) {
            if (key in fake.sessionStorage) out[key] = structuredClone(fake.sessionStorage[key]);
          }
          return out;
        },
        async set(values) {
          Object.assign(fake.sessionStorage, structuredClone(values));
        },
      },
      local: {
        async get(keys) {
          const list = typeof keys === "string" ? [keys] : Array.isArray(keys) ? keys : Object.keys(fake.storage);
          const out = {};
          for (const key of list) {
            if (key in fake.storage) out[key] = structuredClone(fake.storage[key]);
          }
          return out;
        },
        async set(values) {
          fake.calls.push(["persist"]);
          Object.assign(fake.storage, structuredClone(values));
        },
      },
    },
    proxy: {
      settings: {
        async get(details) {
          const scope = details && details.incognito ? "incognito_persistent" : "regular";
          if (fake.proxy[scope]) {
            return { value: fake.proxy[scope], levelOfControl: "controlled_by_this_extension" };
          }
          return {
            value: fake.userProxy || { mode: "system" },
            levelOfControl: "controllable_by_this_extension",
          };
        },
        async set(details) {
          fake.calls.push(["set", details.scope]);
          if (fake.proxyGate) await fake.proxyGate;
          fake.proxy[details.scope] = details.value;
        },
        async clear(details) {
          fake.calls.push(["clear", details.scope]);
          delete fake.proxy[details.scope];
        },
      },
    },
    privacy: {
      network: {
        webRTCIPHandlingPolicy: privacySetting("webRTCIPHandlingPolicy"),
        networkPredictionEnabled: privacySetting("networkPredictionEnabled"),
      },
    },
    action: { setBadgeText() {}, setBadgeBackgroundColor() {}, setTitle() {} },
    notifications: {
      create(options) {
        fake.notifications.push(options);
      },
    },
    contextMenus: { create() {}, onClicked: event() },
    alarms: { create() {}, onAlarm: event() },
    tabs: { query: async () => [] },
  };
  fake.resetBrowser = () => {
    fake.proxy = {};
    fake.privacy.webRTCIPHandlingPolicy = {};
    fake.privacy.networkPredictionEnabled = {};
  };
  return fake;
}

/** Reply helpers for `fake.native.handler`. */
export const ok = (message, result) => ({ id: message.id, ok: true, result });
export const fail = (message, code, text = code) => ({
  id: message.id,
  ok: false,
  error: { code, message: text },
});
