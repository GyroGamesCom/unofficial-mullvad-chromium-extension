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
 *   `fake.resetBrowser()` forgets proxy, privacy, registered scripts,
 *   dynamic rules and granted origins.
 * - `fake.scripts` (registered content scripts), `fake.rules` (dynamic
 *   declarativeNetRequest rules) and `fake.origins` (granted host
 *   permissions) back chrome.scripting, chrome.declarativeNetRequest and
 *   chrome.permissions; `fake.apiCalls` records every call to them as
 *   [name, argument]. `fake.apiErrors[name]` (an Error) makes that call
 *   throw, and `fake.permissionAnswer` is what permissions.request grants.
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
    apiCalls: [],
    apiErrors: {},
    scripts: [],
    rules: [],
    origins: [],
    permissionAnswer: true,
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

  // chrome.scripting, chrome.declarativeNetRequest and chrome.permissions.
  const record = (name, argument) => {
    fake.apiCalls.push([name, structuredClone(argument)]);
    if (fake.apiErrors[name]) throw fake.apiErrors[name];
  };
  const permissionEvents = { onAdded: event(), onRemoved: event() };
  const covers = (origins) =>
    origins.every((origin) => fake.origins.includes(origin));
  const scripting = {
    async getRegisteredContentScripts(filter) {
      record("scripting.getRegisteredContentScripts", filter);
      const ids = filter && filter.ids;
      return structuredClone(fake.scripts.filter((script) => !ids || ids.includes(script.id)));
    },
    async registerContentScripts(scripts) {
      record("scripting.registerContentScripts", scripts);
      for (const script of scripts) {
        // Like Chrome: a duplicate id fails the whole call.
        if (fake.scripts.some((item) => item.id === script.id)) {
          throw new Error(`Duplicate script ID '${script.id}'`);
        }
      }
      fake.scripts.push(...structuredClone(scripts));
    },
    async updateContentScripts(scripts) {
      record("scripting.updateContentScripts", scripts);
      for (const script of scripts) {
        const index = fake.scripts.findIndex((item) => item.id === script.id);
        if (index === -1) throw new Error(`Script with ID '${script.id}' does not exist.`);
        fake.scripts[index] = { ...fake.scripts[index], ...structuredClone(script) };
      }
    },
    async unregisterContentScripts(filter) {
      record("scripting.unregisterContentScripts", filter);
      const ids = filter && filter.ids;
      fake.scripts = fake.scripts.filter((script) => ids && !ids.includes(script.id));
    },
  };
  const declarativeNetRequest = {
    async getDynamicRules() {
      record("declarativeNetRequest.getDynamicRules", null);
      return structuredClone(fake.rules);
    },
    async updateDynamicRules(options) {
      record("declarativeNetRequest.updateDynamicRules", options);
      const remove = new Set((options && options.removeRuleIds) || []);
      const next = fake.rules.filter((rule) => !remove.has(rule.id));
      for (const rule of (options && options.addRules) || []) {
        if (next.some((item) => item.id === rule.id)) {
          throw new Error(`Rule with id ${rule.id} does not have a unique ID.`);
        }
        next.push(structuredClone(rule));
      }
      fake.rules = next;
    },
  };
  const permissions = {
    ...permissionEvents,
    async contains(request) {
      record("permissions.contains", request);
      return covers((request && request.origins) || []);
    },
    async getAll() {
      record("permissions.getAll", null);
      return { permissions: [], origins: [...fake.origins] };
    },
    async request(request) {
      record("permissions.request", request);
      if (!fake.permissionAnswer) return false;
      const added = ((request && request.origins) || []).filter((origin) => !fake.origins.includes(origin));
      fake.origins.push(...added);
      if (added.length) {
        for (const fn of permissionEvents.onAdded.listeners) fn({ permissions: [], origins: added });
      }
      return true;
    },
    async remove(request) {
      record("permissions.remove", request);
      const wanted = (request && request.origins) || [];
      const removed = fake.origins.filter((origin) => wanted.includes(origin));
      fake.origins = fake.origins.filter((origin) => !wanted.includes(origin));
      if (removed.length) {
        for (const fn of permissionEvents.onRemoved.listeners) fn({ permissions: [], origins: removed });
      }
      return removed.length > 0;
    },
  };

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
    scripting,
    declarativeNetRequest,
    permissions,
  };
  fake.resetBrowser = () => {
    fake.proxy = {};
    fake.privacy.webRTCIPHandlingPolicy = {};
    fake.privacy.networkPredictionEnabled = {};
    fake.scripts = [];
    fake.rules = [];
    fake.origins = [];
    fake.apiCalls = [];
    fake.apiErrors = {};
    fake.permissionAnswer = true;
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
