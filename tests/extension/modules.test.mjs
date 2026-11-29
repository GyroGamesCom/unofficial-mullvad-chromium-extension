// Module structure checks: pure modules load without chrome.*, every module
// resolves, there are no import cycles, and the service worker registers all
// of its event listeners synchronously on first evaluation.

import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const EXT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../extension");

function moduleFiles() {
  const files = [];
  for (const dir of ["", "background", "content", "popup", "shared"]) {
    for (const name of fs.readdirSync(path.join(EXT, dir))) {
      if (name.endsWith(".js")) files.push(path.join(EXT, dir, name));
    }
  }
  return files;
}

function importsOf(file) {
  const source = fs.readFileSync(file, "utf8");
  return [...source.matchAll(/^\s*import\s[\s\S]*?from\s+"([^"]+)";/gm)].map((m) =>
    path.resolve(path.dirname(file), m[1])
  );
}

test("pure modules load without a chrome global", async () => {
  assert.equal(globalThis.chrome, undefined);
  for (const rel of [
    "shared/sites.js",
    "shared/settings.js",
    "background/settings.js",
    "background/pac.js",
    "background/backoff.js",
    "background/vpn-state.js",
    "background/fingerprint-status.js",
    "popup/format.js",
    "shared/transfer.js",
  ]) {
    const code = fs
      .readFileSync(path.join(EXT, rel), "utf8")
      .replace(/\/\*[\s\S]*?\*\//g, "")
      .replace(/^\s*\/\/.*$/gm, "");
    assert.ok(!/\bchrome\.[a-z]/.test(code), `${rel} must not reference chrome.*`);
    await import(pathToFileURL(path.join(EXT, rel)).href);
  }
});

test("every relative import resolves and there are no cycles", () => {
  const files = moduleFiles();
  const graph = new Map(files.map((f) => [f, importsOf(f)]));
  for (const [file, deps] of graph) {
    for (const dep of deps) assert.ok(fs.existsSync(dep), `${file} imports missing ${dep}`);
  }
  const done = new Set();
  const visit = (node, stack) => {
    assert.ok(!stack.includes(node), "import cycle: " + [...stack, node].map((p) => path.relative(EXT, p)).join(" -> "));
    if (done.has(node)) return;
    for (const dep of graph.get(node) || []) visit(dep, [...stack, node]);
    done.add(node);
  };
  for (const file of files) visit(file, []);
});

test("no dynamic import() in the service worker graph", () => {
  for (const file of moduleFiles()) {
    assert.ok(!/\bimport\s*\(/.test(fs.readFileSync(file, "utf8")), file);
  }
});

test("manifest declares a module worker and the popup loads a module", () => {
  const manifest = JSON.parse(fs.readFileSync(path.join(EXT, "manifest.json"), "utf8"));
  assert.deepEqual(manifest.background, { service_worker: "background.js", type: "module" });
  const html = fs.readFileSync(path.join(EXT, "popup.html"), "utf8");
  assert.match(html, /<script type="module" src="popup.js"><\/script>/);
});

test("background.js registers every listener synchronously, once", async () => {
  const registered = [];
  const noop = () => {};
  const event = (name) => ({ addListener: () => registered.push(name) });
  const api = (name, extra = {}) =>
    new Proxy(extra, {
      get(target, prop) {
        if (prop in target) return target[prop];
        if (typeof prop === "string" && /^on[A-Z]/.test(prop)) return event(`${name}.${prop}`);
        return noop;
      },
    });
  globalThis.chrome = {
    runtime: api("runtime", {
      lastError: undefined,
      sendMessage: () => Promise.resolve(),
      connectNative: () => {
        throw new Error("native messaging is not available in tests");
      },
    }),
    storage: { local: { get: async () => ({}), set: async () => {} } },
    contextMenus: api("contextMenus"),
    alarms: api("alarms"),
    action: api("action"),
    notifications: api("notifications"),
    proxy: { settings: { get: async () => ({ value: null }), set: async () => {}, clear: async () => {} } },
    privacy: {
      network: {
        webRTCIPHandlingPolicy: { set: async () => {}, clear: async () => {} },
        networkPredictionEnabled: { set: async () => {}, clear: async () => {} },
      },
    },
    scripting: api("scripting"),
    declarativeNetRequest: api("declarativeNetRequest"),
    permissions: api("permissions"),
  };
  try {
    await import(pathToFileURL(path.join(EXT, "background.js")).href);
    // Listeners must exist as soon as module evaluation finishes.
    assert.deepEqual(registered.sort(), [
      "alarms.onAlarm",
      "contextMenus.onClicked",
      "permissions.onAdded",
      "permissions.onRemoved",
      "runtime.onInstalled",
      "runtime.onMessage",
      "runtime.onStartup",
      "runtime.onSuspend",
    ]);
    // Let the start-up init() settle so it cannot reject after the test.
    await new Promise((resolve) => setTimeout(resolve, 20));
  } finally {
    delete globalThis.chrome;
  }
});

test("only background.js registers chrome.* event listeners", () => {
  for (const file of moduleFiles()) {
    const rel = path.relative(EXT, file);
    const source = fs.readFileSync(file, "utf8");
    const count = (source.match(/chrome\.[A-Za-z.]+\.addListener\(/g) || []).length;
    if (rel === "background.js") assert.equal(count, 8);
    else if (rel === "popup/bind.js") assert.equal(count, 1); // popup broadcast listener
    else assert.equal(count, 0, rel);
  }
});
