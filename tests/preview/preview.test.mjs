// The popup preview harness: scenario data stays fictional and anonymous,
// and the server answers every scenario URL with the real popup plus the
// fake chrome API.

import { test, describe, before, after } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { BASE, PLATFORMS, SCENARIOS } from "./scenarios.mjs";
import { readVersions, start } from "./serve.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));

const REAL_RELAY = /^[a-z]{2}-[a-z]{3}-(wg|br)-\d{3}$/;
const IPV4 = /(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?![\d.])/g;
const IPV6 = /(?<![0-9a-f:])([0-9a-f]{0,4}(?::[0-9a-f]{0,4}){2,7})(?![0-9a-f:])/gi;

/** Every string (keys included) in a value, with its path. */
function strings(value, at = "") {
  if (typeof value === "string") return [[at, value]];
  if (Array.isArray(value)) return value.flatMap((item, i) => strings(item, `${at}[${i}]`));
  if (value && typeof value === "object") {
    return Object.entries(value).flatMap(([key, item]) => [[`${at}.${key} (key)`, key], ...strings(item, `${at}.${key}`)]);
  }
  return [];
}

function documentationIpv4(address) {
  const [a, b, c] = address.split(".").map(Number);
  return (
    (a === 192 && b === 0 && c === 2) ||
    (a === 198 && b === 51 && c === 100) ||
    (a === 203 && b === 0 && c === 113) ||
    address === "127.0.0.1" // the helper's local proxy endpoint
  );
}

function documentationIpv6(address) {
  return /^2001:db8(:|$)/i.test(address) || address === "::1";
}

const ALL = { BASE, ...Object.fromEntries(Object.entries(SCENARIOS).map(([k, v]) => [`SCENARIOS.${k}`, v])) };

describe("scenario data", () => {
  test("has every documented scenario", () => {
    for (const name of [
      "connected",
      "disconnected",
      "connecting-auto",
      "fallback-quic",
      "multihop",
      "credentials-locked",
      "helper-missing",
      "settings-open",
      "split-rules",
      "transfer-receive-waiting",
      "transfer-send-intro",
      "transfer-send-empty",
      "transfer-send-peers",
      "transfer-verify",
      "transfer-verify-confirmed",
      "transfer-done",
      "transfer-failed",
      "device-shared",
      "device-imported",
      "transfer-send-intro-app",
      "device-imported-changed",
      "transfer-old-helper",
    ]) {
      assert.ok(SCENARIOS[name], name);
    }
  });

  test("transfer sessions use the service worker's status shape", () => {
    const keys = ["role", "phase", "name", "peers", "peer", "code", "confirmed", "expiresInMs", "error"];
    for (const [name, data] of Object.entries(SCENARIOS)) {
      if (!data.transfer) continue;
      for (const key of keys) assert.ok(key in data.transfer, `${name}: transfer.${key}`);
      assert.ok(!("account" in data.transfer), `${name}: the account payload never reaches the popup`);
    }
  });

  test("the popup's time zone is pinned, not the machine's", () => {
    for (const [name, data] of Object.entries(SCENARIOS)) {
      const zone = "timeZone" in data ? data.timeZone : BASE.timeZone;
      assert.ok(typeof zone === "string" && zone, `${name}: timeZone`);
    }
    const fake = fs.readFileSync(path.join(HERE, "fake-chrome.js"), "utf8");
    assert.match(fake, /Intl\.DateTimeFormat\.prototype\.resolvedOptions = /);
    assert.match(fake, /timeZone: scenario\.timeZone/);
  });

  for (const [name, data] of Object.entries(ALL)) {
    test(`${name}: no real relay hostnames`, () => {
      for (const [where, text] of strings(data)) {
        if (REAL_RELAY.test(text)) {
          assert.match(text, /^(aa|bb)-/, `${where}: ${text} looks like a real relay`);
        }
      }
    });

    test(`${name}: only documentation IP addresses`, () => {
      for (const [where, text] of strings(data)) {
        for (const [, address] of text.matchAll(IPV4)) {
          assert.ok(documentationIpv4(address), `${where}: ${address} is not a documentation address`);
        }
        for (const [, address] of text.matchAll(IPV6)) {
          // Times such as 00:00:00 are not addresses: an address has "::"
          // or eight groups.
          if (!address.includes("::") && address.split(":").length < 8) continue;
          assert.ok(documentationIpv6(address), `${where}: ${address} is not a documentation address`);
        }
      }
    });

    test(`${name}: no hard-coded versions, account digits only zeros`, () => {
      for (const [where, text] of strings(data)) {
        assert.ok(!/(^|\.)version \(key\)$/.test(where), `${where}: versions come from the real files`);
        if (/account/i.test(where) && /\d/.test(text) && !/^\d{4}-\d{2}-\d{2}T/.test(text)) {
          assert.match(text, /^[0\s*]+$/, `${where}: account digits must be 0`);
        }
      }
    });
  }
});

describe("preview server", () => {
  let server;
  let origin;

  before(async () => {
    server = await start(0);
    origin = `http://127.0.0.1:${server.address().port}`;
  });
  after(() => new Promise((resolve) => server.close(resolve)));

  const get = (pathname) => fetch(origin + pathname);

  test("listens on loopback only", () => {
    assert.equal(server.address().address, "127.0.0.1");
  });

  test("every scenario URL answers 200, framed and bare, on every platform", async () => {
    for (const name of Object.keys(SCENARIOS)) {
      for (const platform of PLATFORMS) {
        for (const suffix of ["", "&bare=1"]) {
          const response = await get(`/?scenario=${name}&platform=${platform}${suffix}`);
          assert.equal(response.status, 200, `${name} ${platform} ${suffix}`);
          const html = await response.text();
          if (suffix) {
            assert.match(html, /__preview\/fake-chrome\.js/);
          } else {
            assert.match(html, /<iframe id="popup" src="\/popup\.html\?scenario=/);
            assert.match(html, /bare=1/);
          }
        }
      }
    }
  });

  test("popup.html is the real one with the fake loaded before popup.js", async () => {
    const html = await (await get("/popup.html?scenario=connected")).text();
    const real = fs.readFileSync(path.join(HERE, "../../extension/popup.html"), "utf8");
    const fakeAt = html.indexOf("/__preview/fake-chrome.js");
    const popupAt = html.indexOf('src="popup.js"');
    assert.ok(fakeAt > 0 && fakeAt < popupAt);
    // Nothing else changed.
    assert.equal(html.replace(/<script type="module" src="\/__preview\/fake-chrome\.js"><\/script>\n\s*/, ""), real);
  });

  test("extension files are served unchanged", async () => {
    for (const file of ["popup.js", "popup.css", "popup/render.js", "shared/platform.js", "manifest.json"]) {
      const response = await get("/" + file);
      assert.equal(response.status, 200, file);
      const body = Buffer.from(await response.arrayBuffer());
      assert.deepEqual(body, fs.readFileSync(path.join(HERE, "../../extension", file)), file);
    }
    const icon = await get("/icons/icon48.png");
    assert.equal(icon.headers.get("content-type"), "image/png");
  });

  test("the injected modules parse, and versions come from the real files", async () => {
    const { manifest, helper } = readVersions();
    for (const file of ["fake-chrome.js", "scenarios.mjs", "versions.js"]) {
      const response = await get("/__preview/" + file);
      assert.equal(response.status, 200, file);
      assert.match(response.headers.get("content-type"), /javascript/);
      const source = await response.text();
      const check = spawnSync(process.execPath, ["--input-type=module", "--check", "-"], { input: source });
      assert.equal(check.status, 0, `${file}: ${check.stderr}`);
      if (file === "versions.js") {
        assert.ok(source.includes(JSON.stringify(manifest.version)));
        assert.ok(helper && source.includes(JSON.stringify(helper)));
        assert.ok(!source.includes(manifest.key), "the extension key is not served");
      }
    }
  });

  test("nothing outside extension/ and the preview files is served", async () => {
    for (const pathname of [
      "/../README.md",
      "/%2e%2e/README.md",
      "/__preview/serve.mjs",
      "/__preview/../../README.md",
      "/__preview/README.md",
      "/missing.js",
    ]) {
      const response = await get(pathname);
      assert.equal(response.status, 404, pathname);
    }
  });
});
