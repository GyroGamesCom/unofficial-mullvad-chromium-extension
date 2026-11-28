// Platform-dependent wording and gating: the helper's `platform` and
// `features` when present, the browser's platform before the helper has
// answered, and neutral wording when neither is known.

import { test, describe, beforeEach } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import {
  appDeviceSupported,
  appDeviceWarningText,
  authorizationPrompt,
  computerName,
  helperMissingText,
  importCommand,
  installHint,
  normalizePlatform,
  platformFromBrowserOs,
  resolvePlatform,
  waitingForAuthorizationText,
} from "../../extension/shared/platform.js";
import {
  credentialStoreName,
  credentialsLockedText,
} from "../../extension/shared/credentials.js";
import {
  currentPlatform,
  forgetHelperInfo,
  helperInfoKnown,
  helperPublicState,
  noteBrowserPlatform,
  noteHelperDiagnose,
  noteHelperPing,
  resetHelperInfo,
} from "../../extension/background/helper-info.js";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../..");
const EXT = path.join(ROOT, "extension");

describe("platform names", () => {
  test("helper and browser values are normalised", () => {
    assert.equal(normalizePlatform("macos"), "macos");
    assert.equal(normalizePlatform("Linux"), "linux");
    assert.equal(normalizePlatform("windows"), "windows");
    assert.equal(normalizePlatform("freebsd"), null);
    assert.equal(normalizePlatform(7), null);
    assert.equal(platformFromBrowserOs("mac"), "macos");
    assert.equal(platformFromBrowserOs("win"), "windows");
    assert.equal(platformFromBrowserOs("linux"), "linux");
    assert.equal(platformFromBrowserOs("cros"), null);
    assert.equal(resolvePlatform("linux", "macos"), "linux", "the helper wins");
    assert.equal(resolvePlatform(null, "windows"), "windows");
    assert.equal(resolvePlatform(undefined, undefined), null);
  });

  test("wording is neutral unless the platform is known", () => {
    assert.equal(computerName("macos"), "this Mac");
    for (const platform of ["linux", "windows", null]) {
      assert.equal(computerName(platform), "this computer");
      assert.doesNotMatch(authorizationPrompt(platform), /macOS/);
      assert.doesNotMatch(appDeviceWarningText(platform, false), /macOS/);
      assert.equal(waitingForAuthorizationText(platform), "Waiting for authorization…");
    }
    assert.match(authorizationPrompt("macos"), /^macOS/);
    assert.equal(waitingForAuthorizationText("macos"), "Waiting for macOS…");
    assert.match(appDeviceWarningText("macos", false), /asks macOS/);
    assert.match(appDeviceWarningText(null, true), /currently connected/);
  });

  test("install hints per platform", () => {
    assert.match(installHint("macos"), /run install\.command/);
    assert.match(installHint("linux"), /run install\.sh/);
    assert.match(installHint("windows"), /run install\.cmd/);
    assert.doesNotMatch(installHint("windows"), /native\/install\.sh\b/);
    const neutral = installHint(null);
    assert.match(neutral, /install\.command on macOS, install\.sh on Linux, install\.cmd on Windows/);
    assert.match(helperMissingText("linux"), /not installed.*install\.sh/);
  });

  test("the import fallback command points at the installed script", () => {
    assert.equal(
      importCommand("macos"),
      'bash "$HOME/Library/Application Support/MullvadBrowserVPN/native/import_app_device.sh"'
    );
    assert.equal(
      importCommand("linux"),
      'sh "${XDG_DATA_HOME:-$HOME/.local/share}/MullvadBrowserVPN/native/import_app_device.sh"'
    );
    assert.equal(importCommand("windows"), null);
    assert.equal(importCommand(null), null);
  });

  test("the import command names a non-default profile", () => {
    assert.match(importCommand("linux", "0f3c-aa_1"), /import_app_device\.sh" --profile 0f3c-aa_1$/);
    assert.match(importCommand("macos", "0f3c-aa_1"), / --profile 0f3c-aa_1$/);
    assert.doesNotMatch(importCommand("macos", "default"), /--profile/);
    // Never paste something the helper would reject (or a shell would run).
    assert.doesNotMatch(importCommand("macos", "a; rm -rf ~"), /--profile/);
    assert.equal(importCommand("windows", "abc"), null);
  });

  test("the import command matches the installers and the packaged script", () => {
    const pkg = fs.readFileSync(path.join(ROOT, "scripts/package-release.sh"), "utf8");
    assert.match(pkg, /native\/import_app_device\.sh" "\$STAGE\/native\/import_app_device\.sh"/);
    assert.match(pkg, /native\/import_app_device_linux\.sh" "\$STAGE\/native\/import_app_device\.sh"/);
    const mac = fs.readFileSync(path.join(ROOT, "release/macos/install.command"), "utf8");
    assert.match(mac, /INSTALL_ROOT="\$HOME\/Library\/Application Support\/MullvadBrowserVPN"/);
    assert.match(mac, /INSTALL_DIR="\$INSTALL_ROOT\/native"/);
    assert.match(mac, /"\$INSTALL_DIR\/import_app_device\.sh"/);
    const linux = fs.readFileSync(path.join(ROOT, "release/linux/install.sh"), "utf8");
    assert.match(linux, /DATA_HOME="\$\{XDG_DATA_HOME:-\$HOME\/\.local\/share\}"/);
    assert.match(linux, /INSTALL_ROOT="\$DATA_HOME\/MullvadBrowserVPN"/);
    assert.match(linux, /INSTALL_DIR="\$INSTALL_ROOT\/native"/);
    assert.match(linux, /"\$INSTALL_DIR\/import_app_device\.sh"/);
    // Both import scripts accept --profile.
    for (const script of ["native/import_app_device.sh", "native/import_app_device_linux.sh"]) {
      assert.match(fs.readFileSync(path.join(ROOT, script), "utf8"), /--profile/, script);
    }
  });

  test("installer names match the release layout", () => {
    const pkg = fs.readFileSync(path.join(ROOT, "scripts/package-release.sh"), "utf8");
    assert.match(pkg, /release\/macos\/install\.command" "\$STAGE\/install\.command"/);
    assert.match(pkg, /release\/linux\/install\.sh" "\$STAGE\/install\.sh"/);
    assert.match(pkg, /for script in install\.ps1 uninstall\.ps1 install\.cmd uninstall\.cmd/);
    assert.match(installHint("windows"), /native\/install\.ps1/);
    for (const file of ["native/install.sh", "native/install.ps1"]) {
      assert.ok(fs.existsSync(path.join(ROOT, file)), file);
    }
  });

  test("credential stores are named per backend and platform", () => {
    assert.equal(credentialStoreName("windows-credential-manager"), "Windows Credential Manager");
    assert.equal(credentialStoreName("linux-secret-service"), "Secret Service keyring");
    assert.equal(credentialStoreName("file"), "system keychain / credential store");
    assert.equal(
      credentialsLockedText(null, "windows"),
      "Allow access in the Windows Credential Manager prompt, then retry."
    );
    assert.equal(
      credentialsLockedText(null, "macos"),
      "Allow access in the macOS Keychain prompt, then retry."
    );
    assert.equal(credentialsLockedText(null, null), "Allow access in the system keychain prompt, then retry.");
    // What the helper reports beats the platform guess.
    assert.equal(
      credentialsLockedText({ backend: "file", preferred: "linux-secret-service" }, "macos"),
      "Allow access in the Secret Service keyring prompt, then retry."
    );
  });

  test("app-device mode follows the helper's features", () => {
    assert.equal(appDeviceSupported(["app_device"], "linux"), true);
    assert.equal(appDeviceSupported([], "macos"), false);
    assert.equal(appDeviceSupported({ app_device: false }, "macos"), false);
    assert.equal(appDeviceSupported({ app_device: true }, "windows"), true);
    // Older helpers send no features and only exist for macOS.
    assert.equal(appDeviceSupported(null, "macos"), true);
    assert.equal(appDeviceSupported(undefined, null), true);
    assert.equal(appDeviceSupported(null, "windows"), false);
  });
});

describe("helper info", () => {
  beforeEach(resetHelperInfo);

  test("the browser's platform is used until the helper answers", () => {
    assert.equal(currentPlatform(), null);
    assert.equal(noteBrowserPlatform("windows"), true);
    assert.equal(currentPlatform(), "windows");
    assert.equal(helperPublicState().appDevice, false, "no app-device mode before a Windows helper says so");
    noteHelperPing({ version: "1.0.0-rs", platform: "linux", features: ["app_device"], obfuscation_methods: ["auto", "off"] });
    assert.equal(currentPlatform(), "linux");
    const view = helperPublicState();
    assert.equal(view.known, true);
    assert.equal(view.helperPlatform, "linux");
    assert.equal(view.browserPlatform, "windows");
    assert.equal(view.appDevice, true);
    assert.equal(view.helperAuto, true);
  });

  test("an older helper: known, legacy modes, macOS assumptions kept", () => {
    noteHelperPing({ version: "0.9.0-rs", logged_in: true });
    const view = helperPublicState();
    assert.equal(view.known, true);
    assert.equal(view.obfuscationMethods, null);
    assert.deepEqual(view.obfuscationModes, ["auto", "off", "shadowsocks"]);
    assert.equal(view.helperAuto, false);
    assert.equal(view.appDevice, true);
  });

  test("diagnose adds methods but does not make the helper known", () => {
    noteHelperDiagnose({ obfuscation_methods: ["auto", "off", "quic"] });
    assert.equal(helperInfoKnown(), false);
    assert.deepEqual(helperPublicState().obfuscationMethods, ["auto", "off", "quic"]);
  });

  test("a closed port forgets the helper (it may be updated meanwhile)", () => {
    noteBrowserPlatform("macos");
    noteHelperPing({ obfuscation_methods: ["auto"] });
    assert.equal(forgetHelperInfo(), true);
    assert.equal(helperInfoKnown(), false);
    assert.equal(currentPlatform(), "macos", "the browser's platform stays");
  });
});

describe("no macOS-only wording left in the extension", () => {
  test("popup and worker texts", () => {
    const files = [
      "popup.html",
      "manifest.json",
      ...["background", "popup"].flatMap((dir) =>
        fs.readdirSync(path.join(EXT, dir)).map((name) => path.join(dir, name))
      ),
    ];
    for (const rel of files) {
      const source = fs
        .readFileSync(path.join(EXT, rel), "utf8")
        .replace(/\/\*[\s\S]*?\*\//g, "")
        .replace(/^\s*\/\/.*$/gm, "");
      assert.doesNotMatch(source, /this Mac\b|on this Mac|Waiting for macOS|asks macOS|brave:\/\//, rel);
    }
  });
});
