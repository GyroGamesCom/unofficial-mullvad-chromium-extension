# Popup preview

Renders the real extension popup (`extension/popup.html` and its modules,
unchanged) in an ordinary browser tab with canned, fictional data, for
documentation screenshots. Nothing here is shipped, and there is no
background worker, helper or network access.

## Run

```sh
node tests/preview/serve.mjs              # http://127.0.0.1:8765/
node tests/preview/serve.mjs --port 9000
```

Node built-ins only; the server listens on 127.0.0.1. The start page lists
every scenario.

## URLs

```text
/?scenario=connected
/?scenario=disconnected
/?scenario=connecting-auto
/?scenario=fallback-quic
/?scenario=multihop
/?scenario=credentials-locked
/?scenario=helper-missing
/?scenario=settings-open
/?scenario=split-rules
/?scenario=transfer-receive-waiting
/?scenario=transfer-send-intro
/?scenario=transfer-send-empty
/?scenario=transfer-send-peers
/?scenario=transfer-verify
/?scenario=transfer-verify-confirmed
/?scenario=transfer-done
/?scenario=transfer-failed
/?scenario=device-shared
/?scenario=device-imported
/?scenario=transfer-send-intro-app
/?scenario=device-imported-changed
/?scenario=transfer-old-helper
```

The `transfer-*` scenarios show "Send this device to another computer";
their buttons work against a canned session (pick a computer, confirm the
code), but nothing leaves the page, and the status does not move on by
itself (in the extension the service worker broadcasts each new status).

Options, appended with `&`:

- `platform=macos` (default), `linux` or `windows`: platform wording, the
  credential store name and the install hint.
- `bare=1`: the popup alone, without the frame (the same as
  `/popup.html?scenario=…`).
- `maxheight=600`: cut the framed popup at the browser's popup height limit
  (by default the frame grows to the whole popup).

The framed page shows the popup at its real width (372 px) on a neutral
background with 32 px around it, which is easy to crop. The popup has a
single dark theme.

## Screenshots

1. Start the server and open `/?scenario=connected` and
   `/?scenario=settings-open`.
2. Take a screenshot of the popup area, or of the window with `bare=1`. A
   headless Chromium also works, for example
   `--headless=new --window-size=372,900 --screenshot=out.png "http://127.0.0.1:8765/popup.html?scenario=connected"`.
3. Save them as `docs/screenshots/popup-connected.png` and
   `docs/screenshots/popup-settings.png`, which the repository README and the
   release bundle use.

## Data

`scenarios.mjs` holds every scenario as plain data, merged over `BASE`.
Everything is fictional: places such as "Exampleland / Sample City", relays
`aa-one-wg-001` and `bb-two-wg-002`, documentation addresses (203.0.113.42,
2001:db8::42) and the account `0000 **** **** 0000`. The extension and helper
versions are read from `extension/manifest.json` and the helper source.
`fake-chrome.js` answers the popup's messages and pins the language list
(`en-US`, `en`), the locale and the time zone (UTC), so dates and the
fingerprint hint do not depend on the machine that renders the preview. `preview.test.mjs` checks that
the data stays anonymous and that the server answers every scenario; it runs
with the extension tests (`node --test tests/extension/ tests/preview/`).
