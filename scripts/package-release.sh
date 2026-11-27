#!/bin/bash
# Build the unsigned macOS release folder and zip.
#
# Prerequisites:
#   rust-helper/dist/mullvad-browser-host (run build-universal.sh first)
#
# Output:
#   dist/MullvadBrowserVPN-<version>-macos/
#   dist/MullvadBrowserVPN-<version>-macos.zip
#   dist/MullvadBrowserVPN-<version>-macos.zip.sha256
#   dist/RELEASE_NOTES.md
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

VERSION="$(sed -nE 's/.*"version"[[:space:]]*:[[:space:]]*"([^"]+)".*/\1/p' extension/manifest.json | head -1)"
[ -n "$VERSION" ] || { printf 'error: could not read extension version\n' >&2; exit 1; }

HOST_VERSION="$(sed -nE 's/.*const HOST_VERSION: &str = "([^"]+)".*/\1/p' rust-helper/src/bin/mullvad-browser-host.rs | head -1)"
[ -n "$HOST_VERSION" ] || { printf 'error: could not read host version\n' >&2; exit 1; }

HOST="$ROOT/rust-helper/dist/mullvad-browser-host"
[ -x "$HOST" ] || {
  printf 'error: %s not found. Build it first:\n' "$HOST" >&2
  printf '  cd rust-helper && ./build-universal.sh\n' >&2
  exit 1
}

# Panic locations in Rust binaries contain source paths. A release built
# without path remapping would publish the builder's username.
if strings -a "$HOST" | grep -Eq '/(Users|home)/[A-Za-z0-9._-]+'; then
  printf 'error: the helper contains an absolute user path. Rebuild it with:\n' >&2
  printf '  cd rust-helper && ./build-universal.sh\n' >&2
  exit 1
fi

OUT="$ROOT/dist"
STAGE="$OUT/MullvadBrowserVPN-$VERSION-macos"
ZIP="$OUT/MullvadBrowserVPN-$VERSION-macos.zip"

rm -rf "$STAGE" "$ZIP" "$ZIP.sha256" "$OUT/RELEASE_NOTES.md"
mkdir -p "$STAGE/native"

cp -R "$ROOT/extension" "$STAGE/extension"
find "$STAGE/extension" -name '.DS_Store' -delete

cp -R "$ROOT/docs/screenshots" "$STAGE/screenshots"
find "$STAGE/screenshots" -name '.DS_Store' -delete

cp "$HOST" "$STAGE/native/mullvad-browser-host"
cp "$ROOT/native/import_app_device.sh" "$STAGE/native/import_app_device.sh"
cp "$ROOT/release/install.command" "$STAGE/install.command"
cp "$ROOT/release/uninstall.command" "$STAGE/uninstall.command"
cp "$ROOT/LICENSE" "$STAGE/LICENSE-MIT"
cp "$ROOT/rust-helper/LICENSE" "$STAGE/LICENSE-GPL-3.0"
cp "$ROOT/release/NOTICE.txt" "$STAGE/NOTICE.txt"

sed -e "s/__VERSION__/$VERSION/g" -e "s/__HOST_VERSION__/$HOST_VERSION/g" \
  "$ROOT/release/README.txt" > "$STAGE/README.txt"
sed -e "s/__VERSION__/$VERSION/g" -e "s/__HOST_VERSION__/$HOST_VERSION/g" \
  "$ROOT/release/AI-INSTALL.md" > "$STAGE/AI-INSTALL.md"

chmod +x "$STAGE/install.command" "$STAGE/uninstall.command" \
  "$STAGE/native/mullvad-browser-host" "$STAGE/native/import_app_device.sh"

find "$STAGE" -name '.DS_Store' -delete

# Checksums for the files inside the release folder.
(
  cd "$STAGE"
  find . -type f ! -name SHA256SUMS -print | sort | xargs shasum -a 256 > SHA256SUMS
)

ditto -c -k --norsrc --noextattr --noqtn --keepParent "$STAGE" "$ZIP"
(
  cd "$OUT"
  shasum -a 256 "$(basename "$ZIP")" > "$(basename "$ZIP").sha256"
)

ZIP_SHA="$(awk '{print $1}' "$ZIP.sha256")"

cat > "$OUT/RELEASE_NOTES.md" <<EOF
## Unofficial Mullvad Chromium Extension $VERSION

Unsigned macOS release for Apple Silicon and Intel.

### What is included

- Browser extension $VERSION
- Native WireGuard helper $HOST_VERSION
- Standalone install and uninstall scripts
- Layman install instructions and an AI install guide
- Anonymized screenshots of the popup and a connected browser
- MIT and GPL-3.0 license texts

### Requirements

- macOS 12 or newer
- Brave, Chrome, Edge, Chromium, Vivaldi, Opera or Arc
- Your own active Mullvad account
- Optional: Mullvad desktop app for app-device mode

### Install

1. Download and unzip the release.
2. Right-click \`install.command\` and choose Open, or run \`bash install.command\`.
3. Open \`brave://extensions\`, enable Developer mode, and click Load unpacked.
4. Select the extension folder printed by the installer.
5. Quit and reopen Brave, then log in from the extension.

This build is ad-hoc signed, not notarized by Apple. If macOS blocks it, see
\`README.txt\` for the Gatekeeper and quarantine instructions.

### SHA-256

\`\`\`
$ZIP_SHA  $(basename "$ZIP")
\`\`\`
EOF

printf 'Built release:\n'
printf '  folder: %s\n' "$STAGE"
printf '  zip:    %s\n' "$ZIP"
printf '  sha256: %s\n' "$ZIP_SHA"
printf '  notes:  %s\n' "$OUT/RELEASE_NOTES.md"
