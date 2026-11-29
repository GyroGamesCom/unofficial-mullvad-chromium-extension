#!/bin/bash
# Build the release folder and archive for one platform.
#
#   scripts/package-release.sh [--platform macos|linux|windows] [--arch ARCH]
#                              [--helper PATH] [--out DIR]
#
# Defaults: --platform macos, --helper rust-helper/dist/mullvad-browser-host
# (run rust-helper/build-universal.sh first), --out dist/.
# For Linux and Windows pass the binary built by rust-helper/build-release.sh
# and the architecture (x86_64, aarch64 / arm64).
#
# Output in --out:
#   macOS:   MullvadBrowserVPN-<version>-macos/ and .zip (+ .zip.sha256),
#            RELEASE_NOTES.md (unchanged layout)
#   Linux:   MullvadBrowserVPN-<version>-linux-<arch>/ and .tar.gz (+ .sha256)
#   Windows: MullvadBrowserVPN-<version>-windows-<arch>/ and .zip (+ .sha256)
#   and RELEASE_NOTES-<platform>[-<arch>].md for Linux and Windows.
#
# Reproducibility: every file in the archive gets the timestamp
# SOURCE_DATE_EPOCH (default: the last commit's time), archives are written
# in UTC with sorted entries, and the helper is refused if it contains an
# absolute user path.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

PLATFORM="macos"
ARCH=""
HOST=""
OUT="$ROOT/dist"
fail() { printf 'error: %s\n' "$*" >&2; exit 1; }
while [ $# -gt 0 ]; do
  case "$1" in
    --platform|--arch|--helper|--out)
      [ $# -ge 2 ] || fail "$1 needs a value"
      case "$1" in
        --platform) PLATFORM="$2" ;;
        --arch) ARCH="$2" ;;
        --helper) HOST="$2" ;;
        --out) OUT="$2" ;;
      esac
      shift 2
      ;;
    -h|--help) sed -n '2,23p' "$0"; exit 0 ;;
    *) fail "unknown option: $1" ;;
  esac
done

case "$PLATFORM" in
  macos) [ -n "$HOST" ] || HOST="$ROOT/rust-helper/dist/mullvad-browser-host" ;;
  linux|windows)
    [ -n "$HOST" ] || fail "--helper is required for $PLATFORM"
    case "$ARCH" in
      x86_64|amd64) ARCH="x86_64" ;;
      aarch64|arm64) if [ "$PLATFORM" = windows ]; then ARCH="arm64"; else ARCH="aarch64"; fi ;;
      *) fail "--arch must be x86_64 or aarch64/arm64 for $PLATFORM" ;;
    esac
    ;;
  *) fail "--platform must be macos, linux or windows" ;;
esac
mkdir -p "$OUT"
OUT="$(cd "$OUT" && pwd)"

VERSION="$(sed -nE 's/.*"version"[[:space:]]*:[[:space:]]*"([^"]+)".*/\1/p' extension/manifest.json | head -1)"
[ -n "$VERSION" ] || fail "could not read extension version"
HOST_VERSION="$(sed -nE 's/.*const HOST_VERSION: &str = "([^"]+)".*/\1/p' rust-helper/src/bin/mullvad-browser-host.rs | head -1)"
[ -n "$HOST_VERSION" ] || fail "could not read host version"

[ -f "$HOST" ] || {
  printf 'error: %s not found. Build it first:\n' "$HOST" >&2
  if [ "$PLATFORM" = macos ]; then
    printf '  cd rust-helper && ./build-universal.sh\n' >&2
  else
    printf '  cd rust-helper && ./build-release.sh --target <triple>\n' >&2
  fi
  exit 1
}

# Panic locations in Rust binaries contain source paths. A release built
# without path remapping would publish the builder's user name or runner
# paths. grep reads the binary itself (no strings, no pipe): with pipefail
# a grep -q that stops early kills strings and the check passed exactly
# when a path was found. Status 0 is a match, 1 none, anything else stops.
path_status=0
LC_ALL=C grep -a -E -q -e '/(Users|home)/[A-Za-z0-9._-]+|/root/|[A-Za-z]:[\\/]([Uu]sers|USERS|a)[\\/]' -- "$HOST" || path_status=$?
case "$path_status" in
  0)
    printf 'error: the helper contains an absolute user path. Rebuild it with:\n' >&2
    printf '  cd rust-helper && ./build-universal.sh (macOS) or ./build-release.sh (Linux, Windows)\n' >&2
    exit 1
    ;;
  1) ;;
  *) fail "could not scan $HOST for user paths (grep exit $path_status)" ;;
esac

# Fixed timestamp for every archived file (UTC).
if [ -z "${SOURCE_DATE_EPOCH:-}" ]; then
  SOURCE_DATE_EPOCH="$(git -C "$ROOT" log -1 --format=%ct 2>/dev/null || true)"
  [ -n "$SOURCE_DATE_EPOCH" ] || SOURCE_DATE_EPOCH=315532800 # 1980-01-01, the zip minimum
  # The archive gets the commit's time but the working tree's content.
  if [ -n "$(git -C "$ROOT" status --porcelain -- extension release native rust-helper/src 2>/dev/null)" ]; then
    printf 'warning: uncommitted changes; this archive is not reproducible from the last commit.\n' >&2
  fi
fi
export SOURCE_DATE_EPOCH
export TZ=UTC
if STAMP="$(date -u -d "@$SOURCE_DATE_EPOCH" +%Y%m%d%H%M.%S 2>/dev/null)"; then :; else
  STAMP="$(date -u -r "$SOURCE_DATE_EPOCH" +%Y%m%d%H%M.%S)"
fi

case "$PLATFORM" in
  macos) NAME="MullvadBrowserVPN-$VERSION-macos" ;;
  *) NAME="MullvadBrowserVPN-$VERSION-$PLATFORM-$ARCH" ;;
esac
STAGE="$OUT/$NAME"
case "$PLATFORM" in
  linux) ARCHIVE="$OUT/$NAME.tar.gz" ;;
  *) ARCHIVE="$OUT/$NAME.zip" ;;
esac
if [ "$PLATFORM" = macos ]; then NOTES="$OUT/RELEASE_NOTES.md"; else NOTES="$OUT/RELEASE_NOTES-$PLATFORM-$ARCH.md"; fi

rm -rf "$STAGE" "$ARCHIVE" "$ARCHIVE.sha256" "$NOTES"
mkdir -p "$STAGE/native"

cp -R "$ROOT/extension" "$STAGE/extension"
find "$STAGE/extension" -name '.DS_Store' -delete

# The service worker and popup are ES modules split across background/,
# popup/ and shared/. A bundle without them loads but cannot start.
# content/ holds the page script that fingerprint protection registers.
for module_dir in background content popup shared; do
  [ -n "$(find "$STAGE/extension/$module_dir" -name '*.js' 2>/dev/null)" ] || {
    printf 'error: release bundle is missing extension/%s/*.js\n' "$module_dir" >&2
    exit 1
  }
done

cp -R "$ROOT/docs/screenshots" "$STAGE/screenshots"
cp "$ROOT/LICENSE" "$STAGE/LICENSE-MIT"
cp "$ROOT/rust-helper/LICENSE" "$STAGE/LICENSE-GPL-3.0"
cp "$ROOT/release/NOTICE.txt" "$STAGE/NOTICE.txt"

case "$PLATFORM" in
  macos)
    cp "$HOST" "$STAGE/native/mullvad-browser-host"
    cp "$ROOT/native/import_app_device.sh" "$STAGE/native/import_app_device.sh"
    cp "$ROOT/release/macos/install.command" "$STAGE/install.command"
    cp "$ROOT/release/macos/uninstall.command" "$STAGE/uninstall.command"
    chmod +x "$STAGE/install.command" "$STAGE/uninstall.command" \
      "$STAGE/native/mullvad-browser-host" "$STAGE/native/import_app_device.sh"
    PLATFORM_LABEL="Unsigned macOS build (Apple Silicon + Intel)"
    ;;
  linux)
    cp "$HOST" "$STAGE/native/mullvad-browser-host"
    cp "$ROOT/native/import_app_device_linux.sh" "$STAGE/native/import_app_device.sh"
    cp "$ROOT/release/linux/install.sh" "$STAGE/install.sh"
    cp "$ROOT/release/linux/uninstall.sh" "$STAGE/uninstall.sh"
    chmod 755 "$STAGE/install.sh" "$STAGE/uninstall.sh" \
      "$STAGE/native/mullvad-browser-host" "$STAGE/native/import_app_device.sh"
    PLATFORM_LABEL="Unsigned Linux build ($ARCH)"
    ;;
  windows)
    cp "$HOST" "$STAGE/native/mullvad-browser-host.exe"
    for script in install.ps1 uninstall.ps1 install.cmd uninstall.cmd; do
      cp "$ROOT/release/windows/$script" "$STAGE/$script"
    done
    PLATFORM_LABEL="Unsigned Windows build ($ARCH)"
    ;;
esac

# README.txt carries the version and platform placeholders; AI-INSTALL.md
# is the same for every release and is copied as is.
sed -e "s/__VERSION__/$VERSION/g" -e "s/__HOST_VERSION__/$HOST_VERSION/g" \
  -e "s/__PLATFORM_LABEL__/$PLATFORM_LABEL/g" \
  "$ROOT/release/README.txt" > "$STAGE/README.txt"
cp "$ROOT/release/AI-INSTALL.md" "$STAGE/AI-INSTALL.md"

find "$STAGE" -name '.DS_Store' -delete
# Directories 755, files 644, executables 755: no permissions of the
# builder's umask in the archive.
find "$STAGE" -type d -exec chmod 755 {} +
find "$STAGE" -type f ! -perm -u+x -exec chmod 644 {} +
find "$STAGE" -type f -perm -u+x -exec chmod 755 {} +

# Checksums for the files inside the release folder.
sha256() {
  if command -v sha256sum >/dev/null 2>&1; then sha256sum "$@"; else shasum -a 256 "$@"; fi
}
(
  cd "$STAGE"
  find . -type f ! -name SHA256SUMS -print | LC_ALL=C sort | while IFS= read -r file; do sha256 "$file"; done > SHA256SUMS
)

find "$STAGE" -exec touch -h -t "$STAMP" {} + 2>/dev/null || find "$STAGE" -exec touch -t "$STAMP" {} +

case "$PLATFORM" in
  macos)
    # Sorted entries, Unix permissions (executable bits) and no extended
    # attributes, uid/gid or resource forks. ditto (filesystem order) only
    # where Info-ZIP is missing.
    if command -v zip >/dev/null 2>&1; then
      (
        cd "$OUT"
        find "$NAME" -print | LC_ALL=C sort | zip -X -q "$ARCHIVE" -@
      )
    else
      ditto -c -k --norsrc --noextattr --noqtn --keepParent "$STAGE" "$ARCHIVE"
    fi
    ;;
  linux)
    TAR=tar
    command -v gtar >/dev/null 2>&1 && TAR=gtar
    case "$("$TAR" --version 2>/dev/null)" in
      *'GNU tar'*) ;;
      *) fail "GNU tar is required for the Linux archive (gtar on macOS)." ;;
    esac
    (
      cd "$OUT"
      "$TAR" --sort=name --mtime="@$SOURCE_DATE_EPOCH" --owner=0 --group=0 --numeric-owner \
        --format=gnu -cf - "$NAME" | gzip -9n > "$ARCHIVE"
    )
    ;;
  windows)
    command -v zip >/dev/null 2>&1 || fail "zip is required for the Windows archive."
    (
      cd "$OUT"
      rm -f "$ARCHIVE"
      find "$NAME" -print | LC_ALL=C sort | zip -X -q -D "$ARCHIVE" -@
    )
    ;;
esac
touch -t "$STAMP" "$ARCHIVE"
(
  cd "$OUT"
  sha256 "$(basename "$ARCHIVE")" > "$(basename "$ARCHIVE").sha256"
)
ARCHIVE_SHA="$(awk '{print $1}' "$ARCHIVE.sha256")"

case "$PLATFORM" in
  macos)
    REQUIREMENTS='- macOS 12 or newer
- Brave, Chrome, Edge, Chromium, Vivaldi, Opera or Arc
- Your own active Mullvad account
- Optional: Mullvad desktop app for app-device mode'
    INSTALL='1. Download and unzip the release.
2. Right-click `install.command` and choose Open, or run `bash install.command`.
3. Choose your browsers. The installer opens the extensions page, copies the
   extension folder path and lists the remaining clicks: Developer mode, Load
   unpacked, paste the folder.
4. Click the extension icon once; the installer confirms that it reached the helper.
5. Log in from the extension.

This build is ad-hoc signed, not notarized by Apple. If macOS blocks it, see
`README.txt` for the Gatekeeper and quarantine instructions.'
    HEADLINE="Unsigned macOS release for Apple Silicon and Intel."
    ;;
  linux)
    REQUIREMENTS="- Linux on $ARCH with glibc 2.35 or newer (Ubuntu 22.04, Debian 12, Fedora 36 or later)
- Brave, Chrome, Chromium, Edge, Vivaldi or Opera installed from a .deb/.rpm or tarball (not Flatpak or Snap)
- Your own active Mullvad account
- Optional: a Secret Service keyring (GNOME Keyring, KWallet); Mullvad desktop app and polkit for app-device mode"
    INSTALL='1. Download and extract the release: `tar -xzf <archive>.tar.gz`.
2. Run `sh install.sh` in the extracted folder (no sudo) and choose your browsers.
3. Open the extensions page the installer names, enable Developer mode, click
   Load unpacked and paste the extension folder (the installer copies its path).
4. Click the extension icon once; the installer confirms that it reached the helper.
5. Log in from the extension.'
    HEADLINE="Unsigned Linux release for $ARCH."
    ;;
  windows)
    REQUIREMENTS="- Windows 10 or 11 on $ARCH
- Brave, Chrome, Edge, Chromium, Vivaldi or Opera
- Your own active Mullvad account
- App-device mode is not available on Windows"
    INSTALL='1. Download the ZIP, then right-click it, choose Properties and tick Unblock (optional), and extract it.
2. Double-click `install.cmd` (it runs `install.ps1` for this one run with `-ExecutionPolicy Bypass`) and choose your browsers.
3. Open the extensions page the installer names, enable Developer mode, click
   Load unpacked and paste the extension folder (the installer copies its path).
4. Click the extension icon once; the installer confirms that it reached the helper.
5. Log in from the extension.

The helper is not code-signed, so SmartScreen or antivirus software may warn about it.'
    HEADLINE="Unsigned Windows release for $ARCH."
    ;;
esac

cat > "$NOTES" <<EOF
## Unofficial Mullvad Chromium Extension $VERSION

$HEADLINE

### What is included

- Browser extension $VERSION
- Native WireGuard helper $HOST_VERSION
- Standalone install and uninstall scripts
- Layman install instructions and an AI install guide
- Anonymized screenshots of the popup
- MIT and GPL-3.0 license texts

### Requirements

$REQUIREMENTS

### Install

$INSTALL

### SHA-256

\`\`\`
$ARCHIVE_SHA  $(basename "$ARCHIVE")
\`\`\`
EOF

printf 'Built release:\n'
printf '  folder:  %s\n' "$STAGE"
printf '  archive: %s\n' "$ARCHIVE"
printf '  sha256:  %s\n' "$ARCHIVE_SHA"
printf '  notes:   %s\n' "$NOTES"
