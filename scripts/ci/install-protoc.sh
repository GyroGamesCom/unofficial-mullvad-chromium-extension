#!/bin/bash
# Install a pinned protoc (protobuf 29.3) for CI and print its path for
# $GITHUB_ENV (PROTOC=...). Works on the macOS, Linux (x86_64 and arm64) and
# Windows (Git Bash) runners. Every archive is checked against its SHA-256
# from the protobuf v29.3 release before it is unpacked.
#
#   scripts/ci/install-protoc.sh <destination-dir>
set -euo pipefail

DEST="${1:?usage: install-protoc.sh <destination-dir>}"
VERSION="29.3"

case "$(uname -s)-$(uname -m)" in
  Darwin-*) ASSET="osx-universal_binary"; SHA="57e0423af36b491ba4d043c4a5b5346ce73464c397911b9ecb7ddf9b573896da" ;;
  Linux-x86_64) ASSET="linux-x86_64"; SHA="3e866620c5be27664f3d2fa2d656b5f3e09b5152b42f1bedbf427b333e90021a" ;;
  Linux-aarch64|Linux-arm64) ASSET="linux-aarch_64"; SHA="6427349140e01f06e049e707a58709a4f221ae73ab9a0425bc4a00c8d0e1ab32" ;;
  MINGW*|MSYS*|CYGWIN*) ASSET="win64"; SHA="57ea59e9f551ad8d71ffaa9b5cfbe0ca1f4e720972a1db7ec2d12ab44bff9383" ;;
  *) printf 'error: no protoc build for %s %s\n' "$(uname -s)" "$(uname -m)" >&2; exit 1 ;;
esac

ZIP="$DEST/protoc-$VERSION-$ASSET.zip"
mkdir -p "$DEST"
curl -fsSL --retry 3 -o "$ZIP" \
  "https://github.com/protocolbuffers/protobuf/releases/download/v$VERSION/protoc-$VERSION-$ASSET.zip"

if command -v sha256sum >/dev/null 2>&1; then
  # GNU sha256sum prefixes the hash with a backslash when the path contains
  # one (Windows runners); strip it.
  ACTUAL="$(sha256sum "$ZIP" | cut -d ' ' -f 1 | tr -d '\\')"
else
  ACTUAL="$(shasum -a 256 "$ZIP" | cut -d ' ' -f 1)"
fi
if [ "$ACTUAL" != "$SHA" ]; then
  printf 'error: protoc checksum mismatch: %s\n' "$ACTUAL" >&2
  exit 1
fi

if command -v unzip >/dev/null 2>&1; then
  unzip -q -o "$ZIP" -d "$DEST/protoc"
elif command -v 7z >/dev/null 2>&1; then
  7z x -y -o"$DEST/protoc" "$ZIP" >/dev/null
else
  python3 -m zipfile -e "$ZIP" "$DEST/protoc"
fi

BIN="$DEST/protoc/bin/protoc"
case "$ASSET" in win64) BIN="$BIN.exe" ;; esac
chmod +x "$BIN" 2>/dev/null || true
"$BIN" --version >&2
if command -v cygpath >/dev/null 2>&1; then BIN="$(cygpath -w "$BIN")"; fi
printf '%s\n' "$BIN"
