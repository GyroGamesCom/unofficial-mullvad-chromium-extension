#!/bin/bash
# Build the release helper for one target (Linux, Windows, or a single
# macOS architecture; the universal macOS build is build-universal.sh).
#
#   ./build-release.sh [--target <rust-target-triple>]
#
# Output: dist/<target>/mullvad-browser-host[.exe] (dist/host/... without
# --target). Runs on macOS, Linux and Windows (Git Bash).
#
# Rust embeds source paths in panic locations. The builder's home, Cargo
# home and repository paths are remapped so the binary carries no user name
# or runner path; symbols are stripped (Cargo.toml [profile.release]).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(cd "$ROOT/.." && pwd)"
cd "$ROOT"

TARGET=""
while [ $# -gt 0 ]; do
  case "$1" in
    --target) TARGET="$2"; shift 2 ;;
    *) printf 'error: unknown option: %s\n' "$1" >&2; exit 1 ;;
  esac
done

# rustc sees native paths. Under Git Bash on Windows convert /c/... to C:\...
native_path() {
  if command -v cygpath >/dev/null 2>&1; then cygpath -w "$1"; else printf '%s' "$1"; fi
}

CARGO_HOME_DIR="${CARGO_HOME:-$HOME/.cargo}"
REMAP_ROOT="${MULLVAD_BUILD_ROOT:-/build}"
# Later prefixes win when several match, so the most specific comes last.
REMAP="--remap-path-prefix=$(native_path "$HOME")=/home"
REMAP="$REMAP --remap-path-prefix=$(native_path "$CARGO_HOME_DIR")=/cargo"
REMAP="$REMAP --remap-path-prefix=$(native_path "$REPO")=$REMAP_ROOT"
export RUSTFLAGS="${RUSTFLAGS:-} $REMAP"

if [ -n "${PROTOC:-}" ]; then
  "$PROTOC" --version >/dev/null 2>&1 || { printf 'error: PROTOC=%s does not run.\n' "$PROTOC" >&2; exit 1; }
elif ! protoc --version >/dev/null 2>&1; then
  printf 'error: protoc is required (talpid-tunnel-config-client generates gRPC types).\n' >&2
  printf 'Download it from https://github.com/protocolbuffers/protobuf/releases and set PROTOC=/path/to/protoc\n' >&2
  exit 1
fi

EXE=""
case "${TARGET:-$(rustc -vV | sed -n 's/^host: //p')}" in
  *windows*) EXE=".exe" ;;
esac

if [ -n "$TARGET" ]; then
  cargo build --release --locked --bin mullvad-browser-host --target "$TARGET"
  BUILT="$ROOT/target/$TARGET/release/mullvad-browser-host$EXE"
  OUT="$ROOT/dist/$TARGET"
else
  cargo build --release --locked --bin mullvad-browser-host
  BUILT="$ROOT/target/release/mullvad-browser-host$EXE"
  OUT="$ROOT/dist/host"
fi

mkdir -p "$OUT"
cp "$BUILT" "$OUT/mullvad-browser-host$EXE"
chmod +x "$OUT/mullvad-browser-host$EXE" 2>/dev/null || true
echo "Built: $OUT/mullvad-browser-host$EXE"
