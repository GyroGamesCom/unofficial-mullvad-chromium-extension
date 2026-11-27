#!/bin/bash
# Build a universal (arm64 + x86_64) Rust helper on macOS.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT"

CARGO="${CARGO:-$HOME/.cargo/bin/cargo}"
if [ ! -x "$CARGO" ]; then
  CARGO="$(command -v cargo)"
fi
RUSTUP="${RUSTUP:-$HOME/.cargo/bin/rustup}"

# Rust embeds source paths in panic locations. Remap the build user's home and
# the repository path so published binaries do not contain a username.
REMAP_ROOT="${MULLVAD_BUILD_ROOT:-/build}"
export RUSTFLAGS="${RUSTFLAGS:-} --remap-path-prefix=$HOME=$REMAP_ROOT --remap-path-prefix=$ROOT=$REMAP_ROOT"

HOST_ARCH="$(uname -m)"
case "$HOST_ARCH" in
  arm64)
    CROSS_TARGET="x86_64-apple-darwin"
    ;;
  x86_64)
    CROSS_TARGET="aarch64-apple-darwin"
    ;;
  *)
    printf 'error: unsupported host architecture: %s\n' "$HOST_ARCH" >&2
    exit 1
    ;;
esac

if [ -x "$RUSTUP" ]; then
  "$RUSTUP" target add "$CROSS_TARGET" >/dev/null 2>&1 || true
fi

# talpid-tunnel-config-client generates gRPC types during its build.
if [ -n "${PROTOC:-}" ]; then
  if ! "$PROTOC" --version >/dev/null 2>&1; then
    printf 'error: PROTOC=%s is not executable or is broken.\n' "$PROTOC" >&2
    exit 1
  fi
elif ! command -v protoc >/dev/null 2>&1 || ! protoc --version >/dev/null 2>&1; then
  cat >&2 <<'EOF'
error: protoc is required to build the Mullvad PSK client.
Install it (for example: brew install protobuf) or download a release:
  https://github.com/protocolbuffers/protobuf/releases
Then run:
  PROTOC=/path/to/protoc ./build-universal.sh
EOF
  exit 1
fi

"$CARGO" build --release --locked
"$CARGO" build --release --locked --target "$CROSS_TARGET"

mkdir -p "$ROOT/dist"
for bin in mullvad-browser-rs mullvad-browser-host; do
  lipo -create \
    "$ROOT/target/release/$bin" \
    "$ROOT/target/$CROSS_TARGET/release/$bin" \
    -output "$ROOT/dist/$bin"
  chmod +x "$ROOT/dist/$bin"
  if command -v codesign >/dev/null 2>&1; then
    codesign --force --sign - "$ROOT/dist/$bin" >/dev/null 2>&1 || true
  fi
  echo "Built: $ROOT/dist/$bin"
  lipo -info "$ROOT/dist/$bin"
done
