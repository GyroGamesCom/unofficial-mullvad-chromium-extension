#!/bin/bash
# Start a release: tag the current commit and push it. Nothing is built or
# uploaded here.
#
# Pushing the tag v<version> runs .github/workflows/release.yml, which builds
# the macOS, Linux and Windows packages on GitHub's runners and attaches them
# to a DRAFT release. Review the draft (assets, SHA256SUMS, notes) and
# publish it by hand, for example:
#
#   gh release edit v<version> --draft=false
#
# Usage: scripts/publish-release.sh [--remote NAME]   (default: origin)
#
# Requirements: a clean working tree on main, the version in
# extension/manifest.json not tagged yet (or tagged at this commit).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

REMOTE="origin"
say() { printf '%s\n' "$*"; }
fail() { printf 'error: %s\n' "$*" >&2; exit 1; }

while [ $# -gt 0 ]; do
  case "$1" in
    --remote)
      [ $# -ge 2 ] || fail "--remote needs a value"
      REMOTE="$2"
      shift 2
      ;;
    -h|--help) sed -n '2,16p' "$0"; exit 0 ;;
    *) fail "unknown option: $1" ;;
  esac
done

VERSION="$(sed -nE 's/.*"version"[[:space:]]*:[[:space:]]*"([^"]+)".*/\1/p' extension/manifest.json | head -1)"
[ -n "$VERSION" ] || fail "could not read the extension version"
TAG="v$VERSION"

git remote get-url "$REMOTE" >/dev/null 2>&1 || fail "git remote '$REMOTE' does not exist."
[ "$(git rev-parse --abbrev-ref HEAD)" = "main" ] || fail "Releases are tagged on main."
[ -z "$(git status --porcelain)" ] || fail "The working tree is not clean. Commit or stash changes first."

HEAD_SHA="$(git rev-parse HEAD)"
if git rev-parse -q --verify "refs/tags/$TAG" >/dev/null; then
  [ "$(git rev-parse "$TAG^{commit}")" = "$HEAD_SHA" ] ||
    fail "$TAG already exists on another commit. Bump the version in extension/manifest.json."
else
  git tag -a "$TAG" -m "Unofficial Mullvad Chromium Extension $VERSION"
fi

say "Pushing main and $TAG to $REMOTE..."
git push "$REMOTE" main
git push "$REMOTE" "$TAG"

say ""
say "The Release workflow now builds every platform and creates a draft release"
say "for $TAG. Review it, then publish it by hand:"
say "  gh release edit $TAG --draft=false"
