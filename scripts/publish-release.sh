#!/bin/bash
# Publish the unsigned release to GitHub.
#
# Run this only after `scripts/package-release.sh` has produced the ZIP and
# after `gh auth login` has authenticated as GyroGamesCom.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

OWNER="GyroGamesCom"
REPO="$OWNER/unofficial-mullvad-chromium-extension"
DESCRIPTION="Unofficial Mullvad VPN for Brave and other Chromium profiles on macOS."
VERSION="$(sed -nE 's/.*"version"[[:space:]]*:[[:space:]]*"([^"]+)".*/\1/p' extension/manifest.json | head -1)"
ZIP="dist/MullvadBrowserVPN-$VERSION-macos.zip"
CHECKSUM="$ZIP.sha256"
NOTES="dist/RELEASE_NOTES.md"
TAG="v$VERSION"

say() { printf '%s\n' "$*"; }
fail() { printf 'error: %s\n' "$*" >&2; exit 1; }

command -v gh >/dev/null 2>&1 || fail "GitHub CLI (gh) is required."
gh auth status >/dev/null 2>&1 || fail "Run: gh auth login --hostname github.com --git-protocol https --web"
ACTIVE="$(gh api user --jq .login 2>/dev/null || true)"
[ "$ACTIVE" = "$OWNER" ] || fail "Active gh account is '${ACTIVE:-none}', expected '$OWNER'. Run: gh auth switch --user $OWNER (or gh auth login)."

# Git can still have an older credential cached in the macOS keychain. Point
# GitHub HTTPS operations at the currently active gh account.
gh auth setup-git >/dev/null 2>&1 || true

[ -f "$ZIP" ] || fail "$ZIP not found. Run: bash scripts/package-release.sh"
[ -f "$CHECKSUM" ] || fail "$CHECKSUM not found."
[ -f "$NOTES" ] || fail "$NOTES not found."

if [ -n "$(git status --porcelain)" ]; then
  fail "The working tree is not clean. Commit or stash changes first."
fi

if ! git rev-parse -q --verify "refs/tags/$TAG" >/dev/null; then
  git tag -a "$TAG" -m "Unofficial Mullvad Chromium Extension $VERSION (unsigned macOS)"
fi

if ! gh repo view "$REPO" >/dev/null 2>&1; then
  say "Creating $REPO..."
  gh repo create "$REPO" --public --description "$DESCRIPTION"
fi

if ! git remote get-url origin >/dev/null 2>&1; then
  git remote add origin "https://github.com/$REPO.git"
fi

say "Pushing main and $TAG..."
git push -u origin main
git push origin "$TAG"

say "Updating repository description and topics..."
gh repo edit "$REPO" \
  --description "$DESCRIPTION" \
  --add-topic mullvad \
  --add-topic wireguard \
  --add-topic chromium-extension \
  --add-topic brave \
  --add-topic macos \
  --add-topic vpn >/dev/null

if gh release view "$TAG" --repo "$REPO" >/dev/null 2>&1; then
  say "Release $TAG already exists; uploading assets..."
  gh release upload "$TAG" "$ZIP" "$CHECKSUM" --repo "$REPO" --clobber
else
  say "Creating release $TAG..."
  gh release create "$TAG" "$ZIP" "$CHECKSUM" \
    --repo "$REPO" \
    --title "v$VERSION - Unofficial Mullvad Chromium Extension (unsigned macOS)" \
    --notes-file "$NOTES"
fi

say ""
say "Published: https://github.com/$REPO/releases/tag/$TAG"
say "Asset:     $(basename "$ZIP")"
say "SHA-256:   $(awk '{print $1}' "$CHECKSUM")"
