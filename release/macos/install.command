#!/bin/bash
# Standalone installer for the unsigned macOS release.
#
#   install.command [--yes] [--browsers LIST] [--no-open] [--no-wait]
#
#   --yes            no questions: set up every browser found
#   --browsers LIST  only these browsers, comma-separated keys:
#                    chrome chrome-beta chrome-dev chrome-canary chromium
#                    brave edge edge-beta vivaldi opera arc
#   --no-open        do not open a browser or Finder, do not use the clipboard
#   --no-wait        do not wait for the extension to reach the helper
#
# Without a terminal on standard input (scripts, CI) it behaves as with
# --yes --no-open --no-wait.
#
# The release bundle is expected to contain:
#   install.command
#   extension/
#   native/mullvad-browser-host
#   native/import_app_device.sh
#
# It installs the helper and a copy of the extension into
# ~/Library/Application Support/MullvadBrowserVPN/, registers the native
# messaging host for the chosen browsers, opens the extensions page and
# waits until the loaded extension has started the helper. Running it again
# updates an existing install and keeps the account state.
set -euo pipefail

BUNDLE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
INSTALL_ROOT="$HOME/Library/Application Support/MullvadBrowserVPN"
INSTALL_DIR="$INSTALL_ROOT/native"
EXT_DIR="$INSTALL_ROOT/extension"
HOST_NAME="net.mullvad.browser_vpn"
HOST_SRC="$BUNDLE/native/mullvad-browser-host"
IMPORT_SRC="$BUNDLE/native/import_app_device.sh"
EXT_SRC="$BUNDLE/extension"
# Written by the helper when the browser starts it for the extension.
SEEN_MARKER="$INSTALL_ROOT/extension-seen"
WAIT_SECONDS=300

ASSUME_YES=0
NO_OPEN=0
NO_WAIT=0
ONLY_BROWSERS=""
[ "${MULLVAD_NO_OPEN:-0}" = "1" ] && NO_OPEN=1

if [ -t 1 ] && [ "${TERM:-dumb}" != "dumb" ]; then
  BOLD=$'\033[1m'; GREEN=$'\033[32m'; RED=$'\033[31m'; RESET=$'\033[0m'
else
  BOLD=""; GREEN=""; RED=""; RESET=""
fi

say() { printf '%s\n' "$*"; }
heading() { printf '\n%s%s%s\n' "$BOLD" "$*" "$RESET"; }
fail() { printf '%serror:%s %s\n' "$RED" "$RESET" "$*" >&2; pause_before_exit; exit 1; }
pause_before_exit() {
  if [ "$INTERACTIVE" -eq 1 ]; then
    printf '\nPress Enter to close this window...'
    read -r _ || true
  fi
}

INTERACTIVE=0
while [ $# -gt 0 ]; do
  case "$1" in
    -y|--yes) ASSUME_YES=1; shift ;;
    --browsers)
      [ $# -ge 2 ] || fail "--browsers needs a comma-separated list, for example --browsers brave,chrome"
      ONLY_BROWSERS="$2"; shift 2 ;;
    --browsers=*) ONLY_BROWSERS="${1#--browsers=}"; shift ;;
    --no-open) NO_OPEN=1; shift ;;
    --no-wait) NO_WAIT=1; shift ;;
    -h|--help) sed -n '2,29p' "$0"; exit 0 ;;
    *) fail "Unknown option: $1 (see --help)" ;;
  esac
done
if [ -t 0 ] && [ -t 1 ]; then
  [ "$ASSUME_YES" -eq 1 ] || INTERACTIVE=1
else
  # Not started from a terminal: never ask, open or wait.
  ASSUME_YES=1; NO_OPEN=1; NO_WAIT=1
fi

[ "$(uname -s)" = "Darwin" ] || fail "This release is for macOS only."
[ "$(id -u)" != "0" ] || fail "Run this installer as your normal user, not with sudo."
case "$(uname -m)" in
  arm64|x86_64) ;;
  *) fail "Unsupported Mac architecture: $(uname -m)" ;;
esac

[ -f "$EXT_SRC/manifest.json" ] || fail "The release bundle is incomplete: extension/manifest.json is missing."
[ -x "$HOST_SRC" ] || fail "The release bundle is incomplete: native/mullvad-browser-host is missing or not executable."
[ -f "$IMPORT_SRC" ] || fail "The release bundle is incomplete: native/import_app_device.sh is missing."

VERSION="$(sed -nE 's/.*"version"[[:space:]]*:[[:space:]]*"([^"]+)".*/\1/p' "$EXT_SRC/manifest.json" | head -1)"
say "${BOLD}Unofficial Mullvad Chromium Extension ${VERSION}${RESET} - installer for macOS"
say "(Not an official Mullvad product.)"

# ---------------------------------------------------------------------------
# Browsers: key|name|user data directory|application name|extensions page
# ---------------------------------------------------------------------------
AS="$HOME/Library/Application Support"
browser_table() {
  cat <<EOF
chrome|Google Chrome|$AS/Google/Chrome|Google Chrome|chrome://extensions
chrome-beta|Google Chrome Beta|$AS/Google/Chrome Beta|Google Chrome Beta|chrome://extensions
chrome-dev|Google Chrome Dev|$AS/Google/Chrome Dev|Google Chrome Dev|chrome://extensions
chrome-canary|Google Chrome Canary|$AS/Google/Chrome Canary|Google Chrome Canary|chrome://extensions
chromium|Chromium|$AS/Chromium|Chromium|chrome://extensions
brave|Brave|$AS/BraveSoftware/Brave-Browser|Brave Browser|brave://extensions
edge|Microsoft Edge|$AS/Microsoft Edge|Microsoft Edge|edge://extensions
edge-beta|Microsoft Edge Beta|$AS/Microsoft Edge Beta|Microsoft Edge Beta|edge://extensions
vivaldi|Vivaldi|$AS/Vivaldi|Vivaldi|vivaldi://extensions
opera|Opera|$AS/com.operasoftware.Opera|Opera|opera://extensions
arc|Arc|$AS/Arc/User Data|Arc|chrome://extensions
EOF
}

# Parallel arrays of the detected browsers (bash 3.2: no associative arrays).
KEYS=(); NAMES=(); DIRS=(); APPS=(); PAGES=()
while IFS='|' read -r key name dir app page; do
  if [ -d "$dir" ]; then
    KEYS+=("$key"); NAMES+=("$name"); DIRS+=("$dir"); APPS+=("$app"); PAGES+=("$page")
  fi
done < <(browser_table)

heading "Browsers found"
if [ ${#KEYS[@]} -eq 0 ]; then
  say "No supported browser was found for your user."
  say "Install Brave, Chrome, Edge, Chromium, Vivaldi, Opera or Arc, open it once,"
  say "then run this installer again."
  pause_before_exit
  exit 1
fi
for i in "${!KEYS[@]}"; do
  printf '  %d) %s\n' "$((i + 1))" "${NAMES[$i]}"
done

# CHOSEN holds indexes into the arrays above.
CHOSEN=()
if [ -n "$ONLY_BROWSERS" ]; then
  for wanted in ${ONLY_BROWSERS//,/ }; do
    match=""
    for i in "${!KEYS[@]}"; do
      [ "${KEYS[$i]}" = "$wanted" ] && match="$i"
    done
    if [ -z "$match" ]; then
      fail "--browsers: '$wanted' was not found. Found: ${KEYS[*]}"
    fi
    CHOSEN+=("$match")
  done
elif [ "$INTERACTIVE" -eq 1 ] && [ ${#KEYS[@]} -gt 1 ]; then
  while :; do
    printf '\nSet up which browsers? Type their numbers (for example: 1 3),\nor just press Enter for all of them: '
    read -r answer || answer=""
    CHOSEN=()
    if [ -z "${answer// /}" ]; then
      for i in "${!KEYS[@]}"; do CHOSEN+=("$i"); done
      break
    fi
    valid=1
    for number in ${answer//,/ }; do
      case "$number" in
        *[!0-9]*) valid=0 ;;
        *) if [ "$number" -ge 1 ] && [ "$number" -le ${#KEYS[@]} ]; then CHOSEN+=("$((number - 1))"); else valid=0; fi ;;
      esac
    done
    [ "$valid" -eq 1 ] && [ ${#CHOSEN[@]} -gt 0 ] && break
    say "Please type numbers from 1 to ${#KEYS[@]}, separated by spaces."
  done
elif [ "$INTERACTIVE" -eq 1 ]; then
  printf '\nSet up %s? Press Enter to continue, or type n to cancel: ' "${NAMES[0]}"
  read -r answer || answer=""
  case "$answer" in
    n|N|no|No) say "Cancelled. Nothing was changed."; pause_before_exit; exit 0 ;;
  esac
  CHOSEN=(0)
else
  for i in "${!KEYS[@]}"; do CHOSEN+=("$i"); done
fi

# ---------------------------------------------------------------------------
# Install the helper and the extension
# ---------------------------------------------------------------------------
UPDATE=0
[ -e "$INSTALL_DIR/mullvad-browser-host" ] && UPDATE=1

mkdir -p "$INSTALL_ROOT" "$INSTALL_DIR"
# The helper writes this marker when the extension starts it; remove the
# old one so the wait below only sees a start after this install.
rm -f "$SEEN_MARKER"

# Keep the extension in Application Support. Brave can read it there, and the
# user can delete the downloaded release folder afterwards.
rm -rf "$EXT_DIR"
ditto "$EXT_SRC" "$EXT_DIR"

# A downloaded unsigned binary carries com.apple.quarantine. Remove it and
# re-apply an ad-hoc signature so macOS can execute the helper. Both happen
# on a new file that is then renamed over the old one: overwriting a
# (possibly running) signed binary in place can get it killed by macOS.
xattr -dr com.apple.quarantine "$BUNDLE" 2>/dev/null || true
cp "$HOST_SRC" "$INSTALL_DIR/mullvad-browser-host.new"
chmod 755 "$INSTALL_DIR/mullvad-browser-host.new"
xattr -d com.apple.quarantine "$INSTALL_DIR/mullvad-browser-host.new" 2>/dev/null || true
if command -v codesign >/dev/null 2>&1; then
  codesign --force --sign - "$INSTALL_DIR/mullvad-browser-host.new" >/dev/null 2>&1 || true
fi
mv -f "$INSTALL_DIR/mullvad-browser-host.new" "$INSTALL_DIR/mullvad-browser-host"
cp "$IMPORT_SRC" "$INSTALL_DIR/import_app_device.sh"
chmod +x "$INSTALL_DIR/import_app_device.sh"
xattr -dr com.apple.quarantine "$INSTALL_ROOT" 2>/dev/null || true

cat > "$INSTALL_DIR/run_host.sh" <<EOF
#!/bin/sh
exec "$INSTALL_DIR/mullvad-browser-host" "\$@"
EOF
chmod +x "$INSTALL_DIR/run_host.sh"

# Derive the fixed extension ID from the public key in manifest.json.
MANIFEST_KEY="$(sed -nE 's/.*"key"[[:space:]]*:[[:space:]]*"([^"]+)".*/\1/p' "$EXT_DIR/manifest.json" | head -1)"
[ -n "$MANIFEST_KEY" ] || fail "manifest.json has no key field."
EXT_ID_HEX="$(printf '%s' "$MANIFEST_KEY" | openssl base64 -d -A 2>/dev/null | shasum -a 256 | awk '{print substr($1,1,32)}')"
[ ${#EXT_ID_HEX} -eq 32 ] || fail "Could not derive the extension ID."
EXT_ID="$(printf '%s' "$EXT_ID_HEX" | tr '0123456789abcdef' 'abcdefghijklmnop')"

for i in "${CHOSEN[@]}"; do
  target_dir="${DIRS[$i]}/NativeMessagingHosts"
  mkdir -p "$target_dir"
  cat > "$target_dir/$HOST_NAME.json" <<EOF
{
  "name": "$HOST_NAME",
  "description": "Unofficial Mullvad Chromium Extension native helper",
  "path": "$INSTALL_DIR/run_host.sh",
  "type": "stdio",
  "allowed_origins": ["chrome-extension://$EXT_ID/"]
}
EOF
done

if [ "$UPDATE" -eq 1 ]; then heading "${GREEN}Updated${RESET}"; else heading "${GREEN}Installed${RESET}"; fi
say "  helper:       $INSTALL_DIR/mullvad-browser-host"
say "  extension:    $EXT_DIR"
say "  extension ID: $EXT_ID"
say "  set up for:   $(for i in "${CHOSEN[@]}"; do printf '%s, ' "${NAMES[$i]}"; done | sed 's/, $//')"

# ---------------------------------------------------------------------------
# Help with "Load unpacked"
# ---------------------------------------------------------------------------
app_installed() {
  [ -d "/Applications/$1.app" ] || [ -d "$HOME/Applications/$1.app" ]
}

# Open the extensions page in a new tab through the browser's AppleScript
# dictionary: Chromium refuses internal pages given on the command line or
# through "open", but its AppleScript "URL" property accepts them. macOS may
# ask once whether Terminal may control the browser. Succeeds only when the
# new tab really shows the page.
open_extensions_page() {
  local app="$1" page="$2" shown
  [ "$app" != "Opera" ] || return 1 # Opera has no Chromium AppleScript dictionary.
  # The application name is written into the script (it comes from the
  # fixed table above): AppleScript needs it at compile time to know the
  # browser's terms ("tab", "URL").
  shown="$(osascript \
    -e "tell application \"$app\"" \
    -e 'activate' \
    -e 'if (count of windows) = 0 then make new window' \
    -e 'tell front window' \
    -e "make new tab with properties {URL:\"$page/\"}" \
    -e 'delay 1' \
    -e 'return URL of active tab' \
    -e 'end tell' \
    -e 'end tell' 2>/dev/null)" || return 1
  case "$shown" in
    *://extensions*) return 0 ;;
    *) return 1 ;;
  esac
}

OPEN_INDEX="${CHOSEN[0]}"
if [ "$INTERACTIVE" -eq 1 ] && [ "$NO_OPEN" -eq 0 ] && [ ${#CHOSEN[@]} -gt 1 ]; then
  heading "Which browser do you want to add the extension to first?"
  for n in "${!CHOSEN[@]}"; do
    printf '  %d) %s\n' "$((n + 1))" "${NAMES[${CHOSEN[$n]}]}"
  done
  while :; do
    printf 'Number (Enter for 1): '
    read -r answer || answer=""
    [ -n "$answer" ] || answer=1
    case "$answer" in
      *[!0-9]*) ;;
      *) if [ "$answer" -ge 1 ] && [ "$answer" -le ${#CHOSEN[@]} ]; then OPEN_INDEX="${CHOSEN[$((answer - 1))]}"; break; fi ;;
    esac
    say "Please type a number from 1 to ${#CHOSEN[@]}."
  done
fi
OPEN_NAME="${NAMES[$OPEN_INDEX]}"
OPEN_APP="${APPS[$OPEN_INDEX]}"
OPEN_PAGE="${PAGES[$OPEN_INDEX]}"

PAGE_OPENED=0
COPIED=0
if [ "$NO_OPEN" -eq 0 ]; then
  if printf '%s' "$EXT_DIR" | pbcopy 2>/dev/null; then COPIED=1; fi
  open -R "$EXT_DIR" >/dev/null 2>&1 || true
  if app_installed "$OPEN_APP"; then
    say ""
    say "Opening $OPEN_NAME..."
    if open_extensions_page "$OPEN_APP" "$OPEN_PAGE"; then
      PAGE_OPENED=1
    else
      open -a "$OPEN_APP" >/dev/null 2>&1 || true
    fi
  fi
fi

heading "Now add the extension to $OPEN_NAME"
step=1
if [ "$PAGE_OPENED" -eq 1 ]; then
  say "  $step. The extensions page ($OPEN_PAGE) is open in $OPEN_NAME."
else
  say "  $step. In $OPEN_NAME, click the address bar, type $OPEN_PAGE and press Return."
fi
step=$((step + 1))
if [ "$UPDATE" -eq 1 ]; then
  say "  $step. If \"Unofficial Mullvad Chromium Extension\" is already listed, click its"
  say "     reload button (the round arrow) and go on with step $((step + 4))."
  step=$((step + 1))
fi
case "$OPEN_APP" in
  "Microsoft Edge"*) say "  $step. Turn on \"Developer mode\" (in the menu on the left)." ;;
  *) say "  $step. Turn on \"Developer mode\" (top right)." ;;
esac
step=$((step + 1))
say "  $step. Click \"Load unpacked\"."
step=$((step + 1))
if [ "$COPIED" -eq 1 ]; then
  say "  $step. In the window that opens, press Cmd+Shift+G, then Cmd+V to paste the"
  say "     folder (it is already copied), press Return and click \"Select\"."
else
  say "  $step. In the window that opens, press Cmd+Shift+G, type the folder below,"
  say "     press Return and click \"Select\":"
fi
say "       $EXT_DIR"
step=$((step + 1))
say "  $step. Click the puzzle-piece icon in the toolbar, pin the extension, and click"
say "     its icon once. That starts the helper."
if [ ${#CHOSEN[@]} -gt 1 ]; then
  say ""
  say "  For your other browsers, do the same on their extensions page:"
  for i in "${CHOSEN[@]}"; do
    [ "$i" = "$OPEN_INDEX" ] || say "    ${NAMES[$i]}: ${PAGES[$i]}"
  done
fi

# ---------------------------------------------------------------------------
# Confirm that the extension reached the helper
# ---------------------------------------------------------------------------
# Best effort: name the browser that started the helper from the helper
# process's parent; otherwise the only chosen browser.
browser_of_helper() {
  local pid parent path i
  pid="$(pgrep -n -f "$INSTALL_DIR/mullvad-browser-host" 2>/dev/null || true)"
  if [ -n "$pid" ]; then
    parent="$(ps -o ppid= -p "$pid" 2>/dev/null | tr -d ' ' || true)"
    path="$(ps -o comm= -p "${parent:-0}" 2>/dev/null || true)"
    for i in "${!KEYS[@]}"; do
      case "$path" in
        *"/${APPS[$i]}.app/"*) printf '%s' "${NAMES[$i]}"; return ;;
      esac
    done
  fi
  [ ${#CHOSEN[@]} -eq 1 ] && printf '%s' "${NAMES[${CHOSEN[0]}]}"
}

wait_for_extension() {
  local left=$WAIT_SECONDS spin='|/-\' n=0 origin browser
  say ""
  say "Waiting for the extension to start the helper. Press Enter to skip."
  while [ "$left" -gt 0 ]; do
    if [ -f "$SEEN_MARKER" ]; then
      printf '\r%60s\r' ''
      origin="$(cat "$SEEN_MARKER" 2>/dev/null || true)"
      if [ "$origin" != "chrome-extension://$EXT_ID/" ]; then
        say "${RED}The helper was started by another extension ($origin).${RESET}"
        say "Remove that copy on the extensions page and load the folder above."
        return 1
      fi
      browser="$(browser_of_helper)"
      say "${GREEN}Success:${RESET} the extension reached the helper${browser:+ in $browser}."
      say "Click the extension's icon, log in with your Mullvad account number and"
      say "click \"Turn on VPN\"."
      return 0
    fi
    printf '\r  %s  waiting... %d:%02d left ' "${spin:$((n % 4)):1}" $((left / 60)) $((left % 60))
    if read -r -s -t 1 _; then
      printf '\r%60s\r' ''
      say "Skipped."
      return 2
    fi
    n=$((n + 1)); left=$((left - 1))
  done
  printf '\r%60s\r' ''
  say "The extension has not started the helper yet. If it is loaded:"
  say "  - quit the browser completely (Cmd+Q), open it again and click the icon;"
  say "  - check that the extensions page shows the ID $EXT_ID."
  return 1
}

if [ "$NO_WAIT" -eq 0 ]; then
  wait_for_extension || true
fi

heading "Good to know"
say "  - Your account number and keys are stored in the macOS Keychain. After an"
say "    update macOS asks once whether mullvad-browser-host may use them: enter"
say "    your password and choose \"Always Allow\"."
say "  - For DNS content blockers, turn off the browser's Secure DNS."
say "  - The extension stays in Application Support; you can delete the download."
say "  - Run install.command again to update; uninstall.command removes it."

pause_before_exit
exit 0
