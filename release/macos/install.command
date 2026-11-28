#!/bin/bash
# Standalone installer for the unsigned macOS release.
#
#   install.command [--yes] [--browsers LIST] [--no-open] [--no-wait]
#                   [--utc-launcher]
#
#   --yes            no questions: set up every browser found
#   --browsers LIST  only these browsers, comma-separated keys:
#                    chrome chrome-beta chrome-dev chrome-canary chromium
#                    brave edge edge-beta vivaldi opera arc
#   --no-open        do not open a browser or Finder, do not use the clipboard
#   --no-wait        do not wait for the extension to reach the helper
#   --utc-launcher   also add "<Browser> (UTC).app" to ~/Applications for
#                    each chosen browser: it starts the browser with the time
#                    zone UTC (TZ=UTC), so websites see UTC. Without this
#                    option the installer asks; with --yes it adds none.
#                    Launchers that already exist are always updated.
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
UTC_LAUNCHER=0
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
    --utc-launcher) UTC_LAUNCHER=1; shift ;;
    -h|--help) sed -n '2,32p' "$0"; exit 0 ;;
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

if [ "$INTERACTIVE" -eq 1 ] && [ "$UTC_LAUNCHER" -eq 0 ]; then
  say ""
  say "Websites can read your time zone; with this launcher they see UTC. It only"
  say "works when the browser is started through it."
  printf 'Also add a launcher that starts the browser with the time zone UTC?\nType y for yes, or just press Enter for no: '
  read -r answer || answer=""
  case "$answer" in
    y|Y|yes|Yes|YES) UTC_LAUNCHER=1 ;;
  esac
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

# ---------------------------------------------------------------------------
# UTC launchers: ~/Applications/<name> (UTC).app
# ---------------------------------------------------------------------------
# A small application bundle per browser whose script starts the browser
# with TZ=UTC, so pages and workers see the time zone UTC. The variable only
# reaches a new browser process: when the browser already runs on that user
# data directory, the script refuses and says so. New launchers are only
# created on request; existing ones are rewritten so updates reach them.
LAUNCHER_DIR="$HOME/Applications"
LAUNCHER_ID_PREFIX="$HOST_NAME.utc-launcher."
LAUNCHERS=()
LAUNCHER_SKIPPED=()

launcher_path() { printf '%s/%s (UTC).app' "$LAUNCHER_DIR" "$1"; }

# True when $1 is a launcher bundle written by this installer.
is_our_launcher() {
  [ -d "$1" ] && [ ! -L "$1" ] && [ -f "$1/Contents/Info.plist" ] \
    && grep -qF "<string>$LAUNCHER_ID_PREFIX" "$1/Contents/Info.plist"
}

# Single-quote a value for sh.
sh_quote() { printf "'%s'" "$(printf '%s' "$1" | sed "s/'/'\\\\''/g")"; }
xml_escape() {
  printf '%s' "$1" | sed -e 's/&/\&amp;/g' -e 's/</\&lt;/g' -e 's/>/\&gt;/g' -e 's/"/\&quot;/g' -e "s/'/\&apos;/g"
}

# The launcher script. $1 application name, $2 display name, $3 user data
# directory relative to ~/Library/Application Support.
write_launcher_script() {
  printf '#!/bin/sh\n'
  printf '# Starts %s with the time zone UTC (TZ=UTC), so websites see UTC.\n' "$2"
  printf '# Written by the Unofficial Mullvad Chromium Extension installer, which\n'
  printf '# rewrites it on every run; uninstall.command removes it.\n'
  printf 'APP=%s\n' "$(sh_quote "$1")"
  printf 'NAME=%s\n' "$(sh_quote "$2")"
  printf 'DATA_REL=%s\n' "$(sh_quote "$3")"
  cat <<'EOF'

# Drop the process serial number argument older macOS versions pass to
# applications started from the Finder.
n=$#
while [ "$n" -gt 0 ]; do
  arg="$1"
  shift
  n=$((n - 1))
  case "$arg" in
    -psn_*) ;;
    *) set -- "$@" "$arg" ;;
  esac
done

# The user data directory to check: the browser's default, or the one given
# with --user-data-dir=DIR.
dir="$HOME/Library/Application Support/$DATA_REL"
for arg in "$@"; do
  case "$arg" in
    --user-data-dir=*) dir="${arg#--user-data-dir=}" ;;
  esac
done

# Message on standard error and, unless MULLVAD_UTC_LAUNCHER_QUIET=1 (for
# scripts), in a dialog. The text is passed as an argument, not as script.
report() {
  printf '%s\n' "$1" >&2
  [ "${MULLVAD_UTC_LAUNCHER_QUIET:-0}" = "1" ] && return 0
  /usr/bin/osascript \
    -e 'on run argv' \
    -e 'display dialog (item 1 of argv) with title (item 2 of argv) buttons {"OK"} default button "OK" with icon caution giving up after 120' \
    -e 'end run' \
    "$1" "$NAME (UTC)" >/dev/null 2>&1 || true
}

# Chromium keeps the symlink SingletonLock -> <hostname>-<pid> in the user
# data directory while it runs. It can stay behind after a crash, so the pid
# must be alive and belong to this browser.
running() {
  target="$(readlink "$1/SingletonLock" 2>/dev/null)" || return 1
  pid="${target##*-}"
  host="${target%-*}"
  case "$pid" in
    '' | *[!0-9]*) return 1 ;;
  esac
  [ "$host" = "$(hostname)" ] || return 1
  kill -0 "$pid" 2>/dev/null || return 1
  case "$(ps -o comm= -p "$pid" 2>/dev/null)" in
    *"/$APP.app/Contents/MacOS/"*) return 0 ;;
  esac
  return 1
}

if running "$dir"; then
  report "$NAME is already running, so it would keep its current time zone. Quit $NAME completely (Cmd+Q), then open \"$NAME (UTC)\" again."
  exit 1
fi

if [ $# -eq 0 ]; then
  /usr/bin/open -n --env TZ=UTC -a "$APP" && exit 0
else
  /usr/bin/open -n --env TZ=UTC -a "$APP" --args "$@" && exit 0
fi
report "$NAME could not be started. Is it still installed?"
exit 1
EOF
}

# The browser's own icon file (.icns), or nothing.
browser_icon() {
  local app="$1" bundle plist icon
  for bundle in "/Applications/$app.app" "$HOME/Applications/$app.app"; do
    plist="$bundle/Contents/Info.plist"
    [ -f "$plist" ] || continue
    icon="$(/usr/libexec/PlistBuddy -c 'Print :CFBundleIconFile' "$plist" 2>/dev/null || true)"
    [ -n "$icon" ] || continue
    case "$icon" in *.icns) ;; *) icon="$icon.icns" ;; esac
    if [ -f "$bundle/Contents/Resources/$icon" ]; then
      printf '%s' "$bundle/Contents/Resources/$icon"
      return 0
    fi
  done
  return 0
}

# Build the bundle next to its final place, then move it there. $1 index.
make_launcher() {
  local key="${KEYS[$1]}" name="${NAMES[$1]}" app="${APPS[$1]}"
  local rel="${DIRS[$1]#"$AS"/}" target tmp icon icon_name="" icon_entry=""
  target="$(launcher_path "$name")"
  if [ -e "$target" ] || [ -L "$target" ]; then
    if ! is_our_launcher "$target"; then
      LAUNCHER_SKIPPED+=("$target")
      return 0
    fi
  fi
  mkdir -p "$LAUNCHER_DIR"
  tmp="$LAUNCHER_DIR/.$name (UTC).app.new.$$"
  rm -rf "$tmp"
  mkdir -p "$tmp/Contents/MacOS" "$tmp/Contents/Resources"
  write_launcher_script "$app" "$name" "$rel" > "$tmp/Contents/MacOS/launcher"
  chmod 755 "$tmp/Contents/MacOS/launcher"
  icon="$(browser_icon "$app")"
  if [ -n "$icon" ] && cp "$icon" "$tmp/Contents/Resources/" 2>/dev/null; then
    icon_name="$(basename "$icon")"
    icon_entry="  <key>CFBundleIconFile</key>
  <string>$(xml_escape "$icon_name")</string>
"
  fi
  cat > "$tmp/Contents/Info.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleDevelopmentRegion</key>
  <string>en</string>
  <key>CFBundleExecutable</key>
  <string>launcher</string>
  <key>CFBundleIdentifier</key>
  <string>$(xml_escape "$LAUNCHER_ID_PREFIX$key")</string>
  <key>CFBundleInfoDictionaryVersion</key>
  <string>6.0</string>
  <key>CFBundleName</key>
  <string>$(xml_escape "$name (UTC)")</string>
  <key>CFBundlePackageType</key>
  <string>APPL</string>
  <key>CFBundleShortVersionString</key>
  <string>$(xml_escape "$VERSION")</string>
  <key>CFBundleVersion</key>
  <string>$(xml_escape "$VERSION")</string>
${icon_entry}  <key>LSUIElement</key>
  <true/>
</dict>
</plist>
EOF
  rm -rf "$target"
  mv "$tmp" "$target"
  # Let the Finder and the Dock pick up a changed icon.
  touch "$target"
  LAUNCHERS+=("$target")
}

for i in "${CHOSEN[@]}"; do
  if [ "$UTC_LAUNCHER" -eq 1 ] || is_our_launcher "$(launcher_path "${NAMES[$i]}")"; then
    make_launcher "$i"
  fi
done

if [ "$UPDATE" -eq 1 ]; then heading "${GREEN}Updated${RESET}"; else heading "${GREEN}Installed${RESET}"; fi
say "  helper:       $INSTALL_DIR/mullvad-browser-host"
say "  extension:    $EXT_DIR"
say "  extension ID: $EXT_ID"
say "  set up for:   $(for i in "${CHOSEN[@]}"; do printf '%s, ' "${NAMES[$i]}"; done | sed 's/, $//')"
if [ ${#LAUNCHERS[@]} -gt 0 ]; then
  for launcher in "${LAUNCHERS[@]}"; do
    say "  UTC launcher: $launcher"
  done
fi
if [ ${#LAUNCHER_SKIPPED[@]} -gt 0 ]; then
  for launcher in "${LAUNCHER_SKIPPED[@]}"; do
    say "  Not changed:  $launcher (not created by this installer; no UTC launcher added)"
  done
fi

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
if [ ${#LAUNCHERS[@]} -gt 0 ]; then
  say "  - The UTC launcher only works when the browser is not already running: quit"
  say "    it completely (Cmd+Q) first. The extension's settings show a \"Browser"
  say "    time zone\" line to check the result."
fi

pause_before_exit
exit 0
