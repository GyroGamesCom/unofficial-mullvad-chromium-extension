#!/bin/sh
# Per-user installer for the Linux release (POSIX sh, no root).
#
#   install.sh [--yes] [--browsers LIST] [--no-open] [--no-wait]
#              [--utc-launcher]
#
#   --yes            no questions: set up every browser found
#   --browsers LIST  only these browsers, comma-separated keys:
#                    chrome chrome-beta chrome-dev chromium brave brave-beta
#                    brave-nightly edge edge-beta edge-dev vivaldi opera
#   --no-open        do not start a browser or file manager, do not use the
#                    clipboard
#   --no-wait        do not wait for the extension to reach the helper
#   --utc-launcher   also add a "<Browser> (UTC)" entry to the application
#                    menu for each chosen browser: it starts the browser with
#                    the time zone UTC (TZ=UTC), so websites see UTC. Without
#                    this option the installer asks; with --yes it adds none.
#                    Launchers that already exist are always updated.
#
# Without a terminal on standard input (scripts, CI) it behaves as with
# --yes --no-open --no-wait.
#
# The release bundle is expected to contain:
#   install.sh  uninstall.sh
#   extension/
#   native/mullvad-browser-host
#   native/import_app_device.sh
#
# It copies the helper and the extension into
#   ${XDG_DATA_HOME:-~/.local/share}/MullvadBrowserVPN/
# and registers the native messaging host for the chosen Chromium browsers
# under ${XDG_CONFIG_HOME:-~/.config}. Browsers installed as Flatpak or Snap
# packages are detected and reported, but cannot be registered: their
# sandbox does not let them start a helper outside it. Running it again
# updates an existing install and keeps the account state.
#
# Developer use from a source checkout (native/install.sh does this):
#   install.sh --helper PATH --extension-dir PATH [--import-script PATH]
# uses that helper and points the browser at that extension folder instead
# of copying the extension.
#
# Native messaging host locations: see "Native messaging host locations" in
# the repository README (Chrome and Microsoft Edge documentation).
set -eu

HOST_NAME="net.mullvad.browser_vpn"
BUNDLE="$(cd "$(dirname "$0")" && pwd)"
DATA_HOME="${XDG_DATA_HOME:-$HOME/.local/share}"
case "$DATA_HOME" in /*) ;; *) DATA_HOME="$HOME/.local/share" ;; esac
CONFIG_HOME="${XDG_CONFIG_HOME:-$HOME/.config}"
case "$CONFIG_HOME" in /*) ;; *) CONFIG_HOME="$HOME/.config" ;; esac
INSTALL_ROOT="$DATA_HOME/MullvadBrowserVPN"
INSTALL_DIR="$INSTALL_ROOT/native"
HOST_SRC="$BUNDLE/native/mullvad-browser-host"
IMPORT_SRC="$BUNDLE/native/import_app_device.sh"
EXT_SRC="$BUNDLE/extension"
EXT_DIR="$INSTALL_ROOT/extension"
# Written by the helper when the browser starts it for the extension.
SEEN_MARKER="$INSTALL_ROOT/extension-seen"
WAIT_SECONDS=300
COPY_EXTENSION=1
ASSUME_YES=0
NO_OPEN=0
NO_WAIT=0
ONLY_BROWSERS=""
UTC_LAUNCHER=0
INTERACTIVE=0

if [ -t 1 ] && [ "${TERM:-dumb}" != "dumb" ]; then
  ESC="$(printf '\033')"
  BOLD="${ESC}[1m"; GREEN="${ESC}[32m"; RED="${ESC}[31m"; RESET="${ESC}[0m"
else
  BOLD=""; GREEN=""; RED=""; RESET=""
fi

say() { printf '%s\n' "$*"; }
heading() { printf '\n%s%s%s\n' "$BOLD" "$*" "$RESET"; }
fail() { printf '%serror:%s %s\n' "$RED" "$RESET" "$*" >&2; exit 1; }
# One answer line from the terminal (empty at end of input).
ask() { printf '%s' "$1"; answer=""; IFS= read -r answer || answer=""; }

while [ $# -gt 0 ]; do
  case "$1" in
    -y|--yes) ASSUME_YES=1; shift ;;
    --browsers)
      [ $# -ge 2 ] || fail "--browsers needs a comma-separated list, for example --browsers brave,chrome"
      ONLY_BROWSERS="$2"; shift 2 ;;
    --browsers=*) ONLY_BROWSERS="${1#--browsers=}"; shift ;;
    --no-open) NO_OPEN=1; shift ;;
    --no-wait) NO_WAIT=1; shift ;;
    --helper) [ $# -ge 2 ] || fail "--helper needs a path"; HOST_SRC="$2"; shift 2 ;;
    --extension-dir)
      [ $# -ge 2 ] || fail "--extension-dir needs a path"
      EXT_SRC="$(cd "$2" && pwd)"; EXT_DIR="$EXT_SRC"; COPY_EXTENSION=0; shift 2 ;;
    --import-script) [ $# -ge 2 ] || fail "--import-script needs a path"; IMPORT_SRC="$2"; shift 2 ;;
    --utc-launcher) UTC_LAUNCHER=1; shift ;;
    -h|--help) sed -n '2,44p' "$0"; exit 0 ;;
    *) fail "Unknown option: $1 (see --help)" ;;
  esac
done
if [ -t 0 ] && [ -t 1 ]; then
  [ "$ASSUME_YES" -eq 1 ] || INTERACTIVE=1
else
  # Not started from a terminal: never ask, open or wait.
  ASSUME_YES=1; NO_OPEN=1; NO_WAIT=1
fi

[ "$(uname -s)" = "Linux" ] || fail "This installer is for Linux. Use install.command on macOS or install.cmd on Windows."
[ "$(id -u)" != "0" ] || fail "Run this installer as your normal user, not as root or with sudo. It installs per user."
[ -f "$EXT_SRC/manifest.json" ] || fail "extension/manifest.json is missing (incomplete download?)."
[ -f "$HOST_SRC" ] || fail "The helper $HOST_SRC is missing (incomplete download?)."
[ -f "$IMPORT_SRC" ] || fail "native/import_app_device.sh is missing (incomplete download?)."

# The helper must run on this machine (architecture, C library).
chmod +x "$HOST_SRC" 2>/dev/null || true
if ! "$HOST_SRC" --version </dev/null >/dev/null 2>&1; then
  fail "The helper does not run on this computer ($(uname -m)). Download the release for your architecture (x86_64 or aarch64)."
fi

VERSION="$(sed -n 's/.*"version"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$EXT_SRC/manifest.json" | head -n 1)"
say "${BOLD}Unofficial Mullvad Chromium Extension ${VERSION}${RESET} - installer for Linux"
say "(Not an official Mullvad product.)"

# Browsers (Chromium's documented Linux layout under XDG_CONFIG_HOME) as
# "key|name|user data directory|commands to start it|extensions page".
browser_list() {
  cat <<EOF
chrome|Google Chrome|$CONFIG_HOME/google-chrome|google-chrome-stable google-chrome|chrome://extensions
chrome-beta|Google Chrome Beta|$CONFIG_HOME/google-chrome-beta|google-chrome-beta|chrome://extensions
chrome-dev|Google Chrome Dev|$CONFIG_HOME/google-chrome-unstable|google-chrome-unstable|chrome://extensions
chromium|Chromium|$CONFIG_HOME/chromium|chromium chromium-browser|chrome://extensions
brave|Brave|$CONFIG_HOME/BraveSoftware/Brave-Browser|brave-browser brave|brave://extensions
brave-beta|Brave Beta|$CONFIG_HOME/BraveSoftware/Brave-Browser-Beta|brave-browser-beta|brave://extensions
brave-nightly|Brave Nightly|$CONFIG_HOME/BraveSoftware/Brave-Browser-Nightly|brave-browser-nightly|brave://extensions
edge|Microsoft Edge|$CONFIG_HOME/microsoft-edge|microsoft-edge-stable microsoft-edge|edge://extensions
edge-beta|Microsoft Edge Beta|$CONFIG_HOME/microsoft-edge-beta|microsoft-edge-beta|edge://extensions
edge-dev|Microsoft Edge Dev|$CONFIG_HOME/microsoft-edge-dev|microsoft-edge-dev|edge://extensions
vivaldi|Vivaldi|$CONFIG_HOME/vivaldi|vivaldi-stable vivaldi|vivaldi://extensions
opera|Opera|$CONFIG_HOME/opera|opera|opera://extensions
EOF
}

# Sandboxed browser packages that cannot start a native helper outside
# their sandbox.
sandboxed_list() {
  cat <<EOF
Chromium (Snap)|$HOME/snap/chromium
Brave (Snap)|$HOME/snap/brave
Opera (Snap)|$HOME/snap/opera
Google Chrome (Flatpak)|$HOME/.var/app/com.google.Chrome
Chromium (Flatpak)|$HOME/.var/app/org.chromium.Chromium
Ungoogled Chromium (Flatpak)|$HOME/.var/app/io.github.ungoogled_software.ungoogled_chromium
Brave (Flatpak)|$HOME/.var/app/com.brave.Browser
Microsoft Edge (Flatpak)|$HOME/.var/app/com.microsoft.Edge
Vivaldi (Flatpak)|$HOME/.var/app/com.vivaldi.Vivaldi
Opera (Flatpak)|$HOME/.var/app/com.opera.Opera
EOF
}

# FOUND: the browser_list lines whose user data directory exists.
FOUND=""
count=0
NL='
'
while IFS='|' read -r key name dir cmds page; do
  if [ -d "$dir" ]; then
    FOUND="$FOUND$key|$name|$dir|$cmds|$page$NL"
    count=$((count + 1))
  fi
done <<EOF
$(browser_list)
EOF
SANDBOXED=""
while IFS='|' read -r label dir; do
  if [ -d "$dir" ]; then
    SANDBOXED="$SANDBOXED  - $label$NL"
  fi
done <<EOF
$(sandboxed_list)
EOF

# The n-th line (1-based) of a newline-separated list.
nth_line() { printf '%s' "$1" | sed -n "${2}p"; }
field() { printf '%s' "$1" | cut -d '|' -f "$2"; }

heading "Browsers found"
if [ "$count" -eq 0 ]; then
  if [ -n "$SANDBOXED" ]; then
    say "Only Flatpak or Snap browsers were found:"
    printf '%s' "$SANDBOXED"
    say "Their sandbox cannot start the helper. Install Brave, Chrome, Chromium,"
    say "Edge, Vivaldi or Opera from the vendor's .deb/.rpm package or tarball,"
    say "open it once, then run this installer again."
  else
    say "No supported browser was found for your user. Install Brave, Chrome,"
    say "Chromium, Edge, Vivaldi or Opera, open it once, then run this installer"
    say "again."
  fi
  exit 1
fi
n=0
while IFS='|' read -r key name dir cmds page; do
  [ -n "$key" ] || continue
  n=$((n + 1))
  printf '  %d) %s\n' "$n" "$name"
done <<EOF
$FOUND
EOF
if [ -n "$SANDBOXED" ]; then
  say ""
  say "Also found, but cannot be used (Flatpak/Snap sandbox cannot start the helper):"
  printf '%s' "$SANDBOXED"
fi

# CHOSEN: the chosen FOUND lines.
CHOSEN=""
if [ -n "$ONLY_BROWSERS" ]; then
  for wanted in $(printf '%s' "$ONLY_BROWSERS" | tr ',' ' '); do
    case "$wanted" in *[!a-z-]*) fail "--browsers: '$wanted' is not a browser key (see --help)." ;; esac
    line="$(printf '%s' "$FOUND" | grep "^$wanted|" || true)"
    if [ -z "$line" ]; then
      fail "--browsers: '$wanted' was not found. Found: $(printf '%s' "$FOUND" | cut -d '|' -f 1 | tr '\n' ' ')"
    fi
    CHOSEN="$CHOSEN$line$NL"
  done
elif [ "$INTERACTIVE" -eq 1 ] && [ "$count" -gt 1 ]; then
  while :; do
    printf '\nSet up which browsers? Type their numbers (for example: 1 3),\n'
    ask 'or just press Enter for all of them: '
    if [ -z "$(printf '%s' "$answer" | tr -d ' ,')" ]; then
      CHOSEN="$FOUND"
      break
    fi
    CHOSEN=""
    valid=1
    for number in $(printf '%s' "$answer" | tr ',' ' '); do
      case "$number" in
        ''|*[!0-9]*) valid=0 ;;
        *) if [ "$number" -ge 1 ] && [ "$number" -le "$count" ]; then
             CHOSEN="$CHOSEN$(nth_line "$FOUND" "$number")$NL"
           else valid=0; fi ;;
      esac
    done
    [ "$valid" -eq 1 ] && [ -n "$CHOSEN" ] && break
    say "Please type numbers from 1 to $count, separated by spaces."
  done
elif [ "$INTERACTIVE" -eq 1 ]; then
  ask "$(printf '\nSet up %s? Press Enter to continue, or type n to cancel: ' "$(field "$FOUND" 2)")"
  case "$answer" in
    n|N|no|No) say "Cancelled. Nothing was changed."; exit 0 ;;
  esac
  CHOSEN="$FOUND"
else
  CHOSEN="$FOUND"
fi
CHOSEN_COUNT="$(printf '%s' "$CHOSEN" | grep -c . || true)"

if [ "$INTERACTIVE" -eq 1 ] && [ "$UTC_LAUNCHER" -eq 0 ]; then
  say ""
  say "Websites can read your time zone; with this launcher they see UTC. It only"
  say "works when the browser is started through it."
  printf 'Also add a launcher that starts the browser with the time zone UTC?\n'
  ask 'Type y for yes, or just press Enter for no: '
  case "$answer" in
    y|Y|yes|Yes|YES) UTC_LAUNCHER=1 ;;
  esac
fi

# Derive the fixed extension ID from the public key in manifest.json:
# the first 16 bytes of SHA-256(DER key), hex digits mapped 0-f -> a-p.
MANIFEST_KEY="$(sed -n 's/.*"key"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$EXT_SRC/manifest.json" | head -n 1)"
[ -n "$MANIFEST_KEY" ] || fail "manifest.json has no key field."
decode_base64() {
  if base64 -d </dev/null >/dev/null 2>&1; then base64 -d
  else openssl base64 -d -A
  fi
}
sha256_hex() {
  if command -v sha256sum >/dev/null 2>&1; then sha256sum | cut -d ' ' -f 1
  else openssl dgst -sha256 -r | cut -d ' ' -f 1
  fi
}
EXT_ID_HEX="$(printf '%s' "$MANIFEST_KEY" | decode_base64 | sha256_hex | cut -c 1-32)"
[ "${#EXT_ID_HEX}" -eq 32 ] || fail "Could not derive the extension ID (needs base64 and sha256sum, or openssl)."
EXT_ID="$(printf '%s' "$EXT_ID_HEX" | tr '0123456789abcdef' 'abcdefghijklmnop')"

# Install. umask 077: the state directory holds keys in its fallback files.
UPDATE=0
[ -e "$INSTALL_DIR/mullvad-browser-host" ] && UPDATE=1
umask 077
mkdir -p "$INSTALL_DIR"
chmod 700 "$INSTALL_ROOT" 2>/dev/null || true
# The helper writes this marker when the extension starts it; remove the
# old one so the wait below only sees a start after this install.
rm -f "$SEEN_MARKER"
if [ "$COPY_EXTENSION" -eq 1 ]; then
  rm -rf "$EXT_DIR"
  mkdir -p "$EXT_DIR"
  cp -R "$EXT_SRC/." "$EXT_DIR/"
  chmod -R u+rwX,go-rwx "$EXT_DIR"
fi
# Copy to a temporary name and rename, so a running helper keeps its file.
cp "$HOST_SRC" "$INSTALL_DIR/mullvad-browser-host.new"
chmod 700 "$INSTALL_DIR/mullvad-browser-host.new"
mv -f "$INSTALL_DIR/mullvad-browser-host.new" "$INSTALL_DIR/mullvad-browser-host"
cp "$IMPORT_SRC" "$INSTALL_DIR/import_app_device.sh"
chmod 700 "$INSTALL_DIR/import_app_device.sh"

# JSON-escape the helper path (backslashes and quotes).
HOST_JSON_PATH="$(printf '%s' "$INSTALL_DIR/mullvad-browser-host" | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g')"

names=""
while IFS='|' read -r key name dir cmds page; do
  [ -n "$key" ] || continue
  target_dir="$dir/NativeMessagingHosts"
  mkdir -p "$target_dir"
  # Browsers must be able to read the manifest; it holds no secret.
  umask 022
  cat > "$target_dir/$HOST_NAME.json" <<EOF
{
  "name": "$HOST_NAME",
  "description": "Unofficial Mullvad Chromium Extension native helper",
  "path": "$HOST_JSON_PATH",
  "type": "stdio",
  "allowed_origins": ["chrome-extension://$EXT_ID/"]
}
EOF
  umask 077
  names="${names:+$names, }$name"
done <<EOF
$CHOSEN
EOF

# ---------------------------------------------------------------------------
# UTC launchers: a wrapper script plus a desktop entry per browser
# ---------------------------------------------------------------------------
# The wrapper starts the browser with TZ=UTC, so pages and workers see the
# time zone UTC. The variable only reaches a new browser process: when the
# browser already runs on that user data directory, the wrapper refuses and
# says so. New launchers are only created on request; existing ones are
# rewritten so updates reach them.
APPLICATIONS_DIR="$DATA_HOME/applications"
wrapper_path() { printf '%s/launch-utc-%s.sh' "$INSTALL_DIR" "$1"; }
desktop_path() { printf '%s/mullvad-browser-vpn-utc-%s.desktop' "$APPLICATIONS_DIR" "$1"; }

# Single-quote a value for sh.
sh_quote() { printf "'%s'" "$(printf '%s' "$1" | sed "s/'/'\\\\''/g")"; }

# A path as one quoted Exec argument (Desktop Entry Specification): inside
# double quotes, " ` $ and \ get a backslash; the string-value escaping of
# the file doubles every backslash; % is written %%.
desktop_exec_quote() {
  printf '"%s"' "$(printf '%s' "$1" | sed -e 's/\\/\\\\\\\\/g' -e 's/["`$]/\\\\&/g' -e 's/%/%%/g')"
}

desktop_icon() {
  case "$1" in
    chrome) printf 'google-chrome' ;;
    chrome-beta) printf 'google-chrome-beta' ;;
    chrome-dev) printf 'google-chrome-unstable' ;;
    brave) printf 'brave-browser' ;;
    brave-beta) printf 'brave-browser-beta' ;;
    brave-nightly) printf 'brave-browser-nightly' ;;
    edge) printf 'microsoft-edge' ;;
    edge-beta) printf 'microsoft-edge-beta' ;;
    edge-dev) printf 'microsoft-edge-dev' ;;
    *) printf '%s' "$1" ;;
  esac
}

# The wrapper script. $1 display name, $2 commands to start the browser,
# $3 user data directory relative to the config home.
write_wrapper() {
  printf '#!/bin/sh\n'
  printf '# Starts %s with the time zone UTC (TZ=UTC), so websites see UTC.\n' "$1"
  printf '# Written by the Unofficial Mullvad Chromium Extension installer, which\n'
  printf '# rewrites it on every run; uninstall.sh removes it.\n'
  printf 'NAME=%s\n' "$(sh_quote "$1")"
  printf 'COMMANDS=%s\n' "$(sh_quote "$2")"
  printf 'DATA_REL=%s\n' "$(sh_quote "$3")"
  cat <<'EOF'

# The user data directory to check: the browser's default, or the one given
# with --user-data-dir=DIR.
config_home="${XDG_CONFIG_HOME:-$HOME/.config}"
case "$config_home" in /*) ;; *) config_home="$HOME/.config" ;; esac
dir="$config_home/$DATA_REL"
for arg in "$@"; do
  case "$arg" in
    --user-data-dir=*) dir="${arg#--user-data-dir=}" ;;
  esac
done

# Message on standard error and, when that is not a terminal (started from
# the application menu), in a notification or dialog if a tool for it is
# installed. MULLVAD_UTC_LAUNCHER_QUIET=1 (for scripts) keeps it on stderr.
report() {
  printf '%s\n' "$1" >&2
  [ "${MULLVAD_UTC_LAUNCHER_QUIET:-0}" = "1" ] && return 0
  [ -t 2 ] && return 0
  title="$NAME (UTC)"
  if command -v notify-send >/dev/null 2>&1; then
    notify-send --icon=dialog-warning "$title" "$1" >/dev/null 2>&1 || true
  elif command -v zenity >/dev/null 2>&1; then
    zenity --error --no-markup --title="$title" --text="$1" >/dev/null 2>&1 || true
  elif command -v kdialog >/dev/null 2>&1; then
    kdialog --title "$title" --error "$1" >/dev/null 2>&1 || true
  elif command -v xmessage >/dev/null 2>&1; then
    xmessage -center "$1" >/dev/null 2>&1 || true
  fi
  return 0
}

# Chromium keeps the symlink SingletonLock -> <hostname>-<pid> in the user
# data directory while it runs. It can stay behind after a crash, and after a
# reboot its pid can belong to another program, so the pid must be alive and
# belong to a browser. When the executable cannot be read (no /proc), the
# process counts as the browser.
running() {
  target="$(readlink "$1/SingletonLock" 2>/dev/null)" || return 1
  pid="${target##*-}"
  host="${target%-*}"
  case "$pid" in
    '' | *[!0-9]*) return 1 ;;
  esac
  [ "$host" = "$(uname -n)" ] || return 1
  kill -0 "$pid" 2>/dev/null || return 1
  exe="$(readlink "/proc/$pid/exe" 2>/dev/null || true)"
  case "$exe" in
    '' | *brave* | *msedge* | *microsoft-edge* | *vivaldi* | *opera* | *chromium* | *chrome*) return 0 ;;
  esac
  return 1
}

if running "$dir"; then
  report "$NAME is already running, so it would keep its current time zone. Quit $NAME completely (also from the system tray, if it keeps running in the background), then start \"$NAME (UTC)\" again."
  exit 1
fi

for cmd in $COMMANDS; do
  if command -v "$cmd" >/dev/null 2>&1; then
    exec env TZ=UTC "$cmd" "$@"
  fi
done
report "$NAME was not found (looked for: $COMMANDS). Is it still installed?"
exit 127
EOF
}

LAUNCHERS=""
while IFS='|' read -r key name dir cmds page; do
  [ -n "$key" ] || continue
  wrapper="$(wrapper_path "$key")"
  desktop="$(desktop_path "$key")"
  if [ "$UTC_LAUNCHER" -eq 1 ] || [ -e "$desktop" ] || [ -e "$wrapper" ]; then
    write_wrapper "$name" "$cmds" "${dir#"$CONFIG_HOME"/}" > "$wrapper.new"
    chmod 700 "$wrapper.new"
    mv -f "$wrapper.new" "$wrapper"
    umask 022
    mkdir -p "$APPLICATIONS_DIR"
    cat > "$desktop.new" <<EOF
[Desktop Entry]
Type=Application
Name=$name (UTC)
Comment=Start $name with the time zone UTC
Exec=$(desktop_exec_quote "$wrapper") %U
Icon=$(desktop_icon "$key")
Terminal=false
Categories=Network;WebBrowser;
StartupNotify=true
EOF
    chmod 644 "$desktop.new"
    mv -f "$desktop.new" "$desktop"
    umask 077
    LAUNCHERS="$LAUNCHERS$name (UTC): $desktop$NL"
  fi
done <<EOF
$CHOSEN
EOF

if [ "$UPDATE" -eq 1 ]; then heading "${GREEN}Updated${RESET}"; else heading "${GREEN}Installed${RESET}"; fi
say "  helper:       $INSTALL_DIR/mullvad-browser-host"
say "  extension:    $EXT_DIR"
say "  extension ID: $EXT_ID"
say "  set up for:   $names"
while IFS= read -r launcher; do
  if [ -n "$launcher" ]; then say "  UTC launcher: $launcher"; fi
done <<EOF
$LAUNCHERS
EOF

# ---------------------------------------------------------------------------
# Help with "Load unpacked"
# ---------------------------------------------------------------------------
OPEN_LINE="$(nth_line "$CHOSEN" 1)"
if [ "$INTERACTIVE" -eq 1 ] && [ "$NO_OPEN" -eq 0 ] && [ "$CHOSEN_COUNT" -gt 1 ]; then
  heading "Which browser do you want to add the extension to first?"
  n=0
  while IFS='|' read -r key name dir cmds page; do
    [ -n "$key" ] || continue
    n=$((n + 1))
    printf '  %d) %s\n' "$n" "$name"
  done <<EOF
$CHOSEN
EOF
  while :; do
    ask 'Number (Enter for 1): '
    [ -n "$answer" ] || answer=1
    case "$answer" in
      *[!0-9]*) ;;
      *) if [ "$answer" -ge 1 ] && [ "$answer" -le "$CHOSEN_COUNT" ]; then
           OPEN_LINE="$(nth_line "$CHOSEN" "$answer")"; break
         fi ;;
    esac
    say "Please type a number from 1 to $CHOSEN_COUNT."
  done
fi
OPEN_KEY="$(field "$OPEN_LINE" 1)"
OPEN_NAME="$(field "$OPEN_LINE" 2)"
OPEN_CMDS="$(field "$OPEN_LINE" 4)"
OPEN_PAGE="$(field "$OPEN_LINE" 5)"

# Copy the folder path to the clipboard with the first tool available.
copy_to_clipboard() {
  if [ -n "${WAYLAND_DISPLAY:-}" ] && command -v wl-copy >/dev/null 2>&1; then
    printf '%s' "$1" | wl-copy >/dev/null 2>&1 && return 0
  fi
  if [ -n "${DISPLAY:-}" ] && command -v xclip >/dev/null 2>&1; then
    printf '%s' "$1" | xclip -selection clipboard >/dev/null 2>&1 && return 0
  fi
  if [ -n "${DISPLAY:-}" ] && command -v xsel >/dev/null 2>&1; then
    printf '%s' "$1" | xsel --clipboard --input >/dev/null 2>&1 && return 0
  fi
  return 1
}

# Start the browser in the background. Chromium ignores internal pages such
# as brave://extensions given on the command line, so it opens normally and
# the guide below says what to type.
start_browser() {
  for cmd in $1; do
    if command -v "$cmd" >/dev/null 2>&1; then
      nohup "$cmd" >/dev/null 2>&1 &
      return 0
    fi
  done
  return 1
}

COPIED=0
STARTED=0
if [ "$NO_OPEN" -eq 0 ] && { [ -n "${DISPLAY:-}" ] || [ -n "${WAYLAND_DISPLAY:-}" ]; }; then
  if copy_to_clipboard "$EXT_DIR"; then COPIED=1; fi
  if command -v xdg-open >/dev/null 2>&1; then
    nohup xdg-open "$EXT_DIR" >/dev/null 2>&1 &
  fi
  if start_browser "$OPEN_CMDS"; then
    STARTED=1
    say ""
    say "Starting $OPEN_NAME..."
  fi
fi

heading "Now add the extension to $OPEN_NAME"
step=1
if [ "$STARTED" -eq 1 ]; then
  say "  $step. In the $OPEN_NAME window that opened, click the address bar, type"
else
  say "  $step. Open $OPEN_NAME, click the address bar, type"
fi
say "     $OPEN_PAGE and press Enter."
step=$((step + 1))
if [ "$UPDATE" -eq 1 ]; then
  say "  $step. If \"Unofficial Mullvad Chromium Extension\" is already listed, click its"
  say "     reload button (the round arrow) and go on with step $((step + 4))."
  step=$((step + 1))
fi
case "$OPEN_KEY" in
  edge*) say "  $step. Turn on \"Developer mode\" (in the menu on the left)." ;;
  *) say "  $step. Turn on \"Developer mode\" (top right)." ;;
esac
step=$((step + 1))
say "  $step. Click \"Load unpacked\"."
step=$((step + 1))
if [ "$COPIED" -eq 1 ]; then
  say "  $step. In the window that opens, press Ctrl+L, then Ctrl+V to paste the folder"
  say "     (it is already copied), press Enter and click \"Select\" or \"Open\"."
else
  say "  $step. In the window that opens, press Ctrl+L, type the folder below, press"
  say "     Enter and click \"Select\" or \"Open\":"
fi
say "       $EXT_DIR"
step=$((step + 1))
say "  $step. Click the puzzle-piece icon in the toolbar, pin the extension, and click"
say "     its icon once. That starts the helper."
if [ "$CHOSEN_COUNT" -gt 1 ]; then
  say ""
  say "  For your other browsers, do the same on their extensions page:"
  while IFS='|' read -r key name dir cmds page; do
    [ -n "$key" ] && [ "$key" != "$OPEN_KEY" ] && say "    $name: $page"
  done <<EOF
$CHOSEN
EOF
fi

# ---------------------------------------------------------------------------
# Confirm that the extension reached the helper
# ---------------------------------------------------------------------------
# Best effort: name the browser that started the helper from the helper
# process's parent; otherwise the only chosen browser.
browser_of_helper() {
  pid="$(pgrep -n -f "$INSTALL_DIR/mullvad-browser-host" 2>/dev/null || true)"
  exe=""
  if [ -n "$pid" ]; then
    parent="$(ps -o ppid= -p "$pid" 2>/dev/null | tr -d ' ' || true)"
    [ -n "$parent" ] && exe="$(readlink "/proc/$parent/exe" 2>/dev/null || true)"
  fi
  case "$exe" in
    *brave*) key=brave ;;
    *msedge*|*microsoft-edge*) key=edge ;;
    *vivaldi*) key=vivaldi ;;
    *opera*) key=opera ;;
    *chromium*) key=chromium ;;
    *chrome*) key=chrome ;;
    *) key="" ;;
  esac
  if [ -n "$key" ]; then
    # The first chosen browser of that family (Beta/Dev share the binary name).
    printf '%s' "$CHOSEN" | grep "^$key" | head -n 1 | cut -d '|' -f 2
  elif [ "$CHOSEN_COUNT" -eq 1 ]; then
    printf '%s' "$OPEN_NAME"
  fi
}

SAVED_TTY=""
restore_tty() { if [ -n "$SAVED_TTY" ]; then stty "$SAVED_TTY" 2>/dev/null || true; SAVED_TTY=""; fi; }
trap restore_tty EXIT
trap 'restore_tty; exit 130' INT TERM

wait_for_extension() {
  left=$WAIT_SECONDS
  n=0
  say ""
  say "Waiting for the extension to start the helper. Press Enter to skip."
  # Read single keys with a one-second timeout (POSIX sh has no read -t).
  SAVED_TTY="$(stty -g 2>/dev/null || true)"
  stty -icanon -echo min 0 time 10 2>/dev/null || true
  result=1
  while [ "$left" -gt 0 ]; do
    if [ -f "$SEEN_MARKER" ]; then
      result=0
      break
    fi
    case $((n % 4)) in 0) s='|' ;; 1) s='/' ;; 2) s='-' ;; *) s='\' ;; esac
    printf '\r  %s  waiting... %d:%02d left ' "$s" $((left / 60)) $((left % 60))
    pressed="$(dd bs=1 count=1 2>/dev/null | wc -c | tr -d ' ')"
    if [ "${pressed:-0}" -gt 0 ]; then
      result=2
      break
    fi
    n=$((n + 1)); left=$((left - 1))
  done
  restore_tty
  printf '\r%60s\r' ''
  case "$result" in
    0)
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
      ;;
    2) say "Skipped." ;;
    *)
      say "The extension has not started the helper yet. If it is loaded:"
      say "  - quit the browser completely, start it again and click the icon;"
      say "  - check that the extensions page shows the ID $EXT_ID."
      ;;
  esac
}

if [ "$NO_WAIT" -eq 0 ]; then
  wait_for_extension || true
fi

heading "Good to know"
say "  - Your account number and keys are stored in the Secret Service keyring"
say "    (GNOME Keyring, KWallet, ...). Without one they stay in protected files"
say "    (0600) under $INSTALL_ROOT;"
say "    the extension's Diagnostics show which one is used."
say "  - For DNS content blockers, turn off the browser's Secure DNS."
say "  - Run install.sh again to update; uninstall.sh removes it (add --purge to"
say "    remove account state and keys)."
if [ -n "$LAUNCHERS" ]; then
  say "  - The UTC launcher only works when the browser is not already running: quit"
  say "    it completely first. The extension's settings show a \"Browser time"
  say "    zone\" line to check the result."
fi
