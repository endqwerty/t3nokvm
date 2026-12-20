#!/usr/bin/env bash
set -euo pipefail

HELPER="${1:-/usr/local/bin/t3nokvm-macos}"
WITH_VD="${WITH_VIRTUAL_DISPLAY:-false}"
WITH_WIFI_HEAL="${WITH_WIFI_HEAL:-false}"
UID_NUM="$(id -u)"
PLIST="$HOME/Library/LaunchAgents/com.t3nokvm.watchdog.plist"

case "$HELPER" in
  /*) ;;
  *)
    echo "Error: helper path must be absolute (got: $HELPER)." >&2
    exit 1
    ;;
esac

if [ ! -x "$HELPER" ]; then
  echo "Error: $HELPER not found. Run ./scripts/setup-macos-host.sh first." >&2
  exit 1
fi

xml_escape() {
  printf '%s' "$1" | sed -e 's/&/\&amp;/g' -e 's/</\&lt;/g' -e 's/>/\&gt;/g' -e 's/"/\&quot;/g' -e "s/'/\&apos;/g"
}

mkdir -p "$HOME/Library/LaunchAgents" "$HOME/Library/Logs/t3nokvm"

ESCAPED_HELPER="$(xml_escape "$HELPER")"
ESCAPED_LOG_DIR="$(xml_escape "$HOME/Library/Logs/t3nokvm")"

EXTRA_ARGS=""
if [ "$WITH_VD" = "true" ]; then
  EXTRA_ARGS="${EXTRA_ARGS}    <string>--virtual-display</string>
    <string>--width</string>
    <string>1920</string>
    <string>--height</string>
    <string>1080</string>
    <string>--hidpi</string>
"
fi

if [ "$WITH_WIFI_HEAL" = "true" ]; then
  EXTRA_ARGS="${EXTRA_ARGS}    <string>--wifi-heal</string>
    <string>--wifi-fail-threshold</string>
    <string>15</string>
"
fi

{
  cat <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>com.t3nokvm.watchdog</string>
  <key>LimitLoadToSessionType</key>
  <string>Aqua</string>
  <key>ProgramArguments</key>
  <array>
    <string>${ESCAPED_HELPER}</string>
    <string>watchdog</string>
    <string>--interval</string>
    <string>2</string>
EOF
  printf '%s' "$EXTRA_ARGS"
  cat <<EOF
  </array>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
  <key>ThrottleInterval</key>
  <integer>5</integer>
  <key>StandardOutPath</key>
  <string>${ESCAPED_LOG_DIR}/watchdog.log</string>
  <key>StandardErrorPath</key>
  <string>${ESCAPED_LOG_DIR}/watchdog.err.log</string>
</dict>
</plist>
EOF
} > "$PLIST"

launchctl bootout "gui/${UID_NUM}" "$PLIST" 2>/dev/null || true
launchctl bootstrap "gui/${UID_NUM}" "$PLIST"
echo "Installed and started com.t3nokvm.watchdog in gui/${UID_NUM}"
echo "Logs: ${HOME}/Library/Logs/t3nokvm/watchdog.log"
