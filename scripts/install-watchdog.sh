#!/usr/bin/env bash
set -euo pipefail

# Installs a reversible per-user Aqua LaunchAgent (com.t3nokvm.watchdog) that
# monitors pboard every 2s (restarting it automatically if hung) and optionally
# maintains a persistent 4K HiDPI virtual display.

HELPER="${1:-/usr/local/bin/t3nokvm-macos}"
WITH_VD="${WITH_VIRTUAL_DISPLAY:-false}"
WITH_WIFI_HEAL="${WITH_WIFI_HEAL:-false}"
UID_NUM="$(id -u)"
PLIST="$HOME/Library/LaunchAgents/com.t3nokvm.watchdog.plist"

if [ ! -x "$HELPER" ]; then
  echo "Error: $HELPER not found. Run ./scripts/setup-macos-host.sh first." >&2
  exit 1
fi

mkdir -p "$HOME/Library/LaunchAgents" "$HOME/Library/Logs/t3nokvm"

VD_ARGS=""
if [ "$WITH_VD" = "true" ]; then
  VD_ARGS="    <string>--virtual-display</string>
    <string>--width</string>
    <string>1920</string>
    <string>--height</string>
    <string>1080</string>
    <string>--hidpi</string>"
fi

WIFI_ARGS=""
if [ "$WITH_WIFI_HEAL" = "true" ]; then
  WIFI_ARGS="    <string>--wifi-heal</string>
    <string>--wifi-fail-threshold</string>
    <string>15</string>"
fi

cat > "$PLIST" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>com.t3nokvm.watchdog</string>
  <key>ProgramArguments</key>
  <array>
    <string>${HELPER}</string>
    <string>watchdog</string>
    <string>--interval</string>
    <string>2</string>
${VD_ARGS}
${WIFI_ARGS}
  </array>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
  <key>ThrottleInterval</key>
  <integer>5</integer>
  <key>StandardOutPath</key>
  <string>${HOME}/Library/Logs/t3nokvm/watchdog.log</string>
  <key>StandardErrorPath</key>
  <string>${HOME}/Library/Logs/t3nokvm/watchdog.err.log</string>
</dict>
</plist>
EOF

launchctl bootout "gui/${UID_NUM}" "$PLIST" 2>/dev/null || true
launchctl bootstrap "gui/${UID_NUM}" "$PLIST"
echo "Installed and started com.t3nokvm.watchdog in gui/${UID_NUM}"
echo "Logs: ${HOME}/Library/Logs/t3nokvm/watchdog.log"
