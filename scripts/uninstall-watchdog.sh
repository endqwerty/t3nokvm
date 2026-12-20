#!/usr/bin/env bash
set -euo pipefail

UID_NUM="$(id -u)"
PLIST="$HOME/Library/LaunchAgents/com.t3nokvm.watchdog.plist"

launchctl bootout "gui/${UID_NUM}" "$PLIST" 2>/dev/null || true
rm -f "$PLIST"
echo "Stopped and removed com.t3nokvm.watchdog"
