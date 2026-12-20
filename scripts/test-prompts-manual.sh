#!/usr/bin/env bash
set -euo pipefail

# Helper script to spawn real macOS protected permission prompts on demand
# during empirical testing of cgevent vs rfb (screensharingd) vs driverkit (Karabiner VirtualHIDDevice).

PROMPT_TYPE="${1:-help}"
PROBE_SERVICE="t3nokvm-prompt-probe"
PROBE_ACCOUNT="t3nokvm-test"

cleanup_probe_item() {
  security delete-generic-password \
    -a "$PROBE_ACCOUNT" \
    -s "$PROBE_SERVICE" \
    "$HOME/Library/Keychains/login.keychain-db" >/dev/null 2>&1 || true
}
trap cleanup_probe_item EXIT

case "$PROMPT_TYPE" in
  security-agent)
    echo "Spawning SecurityAgent admin password prompt..."
    osascript -e 'do shell script "id" with administrator privileges'
    ;;
  tcc-automation)
    echo "Resetting AppleEvents TCC for Terminal and triggering Automation prompt..."
    tccutil reset AppleEvents com.apple.Terminal || true
    osascript -e 'tell application "System Events" to get name of first process'
    ;;
  keychain)
    echo "Creating a temporary keychain item and reading it to trigger Keychain Access prompt..."
    security add-generic-password -a "$PROBE_ACCOUNT" -s "$PROBE_SERVICE" -w "probe-value" "$HOME/Library/Keychains/login.keychain-db" || true
    security find-generic-password -a "$PROBE_ACCOUNT" -s "$PROBE_SERVICE" -w "$HOME/Library/Keychains/login.keychain-db"
    ;;
  privacy-pane)
    echo "Opening System Settings > Privacy & Security > Accessibility..."
    open "x-apple.systempreferences:com.apple.preference.security?Privacy_Accessibility"
    ;;
  *)
    echo "Usage: $0 <security-agent|tcc-automation|keychain|privacy-pane>"
    exit 1
    ;;
esac
