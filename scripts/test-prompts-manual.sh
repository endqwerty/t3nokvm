#!/usr/bin/env bash
set -euo pipefail

# Helper script to spawn real macOS protected permission prompts on demand
# during empirical testing of cgevent vs rfb (screensharingd) vs driverkit (Karabiner VirtualHIDDevice).

PROMPT_TYPE="${1:-help}"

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
    echo "Creating a temporary locked keychain item with strict ACL and reading it to trigger Keychain Access prompt..."
    security add-generic-password -a "t3nokvm-test" -s "t3nokvm-prompt-probe" -w "probe-value" -U "$HOME/Library/Keychains/login.keychain-db" || true
    security find-generic-password -a "t3nokvm-test" -s "t3nokvm-prompt-probe" -w "$HOME/Library/Keychains/login.keychain-db"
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
