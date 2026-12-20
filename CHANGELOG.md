# Changelog

All notable changes to `t3nokvm` will be documented in this file.

## [0.2.1] - 2026-12-20

### Added
- **Exponential-Backoff RFB Auto-Reconnect (`src/runtime/target-session.ts`, `src/ui/server.ts`)**: `TargetSession` automatically reconnects with bounded exponential backoff (`1s -> 15s`) after Wi-Fi or SSH drops, streams `reconnecting`/`reconnected` status to the Web KVM console, and cancels cleanly on `close()` / Kill Switch.
- **Optional macOS Wi-Fi Self-Heal (`Watchdog.swift`, `scripts/install-watchdog.sh`)**: `--wifi-heal` (`WITH_WIFI_HEAL=true`) monitors default gateway reachability and automatically bounces the Wi-Fi device via `networksetup -setairportpower` after sustained loss with a 120s cooldown.

## [0.2.0] - 2026-12-20

### Added
- **Persistent Incremental RFB Streaming (`src/runtime/target-session.ts`)**: keeps one SSH tunnel and one RFB session alive per target with incremental `FramebufferUpdate` decoding, SSE streaming in `t3nokvm ui`, and automatic `releaseAllInputs()` on blur, disconnect, or Kill Switch.
- **Independent Owner Authentication (`src/security/owner-session.ts`)**: ephemeral 48-hex-char owner bearer token and `HttpOnly; SameSite=Strict` cookie required for all Web KVM UI and `/api/*` endpoints.
- **Full Interactive Browser KVM (`src/ui/server.ts`)**: real-time SSE stream, mouse drag/right-click/wheel, direct keyboard capture, explicit isolated clipboard push/pull, Wake-on-LAN button, and instant Kill Switch stream termination.
- **Native Swift Zero-Argv Keychain & Self-Healing Aqua Watchdog**: `t3nokvm-macos keychain-unlock` (`SecKeychainUnlock` via stdin), `t3nokvm-macos watchdog` (2s isolated `pboard` probe + auto-recovery + optional `CGVirtualDisplay`), and reversible `scripts/install-watchdog.sh` / `uninstall-watchdog.sh`.
- **Hardware-Free Power & Wake Recovery**: pure Node.js Wake-on-LAN (`src/power/wol.ts`), native macOS power/freeze resilience (`src/macos/power.ts`), and optional smart-plug adapters with cooldown interlock (`src/power/provider.ts`: Shelly Gen2, Tasmota, Home Assistant, Generic HTTP).
- **4 new MCP tools (18 total)**: `mac_clipboard`, `mac_wake_on_lan`, `mac_power_status`, and `mac_power_cycle`, plus `fdesetup supportsauthrestart` gating and strict SSH host-key option for FileVault unlock.

## [0.1.0] - 2026-12-19

### Added
- Pure TypeScript RFC 6143 RFB client supporting Apple Screen Sharing Security Type 30 (Diffie-Hellman + MD5 + AES-128-ECB), legacy VNC Type 2 (pure-TS DES), Zlib/Raw/CopyRect/DesktopSize framebuffer decoding, PNG output, and clipboard decoupling (`ServerCutText` isolation immune to hung `pboard`).
- T3 Code stdio MCP server (`t3nokvm mcp`) exposing 14 tools for macOS inspection, control, prompt detection, brokered session/Keychain/FileVault unlock, service recovery, virtual display management, and empirical verification.
- Owner-authorization policy engine (`observe`, `standard`, `owner-approved`, `autonomous-lab`), time-boxed capability leases, instant kill switch (`t3nokvm kill`), zero-exposure secret broker, and secret-redacting JSONL audit log.
- Native macOS Swift companion (`native/macos-helper` / `t3nokvm-macos`) providing ScreenCaptureKit capture, AXUIElement prompt button inspection, CGEvent baseline control, persistent `CGVirtualDisplay` headless monitor, and macOS 15+ CoreHID `HIDVirtualDevice` entitlement probe.
- Optional C++23 Karabiner DriverKit VirtualHIDDevice client (`native/macos-vhid` / `t3nokvm-vhid`) with closed-loop hardware relative pointer positioning.
- Empirical macOS prompt & capability verification harness (`t3nokvm verify`) and host bootstrap scripts (`scripts/setup-macos-host.sh`).
