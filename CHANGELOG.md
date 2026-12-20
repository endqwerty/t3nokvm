# Changelog

All notable changes to `t3nokvm` will be documented in this file.

## [0.1.0] - 2026-12-19

### Added
- Pure TypeScript RFC 6143 RFB client supporting Apple Screen Sharing Security Type 30 (Diffie-Hellman + MD5 + AES-128-ECB), legacy VNC Type 2 (pure-TS DES), Zlib/Raw/CopyRect/DesktopSize framebuffer decoding, PNG output, and clipboard decoupling (`ServerCutText` isolation immune to hung `pboard`).
- T3 Code stdio MCP server (`t3nokvm mcp`) exposing 14 tools for macOS inspection, control, prompt detection, brokered session/Keychain/FileVault unlock, service recovery, virtual display management, and empirical verification.
- Owner-authorization policy engine (`observe`, `standard`, `owner-approved`, `autonomous-lab`), time-boxed capability leases, instant kill switch (`t3nokvm kill`), zero-exposure secret broker, and secret-redacting JSONL audit log.
- Native macOS Swift companion (`native/macos-helper` / `t3nokvm-macos`) providing ScreenCaptureKit capture, AXUIElement prompt button inspection, CGEvent baseline control, persistent `CGVirtualDisplay` headless monitor, and macOS 15+ CoreHID `HIDVirtualDevice` entitlement probe.
- Optional C++23 Karabiner DriverKit VirtualHIDDevice client (`native/macos-vhid` / `t3nokvm-vhid`) with closed-loop hardware relative pointer positioning.
- Empirical macOS prompt & capability verification harness (`t3nokvm verify`) and host bootstrap scripts (`scripts/setup-macos-host.sh`).
