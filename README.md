# t3nokvm

**The open-source software KVM for macOS AI agents.**

[Quick Start](#quick-start) · [Live Test Matrix](docs/PROMPT_MATRIX.md) · [T3 Code Setup](docs/T3_CODE_SETUP.md) · [Architecture](docs/ARCHITECTURE.md) · [Security](SECURITY.md)

`t3nokvm` replaces a $100 USB-C hardware KVM for remote macOS machines running AI coding agents. It integrates directly with T3 Code (and any MCP client) over standard stdio MCP, with an authenticated local Web KVM console that opens right inside T3 Code's preview panel or on your phone.

You keep SIP and FileVault enabled, install zero third-party kernel drivers, and never expose your macOS password to any model.

## What you get

- **Clicks protected macOS prompts.** Uses native Apple Screen Sharing (`screensharingd`, RFB Security Type 30 DH + AES-128-ECB) over SSH tunnels to click TCC, Keychain, `SecurityAgent`, and Privacy & Security prompts where `CGEventPost` gets blocked.
- **Zero-exposure password brokering.** Passwords stay in your local broker (macOS `keychain`, `0600` `file`, or 1Password; `env` is discouraged and warned by `doctor`). Agents call `mac_unlock_session` or `mac_keychain_unlock` without ever seeing credentials, `mac_keychain_unlock` strictly requires zero-argv stdin `t3nokvm-macos` (no `security -p`), and `mac_unlock_session` requires either Lock Screen or AX focus verification (`ownedByProtectedAuth && isSecureTextField`).
- **Persistent streaming Web KVM.** Keeps one SSH tunnel and incremental RFB stream open with sub-millisecond queued input, drag/right-click/scroll, direct keyboard capture, and automatic modifier release on blur or disconnect.
- **Immune to hung `pboard` clipboard daemons.** RFB control is decoupled from clipboard sync, and a reversible Aqua `launchd` watchdog detects and restarts a frozen `pboard` in under 2 seconds (plus optional Wi-Fi self-heal and exponential-backoff auto-reconnect).
- **Disconnect without re-locking.** Disables `RestoreMachineState`, hardens `login.keychain-db`, and bundles a Swift `CGVirtualDisplay` helper for persistent 4K HiDPI headless displays (no HDMI dummy plug).
- **FileVault, power, and wake.** Supports `fdesetup authrestart` for planned reboots (macOS 13+), native Apple Silicon pre-boot SSH unlock (macOS 26 Tahoe+), Wake-on-LAN, and optional smart-plug power-cycle adapters (Shelly Gen2, Tasmota, Home Assistant).
- **Owner-authorized by default.** Server-side fail-closed prompt inspection escalates all input actions when a protected prompt is active or inspection is unavailable. Scoped time-boxed leases (max 60m, no wildcard `all`) require interactive TTY + macOS Touch ID (`t3nokvm-macos authorize-owner`), the Web KVM binds to loopback-only by default, and an optional root-owned `/var/db/t3nokvm` boundary adds HMAC-SHA256 signed leases and an unprivileged-tamper-proof system `KILL` switch.

## Verified live on macOS 15.7.4 Sequoia (SIP + FileVault ON)

Tested on an Apple Silicon M4 MacBook Air (`Mac16,12`) controlled remotely from Windows over SSH-tunneled Apple RFB Type 30, with zero hardware KVM and zero third-party drivers:

| Scenario | `CGEvent` | `t3nokvm` |
| --- | --- | --- |
| `SecurityAgent` admin password auth + Cancel click | Blocked | **PASS** |
| TCC Privacy consent (`UserNotificationCenter` `Don't Allow`) | Blocked | **PASS** |
| Keychain Access modal (`Always Allow` / `Deny` / `Allow`) | Blocked | **PASS** |
| System Settings Privacy toggle + Touch ID `"Use Password..."` | Blocked | **PASS** |
| Lock Screen capture (`2940x1912`) + brokered unlock | Blocked | **PASS** |
| Zero-argv Swift `SecKeychainUnlock` + disconnect retention | N/A | **PASS** |
| Frozen `pboard` (`SIGSTOP`) immunity + watchdog auto-heal (<2s) | N/A | **PASS** |
| Persistent 4K HiDPI headless display (`CGVirtualDisplay`) | N/A | **PASS** |
| Persistent incremental RFB streaming (`TargetSession`) | N/A | **PASS** |

See [docs/PROMPT_MATRIX.md](docs/PROMPT_MATRIX.md) for full empirical notes and timings.

## Trust Boundary & Threat Model

`t3nokvm` is explicit about OS privilege boundaries (full breakdown in [SECURITY.md](SECURITY.md) and [docs/SECURITY.md](docs/SECURITY.md)):

- **Same-user mode (default quick start):** Protects against accidental or prompt-injected MCP tool misuse (fail-closed prompt escalation, AX focus verification before typing passwords, zero-argv Keychain unlock, RFB Type 30 anti-downgrade, strict SSH host keys, loopback-only Web KVM). Honest limit: an agent with arbitrary shell access under the same OS UID shares that user's file permissions.
- **Separated owner boundary (recommended for autonomous agents):** Run `sudo ./scripts/install-owner-boundary.sh` to create root-owned `/var/db/t3nokvm` with HMAC-SHA256 signed `leases.json`, `0400` `owner.key`, and root-owned `/var/db/t3nokvm/KILL`, run the agent under a separate unprivileged OS user, and gate `grant` / `unkill` with TTY + macOS Touch ID (`t3nokvm-macos authorize-owner`). Tampered or unsigned leases fail closed.
- **Physical out-of-band hardware KVM:** Still needed if you require isolation independent of the target Mac's OS and network stack (dead Wi-Fi/Ethernet, Recovery Mode `1TR`, or cold-boot FileVault on macOS 15 or older).

## Honest limits vs. a $100 USB-C hardware KVM

On **current Apple Silicon Macs (macOS 26 Tahoe and macOS 27 Golden Gate)**, Apple's built-in pre-boot SSH (`apple_ssh_and_filevault`) covers cold-boot FileVault unlock over Ethernet/Wi-Fi. Only **3 real hardware-only boundaries** remain:

1. **Dead network stack:** If macOS loses Wi-Fi/Ethernet completely, SSH and RFB cannot reach it until connectivity returns (`t3nokvm` auto-reconnects with exponential backoff, and the optional `--wifi-heal` watchdog bounces wedged Wi-Fi interfaces automatically).
2. **Pre-OS screens (Recovery Mode / USB ISO flashing):** Software cannot render macOS Recovery (`1TR`) or emulate a USB installer drive. For firmware revive/restore, Apple Silicon uses a plain USB-C cable from a second Mac via Apple Configurator (`cfgutil`).
3. **One-time 5-second setup:** You flip **Remote Login** and **Screen Sharing** ON once physically on the Mac (preserving owner security).

*On **macOS 15 Sequoia or older**, add a 4th limit: unplanned power-loss FileVault unlock requires physical input or hardware (planned reboots still work via `fdesetup authrestart`).*

## Quick Start

```bash
git clone https://github.com/omaribrahim6/t3nokvm.git
cd t3nokvm
npm install
npm run build
```

1. **Bootstrap the target Mac** (once, physically as owner):
   Enable **System Settings > General > Sharing > Remote Login** and **Screen Sharing**, then run:
   ```bash
   ./scripts/setup-macos-host.sh
   ```
   *(Optional: install the self-healing `pboard` + Wi-Fi watchdog with `WITH_WIFI_HEAL=true ./scripts/install-watchdog.sh`.)*

2. **Configure a target and run `doctor`:**
   ```bash
   node dist/cli.js init --target mac --host <mac-ip-or-127.0.0.1> --user <mac-username>
   node dist/cli.js doctor --target mac
   ```

3. **Connect to T3 Code (MCP + Live Web Console):**
   ```bash
   node dist/cli.js print-t3-config                 # Register stdio MCP server in T3 Code
   node dist/cli.js ui --target mac --port 4777     # Open printed /?token=... URL in T3 preview
   ```

4. **Verify on your own Mac:**
   ```bash
   node dist/cli.js verify --target mac --out ./verify-reports/mac
   ```

## Documentation

- [T3 Code Setup & 18-Tool MCP Reference](docs/T3_CODE_SETUP.md)
- [Empirical macOS Prompt Matrix](docs/PROMPT_MATRIX.md)
- [Architecture, Watchdog, Power & DFU](docs/ARCHITECTURE.md)
- [Research Notes (X Thread & macOS Internals)](docs/RESEARCH.md)
- [Security Model & Threat Boundaries](SECURITY.md)
- [Contributing](CONTRIBUTING.md)

## License

MIT License (see [LICENSE](LICENSE)).

## Unofficial Project & Trademarks

`t3nokvm` is an independent, **unofficial** open-source project built for the T3 Code community and any MCP client. It is not affiliated with, endorsed by, or sponsored by T3 Tools, Inc. "T3 Code" and related marks belong to T3 Tools, Inc.
