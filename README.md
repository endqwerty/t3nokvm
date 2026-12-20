# t3nokvm

**The open-source software KVM for macOS AI agents.**

[Quick Start](#quick-start) · [Live Test Matrix](docs/PROMPT_MATRIX.md) · [T3 Code Setup](docs/T3_CODE_SETUP.md) · [Architecture](docs/ARCHITECTURE.md) · [Security](SECURITY.md)

`t3nokvm` replaces a $100 USB-C hardware KVM for remote macOS machines running AI coding agents. It integrates directly with T3 Code (and any MCP client) over standard stdio MCP, with an authenticated local Web KVM console that opens right inside T3 Code's preview panel or on your phone.

You keep SIP and FileVault enabled, install zero third-party kernel drivers, and never expose your macOS password to any model.

## What you get

- **Clicks protected macOS prompts.** Uses native Apple Screen Sharing (`screensharingd`, RFB Security Type 30 DH + AES-128-ECB) over SSH tunnels to click TCC, Keychain, `SecurityAgent`, and Privacy & Security prompts where `CGEventPost` gets blocked.
- **Zero-exposure password brokering.** Passwords stay in your local broker (macOS `keychain`, `0600` `file`, or 1Password; `env` is discouraged and warned by `doctor`). Agents call `mac_unlock_session` or `mac_keychain_unlock` without ever seeing credentials, `mac_keychain_unlock` strictly requires zero-argv stdin `t3nokvm-macos` (`SecKeychainUnlock`, no `security -p`), and `mac_unlock_session` requires either Lock Screen or AX focus verification of a `SecCode`-verified Apple-signed auth process (`verifiedCodeSignature && ownedByProtectedAuth && isSecureTextField`).
- **Persistent streaming Web KVM.** Keeps one SSH tunnel and incremental RFB stream open for interactive pointer/keyboard control with drag/right-click/scroll and direct keyboard capture. Input is paced by real HTTP + RFB timing (Web UI pointer moves throttled to 40ms, RFB clicks include 25-50ms press/release waits); there is no zero-latency input queue. The Web UI requests input release on browser blur, and the server releases held inputs on Kill Switch activation or connection teardown, but a crashed browser or dropped network is best-effort, not a hard guarantee.
- **Immune to hung `pboard` clipboard daemons.** RFB control is decoupled from clipboard sync, and a reversible Aqua `launchd` watchdog probes `pboard` every 2 seconds and restarts it after two consecutive failed probes (typically ~4 to 5 seconds from freeze) plus optional Wi-Fi self-heal and exponential-backoff auto-reconnect.
- **Disconnect without re-locking.** Disables `RestoreMachineState`, hardens `login.keychain-db`, and bundles a Swift `CGVirtualDisplay` helper for persistent 4K HiDPI headless displays (no HDMI dummy plug).
- **FileVault, power, and wake.** Supports `fdesetup authrestart` for planned reboots (macOS 13+), native Apple Silicon pre-boot SSH unlock (macOS 26 Tahoe+), Wake-on-LAN, and optional smart-plug power-cycle adapters (Shelly Gen2, Tasmota, Home Assistant, `generic-http` webhook with receiver-managed restore).
- **Owner-authorized by default.** Server-side fail-closed prompt inspection escalates all input actions when a protected prompt is active or inspection is unavailable. Scoped time-boxed leases (max 60m, explicit per-capability caps and configured target IDs only; wildcard `all` and target `*` are rejected) are granted via CLI (interactive TTY plus macOS Touch ID/device password when `t3nokvm-macos` is installed, or a separate root-owned owner auth token file) or the Web KVM owner session (token/cookie). The Web KVM binds to loopback-only by default, and an optional root-owned `/var/db/t3nokvm` boundary adds `/var/db/t3nokvm/policy.json` (root-owned policy, key, lease, audit, and kill paths that user config/env cannot override), Ed25519-signed leases verified with `owner.pub` (legacy HMAC-SHA256 only for raw non-PEM keys), and root-owned `/var/db/t3nokvm/KILL`. Honest warning: `standard` policy mode allows raw `input` (keyboard/mouse) without a lease, which can drive Spotlight or Terminal; use `owner-approved` (default) or `observe` for autonomous agents.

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
| Frozen `pboard` (`SIGSTOP`) immunity + watchdog auto-heal (2 failed 2s probes, ~4-5s) | N/A | **PASS** |
| Persistent 4K HiDPI headless display (`CGVirtualDisplay`) | N/A | **PASS** |
| Persistent incremental RFB streaming (`TargetSession`) | N/A | **PASS** |

See [docs/PROMPT_MATRIX.md](docs/PROMPT_MATRIX.md) for full empirical notes and timings.

## Trust Boundary & Threat Model

`t3nokvm` is explicit about OS privilege boundaries (full breakdown in [SECURITY.md](SECURITY.md) and [docs/SECURITY.md](docs/SECURITY.md)):

- **Same-user mode (default quick start):** Protects against accidental or prompt-injected MCP tool misuse (fail-closed prompt escalation, `SecCode`-verified AX focus before typing passwords, zero-argv Keychain unlock, RFB Type 30 anti-downgrade, strict SSH host keys, loopback-only Web KVM). Honest limits: an agent with arbitrary shell access under the same OS UID shares that user's file permissions, and `standard` policy mode permits raw input actions without any lease (avoid `standard` for autonomous agents).
- **Separated owner boundary (recommended for autonomous agents):** Run `sudo ./scripts/install-owner-boundary.sh` to create root-owned `/var/db/t3nokvm` containing root-owned `policy.json` (pins `policyMode`, key, lease, audit, and kill-switch paths), `0400` Ed25519 `owner.key`, `0644` `owner.pub`, Ed25519-signed `leases.json` (legacy HMAC-SHA256 only when a raw non-PEM key is configured), and root-owned `/var/db/t3nokvm/KILL`; run the agent under a separate unprivileged OS user. CLI `grant` / `unkill` require owner auth (interactive TTY plus Touch ID/device password via `t3nokvm-macos authorize-owner` when installed, or a separate root-owned owner auth token file); Web UI `grant` / `unkill` require the owner session token/cookie. Tampered or unsigned leases fail closed.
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
