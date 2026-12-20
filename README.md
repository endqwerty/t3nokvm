# t3nokvm

**A free, open-source, software-first alternative to $100 USB-C hardware KVMs for macOS AI agents, with native [T3 Code](https://t3.codes) MCP integration.**

Born out of [Theo's discussion](https://x.com/theo/status/2134453103634337838) about building a $100 USB-C KVM to unblock macOS permission pop-ups, FileVault/Keychain locks, and hung clipboard services for AI coding agents, `t3nokvm` attacks the underlying macOS failure modes directly in software while preserving macOS security boundaries and explicit owner authorization.

---

## Empirically Verified on Real macOS (2026-12-19)

Tested live on an **Apple Silicon MacBook Air running macOS 15.7.4 Sequoia (SIP ON, FileVault ON)** controlled remotely from Windows over SSH-tunneled Apple RFB Type 30 DH, with **zero external hardware and zero third-party drivers**:

| Test Case | `CGEvent` (`CGEventPost`) | `t3nokvm` Native RFB (`screensharingd`) |
| --- | --- | --- |
| `SecurityAgent` admin password auth (`osascript ... with administrator privileges`) | Blocked | **PASS** (brokered zero-exposure password -> `T3NOKVM_ADMIN_SUCCESS`) |
| `SecurityAgent` mouse click (`Cancel`) | Blocked | **PASS** |
| TCC Privacy Consent (`UserNotificationCenter` Contacts `Don't Allow`) | Blocked | **PASS** |
| Keychain Access Modal (`Always Allow` / `Deny` / `Allow`) | Blocked | **PASS** (password accepted + `Deny` click dismissed) |
| System Settings -> Privacy & Security toggle + Touch ID `"Use Password..."` fallback | Blocked | **PASS** |
| Lock Screen capture + zero-exposure brokered unlock | Blocked | **PASS** (`2940x1912` Retina capture + full unlock) |
| Hung clipboard daemon (`pboard` frozen via `SIGSTOP`) + auto-recovery | N/A | **PASS** (RFB stayed responsive + `pboard` healed without reboot) |
| Persistent 4K HiDPI headless display (`CGVirtualDisplay`) | N/A | **PASS** (`3840x2160` Retina virtual display, no HDMI dummy plug) |

Full evidence and remaining hardware-only limitations (cold-boot FileVault on macOS < 26, Recovery/DFU USB flashing, kernel-panic hard power cycling) are documented in [`docs/PROMPT_MATRIX.md`](docs/PROMPT_MATRIX.md).

---

## What It Solves (Without External Hardware)

1. **Protected macOS Permission Prompts (`SecurityAgent`, TCC, Keychain, System Settings)**
   - Detects active system dialogs via `CGWindowListCopyWindowInfo` + `AXUIElement` button inspection (`t3nokvm-macos`).
   - Supports **three pluggable input/display backends** so you can route around synthetic `CGEvent` rejections without assuming what works:
     - **`rfb`** *(default, zero driver install)*: Pure TypeScript RFC 6143 RFB client implementing **Apple Screen Sharing Security Type 30 (Diffie-Hellman + AES-128-ECB)** and legacy VNC Type 2 over loopback or SSH tunnel. Connects directly to macOS `screensharingd`, attaching even at `loginwindow` and Lock Screen.
     - **`driverkit`** *(optional, hardware-tier HID)*: C++23 client (`t3nokvm-vhid`) for the signed, notarized, Public Domain [`Karabiner-DriverKit-VirtualHIDDevice`](https://github.com/pqrs-org/Karabiner-DriverKit-VirtualHIDDevice) DriverKit extension (macOS 13–27), with closed-loop hardware relative pointer positioning.
     - **`cgevent`** *(baseline)*: Fast native Swift `CGEvent` + `ScreenCaptureKit` backend (`t3nokvm-macos`).
2. **FileVault Unlock Over SSH**
   - **macOS 26 (Tahoe)+ on Apple Silicon**: Automates Apple's native pre-boot SSH FileVault unlock (`man apple_ssh_and_filevault`) over LAN or Tailscale subnet router.
   - **macOS 13–27 planned reboots**: Executes `fdesetup authrestart -inputplist` with credentials piped over stdin (never CLI argv).
3. **Zero-Exposure Secret Brokering & Keychain Lifecycle**
   - Agents **never** see your macOS password. Passwords stay in your local broker (`env`, `file`, macOS Keychain, or 1Password `op://`) and are injected directly into `mac_unlock_session`, `mac_keychain_unlock`, or `mac_filevault_unlock`.
   - Hardens `login.keychain-db` (`set-keychain-settings` + `set-key-partition-list`) to eliminate disconnect re-locks and `codesign` modal prompts.
4. **Disconnect Without Re-Locking Screen or Keychain**
   - Disables `com.apple.RemoteManagement RestoreMachineState` and provides a persistent `CGVirtualDisplay` headless monitor (`t3nokvm-macos virtual-display`), eliminating both disconnect-locks and physical HDMI dummy plugs.
5. **Immune to `pboard` Clipboard Hangs**
   - Decouples RFB frames and input from `ServerCutText`/`ClientCutText` so a hung macOS clipboard daemon never stalls remote control, and includes `mac_recover_services` to detect and restart stuck `pboard` or `screensharingd` without rebooting.
6. **Owner Authorization, Instant Kill Switch & Audit Log**
   - Default `owner-approved` policy requires time-boxed local leases (`t3nokvm grant`), logs every action to an append-only secret-redacted JSONL audit trail, and supports an instant local panic switch (`t3nokvm kill`).

---

## Architecture

```text
T3 Code (Windows / Linux / macOS)
   │  MCP stdio (`t3nokvm mcp`)
   ▼
t3nokvm Control Plane (Node 20+ TypeScript, zero native deps)
   ├── PolicyEngine (observe / standard / owner-approved / autonomous-lab + leases + KILL switch)
   ├── Zero-Exposure SecretBroker (env / file / keychain / op://, never leaked to LLM)
   ├── AuditLogger (append-only JSONL with secret redaction)
   └── TargetExecutor (Local macOS OR Remote macOS via SSH tunnel / Tailscale)
         ├── Pure-TS Apple RFB Client (Type 30 DH+AES-128-ECB, Zlib/Raw PNG, clipboard-isolated)
         ├── FileVault & Keychain Managers (apple_ssh_and_filevault, fdesetup authrestart, security)
         ├── Service Watchdog (pboard hang probe & auto-heal, screensharingd, RestoreMachineState)
         ├── Optional Swift Helper (`t3nokvm-macos`: ScreenCaptureKit, AX prompts, CGVirtualDisplay, CGEvent, CoreHID probe)
         └── Optional DriverKit HID Helper (`t3nokvm-vhid`: Karabiner-DriverKit-VirtualHIDDevice)
```

---

## Quick Start

```bash
git clone https://github.com/omaribrahim6/t3nokvm.git
cd t3nokvm
npm install
npm run build
npm test
```

1. **Bootstrap the target Mac** (once, physically as owner):
   ```bash
   ./scripts/setup-macos-host.sh
   ```
2. **Configure a target Mac** (local or remote over SSH/Tailscale):
   ```bash
   node dist/cli.js init --target mac --host <mac-ip-or-127.0.0.1> --user <mac-username>
   node dist/cli.js doctor --target mac
   ```
3. **Register with T3 Code MCP** (see [`docs/T3_CODE_SETUP.md`](docs/T3_CODE_SETUP.md) or run):
   ```bash
   node dist/cli.js print-t3-config
   ```
4. **Open the live Web KVM & Owner Approval Console inside T3 Code** (or browser/phone):
   ```bash
   node dist/cli.js ui --target mac --port 4777
   ```
5. **Run the empirical macOS prompt verification suite**:
   ```bash
   node dist/cli.js verify --target mac --out ./verify-reports/mac
   ```

---

## T3 Code MCP Tools

| Tool | Purpose |
| --- | --- |
| `mac_status` | Host health (`screensharingd`, `pboard`, Keychain, FileVault, active prompts, policy/kill switch) |
| `mac_screenshot` | PNG capture over native RFB (works at Lock Screen/LoginWindow) or ScreenCaptureKit |
| `mac_inspect_prompts` | Detect open `SecurityAgent`, TCC, Keychain, and System Settings prompts + AX button coords |
| `mac_click` / `mac_move` / `mac_scroll` | Pointer actions routed via `rfb`, `driverkit`, or `cgevent` (auto-elevates policy on protected prompts) |
| `mac_type` / `mac_key` | Keyboard text & macOS shortcuts (`cmd+space`, `escape`, `return`) |
| `mac_unlock_session` | Zero-exposure brokered unlock for Lock Screen, LoginWindow, or `SecurityAgent` |
| `mac_keychain_unlock` | Brokered `login.keychain-db` unlock + auto-lock & `codesign` partition-list hardening |
| `mac_filevault_unlock` | Status, macOS 26+ Apple Silicon pre-boot SSH unlock, or `fdesetup authrestart` |
| `mac_recover_services` | Restart hung `pboard` / `screensharingd`, set `RestoreMachineState=NO`, start `caffeinate` |
| `mac_virtual_display` | Manage persistent headless `CGVirtualDisplay` (replaces HDMI dummy plugs) |
| `mac_clipboard` | Explicit, 2-second timeout-isolated clipboard push/pull (never stalls RFB) |
| `mac_wake_on_lan` | Send UDP Wake-on-LAN magic packets to wake a sleeping Mac |
| `mac_power_status` | Inspect/configure `pmset autorestart`, `womp`, `restartfreeze`, and Apple LOM eligibility |
| `mac_power_cycle` | Optional smart-plug hard power cycle (Shelly Gen2, Tasmota, Home Assistant) with 120s cooldown |
| `mac_verify_prompts` | Run the empirical verification harness and write Markdown + JSON evidence reports |

---

## Documentation & Honest Limitations

- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md): Persistent incremental RFB streaming, Aqua `launchd` watchdog, owner auth boundary, power/WoL/LOM/DFU recovery, and physics boundary.
- [`docs/RESEARCH.md`](docs/RESEARCH.md): Full synthesis of Theo's X thread, replies, quote posts, and macOS internals.
- [`docs/PROMPT_MATRIX.md`](docs/PROMPT_MATRIX.md): Empirical prompt compatibility matrix across `cgevent`, `rfb`, `driverkit`, and physical KVMs, plus **explicit hardware-only limitations** (cold-boot FileVault on macOS < 26, Recovery/DFU USB flashing, kernel-panic hard power cycling, one-time physical owner bootstrap, biometric Touch ID).
- [`docs/T3_CODE_SETUP.md`](docs/T3_CODE_SETUP.md): Step-by-step T3 Code MCP integration guide.
- [`SECURITY.md`](SECURITY.md): Threat model, policy modes, zero-exposure secret brokering, and kill switch.

## License

MIT (see [`LICENSE`](LICENSE)).
