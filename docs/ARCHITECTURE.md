# Architecture (`t3nokvm` v0.2.0)

`t3nokvm` replaces a $100 USB-C hardware KVM for macOS AI agents with a persistent, owner-authorized software control plane integrated directly into T3 Code's MCP infrastructure.

---

## 1. Persistent Control Plane & Streaming Pipeline

```text
T3 Code Agent (MCP stdio)      Browser / T3 Preview Panel / Phone
          │                                   │ (Owner Token + SSE Stream)
          ▼                                   ▼
   t3nokvm MCP Server                  t3nokvm Web Console
          │                                   │
          └──────────────┬────────────────────┘
                         ▼
          PolicyEngine + OwnerSessionAuth + Kill Switch
          Zero-Exposure SecretBroker + Redacting AuditLogger
                         │
                         ▼
               TargetSessionManager
        (Persistent SSH Tunnel + Persistent Incremental RFB)
                         │
                         ▼
           macOS Target (Apple Silicon / Intel)
        ├── screensharingd (RFB 003.889 Type 30 DH + AES-128-ECB)
        ├── t3nokvm-macos (ScreenCaptureKit, AXUIElement, SecKeychainUnlock stdin,
        │                  CGVirtualDisplay, Aqua pboard Watchdog LaunchAgent)
        ├── Optional t3nokvm-vhid (Karabiner-DriverKit-VirtualHIDDevice)
        └── Power / Boot layer (fdesetup authrestart, Tahoe pre-boot SSH,
                                pmset/systemsetup, Wake-on-LAN, optional smart plug)
```

### Why Persistent Incremental RFB Matters
- Each one-shot RFB handshake + full-frame PNG encode over LAN takes ~2-3 seconds.
- `TargetSession` (`src/runtime/target-session.ts`) keeps ONE SSH tunnel and ONE RFB connection open, requests incremental `FramebufferUpdate` rects (zero full-frame traffic when the desktop is idle), and pushes frames over SSE to the authenticated Web KVM console.
- `RfbClient` tracks every held keysym and mouse button mask; on browser blur, disconnect, or Kill Switch activation, `releaseAllInputs()` guarantees zero stuck modifiers or mouse buttons.

---

## 2. Security & Control Boundary
- **Independent Owner Authentication (`src/security/owner-session.ts`)**: `t3nokvm ui` generates a 48-hex-char ephemeral bearer token exchanged into an `HttpOnly; SameSite=Strict` cookie at `/?token=...`. Every `/api/*` endpoint rejects unauthenticated callers with `401`.
- **Kill Switch Termination**: Engaging `KILL` immediately invokes `sessionManager.killAll()`, releases all held keys/buttons, closes SSE streams, revokes active agent leases, and returns `423 Locked` on control routes.
- **Zero-Argv Keychain Unlock**: `t3nokvm-macos keychain-unlock` calls Apple's `SecKeychainUnlock` directly in Swift reading the password from stdin, preventing credential exposure in `ps` / process argv.
- **Unlock Safety Guard**: `mac_unlock_session` checks that `CGSSessionScreenIsLocked == true` or an active `SecurityAgent` / `Keychain` / `LoginWindow` prompt is present before typing the brokered password.
- **Explicit Isolated Clipboard**: `mac_clipboard` (`pull` / `push`) runs with a strict 2-second deadline completely isolated from RFB video and input, so a hung `pboard` daemon can never stall control.

---

## 3. On-Mac Self-Healing Aqua Watchdog (`com.t3nokvm.watchdog`)
- Installed reversibly into `gui/$UID` via `scripts/install-watchdog.sh` (removed via `scripts/uninstall-watchdog.sh`).
- Runs a `DispatchSourceTimer` every 2 seconds that probes `pbpaste` in an isolated subprocess with a 500ms timeout.
- After 2 consecutive probe failures, automatically restarts `pboard` (`killall -9 pboard`) and verifies recovery, preventing the `"no agent on console"` Screen Sharing stall.
- Optionally retains a LaunchAgent-owned `CGVirtualDisplay` (`3840x2160` 4K HiDPI) inside the active Aqua session (`WITH_VIRTUAL_DISPLAY=true`).
- Optionally monitors default gateway reachability (`WITH_WIFI_HEAL=true` / `--wifi-heal`) and bounces the detected macOS Wi-Fi interface (`networksetup -setairportpower <dev> off/on`) after sustained connectivity loss (default 15 misses / ~30s, 120s cooldown), paired with bounded exponential-backoff RFB auto-reconnect (`1s -> 15s`) in `TargetSession`.

---

## 4. Power, Wake, Reboot & Firmware Recovery Boundary

| Scenario | Mechanism in `t3nokvm` | Honest Hardware / OS Boundary |
| --- | --- | --- |
| Sleeping Mac on LAN | `mac_wake_on_lan` (`src/power/wol.ts` UDP port 9 magic packet) + `pmset -a womp 1` | Requires local subnet broadcast (or a LAN peer across VPN). |
| AC power loss on Mac mini / Studio / Pro | `mac_power_status` configures `pmset -a autorestart 1` + `systemsetup -setrestartfreeze on` | Does not apply to battery-powered laptops while charged. |
| Planned FileVault reboot | `mac_filevault_unlock(action="authrestart")` gated by `fdesetup supportsauthrestart` | Fails closed if the Mac reports `supportsauthrestart = false`. |
| Cold-boot FileVault unlock | `mac_filevault_unlock(action="preboot-unlock")` (Apple Silicon macOS 26 Tahoe+ `apple_ssh_and_filevault`, strict host-key option) | Pre-Tahoe (macOS <= 15) cold boots have no pre-boot SSH daemon. |
| Hard power cycle on frozen desktop kernel | Optional `mac_power_cycle` (`src/power/provider.ts`: Shelly Gen2 auto-return timer, Tasmota, Home Assistant, Generic HTTPS) with 120s cooldown | Cannot power-cycle a charged battery-powered MacBook. |
| Managed desktop Mac labs (Mac mini/Studio/Pro) | `mac_power_status` reports Apple Lights Out Management (LOM) hardware eligibility | Requires MDM enrollment + peer Mac controller on Ethernet subnet. |
| Firmware revive / restore (DFU) | Documented peer USB-C recovery (`cfgutil` / Apple Configurator / Asahi `macvdmtool`) | Requires physical USB-C data cable connected to a peer host. |
