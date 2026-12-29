# Architecture (`t3nokvm` v0.3.0)

`t3nokvm` replaces a $100 USB-C hardware KVM for macOS AI agents with a persistent, owner-authorized software control plane integrated directly into T3 Code's MCP infrastructure.

---

## 1. CLI and MCP

```text
           CLI or MCP over stdio
                         │
          Policy engine and kill switch
          Secret broker and audit log
                         │
          Local RFB or owner-enabled SSH
                         ▼
           macOS Target (Apple Silicon / Intel)
        ├── screensharingd (RFB 003.889 Type 30 DH + AES-128-ECB)
        ├── t3nokvm-macos (ScreenCaptureKit, AXUIElement, SecKeychainUnlock stdin,
        │                  CGVirtualDisplay, Aqua pboard Watchdog LaunchAgent)
        ├── Optional t3nokvm-vhid (Karabiner-DriverKit-VirtualHIDDevice)
        └── Power / Boot layer (fdesetup authrestart, Tahoe pre-boot SSH,
                                pmset/systemsetup, Wake-on-LAN, optional smart plug)
```

### RFB connection reuse
`RfbPool` in [rfb-pool.ts](../src/transport/rfb-pool.ts) runs MCP actions one at a time per target. Before reusing a connection, it checks that the target configuration still matches and the Mac responds. If either check fails, it opens a new connection for that action. If an action fails, the pool closes the connection and returns the error. The next action starts a new connection. The pool never replays failed input.

The pool closes idle connections after two minutes and checks the kill switch every 500 ms. CLI commands and `mac_verify_prompts` use one-shot connections.

---

## 2. Security & Control Boundary
- `t3nokvm kill` writes the local kill file and, when permitted, the system kill file. The MCP connection pool checks for the kill switch independently.
- **Zero-Argv Keychain Unlock**: `t3nokvm-macos keychain-unlock` calls Apple's `SecKeychainUnlock` directly in Swift reading at most 4096 bytes from stdin, stripping one trailing line terminator and zeroing the password buffer after use, preventing credential exposure in `ps` / process argv.
- **Unlock Safety Guard**: `mac_unlock_session` permits typing the brokered password only when `CGSSessionScreenIsLocked == true` or `t3nokvm-macos inspect-focus` reports `available`, `verifiedCodeSignature`, `ownedByProtectedAuth`, and `isSecureTextField`. Protected auth ownership requires an Apple-anchored `SecCode` check, an allowlisted Apple bundle identifier, and an executable path under `/System/Library/`; prompt presence alone is not sufficient, and focus is re-checked before injection. When the helper is missing or has no Accessibility permission, as over SSH, the same check passes only if the process holding secure keyboard input (`kCGSSessionSecureInputPID`) is frontmost, Apple-signed, on that allowlist and under `/System/Library/`.
- **Explicit Isolated Clipboard**: `mac_clipboard` (`pull` / `push`) runs with a strict 2-second deadline completely isolated from RFB video and input, so a hung `pboard` daemon can never stall control.

---

## 3. On-Mac Self-Healing Aqua Watchdog (`com.t3nokvm.watchdog`)
- Installed reversibly into `gui/$UID` via `scripts/install-watchdog.sh` (removed via `scripts/uninstall-watchdog.sh`).
- Runs a `DispatchSourceTimer` with its first probe 1 second after startup and then every 2 seconds, probing `pbpaste` in an isolated subprocess with a 500ms timeout.
- After 2 consecutive probe failures, restarts `pboard` (`killall -9 pboard`), sleeps 0.6s, and verifies recovery with a 1s post-probe. Recovery typically takes roughly 4 to 5 seconds from freeze; there is no 2-second guarantee.
- Optionally retains a LaunchAgent-owned `CGVirtualDisplay` (`3840x2160` 4K HiDPI) inside the active Aqua session (`WITH_VIRTUAL_DISPLAY=true`).
- The optional Wi-Fi watchdog (`WITH_WIFI_HEAL=true` or `--wifi-heal`) restarts the Wi-Fi interface after sustained loss of gateway connectivity. It runs independently of the MCP connection pool.

---

## 4. Power, Wake, Reboot & Firmware Recovery Boundary

| Scenario | Mechanism in `t3nokvm` | Honest Hardware / OS Boundary |
| --- | --- | --- |
| Sleeping Mac on LAN | `mac_wake_on_lan` (`src/power/wol.ts` UDP port 9 magic packet) + `pmset -a womp 1` | Requires local subnet broadcast (or a LAN peer across VPN). |
| AC power loss on Mac mini / Studio / Pro | `mac_power_status` configures `pmset -a autorestart 1` + `systemsetup -setrestartfreeze on` | Does not apply to battery-powered laptops while charged. |
| Planned FileVault reboot | `mac_filevault_unlock(action="authrestart")` gated by `fdesetup supportsauthrestart` | Fails closed if the Mac reports `supportsauthrestart = false`. |
| Cold-boot FileVault unlock | `mac_filevault_unlock(action="preboot-unlock")` (Apple Silicon macOS 26 Tahoe+ `apple_ssh_and_filevault`, strict host-key option) | Pre-Tahoe (macOS <= 15) cold boots have no pre-boot SSH daemon. |
| Hard power cycle on frozen desktop kernel | Optional `mac_power_cycle` (`src/power/provider.ts`: Shelly Gen2, Tasmota, Home Assistant, `generic-http` webhook with receiver-managed restore) with 120s cooldown | Cannot power-cycle a charged battery-powered MacBook. |
| Managed desktop Mac labs (Mac mini/Studio/Pro) | `mac_power_status` reports Apple Lights Out Management (LOM) hardware eligibility | Requires MDM enrollment + peer Mac controller on Ethernet subnet. |
| Firmware revive / restore (DFU) | Documented peer USB-C recovery (`cfgutil` / Apple Configurator / Asahi `macvdmtool`) | Requires physical USB-C data cable connected to a peer host. |
