# Empirical macOS Protected Prompt & Capability Matrix

> **Honesty Policy**: `nokvm` does **not** assume which protected macOS prompts accept remote input without live evidence. Rows below explicitly distinguish **engineering expectation** from **live macOS verification status**. Run `nokvm verify --target <mac>` on a real Mac to populate empirical results and generate `report.md` + `report.json` with screenshots and pixel diffs.

## 1. Protected Permission Prompts & System UI Matrix

| Prompt / Scenario | Target Process / Layer | `cgevent` (`CGEventPost`) | `rfb` (`screensharingd`) | `driverkit` (Karabiner VirtualHID) | Physical USB-C KVM | Live macOS Test Status |
| --- | --- | --- | --- | --- | --- | --- |
| Standard app UI (Finder, Terminal, IDE) | Normal Aqua app | Expected: Pass | Expected: Pass | Expected: Pass | Pass | *Pending live Mac run* |
| TCC Privacy Consent (`Allow` / `Don't Allow`, Automation, Local Network, Contacts) | `CoreServicesUIAgent` / `UserNotificationCenter` | Expected: **Blocked / Ignored** | To verify empirically | Expected: **Pass** (hardware HID) | Pass | *Pending live Mac run* |
| Keychain Access Modal (`Always Allow` / `Allow` / `Deny`) | `SecurityAgent` / Keychain | Expected: **Blocked** (synthetic event rejected) | To verify empirically (also eliminated via `set-key-partition-list`) | Expected: **Pass** (hardware HID) | Pass | *Pending live Mac run* |
| Admin Auth Password Sheet (`osascript ... with administrator privileges`) | `SecurityAgent` / `AuthorizationHost` | Expected: **Blocked** (Secure Input) | To verify empirically (visibility + input) | Expected: **Pass** (hardware HID) | Pass | *Pending live Mac run* |
| System Settings -> Privacy & Security Toggle (Accessibility, Screen Recording, FDA) | `System Settings` + `SecurityAgent` | Expected: **Blocked** | To verify empirically | Expected: **Pass** (toggle + auth sheet) | Pass | *Pending live Mac run* |
| Lock Screen (`CGSession -suspend` / display sleep) | `ScreenSaverEngine` / `loginwindow` | Expected: **Blocked** | Expected: **Pass** (RFB attaches to lock screen) | Expected: **Pass** | Pass | *Pending live Mac run* |
| Post-Reboot `loginwindow` (before any user logs in) | `loginwindow` | Expected: **Blocked** (no user session) | Expected: **Pass** (`screensharingd` system daemon) | Expected: **Pass** (system dext + root daemon) | Pass | *Pending live Mac run* |
| Disconnect without signing out / locking Keychain | `com.apple.RemoteManagement` + `securityd` | N/A | Expected: **Pass** (with `RestoreMachineState=NO` + `set-keychain-settings`) | N/A | Pass | *Pending live Mac run* |
| Hung Clipboard Daemon (`pboard` frozen via `SIGSTOP`) | `pboard` / `ScreenSharingAgent` | N/A | Expected: **Pass** (RFB client decouples `ServerCutText` + `mac_recover_services` restarts `pboard`) | N/A | Pass | *Pending live Mac run* |
| Headless Virtual Monitor (no HDMI dummy plug) | `CGVirtualDisplay` (`nokvm-macos`) | N/A | Expected: **Pass** (active Aqua session) | N/A | Pass (HDMI/DP EDID) | *Pending live Mac run* |
| FileVault Planned Reboot | `fdesetup authrestart` | N/A | Expected: **Pass** (stdin plist, macOS 13–27) | N/A | Pass | *Pending live Mac run* |
| FileVault Cold Boot / Power Loss Unlock | `apple_ssh_and_filevault` | N/A | Expected: **Pass on Apple Silicon macOS 26+ Tahoe** over Ethernet/Wi-Fi; **Blocked on macOS < 26** | N/A | Pass | *Pending live Mac run* |

*Note: All core protocol, cryptographic (Apple RFB Type 30 DH generators 2 & 5, VNC Type 2 DES), clipboard-isolation, policy/kill-switch, and MCP server integration tests pass locally (`npm test`, 15/15).*

---

## 2. Explicit Remaining Limitations vs. a Physical Hardware KVM

Even with native RFB, DriverKit Virtual HID, `CGVirtualDisplay`, and macOS 26+ pre-boot SSH FileVault unlock, a purely software solution has **hard physical boundaries** that only external hardware can cross:

1. **Cold-Boot FileVault on macOS < 26 (or Intel Macs, or Pre-Boot Without Network)**
   - Before macOS 26 (Tahoe) on Apple Silicon, no SSH daemon runs in the FileVault pre-boot environment. After an unexpected power outage, you need either physical access, macOS 26+ pre-boot SSH, FileVault disabled on a dedicated lab machine, or a physical KVM.
2. **macOS Recovery Mode (`1TR`), Startup Options, DFU, and USB Mass-Storage OS Flashing**
   - Booting into Startup Options (holding the power button on Apple Silicon), interacting with Recovery OS, or mounting an ISO/installer over USB mass storage (one feature Theo noted on the GL.iNet Comet Q) requires hardware.
3. **Total Kernel Panic / Frozen Network Stack / Physical Power Cycling**
   - If the macOS kernel panics or networking dies completely, SSH and RFB are unreachable. Remote hard power-cycling requires external hardware (e.g., a $15 Wi-Fi/Zigbee smart plug with `pmset autorestart 1`, or a KVM with ATX/power-button actuation).
4. **One-Time Physical Bootstrap**
   - Enabling Remote Login, Screen Sharing, and approving `Karabiner-DriverKit-VirtualHIDDevice` in System Settings must be performed once physically by the owner. This is intentional: macOS preserves owner authority so no remote software can silently backdoor a fresh Mac.
5. **Biometric / Secure Enclave Physical Presence Prompts**
   - Touch ID, Apple Pay, and hardware-presence Passkey prompts require physical biometric or power-button double-press (note that a USB-C hardware KVM cannot press Touch ID either; both rely on macOS's password fallback where offered).
