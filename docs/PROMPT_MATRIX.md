# Empirical macOS Protected Prompt & Capability Matrix

> **Verified Live Hardware Environment (2026-12-19)**: Apple Silicon MacBook Air (`arm64`), **macOS 15.7.4 Sequoia (Build 24G517)**, **SIP Enabled**, **FileVault Enabled**, controlled remotely from a Windows 11 host over LAN + SSH-tunneled Apple RFB `003.889` (Security Type 30 Diffie-Hellman). Zero external KVM hardware and zero third-party kernel/DriverKit extensions installed.

## 1. Live Empirical Results: Protected Permission Prompts & System UI

| Prompt / Scenario | Target Process / Layer | `cgevent` (`CGEventPost`) | `rfb` (Native `screensharingd`) | `driverkit` (Optional Karabiner VHID) | Physical USB-C KVM | Empirical Evidence (macOS 15.7.4) |
| --- | --- | --- | --- | --- | --- | --- |
| **Apple RFB Type 30 DH Capture & Control** | `screensharingd` (`RFB 003.889`) | N/A | **PASS** | N/A | Pass | Connected from Windows to MacBook Air, captured `2940x1912` Retina PNG (secType=30). Confirmed RFB `PointerEvent` uses 2x framebuffer coords while Quartz/AX uses 1x logical (`1470x956`); `t3nokvm` now auto-scales logical -> framebuffer. |
| **`SecurityAgent` Admin Auth Prompt (Password + OK)** | `SecurityAgent` (`osascript ... with administrator privileges`) | **BLOCKED** (Escape ignored; `AXUIElement` buttons hidden `[]`) | **PASS** | Optional (unneeded when RFB active) | Pass | Visible in **both** RFB and `ScreenCaptureKit`. Zero-exposure brokered password + Return via RFB dismissed dialog and executed `echo T3NOKVM_ADMIN_SUCCESS`. |
| **`SecurityAgent` Mouse Click (`Cancel`)** | `SecurityAgent` | **BLOCKED** (click at `(675, 451)` ignored) | **PASS** | Optional | Pass | RFB click at framebuffer `(1350, 902)` dismissed dialog immediately. |
| **TCC Privacy Consent (`Allow` / `Don't Allow`)** | `UserNotificationCenter` (Contacts access prompt) | **BLOCKED** (click on "Don't Allow" at `(675, 324)` ignored) | **PASS** | Optional | Pass | RFB click on "Don't Allow" at framebuffer `(1350, 648)` dismissed dialog immediately. |
| **Keychain Access Modal (`Always Allow` / `Deny` / `Allow`)** | `SecurityAgent` (`SecItemCopyMatching` on `-T ""` item) | **BLOCKED** (both Escape and click on `Deny` ignored) | **PASS** | Optional | Pass | RFB accepted brokered password entry and RFB click on `Deny` at `(1596, 710)` dismissed modal immediately. |
| **System Settings -> Privacy & Security Toggle + Touch ID Fallback** | `System Settings` + Touch ID `"Use Password..."` sheet | **BLOCKED** | **PASS** | Optional | Pass | RFB clicked Accessibility toggle, triggered Touch ID `"Privacy & Security is trying to unlock system settings"` sheet, accepted `Return` on `"Use Password..."` + brokered password + `Return` to authenticate and dismiss. |
| **Lock Screen Capture & Zero-Exposure Unlock** | `loginwindow` / Lock Screen (`SACLockScreenImmediate`) | **BLOCKED** | **PASS** | Optional | Pass | Confirmed `CGSSessionScreenIsLocked = true`, captured live `2940x1912` Lock Screen via RFB, unlocked via zero-exposure brokered RFB input, confirmed `CGSSessionScreenIsLocked = false`. |
| **Hung Clipboard Daemon (`pboard`) Immunity & Recovery** | `pboard` (`killall -STOP pboard`) | N/A | **PASS** | N/A | Pass | Confirmed `pboardHealthy=false` during `SIGSTOP`, RFB still captured `2940x1912` without stalling, `mac_recover_services` restarted `pboard` and restored `pboardHealthy=true` without reboot. |
| **Keychain Brokered Unlock & Disconnect Retention** | `securityd` + `com.apple.RemoteManagement` | N/A | **PASS** | N/A | Pass | Brokered `security unlock-keychain` read protected item (`SSH_KC_OK`) with zero password exposure. With `RestoreMachineState=NO`, RFB disconnect kept `CGSSessionScreenIsLocked = false`. *(macOS nuance: each independent SSH login gets its own `securityd` audit session, so SSH commands touching Keychain should unlock in the same shell or Aqua session.)* |
| **Persistent 4K Headless Virtual Monitor (No HDMI Plug)** | `CGVirtualDisplay` (`t3nokvm-macos`) | N/A | **PASS** | N/A | Pass (EDID) | `t3nokvm-macos virtual-display --width 1920 --height 1080 --hidpi` enumerated `T3NoKVM Virtual Display` (`displayID: 4`, `3840 x 2160` 4K UHD Retina) in `SPDisplaysDataType`. |
| **`CoreHID` (`HIDVirtualDevice`, macOS 15+)** | `CoreHID.framework` | N/A | **BLOCKED** for unentitled OSS | Use RFB or Karabiner instead | N/A | Empirically verified on both GitHub `macos-15` runner and MacBook Air 15.7.4: `sdkAvailable: true, virtualDeviceInitialized: false` without Apple's restricted `com.apple.developer.hid.virtual.device` entitlement. |
| **FileVault Planned Reboot** | `fdesetup authrestart` | N/A | Supported (macOS 13-27) | N/A | Pass | Confirmed `FileVault is On.` on macOS 15.7.4 (`prebootSshSupported: false`; macOS 26 Tahoe+ adds native Apple Silicon pre-boot SSH unlock via `apple_ssh_and_filevault`). |

### Key Takeaway
**Native macOS Screen Sharing (`screensharingd` via Apple RFB Security Type 30) defeated every `CGEvent` synthetic-input restriction we tested on macOS 15.7.4 Sequoia with SIP and FileVault enabled, requiring zero external hardware and zero third-party DriverKit extensions.**

Two real-hardware engineering findings baked directly into `t3nokvm`:
1. **Automatic Retina Coordinate Scaling**: Apple's RFB `PointerEvent` operates in physical framebuffer pixels (`2940x1912`) while `AXUIElement`/`CGWindowBounds`/`CGEvent` operate in logical points (`1470x956`). `t3nokvm` automatically scales logical coordinates to framebuffer pixels for RFB.
2. **Brokered Unlock Safety Guard**: `mac_unlock_session` verifies that `CGSSessionScreenIsLocked == true` or an active `SecurityAgent` / `Keychain` / `LoginWindow` auth dialog is present before typing the brokered password, preventing accidental password entry into a focused chat or editor window.

---

## 2. Explicit Remaining Limitations vs. a Physical Hardware KVM

Even with every interactive macOS prompt solved in pure software, a purely software solution has **hard physical boundaries** that only external hardware can cross:

1. **Cold-Boot FileVault on macOS < 26 (or Intel Macs, or Pre-Boot Without Network)**
   - Before macOS 26 (Tahoe) on Apple Silicon, no SSH daemon runs in the FileVault pre-boot environment. After an unexpected power outage on macOS 15 or older, you need physical access, macOS 26+ pre-boot SSH, FileVault disabled on a dedicated lab machine, or a physical KVM.
2. **macOS Recovery Mode (`1TR`), Startup Options, DFU, and USB Mass-Storage OS Flashing**
   - Holding the power button for Startup Options, interacting with Recovery OS, or mounting a bootable installer ISO over USB mass storage requires hardware.
3. **Total Kernel Panic / Frozen Network Stack / Physical Power Cycling**
   - If the macOS kernel panics or networking dies completely, SSH and RFB are unreachable. Remote hard power-cycling requires external hardware (for example, a $15 smart plug paired with `pmset autorestart 1`, or a hardware KVM with power actuation).
4. **One-Time Physical Bootstrap**
   - Enabling Remote Login and Screen Sharing must be performed once physically by the owner. This is intentional: macOS preserves owner authority so no remote software can silently backdoor a fresh Mac.
5. **Biometric / Hardware-Presence-Only Prompts**
   - Touch ID prompts with no password fallback (Apple Pay, hardware-presence Passkeys) require physical biometric presence (note that a USB-C hardware KVM cannot press Touch ID either; both rely on macOS's `"Use Password..."` fallback where offered).
