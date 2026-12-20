# Research Synthesis: Replacing a $100 Hardware KVM for macOS AI Agents

*Compiled 2026-12-19 from primary X discussion threads, Apple developer documentation, and open-source macOS internals.*

---

## 1. Source Discussion Analysis (`x.com/theo/status/2134453103634337838`)

### Root Post & Theo's Follow-Ups
- **Root post (`@theo`, 210 replies, 11 quotes, 1.4K likes, 81.6K views):**
  > *"If I made a $100ish USB-C KVM that let your agents get 'full control' over a computer to unblock permission pop-ups in MacOS remotely through T3 Code, would you use it?"*
- **Hardware benchmark (`@theo`, `2134453406601498634`):**
  Pointed to the **GL.iNet Comet Q (GL-RMQ1)** ($118.99 USB-C single-cable pocket KVM with Wi-Fi 6, K&M, video, and external USB storage for flashing).
- **Direct trigger (`@theo` quote post `2134454089320923422`, 197 likes):**
  > *"This post inspired by remote screen control breaking on one of my Macs because the CLIPBOARD SERVICE was hanging. Man I really wish macOS was a functional operating system."*
- **Theo's 3 explicit KVM requirements (`2134473591135842415`):**
  1. Unlocking **FileVault** and **Keychain** after reboots
  2. Clicking GUI prompts you **cannot handle over SSH** (permission pop-ups, auth dialogs)
  3. **Disconnecting** without signing out and **locking Keychain again**
- **Theo's objection to basic Screen Sharing / VNC (`2134453732285063304`):**
  > *"Not until the computer is 'unlocked' in macOS"*

### Every Use Case, Concern & Proposed Alternative from Replies & Quote Posts

| Theme | Community Voices | Engineering Takeaway for `t3nokvm` |
| --- | --- | --- |
| **Protected macOS permission pop-ups** | `@pastagotsauce` ("spin around 180° 5–10 times a day to click Allow"), `@philipmassouh` ("auth popups not visible to screen recording utils") | Test & compare `CGEvent`, native RFB (`screensharingd`), and DriverKit VirtualHID (`Karabiner-DriverKit-VirtualHIDDevice`) empirically against every prompt type. |
| **Localhost / self-VNC & software remote desktop** | `@DesignGears`, `@spaceMonster`, `@ashanksundaram`, `@archodeveloper` (AmpCode remote desktop), `@theramblingfool` (Parsec), `@andrew_r` (Jump Desktop), `@alexpsouthwell` (Codex lock/unlock) | Native `screensharingd` via Apple RFB Security Type 30 works over loopback (`127.0.0.1:5900`) OR SSH tunnel with zero extra hardware and binds to `loginwindow`. |
| **Zero-exposure password brokering for Keychain** | `@just_some_dev` ("told my user password, never expose that back out, and use it for keychain") | Trusted local secret broker (`env` / `file` / Keychain / 1Password) feeds `security unlock-keychain`, `fdesetup authrestart -inputplist`, and RFB/HID unlock without ever passing secrets to the LLM. |
| **Clipboard service (`pboard`) hangs** | `@theo`, `@Fanfulladev`, `@huesofbanter` (`killall pboard`) | Decouple RFB control loop from `ServerCutText`/`ClientCutText` AND provide one-call `mac_recover_services` to kill/relaunch hung `pboard` and `screensharingd`. |
| **Headless virtual display / dummy plug** | `@imjudekim` ("double as a HDMI dummy plug at 4k120") | Persistent `CGVirtualDisplay` daemon in `t3nokvm-macos` eliminates physical HDMI dummy plugs and prevents display-collapse locks on disconnect. |
| **Owner authorization, audit trail, kill switch** | `@DarahasMuggu` ("permission pop-up is the audit trail; who approves, and how fast"), `@yoshibuild` ("big physical off switch"), `@rKaidd` ("GL.iNet WiFi driver vuln; eggs in one basket"), `@BlazerLiu` / `@jamesperkins` / `@JacobJBurrell` | Default `owner-approved` policy with time-boxed leases (`t3nokvm grant`), instant kill switch (`t3nokvm kill`), secret-redacting JSONL audit trail, and optional `autonomous-lab` mode for dedicated boxes. |
| **Tailscale & multi-machine control** | `@TheNotARubicon`, `@kay__gg`, `@C_Frank_96`, `@qingchenyuu` | First-class multi-target config supporting local loopback, LAN, SSH tunnels, and Tailscale IPs from Windows/Linux/macOS T3 Code hosts. |
| **Hardware alternatives cited** | GL.iNet Comet Q (`jclay/comet-q-hevc`), JetKVM / JetKVM Mini (with MCP: `@viper_fx`, `@anantn`), NanoKVM, PiKVM, ESP-KVM (`espkvm/espkvm`), UniFi KVM, `@alexpsouthwell` (USB-C KM without video), `@ccheever` (physical power button) | Hardware remains strictly necessary only for hard power-cycling frozen kernels, macOS Recovery/DFU OS flashing, and cold-boot FileVault on macOS < 26 or networkless hosts. |

---

## 2. Deep Technical Investigation of macOS APIs & Subsystems

### 2.1 Native macOS Screen Sharing (`screensharingd` / Apple RFB Protocol)
- macOS ships a system-privileged RFB server (`com.apple.screensharing`, TCP 5900) that binds to `loginwindow` before user login and persists across lock states.
- **Protocol**: Announces `RFB 003.889` and supports standard `RFB 003.008` clients.
- **Authentication**:
  - **Security Type 30 (`0x1E`, Apple Diffie-Hellman)**: Exchanges a 2-byte generator (notably `2` or `5` on modern macOS), 2-byte key length (e.g., 128 or 512 bytes), prime modulus, and server public key; derives a 16-byte AES-128-ECB key via `MD5(sharedSecret)` and transmits `{username[64], password[64]}` null-terminated with random padding. Requires **no** insecure legacy VNC password!
  - **Security Type 2 (`0x02`, Legacy VNC DES)**: 16-byte DES-ECB challenge with bit-reversed key bytes (supported as fallback).
- **Disconnect-lock bug (`RestoreMachineState`)**: By default, Apple Remote Management can revert machine lock state on disconnect, locking the screen and detaching the GUI Keychain session. Setting `sudo defaults write /Library/Preferences/com.apple.RemoteManagement RestoreMachineState -bool NO` prevents this.
- **Clipboard coupling (`pboard`)**: Standard GUI VNC clients sync pasteboard continuously and can freeze when macOS `pboard` wedges. Decoupling `ServerCutText`/`ClientCutText` keeps RFB frames and input flowing even when `pboard` is completely dead (`SIGSTOP`).

### 2.2 Virtual HID Devices: DriverKit vs `CoreHID` vs `CGEvent`
1. **`CGEventPost` (`CoreGraphics`)**:
   - User-space synthetic input API gated by `kTCCServiceAccessibility` / `kTCCServicePostEvent`.
   - Events carry synthetic flags (`isSynthesized`) and are historically dropped or rejected by macOS on hardened security dialogs (`SecurityAgent`, Keychain Access prompts, System Settings privacy toggles).
2. **`CoreHID` (`HIDVirtualDevice`, macOS 15+ Sequoia)**:
   - First-party Apple Swift framework capable of emitting virtual HID reports from user space.
   - **Blocker for arbitrary open-source builds**: Requires Apple's closed, restricted entitlement `com.apple.developer.hid.virtual.device` provisioned on an Apple-approved App ID. Without it, `HIDVirtualDevice(properties:)` returns `nil`. `t3nokvm-macos corehid-check` probes this transparently.
3. **DriverKit Virtual HID (`pqrs-org/Karabiner-DriverKit-VirtualHIDDevice`)**:
   - Public Domain, already **signed and notarized** by `pqrs.org`, supporting **macOS 13 Ventura through macOS 27 Golden Gate** (Apple Silicon & Intel).
   - Registers real virtual HID keyboard and pointing devices via DriverKit (`IOUserHIDEventService`) recognized by macOS identically to physical USB hardware.
   - Exposes a root-only Unix domain socket (`/Library/Application Support/org.pqrs/tmp/rootonly/karabiner_virtual_hid_device_service.sock`) with a header-only C++23 client library.
   - `t3nokvm-vhid` wraps this with closed-loop hardware relative pointer positioning (never touching `CGEventPost`) so protected prompts can be empirically compared against `rfb` and `cgevent`.

### 2.3 FileVault Unlock Over SSH
1. **macOS 26 (Tahoe) and later on Apple Silicon: Native Pre-Boot SSH FileVault Unlock (`man apple_ssh_and_filevault`)**:
   - When Remote Login is enabled, Apple Silicon Macs run a lightweight pre-boot SSH server at the FileVault lock screen.
   - Connecting over LAN or a Tailscale subnet router presents `"This system is locked. To unlock it, use a local account name and password."`
   - Supplying an authorized local account password decrypts the APFS volume via Secure Enclave and hands off to full macOS boot, eliminating hardware KVMs for cold boots on modern Apple Silicon Macs with Ethernet/Wi-Fi.
2. **macOS 13-25 (and Intel Macs): Planned Authenticated Reboot (`fdesetup authrestart`)**:
   - `sudo fdesetup authrestart -inputplist` (credentials piped over stdin, never argv) caches a one-shot FileVault unlock token for planned reboots.
   - **Hard limitation**: Does not survive unplanned power loss or hard resets on macOS < 26.

### 2.4 Keychain Lifecycle Management
- SSH sessions enter a separate `securityd` session context where `login.keychain-db` appears locked, and `codesign`/Xcode trigger modal prompts if key partition lists omit `apple-tool:,apple:,codesign:`.
- `t3nokvm` solves this at the root using:
  - `security unlock-keychain` driven via brokered stdin (never argv or LLM context)
  - `security set-keychain-settings` (no `-u/-l/-t` flags) to remove sleep/idle auto-lock
  - `security set-key-partition-list -S apple-tool:,apple:,codesign:` to eliminate signing modals

### 2.5 ScreenCaptureKit & Persistent Virtual Displays (`CGVirtualDisplay`)
- **ScreenCaptureKit (`SCScreenshotManager`)** provides fast captures in an active Aqua session with Screen Recording TCC permission, and `CGWindowListCopyWindowInfo` + `AXUIElement` detect active `SecurityAgent` / `CoreServicesUIAgent` / Keychain dialogs and their button coordinates.
- **`CGVirtualDisplay`** (used by open-source DeskPad and BetterDisplay) creates a persistent headless display without an HDMI dummy plug. Because it requires an active Aqua session, `t3nokvm` pairs it with `RestoreMachineState=NO` so disconnecting RFB never tears down the display or locks the desktop.

### 2.6 Existing Open-Source Remote Desktop Tools Evaluated
- **RustDesk / Sunshine**: Great low-latency streaming once logged in, but run in user-session context (struggle at `loginwindow` pre-login, require `.app` bundle TCC Screen Recording + Accessibility setup, and still rely on `CGEvent` for input).
- **DeskPad / SimpleDisplay**: Validate `CGVirtualDisplay` as the cleanest headless software monitor approach.
- **Karabiner-DriverKit-VirtualHIDDevice**: The only practical, notarized, open-source DriverKit virtual keyboard + mouse available to community macOS tools without waiting for private Apple entitlements.
- **libvncserver / rust-vnc / openvncviewer**: Provide verified wire references for Apple RFB Security Type 30 DH authentication.
