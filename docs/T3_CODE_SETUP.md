# Integrating `t3nokvm` with T3 Code

`t3nokvm` integrates directly with T3 Code's existing MCP server infrastructure (`stdio` transport). It works in two topologies:

1. **Local Mac**: T3 Code runs on the Mac itself -> `t3nokvm` connects to `127.0.0.1:5900` (native `screensharingd`) and local helpers.
2. **Remote Mac from Windows / Linux / another Mac** *(recommended for multi-machine T3 Code workflows)*: T3 Code runs on your main workstation (e.g., Windows or Linux) -> `t3nokvm` tunnels RFB (`127.0.0.1:5900`) and commands over SSH or Tailscale to one or more Macs!

---

## Step 1: One-Time Owner Setup on the Target Mac

On the MacBook / Mac mini you want to manage:

1. Open **System Settings > General > Sharing**:
   - Turn **Remote Login** (SSH) **ON** (allow your user account).
   - Turn **Screen Sharing** **ON** (macOS's native RFB Type 30 Diffie-Hellman auth works with your macOS username and password, with no insecure legacy VNC password required).
2. Run the bootstrap script from this repo on the Mac:
   ```bash
   ./scripts/setup-macos-host.sh
   ```
   This disables `RestoreMachineState` (fixing disconnect locks), disables `login.keychain-db` auto-lock, builds `t3nokvm-macos` (Swift helper for ScreenCaptureKit, AX prompt inspection, and `CGVirtualDisplay`), and checks macOS 26+ pre-boot FileVault SSH readiness.
3. *(Optional, for hardware-tier virtual HID testing)* Install [`Karabiner-DriverKit-VirtualHIDDevice`](https://github.com/pqrs-org/Karabiner-DriverKit-VirtualHIDDevice/releases) and build `native/macos-vhid` (see [`native/macos-vhid/README.md`](../native/macos-vhid/README.md)).

---

## Step 2: Configure `t3nokvm` on Your T3 Code Host

Build `t3nokvm` once:

```bash
npm install
npm run build
```

Initialize your target Mac profile (example for a MacBook reachable over LAN or Tailscale):

```bash
node dist/cli.js init \
  --target macbook \
  --host 192.168.1.42 \
  --user yourmacuser \
  --policy owner-approved \
  --password-env T3NOKVM_MAC_PASSWORD
```

Verify connectivity and host health:

```bash
export T3NOKVM_MAC_PASSWORD="..."   # Or store in file / 1Password / macOS Keychain
node dist/cli.js doctor --target macbook
```

---

## Step 3: Register `t3nokvm` in T3 Code MCP

Print the exact T3 Code MCP server registration payload:

```bash
node dist/cli.js print-t3-config
```

In T3 Code, register it via `t3_mcp_server_update` (or your T3 Code MCP settings UI), passing the Mac password as a stored T3 secret (`${T3NOKVM_MAC_PASSWORD}` or `{ secretRef }` from `request_secret`) so the secret is **never** exposed in prompts or conversation history:

```json
{
  "name": "t3nokvm",
  "server": {
    "enabled": true,
    "command": "node",
    "args": ["/absolute/path/to/t3nokvm/dist/cli.js", "mcp"],
    "env": {
      "T3NOKVM_MAC_PASSWORD": "${T3NOKVM_MAC_PASSWORD}"
    }
  }
}
```

---

## Step 4: Live Web KVM & Owner Approval Console (Inside T3 Code Preview or Phone)

Launch the built-in zero-dependency web console to view and click the Mac screen directly inside T3 Code's preview panel (or on your phone over Tailscale), grant/revoke agent leases with one click, heal `pboard`, and engage the instant Kill Switch:

```bash
node dist/cli.js ui --target macbook --port 4777
```

Open `http://127.0.0.1:4777` in T3 Code's browser preview panel (or pass `--host 0.0.0.0` on a private Tailscale network).

You can also install the bundled T3 Code agent skill from `skills/t3nokvm/SKILL.md` so agents automatically follow the verified unblock loop.

---

## Step 5: Owner Authorization Leases & Instant Kill Switch (CLI)

In the default `owner-approved` policy mode:
- Agents can always call read-only tools (`mac_status`, `mac_screenshot`, `mac_inspect_prompts`).
- Any mutating or protected action (`mac_click`, `mac_unlock_session`, `mac_keychain_unlock`, `mac_filevault_unlock`) is **denied** until you grant a time-boxed lease locally:

```bash
# Allow protected prompt & unlock actions on "macbook" for 15 minutes
node dist/cli.js grant --target macbook --cap all --minutes 15 --reason "Xcode build session"

# Revoke all active leases immediately
node dist/cli.js revoke

# Emergency kill switch (blocks ALL tools immediately, including observe)
node dist/cli.js kill --reason "Manual takeover"
node dist/cli.js unkill
```

---

## Step 6: Run Empirical Verification on Your MacBook

```bash
node dist/cli.js verify --target macbook --out ./verify-reports/macbook
```

Add `--include-destructive` to also run the live Lock Screen suspend + brokered unlock, `pboard` hang, and Keychain lock/unlock tests. Inspect `./verify-reports/macbook/report.md` and `report.json` for full evidence and before/after PNG artifacts.

---

## Complete MCP Tool Reference (18 Tools)

| Tool | Purpose |
| --- | --- |
| `mac_status` | Host health (`screensharingd`, `pboard`, Keychain, FileVault, active prompts, policy/kill switch) |
| `mac_screenshot` | PNG capture over native RFB (works at Lock Screen/LoginWindow) or ScreenCaptureKit |
| `mac_inspect_prompts` | Detect open `SecurityAgent`, TCC, Keychain, and System Settings prompts + AX button coords |
| `mac_click` / `mac_move` / `mac_scroll` | Pointer actions routed via `rfb`, `driverkit`, or `cgevent` (auto-scales Retina coords) |
| `mac_type` / `mac_key` | Keyboard text & macOS shortcuts (`cmd+space`, `escape`, `return`) |
| `mac_unlock_session` | Zero-exposure brokered unlock for Lock Screen, LoginWindow, or `SecurityAgent` (with safety guard) |
| `mac_keychain_unlock` | Brokered `login.keychain-db` unlock (zero-argv Swift stdin) + auto-lock & partition-list hardening |
| `mac_filevault_unlock` | Status, macOS 26+ Apple Silicon pre-boot SSH unlock, or `fdesetup authrestart` |
| `mac_recover_services` | Restart hung `pboard` / `screensharingd`, set `RestoreMachineState=NO`, start `caffeinate` |
| `mac_virtual_display` | Manage persistent headless `CGVirtualDisplay` (replaces HDMI dummy plugs) |
| `mac_clipboard` | Explicit, 2-second timeout-isolated clipboard push/pull (never stalls RFB) |
| `mac_wake_on_lan` | Send UDP Wake-on-LAN magic packets to wake a sleeping Mac |
| `mac_power_status` | Inspect/configure `pmset autorestart`, `womp`, `restartfreeze`, and Apple LOM eligibility |
| `mac_power_cycle` | Optional smart-plug hard power cycle (Shelly Gen2, Tasmota, Home Assistant) with 120s cooldown |
| `mac_verify_prompts` | Run the empirical verification harness and write Markdown + JSON evidence reports |
