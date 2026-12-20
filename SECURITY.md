# Security Policy

`t3nokvm` is designed to solve macOS remote control and permission-prompt friction for AI agents **without** weakening macOS security boundaries or leaking credentials to models.

## Threat Model & Core Safeguards

1. **No TCC Database Tampering or SIP Bypass**
   - `t3nokvm` never disables SIP, never modifies `TCC.db` directly, and never exploits OS vulnerabilities.
   - Initial host enablement (Remote Login, Screen Sharing, optional DriverKit system extension) requires explicit one-time physical owner consent on the Mac.

2. **Owner-Authorized Policy Modes**
   - `observe`: Read-only screenshots, health, prompt inspection, and status checks.
   - `standard`: Allows non-elevated UI control and service recovery; blocks protected prompts, unlocks, Keychain, and FileVault without an owner lease.
   - `owner-approved` *(default)*: Requires an explicit, time-boxed owner capability lease (`t3nokvm grant --target mac --cap protected-prompt --minutes 15`) created locally by the owner.
   - `autonomous-lab`: Intended strictly for dedicated, isolated lab Macs. Must be enabled manually in `~/.config/t3nokvm/config.json`; agents cannot self-escalate policy mode.

3. **Zero-Exposure Secret Brokering**
   - Passwords for macOS login, RFB/Screen Sharing, Keychain unlock, and FileVault unlock are referenced by pointer (`env`, `file`, macOS `keychain`, or 1Password `op://`).
   - Resolved secrets stay strictly inside the local trusted process, are never passed as MCP tool arguments, never returned to the LLM, never logged in `audit.jsonl`, and never passed via shell command-line arguments visible in `ps`.

4. **Instant Local Kill Switch**
   - Run `t3nokvm kill` (or create `~/.config/t3nokvm/KILL`) at any time to immediately halt all agent access and revoke every active lease.

5. **Loopback / SSH-Tunneled Transport**
   - Never expose TCP port 5900 (RFB/Screen Sharing) to the public internet.
   - `t3nokvm` defaults to SSH local port forwarding (`ssh -L 127.0.0.1:<ephemeral>:127.0.0.1:5900`) or private Tailscale networks.

## Reporting a Vulnerability

Please open a private security advisory on GitHub or email the maintainer directly before disclosing publicly.
