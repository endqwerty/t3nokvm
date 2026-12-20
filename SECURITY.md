# Security Policy

`t3nokvm` is designed to solve macOS remote control and permission-prompt friction for AI agents **without** weakening macOS security boundaries or leaking credentials to models.

## Trust Boundary & Threat Model

Be honest about what OS isolation boundary you are running in. Software policy controls are only as strong as the OS privilege boundary separating the AI agent from the owner:

| Deployment Model | Who Controls Policy & Secrets | What It Protects Against | Honest Residual Risk |
| --- | --- | --- | --- |
| **1. Same-User Mode** (agent + MCP server + owner CLI run as the same OS user) | Same OS UID owns `~/.config/t3nokvm/`, `leases.json`, `KILL`, and shell access | Accidental or prompt-injected MCP tool misuse (fail-closed prompt escalation, AX focus verification before password typing, scoped leases, no password in model context/argv) | A compromised agent with arbitrary local shell execution under the same UID can read user-readable files or modify user-owned state. TTY and Touch ID gates raise the bar against casual CLI calls, but same-UID isolation is not a hard kernel boundary. |
| **2. Separated Owner Boundary** (`sudo ./scripts/install-owner-boundary.sh` + separate agent OS user + macOS Touch ID) | Root-owned `/var/db/t3nokvm` (`0755`), Ed25519 private signing key `owner.key` (`0400`), Ed25519 public verification key `owner.pub` (`0644`), signed `leases.json` (`0644`), root-owned `/var/db/t3nokvm/KILL`, and `LocalAuthentication` Touch ID (`t3nokvm-macos authorize-owner`) | Unprivileged agent processes can verify `leases.json` with `owner.pub` without holding signing capability, cannot forge or edit `leases.json` (Ed25519 verification fails closed), cannot delete `/var/db/t3nokvm/KILL`, cannot self-grant leases without owner TTY/Touch ID, and cannot scrape Web UI tokens from stdout | Still shares the macOS host kernel and network stack with the managed Mac. If the target Mac's OS or network stack locks up completely, software control stops until connectivity or OS watchdog recovers. |
| **3. Physical Out-of-Band Hardware KVM** (USB-C / HDMI + Ethernet KVM) | Physically separate microcontroller on an independent power/network domain | Survives dead macOS networking, kernel panics, Recovery Mode (`1TR`), and pre-boot screens on macOS 15 or older | Requires dedicated hardware, cabling, and still needs its own network/authentication security. |

## Core Safeguards

1. **No TCC Database Tampering or SIP Bypass**
   - `t3nokvm` never disables SIP, never modifies `TCC.db` directly, and never exploits OS vulnerabilities.
   - Initial host enablement (Remote Login, Screen Sharing, optional DriverKit system extension) requires explicit one-time physical owner consent on the Mac.

2. **Server-Side, Fail-Closed Protected Prompt Enforcement**
   - MCP input tools (`mac_click`, `mac_move`, `mac_scroll`, `mac_type`, `mac_key`) do not accept any agent-supplied `isProtectedPrompt` flag.
   - Before every input action, the server runs prompt inspection strictly server-side. If a protected prompt (`SecurityAgent`, `CoreServicesUIAgent`, `UserNotificationCenter`, `loginwindow`, Keychain, System Settings Privacy) is active **or** prompt inspection errors / returns unavailable, the server fails closed and escalates ALL input tools to require an active `protected-prompt` lease.

3. **AX Focus Verification & Zero-Argv Secret Brokering**
   - `mac_unlock_session` refuses to type the brokered login password merely because an auth window exists somewhere on screen. Typing is permitted ONLY when `CGSSessionScreenIsLocked == true` **or** `t3nokvm-macos inspect-focus` succeeds and confirms `ownedByProtectedAuth === true && isSecureTextField === true`. If focus cannot be verified, it fails closed.
   - `mac_keychain_unlock` strictly requires the native zero-argv stdin helper (`t3nokvm-macos keychain-unlock` -> `SecKeychainUnlock`) and refuses any `security unlock-keychain -p` CLI-argument fallback so passwords never appear in `ps` / argv.
   - Generated configs (`print-t3-config`, `init`) avoid environment-variable secrets and recommend macOS Keychain or `chmod 0600` secret files. `t3nokvm doctor` and `mac_status` warn whenever `env` secrets or loose file permissions are detected.

4. **Strict Transport & RFB Anti-Downgrade**
   - `sshHostKeyStrict` defaults to `true` (`StrictHostKeyChecking=yes`). Pre-boot FileVault SSH unlock unconditionally refuses to run when `sshHostKeyStrict` is `false`.
   - RFB connections require Apple Diffie-Hellman (Security Type 30) by default and reject downgrades to Security Type 1 (`None`) or Type 2 (`VNC DES`) unless `rfbAllowInsecureAuth: true` is explicitly configured.

5. **Scoped Owner Leases, Biometric/TTY Gating & Loopback-Only Web Console**
   - Both CLI `t3nokvm grant` and Web UI `/api/grant` reject wildcard `"all"`, require explicit individual capabilities, and enforce a 60-minute maximum TTL.
   - `t3nokvm grant` and `t3nokvm unkill` require an interactive TTY (unless a valid `T3NOKVM_OWNER_AUTH_TOKEN` matching `owner.key` is provided) and invoke macOS `LocalAuthentication` (`t3nokvm-macos authorize-owner`, Touch ID / device password) when installed.
   - `t3nokvm ui` binds to loopback (`127.0.0.1`, `::1`, `localhost`) by default, refuses plain HTTP on non-loopback hosts unless `--unsafe-allow-non-loopback` is passed, and refuses to print raw owner tokens to non-TTY stdout unless `--token-file <path>` (`0600`) is provided.
   - When an owner keypair is configured (`/var/db/t3nokvm/owner.key` `0400` + `/var/db/t3nokvm/owner.pub` `0644`, or `T3NOKVM_OWNER_KEY_FILE` / `T3NOKVM_OWNER_PUBLIC_KEY_FILE`), `leases.json` is signed with Ed25519 (with symmetric HMAC-SHA256 fallback if a raw hex key is supplied). Unprivileged verifiers only need `owner.pub`, and unsigned, downgraded, or modified lease files fail closed.
   - Both the local `KILL` file and the root-owned system kill file (`/var/db/t3nokvm/KILL` or `T3NOKVM_SYSTEM_KILL_FILE`) are checked on every action.

## Reporting a Vulnerability

Please open a private security advisory on GitHub or email the maintainer directly before disclosing publicly.
