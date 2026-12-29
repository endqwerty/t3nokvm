# Security Policy

`t3nokvm` is designed to solve macOS remote control and permission-prompt friction for AI agents **without** weakening macOS security boundaries or leaking credentials to models.

## Trust Boundary & Threat Model

Be honest about what OS isolation boundary you are running in. Software policy controls are only as strong as the OS privilege boundary separating the AI agent from the owner:

| Deployment Model | Who Controls Policy & Secrets | What It Protects Against | Honest Residual Risk |
| --- | --- | --- | --- |
| **1. Same-User Mode** (agent + MCP server + owner CLI run as the same OS user) | Same OS UID owns `~/.config/t3nokvm/`, `leases.json`, `KILL`, and shell access | Accidental or prompt-injected MCP tool misuse (fail-closed prompt escalation, `SecCode`-verified AX focus before password typing, scoped leases, no password in model context/argv) | A compromised agent with arbitrary local shell execution under the same UID can read user-readable files or modify user-owned state. TTY and Touch ID gates raise the bar against casual CLI calls, but same-UID isolation is not a hard kernel boundary. Also, `standard` policy mode allows raw `input` without a lease, so it is not a safe default for autonomous agents. |
| **2. Separated Owner Boundary** (`sudo ./scripts/install-owner-boundary.sh` + separate agent OS user + macOS Touch ID) | Root-owned `/var/db/t3nokvm` (`0755`), root-owned `policy.json` (pins `policyMode` and key/lease/audit/kill paths so user config/env cannot override them), Ed25519 private signing key `owner.key` (`0400`), Ed25519 public verification key `owner.pub` (`0644`), signed `leases.json`, root-owned `/var/db/t3nokvm/KILL`, and `LocalAuthentication` device-owner auth (`t3nokvm-macos authorize-owner`) | Unprivileged agent processes can verify `leases.json` with `owner.pub` without holding signing capability, cannot forge or edit `leases.json` (Ed25519 verification fails closed), cannot modify root-owned `policy.json` or delete `/var/db/t3nokvm/KILL`, cannot self-grant leases through the CLI without owner TTY/Touch ID (or a configured root-owned owner auth token file) | Still shares the macOS host kernel and network stack with the managed Mac. If the target Mac's OS or network stack locks up completely, software control stops until connectivity or OS watchdog recovers. |
| **3. Physical Out-of-Band Hardware KVM** (USB-C / HDMI + Ethernet KVM) | Physically separate microcontroller on an independent power/network domain | Survives dead macOS networking, kernel panics, Recovery Mode (`1TR`), and pre-boot screens on macOS 15 or older | Requires dedicated hardware, cabling, and still needs its own network/authentication security. |

## Core Safeguards

1. **No TCC Database Tampering or SIP Bypass**
   - `t3nokvm` never disables SIP, never modifies `TCC.db` directly, and never exploits OS vulnerabilities. One script is an exception: `scripts/setup-ci-desktop.sh` prepares throwaway CI machines, where nobody can turn on Screen Sharing by hand. It adds two rows to `TCC.db` and refuses to run unless `CI=true`.
   - Initial host enablement (Remote Login, Screen Sharing, optional DriverKit system extension) requires explicit one-time physical owner consent on the Mac.

2. **Server-Side, Fail-Closed Protected Prompt Enforcement**
   - MCP input tools (`mac_click`, `mac_move`, `mac_scroll`, `mac_type`, `mac_key`) do not accept any agent-supplied escalation flag; prompt inspection is strictly server-side.
   - Before every input action, the server runs prompt inspection strictly server-side. Protected prompt owners are verified with Apple-anchored `SecCode` signatures and an allowlist of Apple system bundle identifiers under `/System/Library/`, not display names. If a protected prompt (`SecurityAgent`, `CoreServicesUIAgent`, `UserNotificationCenter`, `loginwindow`, Keychain, System Settings Privacy) is active **or** prompt inspection errors / returns unavailable, the server fails closed and escalates ALL input tools to require an active `protected-prompt` lease.
   - Honest limit: this prompt inspection is a preflight check over the control channel; it is not an atomic kernel-level gate against a prompt that appears in the race window during input delivery. Use `owner-approved` for autonomous agents so raw input requires an explicit lease.

3. **AX Focus Verification & Zero-Argv Secret Brokering**
   - `mac_unlock_session` refuses to type the brokered login password merely because an auth window exists somewhere on screen. Typing is permitted ONLY when `CGSSessionScreenIsLocked == true` **or** `t3nokvm-macos inspect-focus` succeeds and reports `available === true`, `verifiedCodeSignature === true`, `ownedByProtectedAuth === true`, and `isSecureTextField === true`. `ownedByProtectedAuth` requires an Apple-anchored `SecCode` validity check, an allowlisted Apple signing identifier, and an executable path under `/System/Library/`; any error fails closed. Prompt presence alone is not sufficient, and focus is re-checked immediately before injection.
   - `mac_keychain_unlock` strictly requires the native zero-argv stdin helper (`t3nokvm-macos keychain-unlock` -> `SecKeychainUnlock`, bounded 4096-byte stdin, single line-terminator strip, zeroed password buffer) and refuses any `security unlock-keychain -p` CLI-argument fallback so passwords never appear in `ps` / argv. `security set-key-partition-list` remains a manual interactive step and is never run with a password argument on your behalf.
   - Generated configs (`print-t3-config`, `init`) avoid environment-variable secrets and recommend macOS Keychain or a `0600` secret file (POSIX modes are advisory on Windows; use appropriate ACLs). `init` stores a secret file reference but does not create the secret file; create it with hidden stdin input (`read -r -s`) so the password never enters shell history or argv. `t3nokvm doctor` and `mac_status` warn whenever `env` secrets or loose file permissions are detected.
   - `mac_app_login` types a saved app password only while the app in front holds secure keyboard input and satisfies the code-signing requirement the owner enrolled with `t3nokvm app-login add`. The check runs again right before typing. Without Accessibility permission the helper cannot name the exact field, so the guarantee is per app, not per field.
   - Honest limit: after typing, the app has the password. An app with a "show password" button can put it on screen, where the agent can see it in a screenshot. Browsers are refused at enrollment, because their signature does not say which website a field belongs to; an app that shows web pages without registering for web links has the same problem and is not detected, so do not enroll one.

   - A verified prompt is genuine, but any program can open one. When macOS names that program in its log, `mac_unlock_session` returns it as `requestedBy` and the audit log records it. This is information after the fact and never blocks.

4. **Strict Transport & RFB Anti-Downgrade**
   - `sshHostKeyStrict` defaults to `true` (`StrictHostKeyChecking=yes`). Pre-boot FileVault SSH unlock unconditionally refuses to run when `sshHostKeyStrict` is `false`.
   - RFB connections require Apple Diffie-Hellman (Security Type 30) by default and reject downgrades to Security Type 1 (`None`) or Type 2 (`VNC DES`) unless `rfbAllowInsecureAuth: true` is explicitly configured.

5. **Scoped owner leases**
   - The owner grants individual capabilities from the CLI with `t3nokvm grant`. Grants expire within 60 minutes and must name a configured target.
   - `t3nokvm grant` and `t3nokvm unkill` require an interactive TTY and invoke macOS `LocalAuthentication` (`t3nokvm-macos authorize-owner`, Touch ID / device password, with sanitized 160-character reason prefixed by `t3nokvm owner approval:`) when installed. Non-interactive owner automation requires a separate root-owned owner auth token file (`ownerAuthTokenFile`), never the Ed25519 signing key.
   - `full-access` policy mode (including its legacy alias `autonomous-lab`) permits every capability without a lease, including typing the brokered password into administrator prompts, so an agent in that mode has administrator rights on the Mac. It is off unless the owner turns it on for a Mac. The CLI refuses to turn it on without an interactive terminal or a valid owner auth token, but in same-user mode an agent with shell access can edit `config.json` directly. Use the separated owner boundary if that matters: its root-owned policy overrides per-Mac modes.
   - Honest warning: `standard` policy mode permits non-elevated `input` (raw keyboard/mouse) without any lease. Use `owner-approved` (default) or `observe` when the agent is not fully trusted.
   - SSH is off by default, including FileVault pre-boot unlock. New root policies set `allowSsh` to false. An explicit system setting overrides the user setting. The installer leaves existing policy files in place.
   - When an owner keypair is configured (`/var/db/t3nokvm/owner.key` `0400` + `/var/db/t3nokvm/owner.pub` `0644`, with security-critical paths pinned by root-owned `/var/db/t3nokvm/policy.json`), `leases.json` is signed with Ed25519 (with symmetric HMAC-SHA256 fallback only if a legacy raw non-PEM key is supplied). Unprivileged verifiers only need `owner.pub`, and unsigned, downgraded, or modified lease files fail closed.
   - Both the local `KILL` file and the root-owned system kill file (`/var/db/t3nokvm/KILL`) are checked on every MCP and CLI action; user config and environment variables cannot redirect the root-owned system path.

## Reporting a Vulnerability

Please open a private security advisory on GitHub or email the maintainer directly before disclosing publicly.
