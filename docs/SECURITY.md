# Security Architecture, Trust Boundary & Threat Model

See the canonical [Security Policy](../SECURITY.md) at the repository root for full reporting details and safeguards.

## Trust Boundary Summary

`t3nokvm` supports three distinct security postures depending on your threat model:

1. **Same-User Mode (Default Dev Setup)**
   - The MCP server, owner CLI, and AI coding agent share one OS user account (`~/.config/t3nokvm`).
   - Protects against prompt-injected MCP tool abuse via server-side fail-closed prompt detection with Apple `SecCode`-verified prompt owners, `SecCode`-verified AX focus verification before brokered password entry, scoped leases (max 60m, no `"all"`, no wildcard `*` target), zero-argv Swift `SecKeychainUnlock` over stdin, RFB Type 30 anti-downgrade, and strict SSH host keys.
   - Honest warnings: an agent granted unrestricted shell execution under the same OS user shares kernel file permissions with that user, and `standard` policy mode allows raw `input` (keyboard/mouse) without a lease (use `owner-approved` or `observe` for autonomous agents).

2. **Separated Owner Boundary (Recommended for Autonomous Agents)**
   - Run `sudo ./scripts/install-owner-boundary.sh` to create root-owned `/var/db/t3nokvm` (`0755`), root-owned `policy.json` (pinning `policyMode` and key/lease/audit/kill paths so agent-writable config and environment variables cannot override them), Ed25519 private signing key `owner.key` (`0400`), Ed25519 public verification key `owner.pub` (`0644`), signed `leases.json`, and root-owned `/var/db/t3nokvm/KILL`.
   - Run AI agents under a separate unprivileged OS user account that can read `owner.pub` to verify signatures, but cannot write `/var/db/t3nokvm`, modify `policy.json`, or read `owner.key` to forge leases.
   - Owner CLI lease grants and unkill operations require interactive TTY + macOS Touch ID / password (`t3nokvm-macos authorize-owner`), or a separate root-owned owner auth token file for non-interactive owner automation (never the signing key). Web UI grant/unkill require the owner session token/cookie and do not prompt for Touch ID. Unsigned, downgraded, or tampered leases fail closed.

3. **Physical Out-of-Band Hardware KVM**
   - Required if you need hardware-level isolation outside the target Mac's OS/network stack (dead networking, kernel panic recovery, Recovery Mode `1TR`, or pre-boot FileVault on macOS 15 or older).
