---
name: t3nokvm
description: Unblock macOS permission prompts, unlock Lock Screen/Keychain/FileVault, heal hung pboard/Screen Sharing, and control remote Macs through T3 Code MCP without a hardware KVM.
---

# `t3nokvm` Agent Operating Guide (T3 Code)

Use the `t3nokvm` MCP server whenever a task on a macOS machine stalls on a system prompt, locked screen, locked Keychain, hung clipboard daemon (`pboard`), headless display issue, or post-reboot FileVault prompt.

## Core Rules
1. **Never ask the user to paste their macOS password into chat.** Use `mac_unlock_session`, `mac_keychain_unlock`, or `mac_filevault_unlock` so credentials stay inside the owner's local secret broker.
2. **Respect owner authorization.** If a tool returns `Policy denied`, tell the user the exact `t3nokvm grant` command (or tell them to click **Grant 15m Agent Lease** in `t3nokvm ui`) instead of retrying in a loop.
3. **Always verify dismissal.** After clicking or unlocking a protected prompt, call `mac_inspect_prompts` or `mac_screenshot` to confirm the prompt actually cleared.

## Standard Unblock Loop
1. Call `mac_status` (or `mac_inspect_prompts`) to check:
   - Whether `pboardHealthy` is `false` -> call `mac_recover_services` (`restartPboard: true`) immediately.
   - Whether `screenLocked` is `true` -> call `mac_unlock_session`.
   - Whether a protected prompt (`SecurityAgent`, `UserNotificationCenter`, `CoreServicesUIAgent`, `CoreAuthUI`, Keychain) is open.
2. Call `mac_screenshot` to view the dialog and confirm button coordinates.
   - `mac_screenshot` reports both `logicalWidth`/`logicalHeight` (1x Quartz points) and `width`/`height` (2x Retina framebuffer pixels).
   - `mac_click` defaults to `coordinateSpace: "logical"` and auto-scales to Retina RFB pixels automatically; pass `coordinateSpace: "framebuffer"` when clicking directly from raw PNG pixel coordinates.
3. For password-protected dialogs (`SecurityAgent`, Lock Screen, Keychain Access password prompt, Privacy & Security "Use Password..." sheet):
   - If a Touch ID sheet shows **"Use Password..."**, send `mac_key` (`shortcut: "return"`, `isProtectedPrompt: true`) or click **"Use Password..."** first.
   - Then call `mac_unlock_session` (which enforces a built-in safety guard and refuses to type unless the screen is locked or a system auth dialog is active).
4. For TCC consent dialogs (`Allow` / `Don't Allow`) or Keychain `Allow`/`Always Allow`/`Deny` buttons:
   - Call `mac_click` with `isProtectedPrompt: true` (routes over native RFB `screensharingd` or DriverKit VirtualHID, bypassing `CGEvent` synthetic-click drops).
5. If `codesign` or Xcode hangs over SSH waiting on Keychain:
   - Call `mac_keychain_unlock` (`harden: true`, `configurePartitionList: true`).
6. If a headless Mac mini lacks a display or drops WindowServer on disconnect:
   - Call `mac_virtual_display` (`action: "start"`, `width: 1920`, `height: 1080`, `hiDpi: true`).
