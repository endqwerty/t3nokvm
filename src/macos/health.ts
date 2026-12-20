import {
  isLocalExecutable,
  shellQuote,
  targetConnectionFingerprint,
  type TargetExecutor,
} from "../transport/target.js";

export interface MacHealthReport {
  hostname: string;
  macosVersion: string;
  arch: string;
  screenSharingRunning: boolean;
  rfbListening: boolean;
  pboardHealthy: boolean;
  pboardPid: number | null;
  restoreMachineState: string;
  karabinerDriverActive: boolean;
  macosHelperAvailable: boolean;
  vhidHelperAvailable: boolean;
  consoleUser: string;
  screenLocked: boolean | null;
  issues: string[];
}

interface StaticHealthCacheEntry {
  hostname: string;
  macosVersion: string;
  arch: string;
  expiresAt: number;
}

const STATIC_HEALTH_TTL_MS = 5 * 60_000;
const staticHealthCache = new Map<string, StaticHealthCacheEntry>();

export function invalidateHealthCache(): void {
  staticHealthCache.clear();
}

const SCREEN_LOCK_FN_PY = [
  "def _screen_locked():",
  "    try:",
  "        raw = subprocess.check_output(['ioreg', '-n', 'Root', '-d1', '-a'], timeout=3)",
  "        d = plistlib.loads(raw)",
  "        users = d.get('IOConsoleUsers') or []",
  "        if not users:",
  "            return 'unknown'",
  "        target = next((u for u in users if u.get('kCGSSessionOnConsoleKey')), users[0] if len(users) == 1 else None)",
  "        if target is None:",
  "            return 'unknown'",
  "        if 'CGSSessionScreenIsLocked' in target:",
  "            return 'true' if bool(target['CGSSessionScreenIsLocked']) else 'false'",
  "        if target.get('kCGSessionLoginDoneKey') is False:",
  "            return 'unknown'",
  "        return 'false'",
  "    except Exception:",
  "        return 'unknown'",
].join("\n");

const SCREEN_LOCK_PY = [
  "import plistlib, subprocess",
  SCREEN_LOCK_FN_PY,
  "print(_screen_locked())",
].join("\n");

const COMBINED_PROBES_PY = [
  "import plistlib, subprocess",
  "try:",
  "    r = subprocess.run(['pbpaste'], timeout=2, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)",
  "    print('PBOARD_OK=true' if r.returncode == 0 else 'PBOARD_OK=false')",
  "except Exception:",
  "    print('PBOARD_OK=false')",
  SCREEN_LOCK_FN_PY,
  "print('SCREEN_LOCKED=' + _screen_locked())",
].join("\n");

export async function inspectScreenLocked(exec: TargetExecutor): Promise<boolean | null> {
  const res = await exec.execShell(
    `/usr/bin/python3 -c ${shellQuote(SCREEN_LOCK_PY)} 2>/dev/null || echo unknown`,
    { timeoutMs: 6000 },
  );
  const val = res.stdout.trim();
  return val === "true" ? true : val === "false" ? false : null;
}

export async function inspectMacHealth(
  exec: TargetExecutor,
  opts: { bypassCache?: boolean } = {},
): Promise<MacHealthReport> {
  const helperPath = exec.target.macosHelperPath ?? "/usr/local/bin/t3nokvm-macos";
  const vhidPath = exec.target.vhidHelperPath ?? "/usr/local/bin/t3nokvm-vhid";
  const fp = targetConnectionFingerprint(exec.target);
  const now = Date.now();
  const cached = !opts.bypassCache ? staticHealthCache.get(fp) : undefined;
  const useCachedStatic = Boolean(cached && cached.expiresAt > now);
  const rfbPort =
    Number.isInteger(exec.target.rfbPort) &&
    exec.target.rfbPort > 0 &&
    exec.target.rfbPort <= 65535
      ? exec.target.rfbPort
      : 5900;

  const commands: string[] = [];
  if (!useCachedStatic) {
    commands.push(
      'echo "HOST=$(scutil --get ComputerName 2>/dev/null || hostname)"',
      'echo "VER=$(sw_vers -productVersion 2>/dev/null || echo unknown)"',
      'echo "ARCH=$(uname -m)"',
    );
  }
  commands.push(
    'echo "CONSOLE_USER=$(stat -f %Su /dev/console 2>/dev/null || echo unknown)"',
    'if pgrep -x screensharingd >/dev/null 2>&1 || launchctl print system/com.apple.screensharing >/dev/null 2>&1; then echo "SS_RUNNING=true"; else echo "SS_RUNNING=false"; fi',
    // Use passive netstat check (works non-root on root-owned launchd sockets with zero TCP connect spam); fall back to nc if netstat is absent or fails.
    `if command -v netstat >/dev/null 2>&1 && NS_OUT=$(netstat -an -p tcp 2>/dev/null); then if printf '%s\\n' "$NS_OUT" | awk '$6 == "LISTEN" && $4 ~ /[.:]${rfbPort}$/ {found=1; exit 0} END {exit !found}'; then echo "RFB_LISTEN=true"; else echo "RFB_LISTEN=false"; fi; elif nc -z 127.0.0.1 ${rfbPort} >/dev/null 2>&1; then echo "RFB_LISTEN=true"; else echo "RFB_LISTEN=false"; fi`,
    'PBPID=$(pgrep -x pboard | head -n 1 || true); echo "PBOARD_PID=$PBPID"',
    `/usr/bin/python3 -c ${shellQuote(COMBINED_PROBES_PY)} 2>/dev/null || { echo "PBOARD_OK=false"; echo "SCREEN_LOCKED=unknown"; }`,
    'echo "RESTORE_STATE=$(defaults read /Library/Preferences/com.apple.RemoteManagement RestoreMachineState 2>/dev/null || echo unset)"',
    'if systemextensionsctl list 2>/dev/null | grep -q "Karabiner-DriverKit-VirtualHIDDevice.*activated enabled"; then echo "KARABINER_ACTIVE=true"; else echo "KARABINER_ACTIVE=false"; fi',
  );
  if (exec.target.mode !== "local") {
    commands.push(
      `if [ -x ${shellQuote(helperPath)} ]; then echo "HELPER_OK=true"; else echo "HELPER_OK=false"; fi`,
      `if [ -x ${shellQuote(vhidPath)} ]; then echo "VHID_OK=true"; else echo "VHID_OK=false"; fi`,
    );
  }

  const res = await exec.execShell(commands.join("; "), { timeoutMs: 12000 });
  const kv = new Map<string, string>();
  for (const line of res.stdout.split(/\r?\n/)) {
    const idx = line.indexOf("=");
    if (idx > 0) {
      kv.set(line.slice(0, idx), line.slice(idx + 1).trim());
    }
  }

  const hostname = useCachedStatic ? cached!.hostname : (kv.get("HOST") || exec.target.host);
  const macosVersion = useCachedStatic ? cached!.macosVersion : (kv.get("VER") ?? "unknown");
  const arch = useCachedStatic ? cached!.arch : (kv.get("ARCH") ?? "unknown");
  if (!useCachedStatic && hostname.length > 0 && macosVersion !== "unknown" && arch !== "unknown") {
    staticHealthCache.set(fp, {
      hostname,
      macosVersion,
      arch,
      expiresAt: Date.now() + STATIC_HEALTH_TTL_MS,
    });
  }

  const screenSharingRunning = kv.get("SS_RUNNING") === "true";
  const rfbListening = kv.get("RFB_LISTEN") === "true";
  const pboardHealthy = kv.get("PBOARD_OK") === "true";
  const pboardPidRaw = kv.get("PBOARD_PID") ?? "";
  const pboardPid = /^\d+$/.test(pboardPidRaw) ? Number.parseInt(pboardPidRaw, 10) : null;
  const restoreMachineState = kv.get("RESTORE_STATE") ?? "unset";
  const karabinerDriverActive = kv.get("KARABINER_ACTIVE") === "true";
  const macosHelperAvailable =
    exec.target.mode === "local" ? isLocalExecutable(helperPath) : kv.get("HELPER_OK") === "true";
  const vhidHelperAvailable =
    exec.target.mode === "local" ? isLocalExecutable(vhidPath) : kv.get("VHID_OK") === "true";
  const screenLockedRaw = kv.get("SCREEN_LOCKED");
  const screenLocked =
    screenLockedRaw === "true" ? true : screenLockedRaw === "false" ? false : null;

  const issues: string[] = [];
  if (!rfbListening) {
    issues.push(
      `RFB/Screen Sharing (TCP ${rfbPort}) is not listening. Enable System Settings > General > Sharing > Screen Sharing (or Remote Management).`,
    );
  }
  if (!pboardHealthy) {
    issues.push(
      "Clipboard daemon (pboard) is unresponsive/hung. Run mac_recover_services to restart pboard without rebooting.",
    );
  }
  if (restoreMachineState !== "0" && restoreMachineState !== "false") {
    issues.push(
      "com.apple.RemoteManagement RestoreMachineState is not disabled (0); disconnecting Screen Sharing may re-lock the Mac and detach Keychain.",
    );
  }

  return {
    hostname,
    macosVersion,
    arch,
    screenSharingRunning,
    rfbListening,
    pboardHealthy,
    pboardPid,
    restoreMachineState,
    karabinerDriverActive,
    macosHelperAvailable,
    vhidHelperAvailable,
    consoleUser: kv.get("CONSOLE_USER") ?? "unknown",
    screenLocked,
    issues,
  };
}

export interface ServiceRecoveryResult {
  recovered: string[];
  warnings: string[];
}

/**
 * Heals common macOS remote-control failure modes without rebooting:
 * 1. Hung `pboard` pasteboard daemon
 * 2. Stuck `screensharingd` / `ScreenSharingAgent`
 * 3. Missing `RestoreMachineState = NO` preference that re-locks screen on disconnect
 * 4. Optional `caffeinate` assertion to prevent headless display/system sleep
 */
export async function recoverMacServices(
  exec: TargetExecutor,
  options: {
    restartPboard?: boolean;
    restartScreenSharing?: boolean;
    disableRestoreMachineState?: boolean;
    keepAwakeSeconds?: number;
  } = {},
): Promise<ServiceRecoveryResult> {
  const recovered: string[] = [];
  const warnings: string[] = [];

  if (options.restartPboard ?? true) {
    const r = await exec.execShell(
      "killall -9 pboard 2>/dev/null || true; sleep 0.6; /usr/bin/python3 -c \"import subprocess, sys; r = subprocess.run(['pbpaste'], timeout=2, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL); sys.exit(r.returncode)\" 2>/dev/null && echo PBOARD_VERIFIED_OK || echo PBOARD_STILL_DEGRADED",
      { timeoutMs: 8000 },
    );
    if (r.stdout.includes("PBOARD_VERIFIED_OK")) {
      recovered.push("Restarted pboard and verified responsiveness via pbpaste");
    } else {
      warnings.push("Restarted pboard, but pbpaste probe did not verify healthy within 2s");
    }
  }

  if (options.restartScreenSharing) {
    const r = await exec.execShell(
      "sudo -n launchctl kickstart -k system/com.apple.screensharing 2>&1 || killall ScreenSharingAgent 2>&1 || true",
      { timeoutMs: 10000 },
    );
    if (r.exitCode === 0) {
      recovered.push("Restarted com.apple.screensharing / ScreenSharingAgent");
    } else {
      warnings.push(`Screen Sharing restart needed sudo or failed: ${r.stderr.trim()}`);
    }
  }

  if (options.disableRestoreMachineState) {
    const r = await exec.execShell(
      "sudo -n defaults write /Library/Preferences/com.apple.RemoteManagement RestoreMachineState -bool NO 2>&1",
      { timeoutMs: 8000 },
    );
    if (r.exitCode === 0) {
      recovered.push("Set com.apple.RemoteManagement RestoreMachineState = NO");
    } else {
      warnings.push(
        `Could not write RestoreMachineState (requires passwordless sudo or owner setup): ${r.stderr.trim()}`,
      );
    }
  }

  if (options.keepAwakeSeconds && options.keepAwakeSeconds > 0) {
    const secs = Math.min(86400, Math.round(options.keepAwakeSeconds));
    await exec.execShell(
      `nohup caffeinate -dimsu -t ${secs} </dev/null >/dev/null 2>&1 &`,
      { timeoutMs: 5000 },
    );
    recovered.push(`Started caffeinate keep-awake assertion for ${secs}s`);
  }

  return { recovered, warnings };
}
