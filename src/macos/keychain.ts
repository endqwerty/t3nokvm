import { resolveSecret } from "../security/secrets.js";
import { shellQuote, type TargetExecutor } from "../transport/target.js";

export interface KeychainStatus {
  keychainPath: string;
  unlocked: boolean;
  lockOnSleep: boolean | null;
  timeoutSeconds: number | null;
  rawSettings: string;
}

function shellKeychainPath(kc: string): string {
  return kc.startsWith("~/") ? `"$HOME/"${shellQuote(kc.slice(2))}` : shellQuote(kc);
}

function scrubSecret(text: string, secret: string): string {
  if (!secret || secret.length < 3) return text;
  return text.split(secret).join("[REDACTED]");
}

export async function getKeychainStatus(exec: TargetExecutor): Promise<KeychainStatus> {
  const kc = exec.target.keychainPath;
  const res = await exec.execShell(
    [
      `KC=${shellKeychainPath(kc)}`,
      'SETTINGS=$(security show-keychain-info "$KC" 2>&1); RC=$?',
      'echo "SETTINGS=$SETTINGS"',
      'if [ "$RC" -eq 0 ]; then echo "UNLOCKED=true"; else echo "UNLOCKED=false"; fi',
    ].join("; "),
  );

  const settingsMatch = res.stdout.match(/SETTINGS=(.*)/);
  const rawSettings = settingsMatch?.[1]?.trim() ?? res.stderr.trim();
  const unlocked = /UNLOCKED=true/.test(res.stdout);
  const lockOnSleep = /lock-on-sleep/i.test(rawSettings)
    ? true
    : rawSettings.length > 0
      ? false
      : null;
  const timeoutMatch = rawSettings.match(/timeout=(\d+)s/i);
  const timeoutSeconds = timeoutMatch ? Number.parseInt(timeoutMatch[1]!, 10) : null;

  return {
    keychainPath: kc,
    unlocked,
    lockOnSleep,
    timeoutSeconds,
    rawSettings,
  };
}

/**
 * Unlocks login.keychain-db using the owner-brokered secret.
 * Passes the password to `security unlock-keychain` via a Python helper reading stdin
 * so the password never appears in shell history or remote shell command lines.
 */
export async function unlockKeychain(
  exec: TargetExecutor,
): Promise<{ unlocked: boolean; message: string }> {
  const password = resolveSecret(
    exec.target.loginPasswordRef,
    `macOS login keychain password for ${exec.target.id}`,
  );
  const kc = exec.target.keychainPath;
  const helperPath = exec.target.macosHelperPath ?? "/usr/local/bin/t3nokvm-macos";

  // Prefer native Swift helper (`SecKeychainUnlock` reading password directly from stdin,
  // zero exposure in process argv / `ps`).
  const nativeRes = await exec.execShell(
    `if [ -x ${shellQuote(helperPath)} ]; then ${shellQuote(helperPath)} keychain-unlock --path ${shellQuote(kc)}; else exit 127; fi`,
    { stdin: password + "\n", timeoutMs: 12000 },
  );
  if (nativeRes.exitCode === 0 && nativeRes.stdout.trim().startsWith("{")) {
    try {
      const parsed = JSON.parse(nativeRes.stdout.trim()) as {
        unlocked: boolean;
        message: string;
      };
      return parsed;
    } catch {
      return { unlocked: true, message: `Keychain ${kc} unlocked via native Swift helper.` };
    }
  }
  if (nativeRes.exitCode !== 127) {
    return {
      unlocked: false,
      message: `Native keychain-unlock failed: ${scrubSecret((nativeRes.stdout + " " + nativeRes.stderr).trim(), password)}`,
    };
  }

  // Fallback when t3nokvm-macos is not installed on target Mac
  const py = [
    "import os, subprocess, sys",
    "pw = sys.stdin.read().rstrip('\\r\\n')",
    "kc = os.path.expanduser(sys.argv[1])",
    "r = subprocess.run(['/usr/bin/security', 'unlock-keychain', '-p', pw, kc], capture_output=True, text=True)",
    "sys.stdout.write(r.stdout)",
    "sys.stderr.write(r.stderr)",
    "sys.exit(r.returncode)",
  ].join("; ");

  const res = await exec.execShell(`python3 -c ${shellQuote(py)} ${shellQuote(kc)}`, {
    stdin: password + "\n",
    timeoutMs: 12000,
  });

  if (res.exitCode !== 0) {
    return {
      unlocked: false,
      message: `Failed to unlock keychain: ${scrubSecret(res.stderr.trim() || `exit ${res.exitCode}`, password)}`,
    };
  }

  return {
    unlocked: true,
    message: `Keychain ${kc} unlocked successfully.`,
  };
}

/**
 * Prevents macOS from locking the login keychain on sleep/idle/SSH disconnect
 * and optionally configures key partition list so codesign/Xcode/Apple tools stop
 * triggering modal "wants to sign using key" Keychain dialogs.
 */
export async function hardenHeadlessKeychain(
  exec: TargetExecutor,
  options: { configurePartitionList?: boolean } = {},
): Promise<{ ok: boolean; actions: string[]; details: string }> {
  const kc = exec.target.keychainPath;
  const actions: string[] = [];

  // Passing no -u/-l/-t flags disables both lock-on-sleep and inactivity auto-lock
  const resSettings = await exec.execShell(
    `KC=${shellKeychainPath(kc)}; /usr/bin/security set-keychain-settings "$KC"`,
    { timeoutMs: 10000 },
  );

  if (resSettings.exitCode !== 0) {
    return {
      ok: false,
      actions,
      details: `set-keychain-settings failed: ${resSettings.stderr.trim()}`,
    };
  }
  actions.push("Disabled keychain auto-lock timeout and lock-on-sleep");

  if (options.configurePartitionList) {
    const password = resolveSecret(
      exec.target.loginPasswordRef,
      `macOS login keychain password for ${exec.target.id}`,
    );
    const py = [
      "import os, subprocess, sys",
      "pw = sys.stdin.read().rstrip('\\r\\n')",
      "kc = os.path.expanduser(sys.argv[1])",
      "r = subprocess.run(['/usr/bin/security', 'set-key-partition-list', '-S', 'apple-tool:,apple:,codesign:', '-s', '-k', pw, kc], capture_output=True, text=True)",
      "sys.stdout.write(r.stdout)",
      "sys.stderr.write(r.stderr)",
      "sys.exit(r.returncode)",
    ].join("; ");

    const resPart = await exec.execShell(
      `python3 -c ${shellQuote(py)} ${shellQuote(kc)}`,
      { stdin: password + "\n", timeoutMs: 15000 },
    );

    if (resPart.exitCode === 0) {
      actions.push("Configured key partition list (apple-tool:,apple:,codesign:)");
    } else {
      actions.push(
        `Skipped/warned on set-key-partition-list: ${scrubSecret(resPart.stderr.trim() || `exit ${resPart.exitCode}`, password)}`,
      );
    }
  }

  return {
    ok: true,
    actions,
    details: actions.join("; "),
  };
}
