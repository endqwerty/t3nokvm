import { resolveSecret } from "../security/secrets.js";
import { shellQuote, type TargetExecutor } from "../transport/target.js";

export interface KeychainStatus {
  keychainPath: string;
  unlocked: boolean;
  lockOnSleep: boolean | null;
  timeoutSeconds: number | null;
  rawSettings: string;
}

export async function getKeychainStatus(exec: TargetExecutor): Promise<KeychainStatus> {
  const kc = exec.target.keychainPath;
  const res = await exec.execShell(
    [
      `KC=${kc.startsWith("~/") ? `"$HOME/${kc.slice(2)}"` : shellQuote(kc)}`,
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
 * Unlocks login.keychain-db strictly via the native zero-argv stdin helper
 * (`t3nokvm-macos keychain-unlock` -> `SecKeychainUnlock`).
 * Refuses to fall back to `security unlock-keychain -p`, which would expose
 * the password in process argv / `ps`.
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

  const nativeRes = await exec.execShell(
    `if [ -x ${shellQuote(helperPath)} ]; then ${shellQuote(helperPath)} keychain-unlock --path ${shellQuote(kc)}; else exit 127; fi`,
    { stdin: password + "\n", timeoutMs: 12000 },
  );

  if (nativeRes.exitCode === 127) {
    throw new Error(
      `Native helper "${helperPath}" is not installed or not executable on target "${exec.target.id}". ` +
        `Refusing to fall back to insecure \`security unlock-keychain -p\` (which leaks passwords in argv / ps). ` +
        `Install t3nokvm-macos on the target Mac using ./scripts/setup-macos-host.sh.`,
    );
  }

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

  return {
    unlocked: false,
    message: `Native keychain-unlock failed: ${(nativeRes.stdout + " " + nativeRes.stderr).trim() || `exit ${nativeRes.exitCode}`}`,
  };
}

/**
 * Prevents macOS from locking the login keychain on sleep/idle/SSH disconnect.
 * Never passes passwords via CLI arguments (including refusing `security set-key-partition-list -k`).
 */
export async function hardenHeadlessKeychain(
  exec: TargetExecutor,
  options: { configurePartitionList?: boolean } = {},
): Promise<{ ok: boolean; actions: string[]; details: string }> {
  const kc = exec.target.keychainPath;
  const actions: string[] = [];

  // Passing no -u/-l/-t flags disables both lock-on-sleep and inactivity auto-lock
  const resSettings = await exec.execShell(
    `KC=${kc.startsWith("~/") ? `"$HOME/${kc.slice(2)}"` : shellQuote(kc)}; /usr/bin/security set-keychain-settings "$KC"`,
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
    actions.push(
      `Skipped automated set-key-partition-list to avoid passing keychain password in argv (-k). Run interactively on the Mac: security set-key-partition-list -S apple-tool:,apple:,codesign: -s ${kc}`,
    );
  }

  return {
    ok: true,
    actions,
    details: actions.join("; "),
  };
}
