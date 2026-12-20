import type { TargetConfig } from "../config/schema.js";
import { resolveSecret } from "../security/secrets.js";
import { buildSshBaseArgs, runCommand } from "../transport/ssh.js";
import { TargetExecutor } from "../transport/target.js";

function scrubSecret(text: string, secret: string): string {
  if (!secret || secret.length < 3) return text;
  return text.split(secret).join("[REDACTED]");
}

export interface FileVaultStatus {
  enabled: boolean;
  supportsAuthRestart: boolean;
  prebootSshSupported: boolean;
  macosMajorVersion: number | null;
  architecture: string;
  rawStatus: string;
}

export async function getFileVaultStatus(exec: TargetExecutor): Promise<FileVaultStatus> {
  const res = await exec.execShell(
    [
      'echo "ARCH=$(uname -m)"',
      'echo "VER=$(sw_vers -productVersion 2>/dev/null || echo unknown)"',
      'echo "FV=$(fdesetup status 2>&1 || true)"',
      'if fdesetup supportsauthrestart 2>/dev/null | grep -qi "true"; then echo "AUTH_RESTART=true"; else echo "AUTH_RESTART=false"; fi',
      'echo "PREBOOT_MAN=$(man -w apple_ssh_and_filevault 2>/dev/null || true)"',
    ].join("; "),
  );

  const lines = Object.fromEntries(
    res.stdout
      .split(/\r?\n/)
      .map((l) => {
        const idx = l.indexOf("=");
        return idx > 0 ? [l.slice(0, idx), l.slice(idx + 1)] : null;
      })
      .filter((x): x is [string, string] => x !== null),
  );

  const ver = lines["VER"] ?? "";
  const major = Number.parseInt(ver.split(".")[0] ?? "", 10);
  const arch = lines["ARCH"] ?? "unknown";
  const rawStatus = lines["FV"] ?? "";
  const enabled = /FileVault is On/i.test(rawStatus);
  const supportsAuthRestart = lines["AUTH_RESTART"] === "true";
  // Apple introduced native pre-boot SSH FileVault unlock on Apple Silicon in macOS 26 (Tahoe)
  const prebootSshSupported =
    arch === "arm64" &&
    ((!Number.isNaN(major) && major >= 26) || Boolean(lines["PREBOOT_MAN"]));

  return {
    enabled,
    supportsAuthRestart,
    prebootSshSupported,
    macosMajorVersion: Number.isNaN(major) ? null : major,
    architecture: arch,
    rawStatus,
  };
}

/**
 * Performs a planned authenticated reboot using `fdesetup authrestart -inputplist`
 * with credentials delivered over stdin (never CLI arguments).
 * Works on macOS 13-27 so the host bypasses FileVault pre-boot on the next restart.
 */
export async function triggerAuthenticatedReboot(
  exec: TargetExecutor,
  delayMinutes = 0,
): Promise<{ ok: boolean; output: string }> {
  const fvStatus = await getFileVaultStatus(exec);
  if (fvStatus.enabled && !fvStatus.supportsAuthRestart) {
    return {
      ok: false,
      output:
        "fdesetup supportsauthrestart returned false on this Mac. Refusing to issue authrestart to avoid stranding the host at FileVault pre-boot.",
    };
  }

  const target = exec.target;
  const username = target.rfbUsername ?? target.sshUser ?? process.env["USER"];
  if (!username) {
    throw new Error(`No username configured for target "${target.id}"`);
  }
  const password = resolveSecret(
    target.loginPasswordRef,
    `FileVault login password for ${target.id}`,
  );

  const xmlEscape = (s: string) =>
    s
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&apos;");

  const plist = [
    '<?xml version="1.0" encoding="UTF-8"?>',
    '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">',
    '<plist version="1.0"><dict>',
    `<key>Username</key><string>${xmlEscape(username)}</string>`,
    `<key>Password</key><string>${xmlEscape(password)}</string>`,
    "</dict></plist>",
  ].join("");

  const delayFlag = (() => {
    if (!Number.isFinite(delayMinutes) || delayMinutes < 0 || delayMinutes > 60) {
      throw new Error(`Invalid delayMinutes ${delayMinutes}: expected integer between 0 and 60.`);
    }
    const rounded = Math.round(delayMinutes);
    return rounded > 0 ? `-delayminutes ${rounded}` : "";
  })();
  const res = await exec.execShell(
    `sudo -n fdesetup authrestart -inputplist ${delayFlag}`,
    { stdin: plist, timeoutMs: 15000 },
  );

  return {
    ok: res.exitCode === 0,
    output: scrubSecret((res.stdout + "\n" + res.stderr).trim(), password),
  };
}

export interface PrebootUnlockResult {
  state: "already-booted" | "unlocked" | "failed" | "unreachable";
  message: string;
}

/**
 * Probes a remote Apple Silicon macOS 26+ (Tahoe) host in FileVault pre-boot SSH mode.
 * If the pre-boot SSH banner ("This system is locked") is detected, sends the owner-brokered
 * local account password via expect/PTY without ever exposing the password to the agent.
 */
export async function unlockPrebootFileVaultOverSsh(
  target: TargetConfig,
): Promise<PrebootUnlockResult> {
  if (target.mode !== "ssh") {
    return {
      state: "already-booted",
      message: "Local target is already booted past FileVault.",
    };
  }

  // First probe with non-interactive SSH to see whether full macOS is already up
  const probeArgs = [...buildSshBaseArgs(target), "uname -s"];
  const probe = await runCommand("ssh", probeArgs, { timeoutMs: 8000 });
  const combined = `${probe.stdout}\n${probe.stderr}`;

  if (probe.exitCode === 0 && probe.stdout.trim() === "Darwin") {
    return {
      state: "already-booted",
      message: `Target ${target.host} is already booted into macOS.`,
    };
  }

  const looksLikePreboot =
    /This system is locked|To unlock it, use a local account|apple_ssh_and_filevault|FileVault/i.test(
      combined,
    );

  if (!looksLikePreboot) {
    return {
      state: "unreachable",
      message:
        `Target ${target.host} did not present a macOS 26+ FileVault pre-boot SSH prompt. ` +
        `Probe output: ${combined.trim() || `exit ${probe.exitCode}`}`,
    };
  }

  const password = resolveSecret(
    target.loginPasswordRef,
    `FileVault pre-boot password for ${target.id}`,
  );
  const user = target.sshUser ?? target.rfbUsername;
  if (!user) {
    throw new Error(`sshUser is required to unlock FileVault on ${target.id}`);
  }

  // Use python3 pty on POSIX hosts (or expect) so password is passed via env/pipe, never argv
  const pyScript = [
    "import os, pty, select, subprocess, sys, time",
    "pw = sys.stdin.read()",
    "master, slave = pty.openpty()",
    "strict_opt = 'StrictHostKeyChecking=yes' if sys.argv[3] == 'strict' else 'StrictHostKeyChecking=accept-new'",
    "cmd = ['ssh', '-tt', '-o', strict_opt, '-o', 'ConnectTimeout=10', '-p', sys.argv[1]]",
    "if sys.argv[4]: cmd.extend(['-i', sys.argv[4]])",
    "cmd.extend(['--', sys.argv[2]])",
    "proc = subprocess.Popen(cmd, stdin=slave, stdout=slave, stderr=slave, close_fds=True)",
    "os.close(slave)",
    "buf = b''",
    "sent = False",
    "deadline = time.time() + 25",
    "try:",
    "    while time.time() < deadline:",
    "        r, _, _ = select.select([master], [], [], 0.5)",
    "        if master in r:",
    "            try:",
    "                chunk = os.read(master, 4096)",
    "            except OSError:",
    "                break",
    "            if not chunk: break",
    "            buf += chunk",
    "            lower = buf.lower()",
    "            if not sent and (b'password:' in lower or b'passphrase' in lower):",
    "                os.write(master, (pw + '\\n').encode('utf-8'))",
    "                sent = True",
    "            if b'successfully unlocked' in lower:",
    "                break",
    "        if proc.poll() is not None: break",
    "finally:",
    "    os.close(master)",
    "    if proc.poll() is None:",
    "        proc.terminate()",
    "        try:",
    "            proc.wait(timeout=2)",
    "        except subprocess.TimeoutExpired:",
    "            proc.kill()",
    "text = buf.decode('utf-8', 'replace')",
    "print(text)",
    "sys.exit(0 if 'successfully unlocked' in text.lower() else 1)",
  ].join("\n");

  const dest = `${user}@${target.host}`;
  const pythonBin = process.platform === "win32" ? "python" : "python3";
  const unlock = await runCommand(
    pythonBin,
    [
      "-c",
      pyScript,
      String(target.sshPort),
      dest,
      target.sshHostKeyStrict ? "strict" : "accept-new",
      target.sshIdentityFile ?? "",
    ],
    { stdin: password, timeoutMs: 30000 },
  );

  if (unlock.exitCode === 0) {
    return {
      state: "unlocked",
      message: `Pre-boot FileVault unlock accepted on ${target.host}. Poll SSH/RFB readiness until normal macOS finishes booting.`,
    };
  }

  return {
    state: "failed",
    message: `Pre-boot FileVault unlock failed on ${target.host}: ${scrubSecret((unlock.stdout + " " + unlock.stderr).trim(), password)}`,
  };
}
