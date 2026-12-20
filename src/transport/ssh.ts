import { spawn, type ChildProcess } from "node:child_process";
import { createConnection, createServer } from "node:net";
import type { TargetConfig } from "../config/schema.js";
import { buildSanitizedChildEnv } from "../security/secrets.js";

const MAX_TUNNEL_STDERR_BYTES = 8192;
const WAIT_BACKOFF_MS = [20, 50, 100, 150];

export interface ExecResult {
  stdout: string;
  stderr: string;
  exitCode: number;
}

function validateSshIdentityValue(value: string, field: string): void {
  if (typeof value !== "string" || value.length === 0) {
    throw new Error(`Invalid SSH ${field}: must be a non-empty string.`);
  }
  if (value.startsWith("-")) {
    throw new Error(`Invalid SSH ${field} ${JSON.stringify(value)}: must not start with "-".`);
  }
  if (/[\s\0-\x1f\x7f]/.test(value)) {
    throw new Error(
      `Invalid SSH ${field} ${JSON.stringify(value)}: whitespace and control characters are not allowed.`,
    );
  }
  if (value.includes("@")) {
    throw new Error(`Invalid SSH ${field} ${JSON.stringify(value)}: "@" is not allowed.`);
  }
}

export function buildSshBaseArgs(target: TargetConfig): string[] {
  validateSshIdentityValue(target.host, "host");
  if (target.sshUser !== undefined && target.sshUser !== null) {
    validateSshIdentityValue(target.sshUser, "user");
  }

  const strictMode = target.sshHostKeyStrict === false ? "accept-new" : "yes";
  const args = [
    "-o",
    "BatchMode=yes",
    "-o",
    "ControlMaster=no",
    "-o",
    "ControlPath=none",
    "-o",
    `StrictHostKeyChecking=${strictMode}`,
    "-o",
    "ConnectTimeout=8",
    "-o",
    "ServerAliveInterval=15",
    "-o",
    "ServerAliveCountMax=3",
    "-p",
    String(target.sshPort),
  ];
  if (target.sshIdentityFile) {
    args.push("-i", target.sshIdentityFile);
  }
  const dest = target.sshUser ? `${target.sshUser}@${target.host}` : target.host;
  args.push("--", dest);
  return args;
}

export function runCommand(
  cmd: string,
  args: string[],
  options: { stdin?: string; timeoutMs?: number } = {},
): Promise<ExecResult> {
  return new Promise((resolve, reject) => {
    const child = spawn(cmd, args, {
      stdio: ["pipe", "pipe", "pipe"],
      windowsHide: true,
      env: buildSanitizedChildEnv(),
    });
    let stdout = "";
    let stderr = "";
    let finished = false;

    const timer =
      options.timeoutMs && options.timeoutMs > 0
        ? setTimeout(() => {
            if (!finished) {
              finished = true;
              child.kill("SIGKILL");
              reject(new Error(`Command timed out after ${options.timeoutMs}ms: ${cmd}`));
            }
          }, options.timeoutMs)
        : null;

    child.stdin.on("error", () => {});
    child.stdout.on("data", (d: Buffer) => {
      stdout += d.toString("utf8");
    });
    child.stderr.on("data", (d: Buffer) => {
      stderr += d.toString("utf8");
    });
    child.on("error", (err) => {
      if (!finished) {
        finished = true;
        if (timer) clearTimeout(timer);
        reject(err);
      }
    });
    child.on("close", (code) => {
      if (!finished) {
        finished = true;
        if (timer) clearTimeout(timer);
        resolve({ stdout, stderr, exitCode: code ?? 1 });
      }
    });

    if (options.stdin !== undefined) {
      child.stdin.write(options.stdin);
    }
    child.stdin.end();
  });
}

export function runSshCommand(
  target: TargetConfig,
  remoteCommand: string,
  options: { stdin?: string; timeoutMs?: number } = {},
): Promise<ExecResult> {
  const args = [...buildSshBaseArgs(target), remoteCommand];
  return runCommand("ssh", args, options);
}

export async function findFreeLocalPort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const server = createServer();
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address();
      if (!addr || typeof addr === "string") {
        server.close();
        reject(new Error("Failed to allocate ephemeral TCP port"));
        return;
      }
      const { port } = addr;
      server.close(() => resolve(port));
    });
    server.on("error", reject);
  });
}

export interface ManagedSshTunnel {
  localHost: string;
  localPort: number;
  close: () => void;
}

export async function openSshTunnel(
  target: TargetConfig,
  remoteHost: string,
  remotePort: number,
  timeoutMs = 10000,
): Promise<ManagedSshTunnel> {
  validateSshIdentityValue(remoteHost, "remote RFB host");
  if (!Number.isInteger(remotePort) || remotePort < 1 || remotePort > 65535) {
    throw new Error(`Invalid remote RFB port: ${String(remotePort)}`);
  }

  const localPort = await findFreeLocalPort();
  const baseArgs = buildSshBaseArgs(target);
  const dest = baseArgs[baseArgs.length - 1]!;
  const sshOptions = baseArgs.slice(0, -2);
  const args = [
    ...sshOptions,
    "-N",
    "-o",
    "ExitOnForwardFailure=yes",
    "-L",
    `127.0.0.1:${localPort}:${remoteHost}:${remotePort}`,
    "--",
    dest,
  ];

  const child: ChildProcess = spawn("ssh", args, {
    stdio: ["ignore", "pipe", "pipe"],
    windowsHide: true,
    env: buildSanitizedChildEnv(),
  });

  let stderrBuf = "";
  let exited = false;
  let exitCode: number | null = null;
  let spawnErr: Error | null = null;

  child.stderr?.on("data", (d: Buffer) => {
    stderrBuf += d.toString("utf8");
    if (stderrBuf.length > MAX_TUNNEL_STDERR_BYTES) {
      stderrBuf = stderrBuf.slice(-MAX_TUNNEL_STDERR_BYTES);
    }
  });
  child.once("exit", (code) => {
    exited = true;
    exitCode = code;
  });
  child.once("error", (err) => {
    exited = true;
    spawnErr = err;
  });

  try {
    await waitForLocalPort(localPort, timeoutMs, () => ({
      exited,
      exitCode,
      spawnError: spawnErr,
      stderr: stderrBuf,
    }));
  } catch (err) {
    if (child.exitCode === null && !child.killed) {
      try {
        child.kill();
      } catch {
        // Child failed to spawn or already exited.
      }
    }
    throw err;
  }

  return {
    localHost: "127.0.0.1",
    localPort,
    close: () => {
      if (child.exitCode !== null || child.killed) return;
      try {
        child.kill("SIGTERM");
      } catch {
        return;
      }
      const forceKill = setTimeout(() => {
        if (child.exitCode === null) {
          try {
            child.kill("SIGKILL");
          } catch {
            // Child already exited.
          }
        }
      }, 1000);
      forceKill.unref?.();
      child.once("exit", () => clearTimeout(forceKill));
    },
  };
}

async function waitForLocalPort(
  port: number,
  timeoutMs: number,
  getState: () => {
    exited: boolean;
    exitCode: number | null;
    spawnError: Error | null;
    stderr: string;
  },
): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  let attempt = 0;

  while (Date.now() < deadline) {
    const state = getState();
    if (state.spawnError) {
      throw new Error(`Failed to spawn ssh tunnel: ${state.spawnError.message}`);
    }
    if (state.exited) {
      throw new Error(
        `SSH tunnel exited early (code ${state.exitCode}): ${state.stderr.trim() || "no stderr"}`,
      );
    }
    const probeTimeout = Math.max(1, Math.min(500, deadline - Date.now()));
    const ok = await new Promise<boolean>((resolve) => {
      const s = createConnection({ host: "127.0.0.1", port });
      let settled = false;
      const done = (result: boolean) => {
        if (settled) return;
        settled = true;
        clearTimeout(t);
        s.destroy();
        resolve(result);
      };
      const t = setTimeout(() => done(false), probeTimeout);
      s.once("connect", () => done(true));
      s.once("error", () => done(false));
    });
    if (ok) return;
    const baseDelay = WAIT_BACKOFF_MS[Math.min(attempt, WAIT_BACKOFF_MS.length - 1)]!;
    attempt += 1;
    const sleepMs = Math.min(baseDelay, Math.max(0, deadline - Date.now()));
    if (sleepMs > 0) {
      await new Promise((r) => setTimeout(r, sleepMs));
    }
  }

  const finalState = getState();
  if (finalState.spawnError) {
    throw new Error(`Failed to spawn ssh tunnel: ${finalState.spawnError.message}`);
  }
  if (finalState.exited) {
    throw new Error(
      `SSH tunnel exited early (code ${finalState.exitCode}): ${finalState.stderr.trim() || "no stderr"}`,
    );
  }
  throw new Error(
    `Timed out waiting for SSH tunnel on 127.0.0.1:${port}: ${finalState.stderr.trim()}`,
  );
}
