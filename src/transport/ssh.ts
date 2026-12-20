import { spawn, type ChildProcess } from "node:child_process";
import { createConnection, createServer } from "node:net";
import type { TargetConfig } from "../config/schema.js";

export interface ExecResult {
  stdout: string;
  stderr: string;
  exitCode: number;
}

const MAX_TUNNEL_STDERR_BYTES = 8192;

function formatHostForForward(host: string): string {
  return host.includes(":") && !host.startsWith("[") ? `[${host}]` : host;
}

export function buildSshBaseArgs(target: TargetConfig): string[] {
  const args = [
    "-o",
    "BatchMode=yes",
    "-o",
    "ConnectTimeout=8",
    "-o",
    "ServerAliveInterval=15",
    "-o",
    "ServerAliveCountMax=3",
    "-o",
    target.sshHostKeyStrict ? "StrictHostKeyChecking=yes" : "StrictHostKeyChecking=accept-new",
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

    child.stdout.on("data", (d: Buffer) => {
      stdout += d.toString("utf8");
    });
    child.stderr.on("data", (d: Buffer) => {
      stderr += d.toString("utf8");
    });
    child.stdin.on("error", () => {});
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
  const localPort = await findFreeLocalPort();
  const baseArgs = buildSshBaseArgs(target);
  const dest = baseArgs.pop()!;
  baseArgs.pop();
  const args = [
    ...baseArgs,
    "-N",
    "-o",
    "ExitOnForwardFailure=yes",
    "-L",
    `127.0.0.1:${localPort}:${formatHostForForward(remoteHost)}:${remotePort}`,
    "--",
    dest,
  ];

  const child: ChildProcess = spawn("ssh", args, {
    stdio: ["ignore", "pipe", "pipe"],
    windowsHide: true,
  });

  let stderrBuf = "";
  let exited = false;
  let exitCode: number | null = null;
  let spawnError: Error | null = null;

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
    spawnError = err;
  });

  const killChild = () => {
    if (!exited && !child.killed) {
      child.kill();
    }
  };

  try {
    await waitForLocalPort(
      localPort,
      timeoutMs,
      () => ({ exited, exitCode, spawnError, stderr: stderrBuf }),
    );
  } catch (err) {
    killChild();
    throw err;
  }

  return {
    localHost: "127.0.0.1",
    localPort,
    close: killChild,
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
    const probeTimeout = Math.max(50, Math.min(500, deadline - Date.now()));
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
    await new Promise((r) => setTimeout(r, 150));
  }

  const finalState = getState();
  throw new Error(
    `Timed out waiting for SSH tunnel on 127.0.0.1:${port}: ${finalState.stderr.trim()}`,
  );
}
