import { spawn, type ChildProcess } from "node:child_process";
import { createServer } from "node:net";
import type { TargetConfig } from "../config/schema.js";

export interface ExecResult {
  stdout: string;
  stderr: string;
  exitCode: number;
}

export function buildSshBaseArgs(target: TargetConfig): string[] {
  const strictMode = target.sshHostKeyStrict === false ? "accept-new" : "yes";
  const args = [
    "-o",
    "BatchMode=yes",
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
  args.push(dest);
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
  const args = [
    ...baseArgs,
    "-N",
    "-o",
    "ExitOnForwardFailure=yes",
    "-L",
    `127.0.0.1:${localPort}:${remoteHost}:${remotePort}`,
    dest,
  ];

  const child: ChildProcess = spawn("ssh", args, {
    stdio: ["ignore", "pipe", "pipe"],
    windowsHide: true,
  });

  let stderrBuf = "";
  child.stderr?.on("data", (d: Buffer) => {
    stderrBuf += d.toString("utf8");
  });

  await waitForLocalPort(localPort, child, timeoutMs, () => stderrBuf);

  return {
    localHost: "127.0.0.1",
    localPort,
    close: () => {
      if (!child.killed) {
        child.kill();
      }
    },
  };
}

async function waitForLocalPort(
  port: number,
  child: ChildProcess,
  timeoutMs: number,
  getStderr: () => string,
): Promise<void> {
  const { createConnection } = await import("node:net");
  const deadline = Date.now() + timeoutMs;

  let exited = false;
  let exitCode: number | null = null;
  child.once("exit", (code) => {
    exited = true;
    exitCode = code;
  });

  while (Date.now() < deadline) {
    if (exited) {
      throw new Error(
        `SSH tunnel exited early (code ${exitCode}): ${getStderr().trim() || "no stderr"}`,
      );
    }
    const ok = await new Promise<boolean>((resolve) => {
      const s = createConnection({ host: "127.0.0.1", port });
      s.once("connect", () => {
        s.destroy();
        resolve(true);
      });
      s.once("error", () => {
        s.destroy();
        resolve(false);
      });
    });
    if (ok) return;
    await new Promise((r) => setTimeout(r, 150));
  }

  child.kill();
  throw new Error(
    `Timed out waiting for SSH tunnel on 127.0.0.1:${port}: ${getStderr().trim()}`,
  );
}
