import { createHash } from "node:crypto";
import { accessSync, constants, statSync } from "node:fs";
import { isAbsolute } from "node:path";
import type { TargetConfig } from "../config/schema.js";
import { RfbClient } from "../rfb/client.js";
import { resolveSecret } from "../security/secrets.js";
import {
  openSshTunnel,
  runCommand,
  runSshCommand,
  type ExecResult,
  type ManagedSshTunnel,
} from "./ssh.js";

export function shellQuote(arg: string): string {
  return `'${arg.replace(/'/g, "'\\''")}'`;
}

export function isLocalExecutable(filePath: string): boolean {
  try {
    if (!statSync(filePath).isFile()) return false;
    accessSync(filePath, constants.X_OK);
    return true;
  } catch {
    return false;
  }
}

export function isLocalSocket(filePath: string): boolean {
  try {
    return statSync(filePath).isSocket();
  } catch {
    return false;
  }
}

function isLoopbackRfbHost(host: string): boolean {
  const normalized = host.trim().toLowerCase();
  if (normalized === "localhost" || normalized === "::1" || normalized === "[::1]") {
    return true;
  }
  const ipv4Match = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(normalized);
  if (!ipv4Match) return false;
  const octets = ipv4Match.slice(1).map((part) => Number(part));
  if (octets.some((part) => !Number.isInteger(part) || part < 0 || part > 255)) {
    return false;
  }
  return octets[0] === 127;
}

export function targetConnectionFingerprint(target: TargetConfig): string {
  return createHash("sha256")
    .update(
      JSON.stringify({
        mode: target.mode,
        host: target.host,
        sshPort: target.sshPort,
        sshUser: target.sshUser,
        sshIdentityFile: target.sshIdentityFile,
        sshHostKeyStrict: target.sshHostKeyStrict,
        rfbHost: target.rfbHost,
        rfbPort: target.rfbPort,
        rfbTunnelOverSsh: target.rfbTunnelOverSsh,
        rfbAllowInsecureAuth: target.rfbAllowInsecureAuth,
        rfbAllowPlaintextLan: target.rfbAllowPlaintextLan,
        rfbUsername: target.rfbUsername,
        rfbPasswordRef: target.rfbPasswordRef,
        loginPasswordRef: target.loginPasswordRef,
      }),
    )
    .digest("hex");
}

interface PooledRfbConn {
  client: RfbClient;
  tunnel: ManagedSshTunnel | null;
  idleTimer: NodeJS.Timeout | null;
  fingerprint: string;
}

interface PooledRfbSlot {
  queue: Promise<unknown>;
  conn: PooledRfbConn | null;
  activeCount: number;
  evictEpoch: number;
}

const rfbPool = new Map<string, PooledRfbSlot>();
const RFB_POOL_IDLE_MS = 45_000;
let exitHookRegistered = false;

function ensureExitHook(): void {
  if (exitHookRegistered) return;
  exitHookRegistered = true;
  process.once("exit", () => {
    evictRfbPool(undefined, { syncOnly: true });
  });
}

function closeConn(conn: PooledRfbConn, syncOnly = false): void {
  if (conn.idleTimer) {
    clearTimeout(conn.idleTimer);
    conn.idleTimer = null;
  }
  if (syncOnly) {
    try {
      conn.client.close();
    } catch {}
    try {
      conn.tunnel?.close();
    } catch {}
    return;
  }
  void conn.client
    .releaseAllInputs()
    .catch(() => {})
    .finally(() => {
      try {
        conn.client.close();
      } catch {}
      try {
        conn.tunnel?.close();
      } catch {}
    });
}

export function evictRfbPool(
  targetId?: string,
  opts: { syncOnly?: boolean } = {},
): void {
  const keys = targetId ? [targetId] : [...rfbPool.keys()];
  for (const key of keys) {
    const slot = rfbPool.get(key);
    if (!slot) continue;
    slot.evictEpoch += 1;
    const conn = slot.conn;
    slot.conn = null;
    if (conn) {
      closeConn(conn, opts.syncOnly);
    }
    if (slot.activeCount === 0) {
      rfbPool.delete(key);
    }
  }
}

export class TargetExecutor {
  constructor(
    public readonly target: TargetConfig,
    private readonly options: { poolRfb?: boolean; allowSsh?: boolean } = {},
  ) {}

  private assertSshAllowed(): void {
    if (this.target.mode === "ssh" && this.options.allowSsh === false) {
      throw new Error("SSH access is disabled by configuration (allowSsh=false).");
    }
  }

  async execShell(
    script: string,
    options: { stdin?: string; timeoutMs?: number; nonLogin?: boolean } = {},
  ): Promise<ExecResult> {
    this.assertSshAllowed();
    const shellFlag = options.nonLogin ? "-c" : "-lc";
    const commandOptions = { stdin: options.stdin, timeoutMs: options.timeoutMs };
    if (this.target.mode === "ssh") {
      return runSshCommand(this.target, `sh ${shellFlag} ${shellQuote(script)}`, commandOptions);
    }
    if (process.platform === "win32") {
      throw new Error(
        `Target "${this.target.id}" is configured as mode="local" on Windows. Set mode="ssh" pointing to a macOS host to run macOS commands remotely.`,
      );
    }
    return runCommand("/bin/sh", [shellFlag, script], commandOptions);
  }

  /**
   * Executes an absolute-path binary directly on local targets (avoiding `/bin/sh -lc` startup,
   * while still using `buildSanitizedChildEnv()` via `runCommand`), and keeps `sh -lc` quoting on
   * SSH targets for fish/csh login-shell compatibility.
   */
  async execBinary(
    binaryPath: string,
    args: string[],
    options: { stdin?: string; timeoutMs?: number } = {},
  ): Promise<ExecResult> {
    this.assertSshAllowed();
    if (this.target.mode === "ssh") {
      const cmd = [shellQuote(binaryPath), ...args.map(shellQuote)].join(" ");
      return runSshCommand(this.target, `sh -lc ${shellQuote(cmd)}`, options);
    }
    if (process.platform === "win32") {
      throw new Error(
        `Target "${this.target.id}" is configured as mode="local" on Windows. Set mode="ssh" pointing to a macOS host to run macOS commands remotely.`,
      );
    }
    if (isAbsolute(binaryPath)) {
      return runCommand(binaryPath, args, options);
    }
    const cmd = [shellQuote(binaryPath), ...args.map(shellQuote)].join(" ");
    return runCommand("/bin/sh", ["-lc", cmd], options);
  }

  private async openFreshRfb(): Promise<{ client: RfbClient; tunnel: ManagedSshTunnel | null }> {
    this.assertSshAllowed();
    let tunnel: ManagedSshTunnel | null = null;
    const client = new RfbClient();

    try {
      const usesTunnel = this.target.mode === "ssh" && Boolean(this.target.rfbTunnelOverSsh);
      if (
        !usesTunnel &&
        this.target.rfbAllowPlaintextLan !== true &&
        !isLoopbackRfbHost(this.target.rfbHost)
      ) {
        throw new Error(
          `Refusing direct non-loopback RFB connection to "${this.target.rfbHost}" for target "${this.target.id}" with rfbTunnelOverSsh disabled. Enable the SSH tunnel or explicitly set rfbAllowPlaintextLan: true.`,
        );
      }
      if (usesTunnel && this.target.sshHostKeyStrict === false) {
        throw new Error(
          `Refusing to send RFB credentials over an SSH tunnel for target "${this.target.id}" with sshHostKeyStrict=false. Set sshHostKeyStrict: true first.`,
        );
      }

      let host = this.target.rfbHost;
      let port = this.target.rfbPort;

      if (usesTunnel) {
        tunnel = await openSshTunnel(this.target, this.target.rfbHost, this.target.rfbPort);
        host = tunnel.localHost;
        port = tunnel.localPort;
      }

      const passwordRef = this.target.rfbPasswordRef ?? this.target.loginPasswordRef;
      const password = passwordRef
        ? resolveSecret(passwordRef, `RFB/Screen Sharing password for ${this.target.id}`)
        : undefined;

      const username =
        this.target.rfbUsername ??
        this.target.sshUser ??
        process.env["USER"];

      await client.connect({
        host,
        port,
        username,
        password,
        ignoreClipboard: true,
        allowInsecureAuth: this.target.rfbAllowInsecureAuth ?? false,
      });

      return { client, tunnel };
    } catch (err) {
      client.close();
      tunnel?.close();
      throw err;
    }
  }

  async withRfb<T>(fn: (client: RfbClient) => Promise<T>): Promise<T> {
    if (!this.options.poolRfb) {
      const { client, tunnel } = await this.openFreshRfb();
      try {
        return await fn(client);
      } finally {
        await client.releaseAllInputs().catch(() => {});
        client.close();
        tunnel?.close();
      }
    }

    ensureExitHook();
    const key = this.target.id;
    const fingerprint = targetConnectionFingerprint(this.target);
    let slot = rfbPool.get(key);
    if (!slot) {
      slot = { queue: Promise.resolve(), conn: null, activeCount: 0, evictEpoch: 0 };
      rfbPool.set(key, slot);
    }
    slot.activeCount += 1;

    const runOnSlot = async (): Promise<T> => {
      if (slot!.conn?.idleTimer) {
        clearTimeout(slot!.conn.idleTimer);
        slot!.conn.idleTimer = null;
      }

      let conn = slot!.conn;
      if (!conn || !conn.client.isConnected() || conn.fingerprint !== fingerprint) {
        if (conn) {
          slot!.conn = null;
          closeConn(conn);
        }
        const startEvictEpoch = slot!.evictEpoch;
        const opened = await this.openFreshRfb();
        conn = {
          client: opened.client,
          tunnel: opened.tunnel,
          idleTimer: null,
          fingerprint,
        };
        if (slot!.evictEpoch !== startEvictEpoch) {
          closeConn(conn, true);
          throw new Error(`RFB pool evicted while connecting to target "${key}".`);
        }
        slot!.conn = conn;
      }

      try {
        const result = await fn(conn.client);
        if (slot!.conn === conn) {
          if (conn.client.isConnected()) {
            const activeConn = conn;
            activeConn.idleTimer = setTimeout(() => {
              if (slot!.conn === activeConn) {
                slot!.conn = null;
                closeConn(activeConn);
                if (slot!.activeCount === 0 && rfbPool.get(key) === slot) {
                  rfbPool.delete(key);
                }
              }
            }, RFB_POOL_IDLE_MS);
            activeConn.idleTimer.unref();
          } else {
            slot!.conn = null;
            closeConn(conn);
          }
        }
        return result;
      } catch (err) {
        if (slot!.conn === conn) {
          slot!.conn = null;
        }
        closeConn(conn);
        throw err;
      }
    };

    const next = slot.queue.then(runOnSlot, runOnSlot);
    slot.queue = next.then(
      () => undefined,
      () => undefined,
    );
    try {
      return await next;
    } finally {
      slot.activeCount -= 1;
      if (slot.activeCount === 0 && !slot.conn && rfbPool.get(key) === slot) {
        rfbPool.delete(key);
      }
    }
  }
}
