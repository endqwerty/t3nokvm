import { createHash } from "node:crypto";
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
    private readonly options: { poolRfb?: boolean } = {},
  ) {}

  async execShell(
    script: string,
    options: { stdin?: string; timeoutMs?: number } = {},
  ): Promise<ExecResult> {
    if (this.target.mode === "ssh") {
      return runSshCommand(this.target, `sh -lc ${shellQuote(script)}`, options);
    }
    if (process.platform === "win32") {
      throw new Error(
        `Target "${this.target.id}" is configured as mode="local" on Windows. Set mode="ssh" pointing to a macOS host to run macOS commands remotely.`,
      );
    }
    return runCommand("/bin/sh", ["-lc", script], options);
  }

  private async openFreshRfb(): Promise<{ client: RfbClient; tunnel: ManagedSshTunnel | null }> {
    const passwordRef = this.target.rfbPasswordRef ?? this.target.loginPasswordRef;
    const password = passwordRef
      ? resolveSecret(passwordRef, `RFB/Screen Sharing password for ${this.target.id}`)
      : undefined;
    const username =
      this.target.rfbUsername ?? this.target.sshUser ?? process.env["USER"];

    let tunnel: ManagedSshTunnel | null = null;
    const client = new RfbClient();

    try {
      let host = this.target.rfbHost;
      let port = this.target.rfbPort;

      if (this.target.mode === "ssh" && this.target.rfbTunnelOverSsh) {
        tunnel = await openSshTunnel(this.target, this.target.rfbHost, this.target.rfbPort);
        host = tunnel.localHost;
        port = tunnel.localPort;
      }

      await client.connect({
        host,
        port,
        username,
        password,
        ignoreClipboard: true,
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
