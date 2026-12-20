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

interface PooledRfbEntry {
  client: RfbClient;
  tunnel: ManagedSshTunnel | null;
  idleTimer: NodeJS.Timeout | null;
  queue: Promise<unknown>;
}

const rfbPool = new Map<string, PooledRfbEntry>();
const RFB_POOL_IDLE_MS = 45_000;

export function evictRfbPool(targetId?: string): void {
  const keys = targetId ? [targetId] : [...rfbPool.keys()];
  for (const key of keys) {
    const entry = rfbPool.get(key);
    if (!entry) continue;
    rfbPool.delete(key);
    if (entry.idleTimer) clearTimeout(entry.idleTimer);
    try {
      entry.client.close();
    } catch {
      // ignore
    }
    try {
      entry.tunnel?.close();
    } catch {
      // ignore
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
        client.close();
        tunnel?.close();
      }
    }

    const key = this.target.id;
    let entry = rfbPool.get(key);
    if (!entry) {
      const { client, tunnel } = await this.openFreshRfb();
      entry = { client, tunnel, idleTimer: null, queue: Promise.resolve() };
      rfbPool.set(key, entry);
    }

    const runOnPool = async (): Promise<T> => {
      const current = rfbPool.get(key);
      if (current?.idleTimer) {
        clearTimeout(current.idleTimer);
        current.idleTimer = null;
      }

      let active = current;
      if (!active || !active.client.isConnected()) {
        evictRfbPool(key);
        const { client, tunnel } = await this.openFreshRfb();
        active = { client, tunnel, idleTimer: null, queue: Promise.resolve() };
        rfbPool.set(key, active);
      }

      try {
        const result = await fn(active.client);
        if (rfbPool.get(key) === active) {
          active.idleTimer = setTimeout(() => evictRfbPool(key), RFB_POOL_IDLE_MS);
          active.idleTimer.unref();
        }
        return result;
      } catch (err) {
        evictRfbPool(key);
        throw err;
      }
    };

    const next = entry.queue.then(runOnPool, runOnPool);
    entry.queue = next.then(
      () => undefined,
      () => undefined,
    );
    return next;
  }
}
