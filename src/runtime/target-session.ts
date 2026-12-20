import { EventEmitter } from "node:events";
import type { TargetConfig } from "../config/schema.js";
import { RfbClient, type RfbFrame } from "../rfb/client.js";
import { resolveSecret } from "../security/secrets.js";
import { openSshTunnel, type ManagedSshTunnel } from "../transport/ssh.js";
import { targetConnectionFingerprint } from "../transport/target.js";

export interface StreamFramePayload {
  seq: number;
  timestamp: number;
  width: number;
  height: number;
  pngBase64: string;
  desktopName: string;
}

export interface ReconnectEvent {
  attempt: number;
  delayMs: number;
  reason: string;
}

export interface TargetSessionOptions {
  autoReconnect?: boolean;
  initialReconnectDelayMs?: number;
  maxReconnectDelayMs?: number;
}

/**
 * Maintains a persistent SSH tunnel + persistent incremental RFB connection per target Mac.
 * Broadcasts incremental updates to subscribed UI viewers, reconnects with bounded
 * exponential backoff, serializes inputs, and cancels cleanly on close.
 */
export class TargetSession extends EventEmitter {
  private tunnel: ManagedSshTunnel | null = null;
  private client: RfbClient | null = null;
  private pendingTunnel: ManagedSshTunnel | null = null;
  private pendingClient: RfbClient | null = null;
  private connecting: Promise<void> | null = null;
  private connectEpoch = 0;
  private activeLoopToken = 0;
  private manuallyClosed = false;
  private reconnectTimer: NodeJS.Timeout | null = null;
  private reconnectAttempts = 0;
  private seq = 0;
  private lastFrame: StreamFramePayload | null = null;
  private lastEmitMs = 0;
  private trailingEmitTimer: NodeJS.Timeout | null = null;
  private pendingFrameClient: RfbClient | null = null;
  private minFrameIntervalMs = 100;
  private inputQueue: Promise<unknown> = Promise.resolve();
  private readonly autoReconnect: boolean;
  private readonly initialReconnectDelayMs: number;
  private readonly maxReconnectDelayMs: number;

  constructor(
    public readonly target: TargetConfig,
    options: TargetSessionOptions = {},
  ) {
    super();
    this.autoReconnect = options.autoReconnect ?? true;
    this.initialReconnectDelayMs = options.initialReconnectDelayMs ?? 1000;
    this.maxReconnectDelayMs = options.maxReconnectDelayMs ?? 15000;
  }

  isActive(): boolean {
    return this.client !== null && this.client.isConnected();
  }

  getLastFrame(): StreamFramePayload | null {
    return this.lastFrame;
  }

  async ensureConnected(): Promise<RfbClient> {
    this.manuallyClosed = false;
    this.clearReconnectTimer();
    if (this.client && this.client.isConnected()) {
      return this.client;
    }
    await this.runConnectSingleFlight();
    if (!this.client || !this.client.isConnected()) {
      throw new Error(`Failed to establish persistent RFB session for ${this.target.id}`);
    }
    return this.client;
  }

  private async runConnectSingleFlight(): Promise<void> {
    while (this.connecting) {
      await this.connecting;
      if (this.manuallyClosed || (this.client && this.client.isConnected())) {
        return;
      }
    }
    const epoch = ++this.connectEpoch;
    const p = this.connectInternal(epoch).finally(() => {
      if (this.connecting === p) {
        this.connecting = null;
      }
    });
    this.connecting = p;
    await p;
  }

  private async connectInternal(epoch: number): Promise<void> {
    await this.teardownConnection();
    if (this.manuallyClosed || epoch !== this.connectEpoch) return;

    const passwordRef = this.target.rfbPasswordRef ?? this.target.loginPasswordRef;
    const password = passwordRef
      ? resolveSecret(passwordRef, `RFB password for ${this.target.id}`)
      : undefined;
    const username = this.target.rfbUsername ?? this.target.sshUser ?? process.env["USER"];

    let localTunnel: ManagedSshTunnel | null = null;
    const localClient = new RfbClient();
    this.pendingClient = localClient;

    try {
      let host = this.target.rfbHost;
      let port = this.target.rfbPort;

      if (this.target.mode === "ssh" && this.target.rfbTunnelOverSsh) {
        localTunnel = await openSshTunnel(this.target, this.target.rfbHost, this.target.rfbPort);
        this.pendingTunnel = localTunnel;
        if (this.manuallyClosed || epoch !== this.connectEpoch) {
          if (this.pendingTunnel === localTunnel) this.pendingTunnel = null;
          if (this.pendingClient === localClient) this.pendingClient = null;
          localClient.close();
          localTunnel.close();
          return;
        }
        host = localTunnel.localHost;
        port = localTunnel.localPort;
      }

      await localClient.connect({
        host,
        port,
        username,
        password,
        ignoreClipboard: true,
      });

      if (this.manuallyClosed || epoch !== this.connectEpoch) {
        if (this.pendingTunnel === localTunnel) this.pendingTunnel = null;
        if (this.pendingClient === localClient) this.pendingClient = null;
        localClient.close();
        localTunnel?.close();
        return;
      }

      const initial = await localClient.captureFrame(15000);
      if (this.manuallyClosed || epoch !== this.connectEpoch) {
        if (this.pendingTunnel === localTunnel) this.pendingTunnel = null;
        if (this.pendingClient === localClient) this.pendingClient = null;
        localClient.close();
        localTunnel?.close();
        return;
      }

      this.tunnel = localTunnel;
      this.client = localClient;
      this.pendingTunnel = null;
      this.pendingClient = null;
      localTunnel = null;

      this.publishFrame(initial, true);

      if (this.reconnectAttempts > 0) {
        const recoveredAttempt = this.reconnectAttempts;
        this.reconnectAttempts = 0;
        this.emit("reconnected", { attempt: recoveredAttempt });
      }

      const token = ++this.activeLoopToken;
      this.startIncrementalLoop(localClient, token);
    } catch (err) {
      if (this.pendingClient === localClient) this.pendingClient = null;
      if (localTunnel && this.pendingTunnel === localTunnel) this.pendingTunnel = null;
      localClient.close();
      localTunnel?.close();
      throw err;
    }
  }

  private clearReconnectTimer(): void {
    if (this.reconnectTimer) {
      clearTimeout(this.reconnectTimer);
      this.reconnectTimer = null;
    }
  }

  private clearTrailingEmitTimer(): void {
    if (this.trailingEmitTimer) {
      clearTimeout(this.trailingEmitTimer);
      this.trailingEmitTimer = null;
    }
    this.pendingFrameClient = null;
  }

  private scheduleReconnect(reason: string): void {
    if (!this.autoReconnect || this.manuallyClosed || this.reconnectTimer) {
      return;
    }
    this.reconnectAttempts += 1;
    const attempt = this.reconnectAttempts;
    const delayMs = Math.min(
      this.maxReconnectDelayMs,
      this.initialReconnectDelayMs * Math.pow(2, attempt - 1),
    );
    const event: ReconnectEvent = { attempt, delayMs, reason };
    this.emit("reconnecting", event);

    this.reconnectTimer = setTimeout(() => {
      this.reconnectTimer = null;
      if (this.manuallyClosed) return;
      void this.runConnectSingleFlight().catch((err) => {
        const msg = err instanceof Error ? err.message : String(err);
        this.scheduleReconnect(msg);
      });
    }, delayMs);
  }

  private scheduleTrailingEmit(client: RfbClient): void {
    this.pendingFrameClient = client;
    if (this.trailingEmitTimer) return;
    const waitMs = Math.max(0, this.minFrameIntervalMs - (Date.now() - this.lastEmitMs));
    this.trailingEmitTimer = setTimeout(() => {
      const pending = this.pendingFrameClient;
      this.trailingEmitTimer = null;
      this.pendingFrameClient = null;
      if (!pending || this.manuallyClosed || this.client !== pending || !pending.isConnected()) {
        return;
      }
      try {
        this.publishFrame(pending.snapshot(), true);
      } catch {}
    }, waitMs);
  }

  private startIncrementalLoop(client: RfbClient, token: number): void {
    void (async () => {
      let dropReason: string | null = null;
      try {
        while (this.activeLoopToken === token && this.client === client && client.isConnected()) {
          await client.requestUpdate(true);
          const update = await client.readNextUpdate(60_000);
          if (this.activeLoopToken !== token || this.client !== client) break;
          if (update.resized) {
            await client.requestUpdate(false);
            await client.readNextUpdate(15_000);
            if (this.activeLoopToken !== token || this.client !== client) break;
          }
          if (update.rectCount > 0 || update.resized) {
            const now = Date.now();
            if (now - this.lastEmitMs >= this.minFrameIntervalMs || update.resized) {
              this.clearTrailingEmitTimer();
              this.publishFrame(client.snapshot(), update.resized);
            } else {
              this.scheduleTrailingEmit(client);
            }
          }
        }
      } catch (err) {
        if (this.activeLoopToken === token && this.client === client && !this.manuallyClosed) {
          dropReason = err instanceof Error ? err.message : String(err);
          this.emit("disconnected", dropReason);
        }
      } finally {
        if (dropReason && !this.manuallyClosed && this.client === client && this.activeLoopToken === token) {
          await this.teardownConnection();
          this.scheduleReconnect(dropReason);
        }
      }
    })();
  }

  private publishFrame(frame: RfbFrame, force: boolean): void {
    const now = Date.now();
    if (!force && now - this.lastEmitMs < this.minFrameIntervalMs) return;
    this.lastEmitMs = now;
    this.seq += 1;
    const payload: StreamFramePayload = {
      seq: this.seq,
      timestamp: now,
      width: frame.width,
      height: frame.height,
      pngBase64: frame.png.toString("base64"),
      desktopName: frame.desktopName,
    };
    this.lastFrame = payload;
    this.emit("frame", payload);
  }

  private enqueueInput<T>(fn: () => Promise<T>): Promise<T> {
    const next = this.inputQueue.then(fn, fn);
    this.inputQueue = next.then(
      () => undefined,
      () => undefined,
    );
    return next;
  }

  async snapshotNow(): Promise<StreamFramePayload> {
    const client = await this.ensureConnected();
    const frame = client.snapshot();
    this.clearTrailingEmitTimer();
    this.publishFrame(frame, true);
    return this.lastFrame!;
  }

  async pointer(x: number, y: number, buttonMask: number): Promise<void> {
    return this.enqueueInput(async () => {
      const client = await this.ensureConnected();
      await client.sendPointerEvent(x, y, buttonMask);
    });
  }

  async click(
    x: number,
    y: number,
    button: "left" | "middle" | "right" = "left",
    clickCount = 1,
  ): Promise<void> {
    return this.enqueueInput(async () => {
      const client = await this.ensureConnected();
      await client.click(x, y, button, clickCount);
    });
  }

  async scroll(x: number, y: number, deltaY: number): Promise<void> {
    return this.enqueueInput(async () => {
      const client = await this.ensureConnected();
      await client.scroll(x, y, deltaY);
    });
  }

  async keyEvent(keysym: number, down: boolean): Promise<void> {
    return this.enqueueInput(async () => {
      const client = await this.ensureConnected();
      await client.sendKeyEvent(keysym, down);
    });
  }

  async pressShortcut(shortcut: string): Promise<void> {
    return this.enqueueInput(async () => {
      const client = await this.ensureConnected();
      await client.pressShortcut(shortcut);
    });
  }

  async typeText(text: string): Promise<void> {
    return this.enqueueInput(async () => {
      const client = await this.ensureConnected();
      await client.typeText(text, 15);
    });
  }

  async releaseAllInputs(): Promise<void> {
    if (this.client) {
      await this.client.releaseAllInputs();
    }
  }

  private async teardownConnection(): Promise<void> {
    this.activeLoopToken += 1;
    this.clearTrailingEmitTimer();
    const pendingClient = this.pendingClient;
    const pendingTunnel = this.pendingTunnel;
    this.pendingClient = null;
    this.pendingTunnel = null;
    if (pendingClient) {
      pendingClient.close();
    }
    if (pendingTunnel) {
      pendingTunnel.close();
    }

    const client = this.client;
    const tunnel = this.tunnel;
    this.client = null;
    this.tunnel = null;
    if (client) {
      await client.releaseAllInputs().catch(() => {});
      client.close();
    }
    if (tunnel) {
      tunnel.close();
    }
  }

  async close(): Promise<void> {
    this.manuallyClosed = true;
    this.connectEpoch += 1;
    this.clearReconnectTimer();
    this.reconnectAttempts = 0;
    await this.teardownConnection();
  }
}

export class TargetSessionManager {
  private readonly sessions = new Map<string, { session: TargetSession; fingerprint: string }>();

  getOrCreate(target: TargetConfig): TargetSession {
    const fingerprint = targetConnectionFingerprint(target);
    const existing = this.sessions.get(target.id);
    if (existing && existing.fingerprint === fingerprint) {
      return existing.session;
    }
    if (existing) {
      void existing.session.close().catch(() => {});
    }
    const session = new TargetSession(target);
    this.sessions.set(target.id, { session, fingerprint });
    return session;
  }

  async killAll(): Promise<void> {
    const all = [...this.sessions.values()].map((e) => e.session);
    this.sessions.clear();
    await Promise.all(all.map((s) => s.close().catch(() => {})));
  }
}
