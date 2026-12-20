import { EventEmitter } from "node:events";
import type { TargetConfig } from "../config/schema.js";
import { RfbClient, type RfbFrame } from "../rfb/client.js";
import { resolveSecret } from "../security/secrets.js";
import { openSshTunnel, type ManagedSshTunnel } from "../transport/ssh.js";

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
 * Eliminates per-action reconnect overhead (drops input latency from ~2.5s to <150ms on LAN),
 * broadcasts incremental updates to subscribed UI viewers without polling idle desktops,
 * automatically reconnects with bounded exponential backoff when Wi-Fi/SSH drops,
 * and supports instant kill-switch teardown with automatic modifier/button release.
 */
export class TargetSession extends EventEmitter {
  private tunnel: ManagedSshTunnel | null = null;
  private client: RfbClient | null = null;
  private connecting: Promise<void> | null = null;
  private streaming = false;
  private manuallyClosed = false;
  private reconnectTimer: NodeJS.Timeout | null = null;
  private reconnectAttempts = 0;
  private seq = 0;
  private lastFrame: StreamFramePayload | null = null;
  private lastEmitMs = 0;
  private minFrameIntervalMs = 100;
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
    if (this.connecting) {
      await this.connecting;
      if (this.client && this.client.isConnected()) {
        return this.client;
      }
    }

    this.connecting = this.connectInternal();
    try {
      await this.connecting;
    } finally {
      this.connecting = null;
    }
    if (!this.client) {
      throw new Error(`Failed to establish persistent RFB session for ${this.target.id}`);
    }
    return this.client;
  }

  private async connectInternal(): Promise<void> {
    await this.teardownConnection();

    let host = this.target.rfbHost;
    let port = this.target.rfbPort;

    if (this.target.mode === "ssh" && this.target.rfbTunnelOverSsh) {
      this.tunnel = await openSshTunnel(this.target, this.target.rfbHost, this.target.rfbPort);
      host = this.tunnel.localHost;
      port = this.tunnel.localPort;
    }

    const passwordRef = this.target.rfbPasswordRef ?? this.target.loginPasswordRef;
    const password = passwordRef
      ? resolveSecret(passwordRef, `RFB password for ${this.target.id}`)
      : undefined;
    const username = this.target.rfbUsername ?? this.target.sshUser ?? process.env["USER"];

    const client = new RfbClient();
    await client.connect({
      host,
      port,
      username,
      password,
      ignoreClipboard: true,
      allowInsecureAuth: this.target.rfbAllowInsecureAuth ?? false,
    });
    this.client = client;

    // Fetch initial full frame immediately so viewers see screen right away
    const initial = await client.captureFrame(15000);
    this.publishFrame(initial, true);

    if (this.reconnectAttempts > 0) {
      const recoveredAttempt = this.reconnectAttempts;
      this.reconnectAttempts = 0;
      this.emit("reconnected", { attempt: recoveredAttempt });
    }

    // Start single-reader incremental RFB loop
    this.startIncrementalLoop(client);
  }

  private clearReconnectTimer(): void {
    if (this.reconnectTimer) {
      clearTimeout(this.reconnectTimer);
      this.reconnectTimer = null;
    }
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
      void this.connectInternal().catch((err) => {
        const msg = err instanceof Error ? err.message : String(err);
        this.scheduleReconnect(msg);
      });
    }, delayMs);
  }

  private startIncrementalLoop(client: RfbClient): void {
    if (this.streaming) return;
    this.streaming = true;

    void (async () => {
      let dropReason: string | null = null;
      try {
        while (this.streaming && this.client === client && client.isConnected()) {
          await client.requestUpdate(true);
          // RFC 6143 allows long waits when desktop is completely idle
          const update = await client.readNextUpdate(60_000);
          if (!this.streaming || this.client !== client) break;
          if (update.resized) {
            await client.requestUpdate(false);
            await client.readNextUpdate(15_000);
          }
          if (update.rectCount > 0 || update.resized) {
            const now = Date.now();
            if (now - this.lastEmitMs >= this.minFrameIntervalMs || update.resized) {
              this.publishFrame(client.snapshot(), false);
            }
          }
        }
      } catch (err) {
        if (this.streaming && !this.manuallyClosed) {
          dropReason = err instanceof Error ? err.message : String(err);
          this.emit("disconnected", dropReason);
        }
      } finally {
        this.streaming = false;
        if (dropReason && !this.manuallyClosed) {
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

  async snapshotNow(): Promise<StreamFramePayload> {
    const client = await this.ensureConnected();
    const frame = client.snapshot();
    this.publishFrame(frame, true);
    return this.lastFrame!;
  }

  async pointer(x: number, y: number, buttonMask: number): Promise<void> {
    const client = await this.ensureConnected();
    await client.sendPointerEvent(x, y, buttonMask);
  }

  async click(
    x: number,
    y: number,
    button: "left" | "middle" | "right" = "left",
    clickCount = 1,
  ): Promise<void> {
    const client = await this.ensureConnected();
    await client.click(x, y, button, clickCount);
  }

  async scroll(x: number, y: number, deltaY: number): Promise<void> {
    const client = await this.ensureConnected();
    await client.scroll(x, y, deltaY);
  }

  async keyEvent(keysym: number, down: boolean): Promise<void> {
    const client = await this.ensureConnected();
    await client.sendKeyEvent(keysym, down);
  }

  async pressShortcut(shortcut: string): Promise<void> {
    const client = await this.ensureConnected();
    await client.pressShortcut(shortcut);
  }

  async typeText(text: string): Promise<void> {
    const client = await this.ensureConnected();
    await client.typeText(text, 15);
  }

  async releaseAllInputs(): Promise<void> {
    if (this.client) {
      await this.client.releaseAllInputs();
    }
  }

  private async teardownConnection(): Promise<void> {
    this.streaming = false;
    if (this.client) {
      await this.client.releaseAllInputs().catch(() => {});
      this.client.close();
      this.client = null;
    }
    if (this.tunnel) {
      this.tunnel.close();
      this.tunnel = null;
    }
  }

  async close(): Promise<void> {
    this.manuallyClosed = true;
    this.clearReconnectTimer();
    this.reconnectAttempts = 0;
    await this.teardownConnection();
  }
}

export class TargetSessionManager {
  private readonly sessions = new Map<string, TargetSession>();

  getOrCreate(target: TargetConfig): TargetSession {
    let session = this.sessions.get(target.id);
    if (!session) {
      session = new TargetSession(target);
      this.sessions.set(target.id, session);
    }
    return session;
  }

  async killAll(): Promise<void> {
    const all = [...this.sessions.values()];
    this.sessions.clear();
    await Promise.all(all.map((s) => s.close().catch(() => {})));
  }
}
