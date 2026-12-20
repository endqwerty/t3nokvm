import { EventEmitter } from "node:events";
import type { TargetConfig } from "../config/schema.js";
import {
  RFB_TYPE_DELAY_MS_PROTECTED,
  RfbClient,
  type RfbRawFrame,
} from "../rfb/client.js";
import {
  downscaleRgbaToRgb24,
  encodeRgb24ToPng,
  encodeRgbaToPng,
} from "../rfb/png.js";
import { resolveSecret } from "../security/secrets.js";
import { openSshTunnel, type ManagedSshTunnel } from "../transport/ssh.js";
import { targetConnectionFingerprint } from "../transport/target.js";

export interface StreamFramePayload {
  seq: number;
  timestamp: number;
  width: number;
  height: number;
  framebufferWidth: number;
  framebufferHeight: number;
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
  isKilled?: () => boolean;
  /** Downscale streamed PNG width for browser viewers (0 = native resolution). Default 1920. */
  maxWidth?: number;
  allowSsh?: boolean;
}

const INPUT_RELEASE_TIMEOUT_MS = 1500;

/**
 * Maintains a persistent SSH tunnel + persistent incremental RFB connection per target Mac.
 * Broadcasts incremental updates to subscribed UI viewers, automatically reconnects with
 * bounded exponential backoff, serializes inputs, and supports instant kill-switch teardown
 * with automatic modifier/button release.
 */
export class TargetSession extends EventEmitter {
  private tunnel: ManagedSshTunnel | null = null;
  private client: RfbClient | null = null;
  private connecting: Promise<void> | null = null;
  private streamingClient: RfbClient | null = null;
  private closed = false;
  private connectionGeneration = 0;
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
  private readonly isKilled?: () => boolean;
  private readonly maxWidth: number;
  private readonly allowSsh: boolean;

  constructor(
    public readonly target: TargetConfig,
    options: TargetSessionOptions = {},
  ) {
    super();
    this.autoReconnect = options.autoReconnect ?? true;
    this.initialReconnectDelayMs = options.initialReconnectDelayMs ?? 1000;
    this.maxReconnectDelayMs = options.maxReconnectDelayMs ?? 15000;
    this.isKilled = options.isKilled;
    this.maxWidth = options.maxWidth ?? 1920;
    this.allowSsh = options.allowSsh ?? true;
  }

  isActive(): boolean {
    return !this.closed && this.client !== null && this.client.isConnected();
  }

  getLastFrame(): StreamFramePayload | null {
    return this.lastFrame;
  }

  private isKilledNow(): boolean {
    return this.isKilled?.() ?? false;
  }

  private assertAttemptActive(generation: number): void {
    if (this.closed || generation !== this.connectionGeneration) {
      throw new Error(`Connection attempt aborted for ${this.target.id}`);
    }
    if (this.isKilledNow()) {
      throw new Error(`Kill switch active for ${this.target.id}`);
    }
  }

  async ensureConnected(): Promise<RfbClient> {
    if (this.closed) {
      throw new Error(`RFB session for ${this.target.id} is closed`);
    }
    if (this.isKilledNow()) {
      throw new Error(`Kill switch active for ${this.target.id}`);
    }
    this.clearReconnectTimer();
    if (this.client && this.client.isConnected()) {
      return this.client;
    }
    if (this.connecting) {
      await this.connecting;
      if (this.closed) {
        throw new Error(`RFB session for ${this.target.id} is closed`);
      }
      if (this.client && this.client.isConnected()) {
        return this.client;
      }
      throw new Error(`Failed to establish persistent RFB session for ${this.target.id}`);
    }

    const attempt = this.connectInternal();
    this.connecting = attempt;
    try {
      await attempt;
    } finally {
      if (this.connecting === attempt) {
        this.connecting = null;
      }
    }
    if (this.closed) {
      throw new Error(`RFB session for ${this.target.id} is closed`);
    }
    if (!this.client || !this.client.isConnected()) {
      throw new Error(`Failed to establish persistent RFB session for ${this.target.id}`);
    }
    return this.client;
  }

  private async connectInternal(): Promise<void> {
    if (this.target.mode === "ssh" && !this.allowSsh) {
      throw new Error("SSH access is disabled by configuration (allowSsh=false).");
    }
    const generation = ++this.connectionGeneration;
    await this.teardownConnection();
    this.assertAttemptActive(generation);

    let tunnel: ManagedSshTunnel | null = null;
    let client: RfbClient | null = null;

    try {
      let host = this.target.rfbHost;
      let port = this.target.rfbPort;

      if (this.target.mode === "ssh" && this.target.rfbTunnelOverSsh) {
        if (this.target.sshHostKeyStrict === false) {
          throw new Error(
            `Refusing to send RFB credentials over an SSH tunnel for target "${this.target.id}" with sshHostKeyStrict=false. Set sshHostKeyStrict: true first.`,
          );
        }
        tunnel = await openSshTunnel(this.target, this.target.rfbHost, this.target.rfbPort);
        this.assertAttemptActive(generation);
        host = tunnel.localHost;
        port = tunnel.localPort;
      }

      const passwordRef = this.target.rfbPasswordRef ?? this.target.loginPasswordRef;
      const password = passwordRef
        ? resolveSecret(passwordRef, `RFB password for ${this.target.id}`)
        : undefined;
      const username = this.target.rfbUsername ?? this.target.sshUser ?? process.env["USER"];

      client = new RfbClient();
      await client.connect({
        host,
        port,
        username,
        password,
        ignoreClipboard: true,
        allowInsecureAuth: this.target.rfbAllowInsecureAuth ?? false,
      });
      this.assertAttemptActive(generation);

      const initial = await client.captureRawFrame(15000, { borrow: true });
      this.assertAttemptActive(generation);

      const committedClient = client;
      const committedTunnel = tunnel;
      this.tunnel = committedTunnel;
      this.client = committedClient;
      tunnel = null;
      client = null;

      this.publishFrame(initial, true);

      if (this.reconnectAttempts > 0) {
        const recoveredAttempt = this.reconnectAttempts;
        this.reconnectAttempts = 0;
        this.emit("reconnected", { attempt: recoveredAttempt });
      }

      this.startIncrementalLoop(committedClient);
    } catch (err) {
      if (client) {
        try {
          client.close();
        } catch {}
      }
      if (tunnel) {
        try {
          tunnel.close();
        } catch {}
      }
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

  private scheduleTrailingEmit(client: RfbClient): void {
    this.pendingFrameClient = client;
    if (this.trailingEmitTimer) return;
    const waitMs = Math.max(0, this.minFrameIntervalMs - (Date.now() - this.lastEmitMs));
    this.trailingEmitTimer = setTimeout(() => {
      const pending = this.pendingFrameClient;
      this.trailingEmitTimer = null;
      this.pendingFrameClient = null;
      if (
        !pending ||
        this.closed ||
        this.isKilledNow() ||
        this.client !== pending ||
        !pending.isConnected()
      ) {
        return;
      }
      try {
        this.publishFrame(pending.snapshotRaw({ borrow: true }), true);
      } catch {}
    }, waitMs);
  }

  private scheduleReconnect(reason: string): void {
    if (
      !this.autoReconnect ||
      this.closed ||
      this.isKilledNow() ||
      this.reconnectTimer ||
      this.connecting ||
      (this.client && this.client.isConnected())
    ) {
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
      if (this.closed || this.isKilledNow()) return;
      void this.ensureConnected().catch((err) => {
        const msg = err instanceof Error ? err.message : String(err);
        if (!this.closed && !this.isKilledNow()) {
          this.scheduleReconnect(msg);
        }
      });
    }, delayMs);
  }

  private startIncrementalLoop(client: RfbClient): void {
    if (this.streamingClient === client) return;
    this.streamingClient = client;

    void (async () => {
      let dropReason: string | null = null;
      try {
        while (
          this.streamingClient === client &&
          !this.closed &&
          !this.isKilledNow() &&
          client.isConnected()
        ) {
          await client.requestUpdate(true);
          const update = await client.readNextUpdate(60_000);
          if (this.streamingClient !== client || this.closed || this.isKilledNow()) break;
          if (update.resized) {
            await client.requestUpdate(false);
            await client.readNextUpdate(15_000);
            if (this.streamingClient !== client || this.closed || this.isKilledNow()) break;
          }
          if (update.rectCount > 0 || update.resized) {
            const now = Date.now();
            if (now - this.lastEmitMs >= this.minFrameIntervalMs || update.resized) {
              this.clearTrailingEmitTimer();
              this.publishFrame(client.snapshotRaw({ borrow: true }), update.resized);
            } else {
              this.scheduleTrailingEmit(client);
            }
          }
        }
      } catch (err) {
        if (this.streamingClient === client && !this.closed && !this.isKilledNow()) {
          dropReason = err instanceof Error ? err.message : String(err);
          this.emit("disconnected", dropReason);
        }
      } finally {
        if (this.streamingClient === client) {
          this.streamingClient = null;
        }
        const killed = this.isKilledNow();
        if ((dropReason || this.closed || killed) && this.client === client) {
          await this.teardownConnection();
        }
        if (dropReason && !this.closed && !killed) {
          this.scheduleReconnect(dropReason);
        }
      }
    })();
  }

  private publishFrame(raw: RfbRawFrame, force: boolean): void {
    const now = Date.now();
    if (!force && now - this.lastEmitMs < this.minFrameIntervalMs) return;
    this.lastEmitMs = now;
    this.seq += 1;

    let outWidth = raw.width;
    let outHeight = raw.height;
    let png: Buffer;
    if (this.maxWidth > 0 && raw.width > this.maxWidth) {
      outWidth = this.maxWidth;
      outHeight = Math.max(1, Math.round((raw.height * this.maxWidth) / raw.width));
      const rgb = downscaleRgbaToRgb24(raw.rgba, raw.width, raw.height, outWidth, outHeight);
      png = encodeRgb24ToPng(rgb, outWidth, outHeight, { level: 1, filter: "sub" });
    } else {
      png = encodeRgbaToPng(raw.rgba, raw.width, raw.height, {
        opaque: true,
        level: 1,
        filter: "sub",
      });
    }

    const payload: StreamFramePayload = {
      seq: this.seq,
      timestamp: now,
      width: outWidth,
      height: outHeight,
      framebufferWidth: raw.width,
      framebufferHeight: raw.height,
      pngBase64: png.toString("base64"),
      desktopName: raw.desktopName,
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
    const raw = client.snapshotRaw({ borrow: true });
    this.clearTrailingEmitTimer();
    this.publishFrame(raw, true);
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
      await client.typeText(text, RFB_TYPE_DELAY_MS_PROTECTED);
    });
  }

  async releaseAllInputs(): Promise<void> {
    if (this.client) {
      await this.releaseInputsWithTimeout(this.client);
    }
  }

  private async releaseInputsWithTimeout(
    client: RfbClient,
    timeoutMs = INPUT_RELEASE_TIMEOUT_MS,
  ): Promise<void> {
    await new Promise<void>((resolve) => {
      let settled = false;
      let timer: NodeJS.Timeout;
      const finish = () => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        resolve();
      };
      timer = setTimeout(finish, timeoutMs);
      timer.unref?.();
      try {
        client.releaseAllInputs().then(finish, finish);
      } catch {
        finish();
      }
    });
  }

  private async teardownConnection(): Promise<void> {
    this.streamingClient = null;
    this.clearTrailingEmitTimer();
    const client = this.client;
    const tunnel = this.tunnel;
    this.client = null;
    this.tunnel = null;
    try {
      if (client) {
        await this.releaseInputsWithTimeout(client);
      }
    } finally {
      if (client) {
        try {
          client.close();
        } catch {}
      }
      if (tunnel) {
        try {
          tunnel.close();
        } catch {}
      }
    }
  }

  async close(): Promise<void> {
    this.closed = true;
    this.connectionGeneration += 1;
    this.clearReconnectTimer();
    this.reconnectAttempts = 0;
    await this.teardownConnection();
  }
}

export interface TargetSessionManagerOptions {
  isKilled?: () => boolean;
}

export class TargetSessionManager {
  private readonly sessions = new Map<
    string,
    { session: TargetSession; fingerprint: string; allowSsh: boolean }
  >();
  private readonly isKilled?: () => boolean;

  constructor(options: TargetSessionManagerOptions | (() => boolean) = {}) {
    this.isKilled = typeof options === "function" ? options : options.isKilled;
  }

  getOrCreate(
    target: TargetConfig,
    options: Omit<TargetSessionOptions, "isKilled"> = {},
  ): TargetSession {
    const fingerprint = targetConnectionFingerprint(target);
    const allowSsh = options.allowSsh ?? true;
    const existing = this.sessions.get(target.id);
    if (existing && existing.fingerprint === fingerprint && existing.allowSsh === allowSsh) {
      return existing.session;
    }
    if (existing) {
      void existing.session.close().catch(() => {});
    }
    const session = new TargetSession(target, { ...options, isKilled: this.isKilled });
    this.sessions.set(target.id, { session, fingerprint, allowSsh });
    return session;
  }

  async killAll(): Promise<void> {
    const all = [...this.sessions.values()].map((e) => e.session);
    this.sessions.clear();
    await Promise.all(all.map((s) => s.close().catch(() => {})));
  }
}
