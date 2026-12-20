import { createConnection, type Socket } from "node:net";
import { createInflate, type Inflate } from "node:zlib";
import { computeAppleARDAuth } from "./auth-apple-dh.js";
import { computeVncDesResponse } from "./auth-vnc-des.js";
import { charToKeysym, parseShortcut } from "./keysyms.js";
import { encodeRgbaToPng } from "./png.js";

export interface RfbConnectOptions {
  host: string;
  port: number;
  username?: string;
  password?: string;
  timeoutMs?: number;
  /** Allow Security Type None even when credentials were provided. */
  allowNoAuth?: boolean;
  /**
   * Clipboard messages from server (`ServerCutText`) are drained and ignored by default
   * so a hung macOS `pboard` daemon never blocks remote screen control.
   */
  ignoreClipboard?: boolean;
}

export interface RfbFrame {
  width: number;
  height: number;
  rgba: Buffer;
  png: Buffer;
  desktopName: string;
  securityTypeUsed: number;
}

export interface RfbUpdateEvent {
  width: number;
  height: number;
  resized: boolean;
  rectCount: number;
}

const SEC_NONE = 1;
const SEC_VNC_AUTH = 2;
const SEC_APPLE_DH = 30;

const ENC_RAW = 0;
const ENC_COPYRECT = 1;
const ENC_ZLIB = 6;
const ENC_DESKTOP_SIZE = -223;

const MAX_TEXT_LEN = 65_536;
const MAX_DIM = 16_384;
const MAX_FRAMEBUFFER_BYTES = 256 * 1024 * 1024;
const MAX_ZLIB_RECT_BYTES = MAX_FRAMEBUFFER_BYTES;
const MAX_ZLIB_LEFTOVER_BYTES = 16 * 1024 * 1024;
const MAX_CUT_TEXT_CHUNK = 65_536;

function assertValidFramebufferDims(width: number, height: number): void {
  if (width > MAX_DIM || height > MAX_DIM || width * height * 4 > MAX_FRAMEBUFFER_BYTES) {
    throw new Error(`RFB framebuffer dimensions exceed limits: ${width}x${height}`);
  }
}

class BufferedSocketReader {
  private chunks: Buffer[] = [];
  private totalBytes = 0;
  private closedError: Error | null = null;
  private waiter: {
    need: number;
    resolve: (buf: Buffer) => void;
    reject: (err: Error) => void;
    timer: NodeJS.Timeout;
  } | null = null;

  constructor(private readonly socket: Socket) {
    socket.on("data", (chunk: Buffer) => {
      this.chunks.push(chunk);
      this.totalBytes += chunk.length;
      this.tryResolve();
    });
    socket.on("error", (err) => {
      this.fail(err);
    });
    socket.on("close", () => {
      this.fail(new Error("RFB socket closed unexpectedly"));
    });
  }

  private fail(err: Error): void {
    if (!this.closedError) {
      this.closedError = err;
    }
    if (this.waiter) {
      const w = this.waiter;
      this.waiter = null;
      clearTimeout(w.timer);
      w.reject(err);
    }
  }

  private take(n: number): Buffer {
    if (n === 0) return Buffer.alloc(0);
    const out = Buffer.allocUnsafe(n);
    let offset = 0;
    while (offset < n) {
      const head = this.chunks[0]!;
      const remaining = n - offset;
      if (head.length <= remaining) {
        head.copy(out, offset);
        offset += head.length;
        this.chunks.shift();
      } else {
        head.copy(out, offset, 0, remaining);
        this.chunks[0] = head.subarray(remaining);
        offset += remaining;
      }
    }
    this.totalBytes -= n;
    return out;
  }

  private tryResolve(): void {
    if (!this.waiter) return;
    if (this.totalBytes >= this.waiter.need) {
      const w = this.waiter;
      this.waiter = null;
      clearTimeout(w.timer);
      w.resolve(this.take(w.need));
    }
  }

  readExact(n: number, timeoutMs = 15000): Promise<Buffer> {
    if (this.waiter) {
      return Promise.reject(new Error("Concurrent RFB readExact calls are not supported"));
    }
    if (this.totalBytes >= n) {
      return Promise.resolve(this.take(n));
    }
    if (this.closedError) {
      return Promise.reject(this.closedError);
    }
    if (timeoutMs <= 0) {
      const err = new Error(`RFB read timeout waiting for ${n} bytes`);
      this.fail(err);
      this.socket.destroy();
      return Promise.reject(err);
    }
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        if (this.waiter) {
          const err = new Error(`RFB read timeout waiting for ${n} bytes`);
          this.fail(err);
          this.socket.destroy();
        }
      }, timeoutMs);
      this.waiter = { need: n, resolve, reject, timer };
    });
  }
}

export class RfbClient {
  private socket: Socket | null = null;
  private reader: BufferedSocketReader | null = null;
  private zlibInflater: Inflate | null = null;
  private zlibError: Error | null = null;
  private zlibLeftover: Buffer = Buffer.alloc(0);
  private zlibWaiter: { onData: (chunk: Buffer) => void; onError: (err: Error) => void } | null = null;
  public width = 0;
  public height = 0;
  public desktopName = "";
  public serverVersion = "";
  public securityTypeUsed = 0;
  private framebuffer: Buffer = Buffer.alloc(0);
  private ignoreClipboard = true;
  private clipboardMessagesIgnored = 0;
  private heldKeysyms = new Set<number>();
  private lastPointerX = 0;
  private lastPointerY = 0;
  private lastPointerMask = 0;
  private closed = false;

  async connect(options: RfbConnectOptions): Promise<void> {
    const timeoutMs = options.timeoutMs ?? 15000;
    this.ignoreClipboard = options.ignoreClipboard ?? true;
    this.closed = false;

    const socket = await new Promise<Socket>((resolve, reject) => {
      const s = createConnection({ host: options.host, port: options.port });
      const timer = setTimeout(() => {
        s.destroy();
        reject(new Error(`RFB connect timeout to ${options.host}:${options.port}`));
      }, timeoutMs);
      s.once("connect", () => {
        clearTimeout(timer);
        s.setNoDelay(true);
        resolve(s);
      });
      s.once("error", (err) => {
        clearTimeout(timer);
        reject(err);
      });
    });

    this.socket = socket;
    this.reader = new BufferedSocketReader(socket);
    const inflater = createInflate();
    this.zlibInflater = inflater;
    this.zlibError = null;
    this.zlibLeftover = Buffer.alloc(0);
    inflater.on("error", (err) => {
      this.zlibError = err;
      this.zlibWaiter?.onError(err);
    });
    inflater.on("data", (chunk: Buffer) => {
      if (this.zlibWaiter) {
        this.zlibWaiter.onData(chunk);
      } else if (this.zlibLeftover.length + chunk.length > MAX_ZLIB_LEFTOVER_BYTES) {
        const err = new Error(
          `RFB zlib inflated overflow exceeds ${MAX_ZLIB_LEFTOVER_BYTES} byte limit`,
        );
        this.zlibError = err;
        this.close();
      } else {
        this.zlibLeftover = Buffer.concat([this.zlibLeftover, chunk]);
      }
    });

    try {
      const versionBuf = await this.reader.readExact(12, timeoutMs);
      this.serverVersion = versionBuf.toString("ascii").trim();
      if (!this.serverVersion.startsWith("RFB ")) {
        throw new Error(`Invalid RFB server banner: "${this.serverVersion}"`);
      }
      await this.writeAll(Buffer.from("RFB 003.008\n", "ascii"));

      const numTypes = (await this.reader.readExact(1, timeoutMs))[0]!;
      if (numTypes === 0) {
        const reasonLen = (await this.reader.readExact(4, timeoutMs)).readUInt32BE(0);
        if (reasonLen > MAX_TEXT_LEN) {
          throw new Error(`RFB rejection reason length exceeds limit: ${reasonLen}`);
        }
        const reason = (await this.reader.readExact(reasonLen, timeoutMs)).toString("utf8");
        throw new Error(`RFB server rejected handshake: ${reason}`);
      }
      const offeredTypes = [...(await this.reader.readExact(numTypes, timeoutMs))];

      const selected = this.selectSecurityType(offeredTypes, options);
      this.securityTypeUsed = selected;
      await this.writeAll(Buffer.from([selected]));

      if (selected === SEC_APPLE_DH) {
        if (!options.username || !options.password) {
          throw new Error("Apple RFB Security Type 30 requires both username and password.");
        }
        const header = await this.reader.readExact(4, timeoutMs);
        const generator = header.readUInt16BE(0);
        const keyLength = header.readUInt16BE(2);
        if (keyLength === 0 || keyLength > 1024) {
          throw new Error(`Invalid Apple ARD DH key length: ${keyLength}`);
        }
        const prime = await this.reader.readExact(keyLength, timeoutMs);
        const serverPublicKey = await this.reader.readExact(keyLength, timeoutMs);

        const auth = computeAppleARDAuth(
          { generator, keyLength, prime, serverPublicKey },
          options.username,
          options.password,
        );
        await this.writeAll(auth.payload);
      } else if (selected === SEC_VNC_AUTH) {
        if (!options.password) {
          throw new Error("VNC Security Type 2 requires a password.");
        }
        const challenge = await this.reader.readExact(16, timeoutMs);
        const response = computeVncDesResponse(challenge, options.password);
        await this.writeAll(response);
      }

      const secResult = (await this.reader.readExact(4, timeoutMs)).readUInt32BE(0);
      if (secResult !== 0) {
        let reason = `code ${secResult}`;
        try {
          const reasonLen = (await this.reader.readExact(4, 2000)).readUInt32BE(0);
          if (reasonLen <= MAX_TEXT_LEN) {
            reason = (await this.reader.readExact(reasonLen, 2000)).toString("utf8");
          }
        } catch {}
        throw new Error(`RFB authentication failed (security type ${selected}): ${reason}`);
      }

      await this.writeAll(Buffer.from([1]));

      const serverInit = await this.reader.readExact(24, timeoutMs);
      const width = serverInit.readUInt16BE(0);
      const height = serverInit.readUInt16BE(2);
      assertValidFramebufferDims(width, height);
      const nameLen = serverInit.readUInt32BE(20);
      if (nameLen > MAX_TEXT_LEN) {
        throw new Error(`RFB desktop name length exceeds limit: ${nameLen}`);
      }
      this.width = width;
      this.height = height;
      this.desktopName = (await this.reader.readExact(nameLen, timeoutMs)).toString("utf8");
      this.framebuffer = Buffer.alloc(this.width * this.height * 4, 0);

      const setPixelFormat = Buffer.alloc(20, 0);
      setPixelFormat[0] = 0;
      setPixelFormat[4] = 32;
      setPixelFormat[5] = 24;
      setPixelFormat[6] = 0;
      setPixelFormat[7] = 1;
      setPixelFormat.writeUInt16BE(255, 8);
      setPixelFormat.writeUInt16BE(255, 10);
      setPixelFormat.writeUInt16BE(255, 12);
      setPixelFormat[14] = 0;
      setPixelFormat[15] = 8;
      setPixelFormat[16] = 16;
      await this.writeAll(setPixelFormat);

      const encodings = [ENC_ZLIB, ENC_RAW, ENC_COPYRECT, ENC_DESKTOP_SIZE];
      const setEnc = Buffer.alloc(4 + encodings.length * 4, 0);
      setEnc[0] = 2;
      setEnc.writeUInt16BE(encodings.length, 2);
      encodings.forEach((enc, idx) => {
        setEnc.writeInt32BE(enc, 4 + idx * 4);
      });
      await this.writeAll(setEnc);
    } catch (err) {
      this.close();
      throw err;
    }
  }

  private selectSecurityType(offered: number[], options: RfbConnectOptions): number {
    if (offered.includes(SEC_APPLE_DH) && options.username && options.password) {
      return SEC_APPLE_DH;
    }
    if (offered.includes(SEC_VNC_AUTH) && options.password) {
      return SEC_VNC_AUTH;
    }
    const passwordProvided = Boolean(options.password);
    if (offered.includes(SEC_NONE) && (!passwordProvided || options.allowNoAuth)) {
      return SEC_NONE;
    }
    if (offered.includes(SEC_NONE) && passwordProvided) {
      throw new Error(
        "Server only offered unauthenticated RFB Security Type 1 (None), refusing downgrade when credentials are configured.",
      );
    }
    throw new Error(
      `No compatible RFB security type offered by server [${offered.join(", ")}] for provided credentials.`,
    );
  }

  getStats(): {
    width: number;
    height: number;
    desktopName: string;
    serverVersion: string;
    securityTypeUsed: number;
    clipboardMessagesIgnored: number;
  } {
    return {
      width: this.width,
      height: this.height,
      desktopName: this.desktopName,
      serverVersion: this.serverVersion,
      securityTypeUsed: this.securityTypeUsed,
      clipboardMessagesIgnored: this.clipboardMessagesIgnored,
    };
  }

  isConnected(): boolean {
    return !this.closed && this.socket !== null && !this.socket.destroyed;
  }

  async requestUpdate(incremental: boolean): Promise<void> {
    this.ensureConnected();
    const req = Buffer.alloc(10);
    req[0] = 3;
    req[1] = incremental ? 1 : 0;
    req.writeUInt16BE(0, 2);
    req.writeUInt16BE(0, 4);
    req.writeUInt16BE(this.width, 6);
    req.writeUInt16BE(this.height, 8);
    await this.writeAll(req);
  }

  snapshot(): RfbFrame {
    if (this.width <= 0 || this.height <= 0) {
      throw new Error("RFB framebuffer has no valid dimensions yet");
    }
    const rgbaCopy = Buffer.from(this.framebuffer);
    const png = encodeRgbaToPng(rgbaCopy, this.width, this.height);
    return {
      width: this.width,
      height: this.height,
      rgba: rgbaCopy,
      png,
      desktopName: this.desktopName,
      securityTypeUsed: this.securityTypeUsed,
    };
  }

  private remainingMs(deadline: number): number {
    const rem = deadline - Date.now();
    if (rem <= 0) {
      throw new Error("Timed out waiting for RFB FramebufferUpdate");
    }
    return rem;
  }

  async readNextUpdate(timeoutMs = 15000): Promise<RfbUpdateEvent> {
    this.ensureConnected();
    const deadline = Date.now() + timeoutMs;
    while (true) {
      const msgType = (await this.reader!.readExact(1, this.remainingMs(deadline)))[0]!;

      if (msgType === 0) {
        await this.reader!.readExact(1, this.remainingMs(deadline));
        const numRects = (await this.reader!.readExact(2, this.remainingMs(deadline))).readUInt16BE(0);
        let resized = false;

        for (let i = 0; i < numRects; i++) {
          const rectHdr = await this.reader!.readExact(12, this.remainingMs(deadline));
          const x = rectHdr.readUInt16BE(0);
          const y = rectHdr.readUInt16BE(2);
          const w = rectHdr.readUInt16BE(4);
          const h = rectHdr.readUInt16BE(6);
          const encoding = rectHdr.readInt32BE(8);

          if (encoding === ENC_DESKTOP_SIZE) {
            assertValidFramebufferDims(w, h);
            this.width = w;
            this.height = h;
            this.framebuffer = Buffer.alloc(w * h * 4, 0);
            resized = true;
          } else if (encoding === ENC_RAW) {
            const byteCount = w * h * 4;
            if (byteCount > MAX_FRAMEBUFFER_BYTES) {
              throw new Error(`RFB raw rectangle exceeds limit: ${w}x${h}`);
            }
            const pixels = await this.reader!.readExact(byteCount, this.remainingMs(deadline));
            this.blitRaw(pixels, x, y, w, h);
          } else if (encoding === ENC_ZLIB) {
            const expectedBytes = w * h * 4;
            if (expectedBytes > MAX_ZLIB_RECT_BYTES) {
              throw new Error(`RFB zlib rectangle exceeds limit: ${w}x${h}`);
            }
            const zlen = (await this.reader!.readExact(4, this.remainingMs(deadline))).readUInt32BE(0);
            if (zlen > MAX_ZLIB_RECT_BYTES) {
              throw new Error(`RFB zlib payload exceeds limit: ${zlen} bytes`);
            }
            const zdata = await this.reader!.readExact(zlen, this.remainingMs(deadline));
            const pixels = await this.inflateZlibChunk(zdata, expectedBytes, this.remainingMs(deadline));
            this.blitRaw(pixels, x, y, w, h);
          } else if (encoding === ENC_COPYRECT) {
            const src = await this.reader!.readExact(4, this.remainingMs(deadline));
            const sx = src.readUInt16BE(0);
            const sy = src.readUInt16BE(2);
            this.copyRect(sx, sy, x, y, w, h);
          } else {
            throw new Error(`Unsupported RFB rectangle encoding: ${encoding}`);
          }
        }

        return {
          width: this.width,
          height: this.height,
          resized,
          rectCount: numRects,
        };
      } else if (msgType === 1) {
        await this.reader!.readExact(3, this.remainingMs(deadline));
        const count = (await this.reader!.readExact(2, this.remainingMs(deadline))).readUInt16BE(0);
        await this.reader!.readExact(count * 6, this.remainingMs(deadline));
      } else if (msgType === 2) {
        continue;
      } else if (msgType === 3) {
        await this.reader!.readExact(3, this.remainingMs(deadline));
        let remainingBytes = (await this.reader!.readExact(4, this.remainingMs(deadline))).readUInt32BE(0);
        while (remainingBytes > 0) {
          const chunk = Math.min(remainingBytes, MAX_CUT_TEXT_CHUNK);
          await this.reader!.readExact(chunk, this.remainingMs(deadline));
          remainingBytes -= chunk;
        }
        if (this.ignoreClipboard) {
          this.clipboardMessagesIgnored += 1;
        }
      } else {
        throw new Error(`Unexpected RFB server message type: ${msgType}`);
      }
    }
  }

  async captureFrame(timeoutMs = 15000): Promise<RfbFrame> {
    await this.requestUpdate(false);
    let update = await this.readNextUpdate(timeoutMs);
    for (let attempt = 0; attempt < 3 && update.resized; attempt++) {
      await this.requestUpdate(false);
      update = await this.readNextUpdate(timeoutMs);
    }
    return this.snapshot();
  }

  private blitRaw(pixels: Buffer, x: number, y: number, w: number, h: number): void {
    const fbStride = this.width * 4;
    const rowBytes = w * 4;
    for (let row = 0; row < h; row++) {
      const dstY = y + row;
      if (dstY >= this.height) break;
      const srcOffset = row * rowBytes;
      const dstOffset = dstY * fbStride + x * 4;
      for (let col = 0; col < w; col++) {
        if (x + col >= this.width) break;
        const s = srcOffset + col * 4;
        const d = dstOffset + col * 4;
        this.framebuffer[d] = pixels[s]!;
        this.framebuffer[d + 1] = pixels[s + 1]!;
        this.framebuffer[d + 2] = pixels[s + 2]!;
        this.framebuffer[d + 3] = 255;
      }
    }
  }

  private copyRect(sx: number, sy: number, dx: number, dy: number, w: number, h: number): void {
    if (sx >= this.width || sy >= this.height || w <= 0 || h <= 0) return;
    const clampedW = Math.min(w, this.width - sx);
    const clampedH = Math.min(h, this.height - sy);
    const temp = Buffer.alloc(clampedW * clampedH * 4);
    const fbStride = this.width * 4;
    const rowBytes = clampedW * 4;
    for (let row = 0; row < clampedH; row++) {
      const srcStart = (sy + row) * fbStride + sx * 4;
      this.framebuffer.copy(temp, row * rowBytes, srcStart, srcStart + rowBytes);
    }
    this.blitRaw(temp, dx, dy, clampedW, clampedH);
  }

  private inflateZlibChunk(
    zdata: Buffer,
    expectedBytes: number,
    timeoutMs: number,
  ): Promise<Buffer> {
    if (this.zlibError) {
      return Promise.reject(this.zlibError);
    }
    const inflater = this.zlibInflater;
    if (!inflater) {
      return Promise.reject(new Error("RFB zlib inflater is closed"));
    }

    return new Promise((resolve, reject) => {
      const chunks: Buffer[] = this.zlibLeftover.length > 0 ? [this.zlibLeftover] : [];
      let total = this.zlibLeftover.length;
      this.zlibLeftover = Buffer.alloc(0);
      let settled = false;

      const finish = (err?: Error, buf?: Buffer) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        if (this.zlibWaiter === waiter) {
          this.zlibWaiter = null;
        }
        if (err) reject(err);
        else resolve(buf!);
      };

      const maybeComplete = () => {
        if (total >= expectedBytes) {
          const combined = Buffer.concat(chunks);
          if (combined.length > expectedBytes) {
            const overflow = combined.subarray(expectedBytes);
            if (overflow.length > MAX_ZLIB_LEFTOVER_BYTES) {
              const err = new Error(
                `RFB zlib inflated overflow exceeds ${MAX_ZLIB_LEFTOVER_BYTES} byte limit`,
              );
              this.zlibError = err;
              this.close();
              finish(err);
              return;
            }
            this.zlibLeftover = overflow;
          }
          finish(undefined, combined.subarray(0, expectedBytes));
        }
      };

      const timer = setTimeout(() => {
        finish(new Error(`RFB zlib inflate timeout waiting for ${expectedBytes} bytes`));
      }, timeoutMs);

      const waiter = {
        onData: (chunk: Buffer) => {
          if (total + chunk.length > expectedBytes + MAX_ZLIB_LEFTOVER_BYTES) {
            const err = new Error(
              `RFB zlib inflated overflow exceeds ${MAX_ZLIB_LEFTOVER_BYTES} byte limit`,
            );
            this.zlibError = err;
            this.close();
            finish(err);
            return;
          }
          chunks.push(chunk);
          total += chunk.length;
        },
        onError: (err: Error) => {
          finish(err);
        },
      };

      this.zlibWaiter = waiter;
      if (zdata.length > 0) {
        inflater.write(zdata, (err) => {
          if (err) finish(err);
        });
      }
      inflater.flush(() => {
        if (total >= expectedBytes) {
          maybeComplete();
        } else {
          finish(
            new Error(
              `RFB zlib stream ended short: expected ${expectedBytes} bytes, got ${total}`,
            ),
          );
        }
      });
    });
  }

  async sendPointerEvent(x: number, y: number, buttonMask: number): Promise<void> {
    this.ensureConnected();
    const maxX = this.width > 0 ? this.width - 1 : 65535;
    const maxY = this.height > 0 ? this.height - 1 : 65535;
    const clampedX = Math.max(0, Math.min(maxX, Math.round(x)));
    const clampedY = Math.max(0, Math.min(maxY, Math.round(y)));
    const mask = buttonMask & 0xff;
    const buf = Buffer.alloc(6);
    buf[0] = 5;
    buf[1] = mask;
    buf.writeUInt16BE(clampedX, 2);
    buf.writeUInt16BE(clampedY, 4);
    await this.writeAll(buf);
    this.lastPointerX = clampedX;
    this.lastPointerY = clampedY;
    this.lastPointerMask = mask;
  }

  async move(x: number, y: number): Promise<void> {
    await this.sendPointerEvent(x, y, 0);
  }

  async click(
    x: number,
    y: number,
    button: "left" | "middle" | "right" = "left",
    clickCount = 1,
  ): Promise<void> {
    const mask = button === "left" ? 1 : button === "middle" ? 2 : 4;
    let buttonDown = false;
    try {
      await this.sendPointerEvent(x, y, 0);
      await delay(25);
      for (let i = 0; i < clickCount; i++) {
        await this.sendPointerEvent(x, y, mask);
        buttonDown = true;
        await delay(35);
        await this.sendPointerEvent(x, y, 0);
        buttonDown = false;
        if (i + 1 < clickCount) {
          await delay(50);
        }
      }
    } finally {
      if (buttonDown && this.isConnected()) {
        await this.sendPointerEvent(x, y, 0).catch(() => {});
      }
    }
  }

  async scroll(x: number, y: number, deltaY: number): Promise<void> {
    const rounded = Math.round(deltaY);
    if (rounded === 0) return;
    const steps = Math.min(20, Math.abs(rounded));
    const mask = rounded < 0 ? 8 : 16;
    let wheelDown = false;
    try {
      for (let i = 0; i < steps; i++) {
        await this.sendPointerEvent(x, y, mask);
        wheelDown = true;
        await delay(15);
        await this.sendPointerEvent(x, y, 0);
        wheelDown = false;
        await delay(15);
      }
    } finally {
      if (wheelDown && this.isConnected()) {
        await this.sendPointerEvent(x, y, 0).catch(() => {});
      }
    }
  }

  async sendKeyEvent(keysym: number, down: boolean): Promise<void> {
    this.ensureConnected();
    const ks = keysym >>> 0;
    const buf = Buffer.alloc(8);
    buf[0] = 4;
    buf[1] = down ? 1 : 0;
    buf.writeUInt16BE(0, 2);
    buf.writeUInt32BE(ks, 4);
    await this.writeAll(buf);
    if (down) this.heldKeysyms.add(ks);
    else this.heldKeysyms.delete(ks);
  }

  /** Releases every currently held mouse button and keysym so disconnect/blur never leaves stuck modifiers. */
  async releaseAllInputs(): Promise<void> {
    if (!this.isConnected()) {
      this.heldKeysyms.clear();
      this.lastPointerMask = 0;
      return;
    }
    if (this.lastPointerMask !== 0) {
      try {
        await this.sendPointerEvent(this.lastPointerX, this.lastPointerY, 0);
      } catch {
        this.lastPointerMask = 0;
      }
    }
    const keys = [...this.heldKeysyms];
    this.heldKeysyms.clear();
    for (const ks of keys) {
      try {
        const buf = Buffer.alloc(8);
        buf[0] = 4;
        buf[1] = 0;
        buf.writeUInt32BE(ks, 4);
        await this.writeAll(buf);
      } catch {}
    }
  }

  async pressShortcut(shortcut: string): Promise<void> {
    const keysyms = parseShortcut(shortcut);
    const pressed: number[] = [];
    try {
      for (const ks of keysyms) {
        await this.sendKeyEvent(ks, true);
        pressed.push(ks);
        await delay(15);
      }
    } finally {
      for (let i = pressed.length - 1; i >= 0; i--) {
        if (this.isConnected()) {
          await this.sendKeyEvent(pressed[i]!, false).catch(() => {});
        }
        if (i > 0) await delay(15);
      }
    }
  }

  async typeText(text: string, delayMs = 20): Promise<void> {
    for (const ch of text) {
      const ks = charToKeysym(ch);
      let down = false;
      try {
        await this.sendKeyEvent(ks, true);
        down = true;
        await delay(delayMs);
        await this.sendKeyEvent(ks, false);
        down = false;
        await delay(delayMs);
      } finally {
        if (down && this.isConnected()) {
          await this.sendKeyEvent(ks, false).catch(() => {});
        }
      }
    }
  }

  close(): void {
    this.closed = true;
    this.heldKeysyms.clear();
    this.lastPointerMask = 0;
    this.zlibWaiter = null;
    this.zlibLeftover = Buffer.alloc(0);
    if (this.zlibInflater) {
      try {
        this.zlibInflater.close();
      } catch {}
      this.zlibInflater = null;
    }
    if (this.socket) {
      this.socket.destroy();
      this.socket = null;
    }
    this.reader = null;
  }

  private ensureConnected(): void {
    if (this.closed || !this.socket || this.socket.destroyed || !this.reader) {
      throw new Error("RFB client is not connected");
    }
  }

  private writeAll(buf: Buffer): Promise<void> {
    return new Promise((resolve, reject) => {
      if (!this.socket || this.closed || this.socket.destroyed) {
        reject(new Error("RFB socket not open"));
        return;
      }
      this.socket.write(buf, (err) => {
        if (err) reject(err);
        else resolve();
      });
    });
  }
}

function delay(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}
