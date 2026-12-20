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
  /**
   * Clipboard messages from server (`ServerCutText`) are drained and ignored by default
   * so a hung macOS `pboard` daemon never blocks remote screen control.
   */
  ignoreClipboard?: boolean;
  /**
   * Explicit opt-in for legacy RFB Security Type 1 (None) or Type 2 (VNC DES).
   * Defaults to false: only Apple Diffie-Hellman (Type 30) is permitted.
   */
  allowInsecureAuth?: boolean;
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
    if (this.totalBytes >= n) {
      return Promise.resolve(this.take(n));
    }
    if (this.closedError) {
      return Promise.reject(this.closedError);
    }
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        if (this.waiter) {
          this.waiter = null;
          reject(new Error(`RFB read timeout waiting for ${n} bytes`));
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
    this.zlibInflater = createInflate();

    try {
      await this.completeHandshake(options, timeoutMs);
    } catch (err) {
      this.close();
      throw err;
    }
  }

  private async completeHandshake(options: RfbConnectOptions, timeoutMs: number): Promise<void> {
    if (!this.reader) {
      throw new Error("RFB reader not initialized");
    }

    // 1. ProtocolVersion handshake
    const versionBuf = await this.reader.readExact(12, timeoutMs);
    this.serverVersion = versionBuf.toString("ascii").trim();
    if (!this.serverVersion.startsWith("RFB ")) {
      throw new Error(`Invalid RFB server banner: "${this.serverVersion}"`);
    }
    // Always negotiate RFB 003.008 (supported by Apple RFB 003.889 and standard servers)
    await this.writeAll(Buffer.from("RFB 003.008\n", "ascii"));

    // 2. Security Types negotiation
    const numTypes = (await this.reader.readExact(1, timeoutMs))[0]!;
    if (numTypes === 0) {
      const reasonLen = (await this.reader.readExact(4, timeoutMs)).readUInt32BE(0);
      const reason = (await this.reader.readExact(reasonLen, timeoutMs)).toString("utf8");
      throw new Error(`RFB server rejected handshake: ${reason}`);
    }
    const offeredTypes = [...(await this.reader.readExact(numTypes, timeoutMs))];

    const selected = this.selectSecurityType(offeredTypes, options);
    this.securityTypeUsed = selected;
    await this.writeAll(Buffer.from([selected]));

    // 3. Authenticate
    if (selected === SEC_APPLE_DH) {
      if (!options.username || !options.password) {
        throw new Error("Apple RFB Security Type 30 requires both username and password.");
      }
      const header = await this.reader.readExact(4, timeoutMs);
      const generator = header.readUInt16BE(0);
      const keyLength = header.readUInt16BE(2);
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

    // 4. SecurityResult (RFC 6143 3.8 sends SecurityResult for all types including None)
    const secResult = (await this.reader.readExact(4, timeoutMs)).readUInt32BE(0);
    if (secResult !== 0) {
      let reason = `code ${secResult}`;
      try {
        const reasonLen = (await this.reader.readExact(4, 2000)).readUInt32BE(0);
        reason = (await this.reader.readExact(reasonLen, 2000)).toString("utf8");
      } catch {
        // Some servers close immediately without reason string
      }
      throw new Error(`RFB authentication failed (security type ${selected}): ${reason}`);
    }

    // 5. ClientInit (shared = 1 so we never kick existing console/viewers)
    await this.writeAll(Buffer.from([1]));

    // 6. ServerInit
    const serverInit = await this.reader.readExact(24, timeoutMs);
    this.width = serverInit.readUInt16BE(0);
    this.height = serverInit.readUInt16BE(2);
    const nameLen = serverInit.readUInt32BE(20);
    this.desktopName = (await this.reader.readExact(nameLen, timeoutMs)).toString("utf8");
    this.framebuffer = Buffer.alloc(this.width * this.height * 4, 0);

    // 7. Request consistent 32-bit RGBA pixel format (little-endian: R, G, B, A)
    const setPixelFormat = Buffer.alloc(20, 0);
    setPixelFormat[0] = 0; // SetPixelFormat
    setPixelFormat[4] = 32; // bits-per-pixel
    setPixelFormat[5] = 24; // depth
    setPixelFormat[6] = 0; // big-endian-flag = false
    setPixelFormat[7] = 1; // true-colour-flag = true
    setPixelFormat.writeUInt16BE(255, 8); // red-max
    setPixelFormat.writeUInt16BE(255, 10); // green-max
    setPixelFormat.writeUInt16BE(255, 12); // blue-max
    setPixelFormat[14] = 0; // red-shift
    setPixelFormat[15] = 8; // green-shift
    setPixelFormat[16] = 16; // blue-shift
    await this.writeAll(setPixelFormat);

    // 8. SetEncodings: Zlib, Raw, CopyRect, DesktopSize
    const encodings = [ENC_ZLIB, ENC_RAW, ENC_COPYRECT, ENC_DESKTOP_SIZE];
    const setEnc = Buffer.alloc(4 + encodings.length * 4, 0);
    setEnc[0] = 2; // SetEncodings
    setEnc.writeUInt16BE(encodings.length, 2);
    encodings.forEach((enc, idx) => {
      setEnc.writeInt32BE(enc, 4 + idx * 4);
    });
    await this.writeAll(setEnc);
  }

  private selectSecurityType(offered: number[], options: RfbConnectOptions): number {
    if (offered.includes(SEC_APPLE_DH) && options.username && options.password) {
      return SEC_APPLE_DH;
    }

    if (options.allowInsecureAuth !== true) {
      if (offered.includes(SEC_APPLE_DH)) {
        throw new Error(
          "Apple RFB Security Type 30 requires both username and password (refusing insecure RFB auth downgrade).",
        );
      }
      const insecureTypes = offered.filter((t) => t === SEC_NONE || t === SEC_VNC_AUTH);
      if (insecureTypes.length > 0) {
        throw new Error(
          `RFB auth downgrade refused: server offered insecure security type(s) [${insecureTypes.join(", ")}] without Apple DH (Type 30). Set rfbAllowInsecureAuth: true to explicitly opt in.`,
        );
      }
      throw new Error(
        `No compatible RFB security type offered by server [${offered.join(", ")}]. Apple DH (Type 30) is required by default.`,
      );
    }

    if (offered.includes(SEC_VNC_AUTH) && options.password) {
      return SEC_VNC_AUTH;
    }
    if (offered.includes(SEC_NONE)) {
      return SEC_NONE;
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
    req[0] = 3; // FramebufferUpdateRequest
    req[1] = incremental ? 1 : 0;
    req.writeUInt16BE(0, 2);
    req.writeUInt16BE(0, 4);
    req.writeUInt16BE(this.width, 6);
    req.writeUInt16BE(this.height, 8);
    await this.writeAll(req);
  }

  snapshot(): RfbFrame {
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

  async readNextUpdate(timeoutMs = 15000): Promise<RfbUpdateEvent> {
    this.ensureConnected();
    const deadline = Date.now() + timeoutMs;
    while (Date.now() < deadline) {
      const remaining = Math.max(500, deadline - Date.now());
      const msgType = (await this.reader!.readExact(1, remaining))[0]!;

      if (msgType === 0) {
        // FramebufferUpdate
        await this.reader!.readExact(1, remaining); // padding
        const numRects = (await this.reader!.readExact(2, remaining)).readUInt16BE(0);
        let resized = false;

        for (let i = 0; i < numRects; i++) {
          const rectHdr = await this.reader!.readExact(12, remaining);
          const x = rectHdr.readUInt16BE(0);
          const y = rectHdr.readUInt16BE(2);
          const w = rectHdr.readUInt16BE(4);
          const h = rectHdr.readUInt16BE(6);
          const encoding = rectHdr.readInt32BE(8);

          if (encoding === ENC_DESKTOP_SIZE) {
            this.width = w;
            this.height = h;
            this.framebuffer = Buffer.alloc(w * h * 4, 0);
            resized = true;
          } else if (encoding === ENC_RAW) {
            const pixels = await this.reader!.readExact(w * h * 4, remaining);
            this.blitRaw(pixels, x, y, w, h);
          } else if (encoding === ENC_ZLIB) {
            const zlen = (await this.reader!.readExact(4, remaining)).readUInt32BE(0);
            const zdata = await this.reader!.readExact(zlen, remaining);
            const pixels = await this.inflateZlibChunk(zdata, w * h * 4);
            this.blitRaw(pixels, x, y, w, h);
          } else if (encoding === ENC_COPYRECT) {
            const src = await this.reader!.readExact(4, remaining);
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
        // SetColourMapEntries
        await this.reader!.readExact(3, remaining);
        const count = (await this.reader!.readExact(2, remaining)).readUInt16BE(0);
        await this.reader!.readExact(count * 6, remaining);
      } else if (msgType === 2) {
        // Bell: ignore
      } else if (msgType === 3) {
        // ServerCutText (clipboard): drain and ignore so hung pboard never stalls control
        await this.reader!.readExact(3, remaining);
        const textLen = (await this.reader!.readExact(4, remaining)).readUInt32BE(0);
        await this.reader!.readExact(textLen, remaining);
        if (this.ignoreClipboard) {
          this.clipboardMessagesIgnored += 1;
        }
      } else {
        throw new Error(`Unexpected RFB server message type: ${msgType}`);
      }
    }

    throw new Error("Timed out waiting for RFB FramebufferUpdate");
  }

  async captureFrame(timeoutMs = 15000): Promise<RfbFrame> {
    await this.requestUpdate(false);
    const update = await this.readNextUpdate(timeoutMs);
    if (update.resized) {
      await this.requestUpdate(false);
      await this.readNextUpdate(timeoutMs);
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
        this.framebuffer[d + 3] = 255; // opaque alpha
      }
    }
  }

  private copyRect(sx: number, sy: number, dx: number, dy: number, w: number, h: number): void {
    const temp = Buffer.alloc(w * h * 4);
    const fbStride = this.width * 4;
    for (let row = 0; row < h; row++) {
      const srcStart = (sy + row) * fbStride + sx * 4;
      this.framebuffer.copy(temp, row * w * 4, srcStart, srcStart + w * 4);
    }
    this.blitRaw(temp, dx, dy, w, h);
  }

  private inflateZlibChunk(zdata: Buffer, expectedBytes: number): Promise<Buffer> {
    return new Promise((resolve, reject) => {
      const inflater = this.zlibInflater!;
      const chunks: Buffer[] = [];
      let total = 0;

      const onData = (chunk: Buffer) => {
        chunks.push(chunk);
        total += chunk.length;
        if (total >= expectedBytes) {
          cleanup();
          resolve(Buffer.concat(chunks).subarray(0, expectedBytes));
        }
      };
      const onError = (err: Error) => {
        cleanup();
        reject(err);
      };
      const cleanup = () => {
        inflater.off("data", onData);
        inflater.off("error", onError);
      };

      inflater.on("data", onData);
      inflater.on("error", onError);
      inflater.write(zdata);
      inflater.flush();
    });
  }

  async sendPointerEvent(x: number, y: number, buttonMask: number): Promise<void> {
    this.ensureConnected();
    const clampedX = Math.max(0, Math.min(65535, Math.round(x)));
    const clampedY = Math.max(0, Math.min(65535, Math.round(y)));
    this.lastPointerX = clampedX;
    this.lastPointerY = clampedY;
    this.lastPointerMask = buttonMask & 0xff;
    const buf = Buffer.alloc(6);
    buf[0] = 5; // PointerEvent
    buf[1] = this.lastPointerMask;
    buf.writeUInt16BE(clampedX, 2);
    buf.writeUInt16BE(clampedY, 4);
    await this.writeAll(buf);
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
    await this.sendPointerEvent(x, y, 0);
    await delay(25);
    for (let i = 0; i < clickCount; i++) {
      await this.sendPointerEvent(x, y, mask);
      await delay(35);
      await this.sendPointerEvent(x, y, 0);
      if (i + 1 < clickCount) {
        await delay(50);
      }
    }
  }

  async scroll(x: number, y: number, deltaY: number): Promise<void> {
    const steps = Math.max(1, Math.min(20, Math.abs(Math.round(deltaY))));
    const mask = deltaY < 0 ? 8 : 16; // bit 3 = wheel up, bit 4 = wheel down
    for (let i = 0; i < steps; i++) {
      await this.sendPointerEvent(x, y, mask);
      await delay(15);
      await this.sendPointerEvent(x, y, 0);
      await delay(15);
    }
  }

  async sendKeyEvent(keysym: number, down: boolean): Promise<void> {
    this.ensureConnected();
    const ks = keysym >>> 0;
    if (down) this.heldKeysyms.add(ks);
    else this.heldKeysyms.delete(ks);
    const buf = Buffer.alloc(8);
    buf[0] = 4; // KeyEvent
    buf[1] = down ? 1 : 0;
    buf.writeUInt16BE(0, 2);
    buf.writeUInt32BE(ks, 4);
    await this.writeAll(buf);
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
      } catch {
        // Ignore teardown write failures
      }
    }
  }

  async pressShortcut(shortcut: string): Promise<void> {
    const keysyms = parseShortcut(shortcut);
    for (const ks of keysyms) {
      await this.sendKeyEvent(ks, true);
      await delay(15);
    }
    for (let i = keysyms.length - 1; i >= 0; i--) {
      await this.sendKeyEvent(keysyms[i]!, false);
      await delay(15);
    }
  }

  async typeText(text: string, delayMs = 20): Promise<void> {
    for (const ch of text) {
      const ks = charToKeysym(ch);
      await this.sendKeyEvent(ks, true);
      await delay(delayMs);
      await this.sendKeyEvent(ks, false);
      await delay(delayMs);
    }
  }

  close(): void {
    this.closed = true;
    this.heldKeysyms.clear();
    this.lastPointerMask = 0;
    if (this.socket) {
      this.socket.destroy();
      this.socket = null;
    }
    this.reader = null;
    this.zlibInflater = null;
  }

  private ensureConnected(): void {
    if (!this.socket || !this.reader) {
      throw new Error("RFB client is not connected");
    }
  }

  private writeAll(buf: Buffer): Promise<void> {
    return new Promise((resolve, reject) => {
      if (!this.socket) {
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
