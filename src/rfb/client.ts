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

export type RfbRawFrame = Omit<RfbFrame, "png">;

export interface RfbUpdateEvent {
  width: number;
  height: number;
  resized: boolean;
  rectCount: number;
}

const IS_LITTLE_ENDIAN = new Uint8Array(new Uint32Array([1]).buffer)[0] === 1;

const SEC_NONE = 1;
const SEC_VNC_AUTH = 2;
const SEC_APPLE_DH = 30;

const ENC_RAW = 0;
const ENC_COPYRECT = 1;
const ENC_ZLIB = 6;
const ENC_DESKTOP_SIZE = -223;

const MIN_APPLE_DH_KEY_LENGTH = 128;
const MAX_APPLE_DH_KEY_LENGTH = 512;
const MAX_FB_DIMENSION = 16384;
const MAX_FB_PIXELS = 67_108_864;
const MAX_RECTS = 10_000;
const MAX_FIELD_BYTES = 1024 * 1024;
const MAX_BUFFERED_BYTES = 64 * 1024 * 1024;
const MAX_TYPE_TEXT_CHARS = 4096;
const MAX_SHORTCUT_KEYS = 8;

export const RFB_TYPE_DELAY_MS_PROTECTED = 20;
export const RFB_TYPE_DELAY_MS_NORMAL = 12;
export const RFB_SCROLL_MAX_STEPS = 40;
export const RFB_SCROLL_TICK_DELAY_MS = 12;

function validateFramebufferSize(width: number, height: number): void {
  if (
    !Number.isInteger(width) ||
    !Number.isInteger(height) ||
    width < 1 ||
    height < 1 ||
    width > MAX_FB_DIMENSION ||
    height > MAX_FB_DIMENSION
  ) {
    throw new Error(
      `RFB framebuffer dimensions out of range: ${width}x${height} (max ${MAX_FB_DIMENSION}x${MAX_FB_DIMENSION}).`,
    );
  }
  if (width * height > MAX_FB_PIXELS) {
    throw new Error(
      `RFB framebuffer pixel count ${width * height} exceeds limit ${MAX_FB_PIXELS}.`,
    );
  }
}

function validateRectBounds(
  fbWidth: number,
  fbHeight: number,
  x: number,
  y: number,
  w: number,
  h: number,
): void {
  if (w < 1 || h < 1 || x + w > fbWidth || y + h > fbHeight) {
    throw new Error(
      `RFB rectangle out of bounds: x=${x}, y=${y}, w=${w}, h=${h}, framebuffer=${fbWidth}x${fbHeight}.`,
    );
  }
}

class BufferedSocketReader {
  private chunks: Buffer[] = [];
  private head = 0;
  private headOffset = 0;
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
      if (this.closedError) return;
      if (this.totalBytes + chunk.length > MAX_BUFFERED_BYTES) {
        this.fail(
          new Error(`RFB buffered data exceeded the ${MAX_BUFFERED_BYTES} byte limit`),
        );
        this.socket.destroy();
        return;
      }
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

  private compact(): void {
    if (this.head >= this.chunks.length) {
      this.chunks.length = 0;
      this.head = 0;
      this.headOffset = 0;
    } else if (this.head >= 64 && this.head * 2 >= this.chunks.length) {
      this.chunks = this.chunks.slice(this.head);
      this.head = 0;
    }
  }

  private take(n: number): Buffer {
    if (n === 0) return Buffer.alloc(0);

    const first = this.chunks[this.head]!;
    const firstAvail = first.length - this.headOffset;
    if (firstAvail >= n) {
      const start = this.headOffset;
      const out = first.subarray(start, start + n);
      this.totalBytes -= n;
      if (firstAvail === n) {
        this.chunks[this.head] = undefined as unknown as Buffer;
        this.head += 1;
        this.headOffset = 0;
        this.compact();
      } else {
        this.headOffset += n;
      }
      return out;
    }

    const out = Buffer.allocUnsafe(n);
    let offset = 0;
    while (offset < n) {
      const current = this.chunks[this.head]!;
      const avail = current.length - this.headOffset;
      const remaining = n - offset;
      if (avail <= remaining) {
        current.copy(out, offset, this.headOffset, current.length);
        offset += avail;
        this.chunks[this.head] = undefined as unknown as Buffer;
        this.head += 1;
        this.headOffset = 0;
      } else {
        current.copy(out, offset, this.headOffset, this.headOffset + remaining);
        this.headOffset += remaining;
        offset += remaining;
      }
    }
    this.totalBytes -= n;
    this.compact();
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

  /**
   * Reads exactly `n` bytes. Single-chunk results are returned as transient read-only
   * subarrays of the socket buffer; callers must copy if retaining across mutations.
   */
  readExact(n: number, timeoutMs = 15000): Promise<Buffer> {
    if (this.waiter) {
      return Promise.reject(new Error("Concurrent RFB readExact calls are not supported"));
    }
    if (!Number.isInteger(n) || n < 0) {
      return Promise.reject(new Error(`Invalid RFB read size: ${n}`));
    }
    if (n > MAX_BUFFERED_BYTES) {
      return Promise.reject(
        new Error(`RFB read size ${n} exceeds the ${MAX_BUFFERED_BYTES} byte buffer limit`),
      );
    }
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
  private inflaterError: Error | null = null;
  private abortInflate: ((err: Error) => void) | null = null;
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
    const inflater = createInflate();
    this.zlibInflater = inflater;
    inflater.on("error", (err) => {
      this.failInflate(err);
    });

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
      if (reasonLen > MAX_FIELD_BYTES) {
        throw new Error(`RFB handshake failure reason length ${reasonLen} exceeds limit.`);
      }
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
      if (keyLength < MIN_APPLE_DH_KEY_LENGTH || keyLength > MAX_APPLE_DH_KEY_LENGTH) {
        throw new Error(
          `Apple RFB DH keyLength ${keyLength} is outside the supported range ${MIN_APPLE_DH_KEY_LENGTH}..${MAX_APPLE_DH_KEY_LENGTH}.`,
        );
      }
      if (generator !== 2 && generator !== 5) {
        throw new Error(`Apple RFB DH generator ${generator} is not allowed.`);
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

    // 4. SecurityResult (RFC 6143 3.8 sends SecurityResult for all types including None)
    const secResult = (await this.reader.readExact(4, timeoutMs)).readUInt32BE(0);
    if (secResult !== 0) {
      let reason = `code ${secResult}`;
      try {
        const reasonLen = (await this.reader.readExact(4, 2000)).readUInt32BE(0);
        if (reasonLen > MAX_FIELD_BYTES) {
          reason = `code ${secResult} (failure reason too large)`;
        } else {
          reason = (await this.reader.readExact(reasonLen, 2000)).toString("utf8");
        }
      } catch {
        // Some servers close immediately without reason string
      }
      throw new Error(`RFB authentication failed (security type ${selected}): ${reason}`);
    }

    // 5. ClientInit (shared = 1 so we never kick existing console/viewers)
    await this.writeAll(Buffer.from([1]));

    // 6. ServerInit
    const serverInit = await this.reader.readExact(24, timeoutMs);
    const width = serverInit.readUInt16BE(0);
    const height = serverInit.readUInt16BE(2);
    validateFramebufferSize(width, height);
    const nameLen = serverInit.readUInt32BE(20);
    if (nameLen > MAX_FIELD_BYTES) {
      throw new Error(`RFB desktop name length ${nameLen} exceeds limit ${MAX_FIELD_BYTES}.`);
    }
    this.width = width;
    this.height = height;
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

  /**
   * Returns a snapshot of the current framebuffer without PNG encoding.
   * When `opts.borrow` is true, `rgba` aliases the live internal framebuffer and will be
   * overwritten by subsequent `readNextUpdate` calls; copy before mutating or retaining.
   */
  snapshotRaw(opts: { borrow?: boolean } = {}): RfbRawFrame {
    if (this.width <= 0 || this.height <= 0) {
      throw new Error("RFB framebuffer has no valid dimensions yet");
    }
    return {
      width: this.width,
      height: this.height,
      rgba: opts.borrow ? this.framebuffer : Buffer.from(this.framebuffer),
      desktopName: this.desktopName,
      securityTypeUsed: this.securityTypeUsed,
    };
  }

  snapshot(): RfbFrame {
    const raw = this.snapshotRaw({ borrow: true });
    const png = encodeRgbaToPng(raw.rgba, raw.width, raw.height);
    return {
      width: raw.width,
      height: raw.height,
      rgba: Buffer.from(raw.rgba),
      png,
      desktopName: raw.desktopName,
      securityTypeUsed: raw.securityTypeUsed,
    };
  }

  async readNextUpdate(timeoutMs = 15000): Promise<RfbUpdateEvent> {
    this.ensureConnected();
    const reader = this.reader;
    if (!reader) {
      throw new Error("RFB reader not initialized");
    }
    const deadline = Date.now() + timeoutMs;
    const remainingMs = (): number => {
      const remaining = deadline - Date.now();
      if (remaining <= 0) {
        throw new Error("Timed out waiting for RFB FramebufferUpdate");
      }
      return remaining;
    };

    while (true) {
      remainingMs();
      const msgType = (await reader.readExact(1, remainingMs()))[0]!;

      if (msgType === 0) {
        // FramebufferUpdate
        await reader.readExact(1, remainingMs()); // padding
        const numRects = (await reader.readExact(2, remainingMs())).readUInt16BE(0);
        if (numRects > MAX_RECTS) {
          throw new Error(`RFB FramebufferUpdate rectangle count ${numRects} exceeds ${MAX_RECTS}.`);
        }
        let resized = false;

        for (let i = 0; i < numRects; i++) {
          const rectHdr = await reader.readExact(12, remainingMs());
          const x = rectHdr.readUInt16BE(0);
          const y = rectHdr.readUInt16BE(2);
          const w = rectHdr.readUInt16BE(4);
          const h = rectHdr.readUInt16BE(6);
          const encoding = rectHdr.readInt32BE(8);

          if (encoding === ENC_DESKTOP_SIZE) {
            validateFramebufferSize(w, h);
            this.width = w;
            this.height = h;
            this.framebuffer = Buffer.alloc(w * h * 4, 0);
            resized = true;
          } else if (encoding === ENC_RAW) {
            validateRectBounds(this.width, this.height, x, y, w, h);
            const pixelBytes = w * h * 4;
            const pixels = await reader.readExact(pixelBytes, remainingMs());
            this.blitRaw(pixels, x, y, w, h);
          } else if (encoding === ENC_ZLIB) {
            validateRectBounds(this.width, this.height, x, y, w, h);
            const zlen = (await reader.readExact(4, remainingMs())).readUInt32BE(0);
            if (zlen > MAX_FIELD_BYTES) {
              throw new Error(`RFB Zlib rectangle length ${zlen} exceeds limit ${MAX_FIELD_BYTES}.`);
            }
            const zdata = await reader.readExact(zlen, remainingMs());
            const pixels = await this.inflateZlibChunk(zdata, w * h * 4, remainingMs());
            this.blitRaw(pixels, x, y, w, h);
          } else if (encoding === ENC_COPYRECT) {
            validateRectBounds(this.width, this.height, x, y, w, h);
            const src = await reader.readExact(4, remainingMs());
            const sx = src.readUInt16BE(0);
            const sy = src.readUInt16BE(2);
            validateRectBounds(this.width, this.height, sx, sy, w, h);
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
        await reader.readExact(3, remainingMs());
        const count = (await reader.readExact(2, remainingMs())).readUInt16BE(0);
        await reader.readExact(count * 6, remainingMs());
      } else if (msgType === 2) {
        // Bell: ignore
      } else if (msgType === 3) {
        // ServerCutText (clipboard): drain and ignore so hung pboard never stalls control
        await reader.readExact(3, remainingMs());
        const textLen = (await reader.readExact(4, remainingMs())).readUInt32BE(0);
        if (textLen > MAX_FIELD_BYTES) {
          throw new Error(`RFB ServerCutText length ${textLen} exceeds limit ${MAX_FIELD_BYTES}.`);
        }
        await reader.readExact(textLen, remainingMs());
        if (this.ignoreClipboard) {
          this.clipboardMessagesIgnored += 1;
        }
      } else {
        throw new Error(`Unexpected RFB server message type: ${msgType}`);
      }
    }
  }

  private remainingMs(deadline: number): number {
    const remaining = deadline - Date.now();
    if (remaining <= 0) {
      throw new Error("Timed out waiting for RFB FramebufferUpdate");
    }
    return remaining;
  }

  async captureRawFrame(
    timeoutMs = 15000,
    opts: { borrow?: boolean } = {},
  ): Promise<RfbRawFrame> {
    const deadline = Date.now() + timeoutMs;
    await this.requestUpdate(false);
    let update = await this.readNextUpdate(this.remainingMs(deadline));
    for (let attempt = 0; attempt < 3 && update.resized; attempt++) {
      await this.requestUpdate(false);
      update = await this.readNextUpdate(this.remainingMs(deadline));
    }
    return this.snapshotRaw(opts);
  }

  async captureFrame(timeoutMs = 15000): Promise<RfbFrame> {
    await this.captureRawFrame(timeoutMs, { borrow: true });
    return this.snapshot();
  }

  private blitRaw(pixels: Buffer, x: number, y: number, w: number, h: number): void {
    if (x >= this.width || y >= this.height || w <= 0 || h <= 0) return;
    const copyW = Math.min(w, this.width - x);
    const copyH = Math.min(h, this.height - y);
    if (copyW <= 0 || copyH <= 0) return;

    if (
      IS_LITTLE_ENDIAN &&
      ((pixels.byteOffset | this.framebuffer.byteOffset) & 3) === 0 &&
      pixels.length >= w * h * 4
    ) {
      const src32 = new Uint32Array(pixels.buffer, pixels.byteOffset, w * h);
      const dst32 = new Uint32Array(
        this.framebuffer.buffer,
        this.framebuffer.byteOffset,
        this.width * this.height,
      );
      for (let row = 0; row < copyH; row++) {
        let s = row * w;
        let d = (y + row) * this.width + x;
        for (let col = 0; col < copyW; col++, s++, d++) {
          dst32[d] = (src32[s]! | 0xff000000) >>> 0;
        }
      }
      return;
    }

    const fbStride = this.width * 4;
    const rowBytes = w * 4;
    for (let row = 0; row < copyH; row++) {
      const srcOffset = row * rowBytes;
      const dstOffset = (y + row) * fbStride + x * 4;
      for (let col = 0; col < copyW; col++) {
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

  private failInflate(err: Error): void {
    if (!this.inflaterError) {
      this.inflaterError = err;
    }
    if (this.abortInflate) {
      const abort = this.abortInflate;
      this.abortInflate = null;
      abort(err);
    }
    this.close();
  }

  private inflateZlibChunk(
    zdata: Buffer,
    expectedBytes: number,
    timeoutMs: number,
  ): Promise<Buffer> {
    return new Promise((resolve, reject) => {
      const inflater = this.zlibInflater;
      if (!inflater) {
        reject(new Error("RFB zlib inflater not initialized"));
        return;
      }
      if (this.inflaterError) {
        reject(this.inflaterError);
        return;
      }
      if (!Number.isSafeInteger(expectedBytes) || expectedBytes <= 0) {
        reject(new Error(`Invalid RFB Zlib expected byte count: ${expectedBytes}`));
        return;
      }

      const chunks: Buffer[] = [];
      let total = 0;
      let settled = false;
      let timer: NodeJS.Timeout | null = null;

      const cleanup = () => {
        inflater.off("data", onData);
        if (timer) {
          clearTimeout(timer);
          timer = null;
        }
        if (this.abortInflate === abort) {
          this.abortInflate = null;
        }
      };
      const settle = (err: Error | null, value?: Buffer) => {
        if (settled) return;
        settled = true;
        cleanup();
        if (err) reject(err);
        else resolve(value!);
      };
      const abort = (err: Error) => {
        settle(err);
      };
      this.abortInflate = abort;

      const onData = (chunk: Buffer) => {
        if (settled) return;
        if (total + chunk.length > expectedBytes) {
          const err = new Error("RFB Zlib rectangle produced more data than expected");
          this.failInflate(err);
          settle(err);
          return;
        }
        chunks.push(chunk);
        total += chunk.length;
      };

      timer = setTimeout(() => {
        const err = new Error(`RFB Zlib inflate timed out after ${timeoutMs}ms`);
        this.failInflate(err);
        settle(err);
      }, Math.max(1, timeoutMs));

      inflater.on("data", onData);
      try {
        inflater.write(zdata, (writeErr) => {
          if (writeErr) {
            this.failInflate(writeErr);
            settle(writeErr);
            return;
          }
          if (settled) return;
          inflater.flush(() => {
            if (settled) return;
            if (total < expectedBytes) {
              settle(
                new Error(
                  `RFB Zlib rectangle truncated: expected ${expectedBytes} bytes, got ${total}`,
                ),
              );
              return;
            }
            settle(null, chunks.length === 1 ? chunks[0]! : Buffer.concat(chunks, total));
          });
        });
      } catch (err) {
        const wrapped = err instanceof Error ? err : new Error(String(err));
        this.failInflate(wrapped);
        settle(wrapped);
      }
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
    const steps = Math.min(RFB_SCROLL_MAX_STEPS, Math.abs(rounded));
    const mask = rounded < 0 ? 8 : 16; // bit 3 = wheel up, bit 4 = wheel down
    let wheelDown = false;
    try {
      for (let i = 0; i < steps; i++) {
        await this.sendPointerEvent(x, y, mask);
        wheelDown = true;
        await delay(RFB_SCROLL_TICK_DELAY_MS);
        await this.sendPointerEvent(x, y, 0);
        wheelDown = false;
        if (i + 1 < steps) {
          await delay(RFB_SCROLL_TICK_DELAY_MS);
        }
      }
    } finally {
      if (wheelDown && this.isConnected()) {
        await this.sendPointerEvent(x, y, 0).catch(() => {});
      }
    }
  }

  async sendKeyEvent(keysym: number, down: boolean): Promise<void> {
    this.ensureConnected();
    if (!Number.isInteger(keysym) || keysym < 0 || keysym > 0xffffffff) {
      throw new Error(`Invalid keysym: ${String(keysym)}`);
    }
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
    if (keysyms.length > MAX_SHORTCUT_KEYS) {
      throw new Error(`Shortcut may contain at most ${MAX_SHORTCUT_KEYS} keys.`);
    }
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

  async typeText(text: string, delayMs = RFB_TYPE_DELAY_MS_PROTECTED): Promise<void> {
    if (!Number.isFinite(delayMs) || delayMs < 0) {
      throw new Error("typeText delayMs must be a finite non-negative number.");
    }
    const chars = [...text];
    if (chars.length > MAX_TYPE_TEXT_CHARS) {
      throw new Error(`typeText payload exceeds the ${MAX_TYPE_TEXT_CHARS} character limit.`);
    }
    for (const ch of chars) {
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
    if (this.abortInflate) {
      const abort = this.abortInflate;
      this.abortInflate = null;
      abort(new Error("RFB client closed"));
    }
    const inflater = this.zlibInflater;
    this.zlibInflater = null;
    if (inflater) {
      try {
        inflater.destroy();
      } catch {
        // Inflater already destroyed.
      }
    }
    if (this.socket) {
      this.socket.destroy();
      this.socket = null;
    }
    this.reader = null;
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
