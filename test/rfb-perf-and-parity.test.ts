import { EventEmitter } from "node:events";
import { mkdtempSync, rmSync } from "node:fs";
import type { Socket } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { inflateSync } from "node:zlib";
import { afterEach, describe, expect, it } from "vitest";
import { T3NoKVMConfigSchema, TargetConfigSchema } from "../src/config/schema.js";
import { saveConfig } from "../src/config/store.js";
import {
  BufferedSocketReader,
  MAX_BUFFERED_SOCKET_BYTES,
  RfbClient,
} from "../src/rfb/client.js";
import {
  downscaleRgba,
  encodeRgbaRectToPngAsync,
  encodeRgbaToPng,
  encodeRgbaToPngAsync,
} from "../src/rfb/png.js";
import {
  makePatternRgba,
  rfbUpdateMsg,
  startScriptedRfbServer,
} from "./helpers/scripted-rfb-server.js";

/** Pure-Node PNG decoder supporting Color Type 2 (RGB) and 6 (RGBA), filter 0 (None) and 2 (Up). */
function decodePngToRgba(png: Buffer): {
  width: number;
  height: number;
  colorType: number;
  rgba: Buffer;
} {
  expect(png.subarray(0, 8).toString("hex")).toBe("89504e470d0a1a0a");
  let offset = 8;
  let width = 0;
  let height = 0;
  let colorType = 0;
  const idatChunks: Buffer[] = [];

  while (offset < png.length) {
    const len = png.readUInt32BE(offset);
    const type = png.subarray(offset + 4, offset + 8).toString("ascii");
    const data = png.subarray(offset + 8, offset + 8 + len);
    offset += 12 + len;
    if (type === "IHDR") {
      width = data.readUInt32BE(0);
      height = data.readUInt32BE(4);
      expect(data[8]).toBe(8); // bit depth
      colorType = data[9]!;
    } else if (type === "IDAT") {
      idatChunks.push(data);
    } else if (type === "IEND") {
      break;
    }
  }

  const bpp = colorType === 6 ? 4 : colorType === 2 ? 3 : 0;
  expect(bpp).toBeGreaterThan(0);

  const inflated = inflateSync(Buffer.concat(idatChunks));
  const rowBytes = width * bpp;
  expect(inflated.length).toBe((rowBytes + 1) * height);

  const unfiltered = Buffer.alloc(rowBytes * height);
  for (let y = 0; y < height; y++) {
    const filter = inflated[y * (rowBytes + 1)]!;
    const srcRow = y * (rowBytes + 1) + 1;
    const dstRow = y * rowBytes;
    if (filter === 0) {
      inflated.copy(unfiltered, dstRow, srcRow, srcRow + rowBytes);
    } else if (filter === 2) {
      for (let i = 0; i < rowBytes; i++) {
        const prior = y === 0 ? 0 : unfiltered[dstRow - rowBytes + i]!;
        unfiltered[dstRow + i] = (inflated[srcRow + i]! + prior) & 0xff;
      }
    } else {
      throw new Error(`Unsupported test PNG filter: ${filter}`);
    }
  }

  if (bpp === 4) {
    return { width, height, colorType, rgba: unfiltered };
  }
  const rgba = Buffer.alloc(width * height * 4);
  for (let i = 0, o = 0; i < unfiltered.length; i += 3, o += 4) {
    rgba[o] = unfiltered[i]!;
    rgba[o + 1] = unfiltered[i + 1]!;
    rgba[o + 2] = unfiltered[i + 2]!;
    rgba[o + 3] = 255;
  }
  return { width, height, colorType, rgba };
}

function compositeRgba(
  canvas: Buffer,
  canvasWidth: number,
  patch: Buffer,
  px: number,
  py: number,
  pw: number,
  ph: number,
): void {
  for (let row = 0; row < ph; row++) {
    const srcOff = row * pw * 4;
    const dstOff = ((py + row) * canvasWidth + px) * 4;
    patch.copy(canvas, dstOff, srcOff, srcOff + pw * 4);
  }
}

const cleanups: Array<() => Promise<void> | void> = [];
const prevConfigDir = process.env["T3NOKVM_CONFIG_DIR"];

afterEach(async () => {
  if (prevConfigDir === undefined) delete process.env["T3NOKVM_CONFIG_DIR"];
  else process.env["T3NOKVM_CONFIG_DIR"] = prevConfigDir;
  while (cleanups.length) {
    await cleanups.pop()!();
  }
});

describe("BufferedSocketReader O(n) chunk queue & 64 MiB cap", () => {
  it("handles arbitrary multi-chunk splits, exact boundaries, zero-length chunks, and queue compaction", async () => {
    const fakeSocket = new EventEmitter() as unknown as Socket & { destroyed: boolean };
    fakeSocket.destroyed = false;
    fakeSocket.destroy = (() => {
      fakeSocket.destroyed = true;
      return fakeSocket;
    }) as unknown as Socket["destroy"];

    const reader = new BufferedSocketReader(fakeSocket);
    const total = 10_000;
    const expected = Buffer.alloc(total);
    for (let i = 0; i < total; i++) expected[i] = (i * 31 + 7) & 0xff;

    // Feed 250+ chunks of varying sizes (including 0-byte, 1-byte, 3-byte, 73-byte) to exercise compaction
    const splitSizes = [0, 1, 3, 7, 17, 64, 1, 0, 29, 53];
    let pos = 0;
    let sIdx = 0;
    while (pos < total) {
      const sz = Math.min(total - pos, splitSizes[sIdx++ % splitSizes.length]!);
      fakeSocket.emit("data", expected.subarray(pos, pos + sz));
      pos += sz;
    }

    // Read back with mismatched sizes (exact, partial, spanning many chunks, and 0)
    expect((await reader.readExact(0)).length).toBe(0);
    const pieces: Buffer[] = [];
    const readSizes = [1, 2, 5, 13, 128, 777, 19, 1024, 3, 512];
    let readTotal = 0;
    let rIdx = 0;
    while (readTotal < total) {
      const want = Math.min(total - readTotal, readSizes[rIdx++ % readSizes.length]!);
      pieces.push(await reader.readExact(want));
      readTotal += want;
    }
    expect(Buffer.concat(pieces).equals(expected)).toBe(true);

    // Async waiter resolution across delayed chunks
    const asyncRead = reader.readExact(12, 2000);
    fakeSocket.emit("data", Buffer.from("hello"));
    fakeSocket.emit("data", Buffer.from(" "));
    fakeSocket.emit("data", Buffer.from("world!"));
    expect((await asyncRead).toString("utf8")).toBe("hello world!");
  });

  it("strictly enforces the 64 MiB MAX_BUFFERED_SOCKET_BYTES limit and destroys socket on overflow", async () => {
    const fakeSocket = new EventEmitter() as unknown as Socket;
    let destroyCalls = 0;
    fakeSocket.destroy = (() => {
      destroyCalls += 1;
      return fakeSocket;
    }) as unknown as Socket["destroy"];

    const reader = new BufferedSocketReader(fakeSocket);
    await expect(reader.readExact(MAX_BUFFERED_SOCKET_BYTES + 1)).rejects.toThrow(/buffer limit/i);

    const pending = reader.readExact(MAX_BUFFERED_SOCKET_BYTES, 5000);
    const chunk16M = Buffer.allocUnsafe(16 * 1024 * 1024);
    for (let i = 0; i < 4; i++) {
      // 4 * 16 MiB = 64 MiB exactly (waiter resolves at 64 MiB)
      if (i < 3) fakeSocket.emit("data", chunk16M);
    }
    // Emit 16 MiB + 1 byte -> exceeds 64 MiB limit!
    fakeSocket.emit("data", Buffer.allocUnsafe(16 * 1024 * 1024 + 1));

    await expect(pending).rejects.toThrow(/exceeded the .* byte limit/i);
    expect(destroyCalls).toBe(1);
  });
});

describe("PNG async encoder, opaque Up filter, and Retina 2x fast downscale", () => {
  it("encodes valid decodable PNGs with sync/async pixel parity across RGBA, opaque RGB+Up, odd widths, and unaligned views", async () => {
    const dims: Array<[number, number]> = [
      [1, 1],
      [3, 5],
      [17, 13],
      [64, 48],
    ];
    for (const [w, h] of dims) {
      const rgba = makePatternRgba(w, h, w + h);

      // Default RGBA sync vs async
      const syncRgba = encodeRgbaToPng(rgba, w, h);
      const asyncRgba = await encodeRgbaToPngAsync(rgba, w, h);
      expect(decodePngToRgba(syncRgba).colorType).toBe(6);
      expect(decodePngToRgba(syncRgba).rgba.equals(rgba)).toBe(true);
      expect(decodePngToRgba(asyncRgba).rgba.equals(rgba)).toBe(true);

      // Opaque RGB + Up filter sync vs async
      const syncOpaque = encodeRgbaToPng(rgba, w, h, { opaque: true });
      const asyncOpaque = await encodeRgbaToPngAsync(rgba, w, h, { opaque: true });
      const decSync = decodePngToRgba(syncOpaque);
      const decAsync = decodePngToRgba(asyncOpaque);
      expect(decSync.colorType).toBe(2);
      expect(decAsync.colorType).toBe(2);
      expect(decSync.rgba.equals(rgba)).toBe(true);
      expect(decAsync.rgba.equals(rgba)).toBe(true);

      // Unaligned Uint8Array view (byteOffset % 4 !== 0) exercises fallback cleanly
      const padded = Buffer.alloc(rgba.length + 3);
      rgba.copy(padded, 1);
      const unaligned = padded.subarray(1, 1 + rgba.length);
      const unalignedPng = await encodeRgbaToPngAsync(unaligned, w, h, { opaque: true });
      expect(decodePngToRgba(unalignedPng).rgba.equals(rgba)).toBe(true);
    }

    // Sub-rect direct encode matches full-image slice pixel-for-pixel
    const full = makePatternRgba(40, 30, 9);
    const subPng = await encodeRgbaRectToPngAsync(full, 40, 30, 7, 5, 13, 11, { opaque: true });
    const decodedSub = decodePngToRgba(subPng);
    expect(decodedSub.width).toBe(13);
    expect(decodedSub.height).toBe(11);
    for (let y = 0; y < 11; y++) {
      const expectedRow = full.subarray(((5 + y) * 40 + 7) * 4, ((5 + y) * 40 + 20) * 4);
      const actualRow = decodedSub.rgba.subarray(y * 13 * 4, (y + 1) * 13 * 4);
      expect(actualRow.equals(expectedRow)).toBe(true);
    }
  });

  it("Retina 2x downscaleRgba matches reference Math.round(sum/4) bit-for-bit on aligned and unaligned buffers", () => {
    const w = 26;
    const h = 18;
    const src = Buffer.alloc(w * h * 4);
    const edgeVals = [0, 1, 2, 3, 127, 128, 253, 254, 255];
    for (let i = 0; i < src.length; i++) {
      src[i] = edgeVals[(i * 7 + (i >> 2)) % edgeVals.length]!;
    }

    // Reference exact Math.round((a+b+c+d)/4)
    const ow = w / 2;
    const oh = h / 2;
    const ref = Buffer.alloc(ow * oh * 4);
    for (let oy = 0; oy < oh; oy++) {
      for (let ox = 0; ox < ow; ox++) {
        for (let c = 0; c < 4; c++) {
          const sum =
            src[((oy * 2) * w + ox * 2) * 4 + c]! +
            src[((oy * 2) * w + ox * 2 + 1) * 4 + c]! +
            src[((oy * 2 + 1) * w + ox * 2) * 4 + c]! +
            src[((oy * 2 + 1) * w + ox * 2 + 1) * 4 + c]!;
          ref[(oy * ow + ox) * 4 + c] = Math.round(sum / 4);
        }
      }
    }

    // Aligned SWAR 32-bit fast path
    const fastAligned = downscaleRgba(src, w, h, ow, oh);
    expect(fastAligned.equals(ref)).toBe(true);

    // Unaligned fallback path (byteOffset = 1)
    const padded = Buffer.alloc(src.length + 2);
    src.copy(padded, 1);
    const fastUnaligned = downscaleRgba(padded.subarray(1, 1 + src.length), w, h, ow, oh);
    expect(fastUnaligned.equals(ref)).toBe(true);
  });
});

describe("RfbClient dirtyRect tracking & compositing pixel parity", () => {
  it("tracks each dirty region across Raw, Zlib, and CopyRect and composites patches identically to full frame", async () => {
    const W = 64;
    const H = 48;
    const base = makePatternRgba(W, H, 1);
    const rawPatch = makePatternRgba(10, 8, 2);
    const zlibPatch = makePatternRgba(12, 10, 3);

    const srv = await startScriptedRfbServer(
      W,
      H,
      rfbUpdateMsg([{ kind: "raw", x: 0, y: 0, w: W, h: H, pixels: base }]),
    );
    cleanups.push(() => srv.close());

    const client = new RfbClient();
    cleanups.push(() => client.close());
    await client.connect({ host: "127.0.0.1", port: srv.port, allowInsecureAuth: true });

    // Initial full frame
    await client.requestUpdate(false);
    const initUp = await client.readNextUpdate(5000);
    expect(initUp.updated).toBe(true);
    expect(initUp.resized).toBe(false);
    expect(initUp.dirtyRects).toEqual([{ x: 0, y: 0, width: W, height: H }]);

    const initialDecoded = decodePngToRgba((await client.snapshotAsync()).png);
    const canvas = Buffer.from(initialDecoded.rgba);

    // Multi-rect incremental update (Raw + Zlib)
    srv.pushIncremental(
      rfbUpdateMsg([
        { kind: "raw", x: 4, y: 6, w: 10, h: 8, pixels: rawPatch },
        { kind: "zlib", x: 20, y: 12, w: 12, h: 10, pixels: zlibPatch },
      ]),
    );
    await client.requestUpdate(true);
    const inc1 = await client.readNextUpdate(5000);
    expect(inc1.updated).toBe(true);
    expect(inc1.resized).toBe(false);
    expect(inc1.dirtyRects).toEqual([
      { x: 4, y: 6, width: 10, height: 8 },
      { x: 20, y: 12, width: 12, height: 10 },
    ]);
    for (const d of inc1.dirtyRects) {
      const patch = decodePngToRgba(await client.encodeRectToPngAsync(d));
      compositeRgba(canvas, W, patch.rgba, d.x, d.y, d.width, d.height);
    }

    // CopyRect incremental update
    srv.pushIncremental(
      rfbUpdateMsg([{ kind: "copyrect", x: 34, y: 24, w: 16, h: 12, sx: 4, sy: 6 }]),
    );
    await client.requestUpdate(true);
    const inc2 = await client.readNextUpdate(5000);
    expect(inc2.dirtyRects).toEqual([{ x: 34, y: 24, width: 16, height: 12 }]);
    const copied = inc2.dirtyRects[0]!;
    const patch2Dec = decodePngToRgba(await client.encodeRectToPngAsync(copied));
    compositeRgba(canvas, W, patch2Dec.rgba, copied.x, copied.y, copied.width, copied.height);

    // Composited canvas MUST be 100% pixel-exact with a fresh full-frame PNG decode
    const fullFinal = decodePngToRgba((await client.snapshotAsync()).png);
    expect(canvas.equals(fullFinal.rgba)).toBe(true);
  });
});
