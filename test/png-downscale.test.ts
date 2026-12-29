import { inflateSync } from "node:zlib";
import { describe, expect, it } from "vitest";
import {
  crc32Js,
  crc32Update,
  downscaleRgba,
  downscaleRgbaToRgb24,
  encodeRgb24ToPng,
  encodeRgb24ToPngAsync,
  encodeRgbaToPng,
  encodeRgbaToPngAsync,
} from "../src/rfb/compact-png.js";

function decodePngScanlines(png: Buffer): {
  width: number;
  height: number;
  colorType: number;
  filters: number[];
  pixels: Buffer;
} {
  expect(png.subarray(0, 8).toString("hex")).toBe("89504e470d0a1a0a");
  let off = 8;
  let width = 0;
  let height = 0;
  let colorType = 0;
  const idatParts: Buffer[] = [];
  while (off < png.length) {
    const len = png.readUInt32BE(off);
    const type = png.subarray(off + 4, off + 8).toString("ascii");
    const data = png.subarray(off + 8, off + 8 + len);
    const expectedCrc = png.readUInt32BE(off + 8 + len);
    const actualCrc = crc32Js(data, crc32Js(png.subarray(off + 4, off + 8)));
    expect(actualCrc).toBe(expectedCrc);
    if (type === "IHDR") {
      width = data.readUInt32BE(0);
      height = data.readUInt32BE(4);
      expect(data[8]).toBe(8);
      colorType = data[9]!;
    } else if (type === "IDAT") {
      idatParts.push(data);
    } else if (type === "IEND") {
      break;
    }
    off += 12 + len;
  }
  const bpp = colorType === 2 ? 3 : 4;
  const stride = width * bpp;
  const raw = inflateSync(Buffer.concat(idatParts));
  expect(raw.length).toBe((stride + 1) * height);
  const pixels = Buffer.alloc(width * height * bpp);
  const filters: number[] = [];
  for (let y = 0; y < height; y++) {
    const filter = raw[y * (stride + 1)]!;
    filters.push(filter);
    const srcStart = y * (stride + 1) + 1;
    const dstStart = y * stride;
    for (let x = 0; x < stride; x++) {
      const val = raw[srcStart + x]!;
      const left = filter === 1 && x >= bpp ? pixels[dstStart + x - bpp]! : 0;
      pixels[dstStart + x] = (val + left) & 0xff;
    }
  }
  return { width, height, colorType, filters, pixels };
}

describe("downscaleRgba and PNG encoding", () => {
  it("matches standard IEEE CRC32 vector between JS fallback and crc32Update", () => {
    const input = Buffer.from("123456789", "ascii");
    expect(crc32Js(input)).toBe(0xcbf43926);
    expect(crc32Update(input)).toBe(0xcbf43926);
    const part1 = input.subarray(0, 4);
    const part2 = input.subarray(4);
    expect(crc32Update(part2, crc32Update(part1))).toBe(0xcbf43926);
    expect(crc32Js(part2, crc32Js(part1))).toBe(0xcbf43926);
  });

  it("averages all covered source pixels on >2x downscale and preserves alpha", () => {
    const srcW = 4;
    const srcH = 4;
    const rgba = Buffer.alloc(srcW * srcH * 4);
    for (let y = 0; y < srcH; y++) {
      for (let x = 0; x < srcW; x++) {
        const i = (y * srcW + x) * 4;
        rgba[i] = x % 2 === 0 ? 200 : 0;
        rgba[i + 1] = 100;
        rgba[i + 2] = 50;
        rgba[i + 3] = 200;
      }
    }

    const scaled = downscaleRgba(rgba, srcW, srcH, 1, 1);
    expect(scaled.length).toBe(4);
    expect(scaled[0]).toBe(100);
    expect(scaled[1]).toBe(100);
    expect(scaled[2]).toBe(50);
    expect(scaled[3]).toBe(200);

    const png = encodeRgbaToPng(scaled, 1, 1);
    const decoded = decodePngScanlines(png);
    expect(decoded.width).toBe(1);
    expect(decoded.height).toBe(1);
    expect(decoded.colorType).toBe(6); // semi-transparent stays RGBA
    expect([...decoded.pixels]).toEqual([100, 100, 50, 200]);

    // opaque: true drops alpha to 255 on the fast separable downscale path
    const opaqueDropped = downscaleRgba(rgba, srcW, srcH, 1, 1, { opaque: true });
    expect(opaqueDropped[3]).toBe(255);
  });

  it("emits valid RGB24 Sub-filtered and unfiltered PNGs and checks filter bytes per row", async () => {
    const w = 1;
    const h = 3;
    const rgba = Buffer.from([
      10, 20, 30, 255,
      40, 50, 60, 255,
      70, 80, 90, 255,
    ]);

    const pngSub = encodeRgbaToPng(rgba, w, h, { opaque: true, level: 2, filter: "sub" });
    const decSub = decodePngScanlines(pngSub);
    expect(decSub.colorType).toBe(2);
    expect(decSub.filters).toEqual([1, 1, 1]);
    expect([...decSub.pixels]).toEqual([10, 20, 30, 40, 50, 60, 70, 80, 90]);

    const pngNone = await encodeRgbaToPngAsync(rgba, w, h, { level: 2, filter: "none" });
    const decNone = decodePngScanlines(pngNone);
    expect(decNone.colorType).toBe(2);
    expect(decNone.filters).toEqual([0, 0, 0]);
    expect([...decNone.pixels]).toEqual([10, 20, 30, 40, 50, 60, 70, 80, 90]);
  });

  it("captures scanlines synchronously in encodeRgbaToPngAsync before caller mutates buffer", async () => {
    const w = 3;
    const h = 2;
    const rgba = Buffer.alloc(w * h * 4, 255);
    rgba[0] = 11;
    rgba[1] = 22;
    rgba[2] = 33;
    const pending = encodeRgbaToPngAsync(rgba, w, h, { opaque: true, filter: "sub" });
    rgba.fill(0);
    const png = await pending;
    const dec = decodePngScanlines(png);
    expect(dec.pixels[0]).toBe(11);
    expect(dec.pixels[1]).toBe(22);
    expect(dec.pixels[2]).toBe(33);
  });

  it("downscales opaque images accurately across fractional ratios and row-cache boundaries", async () => {
    const sw = 8;
    const sh = 6;
    const rgba = Buffer.alloc(sw * sh * 4);
    for (let y = 0; y < sh; y++) {
      for (let x = 0; x < sw; x++) {
        const i = (y * sw + x) * 4;
        rgba[i] = x < 4 ? 255 : 0;
        rgba[i + 1] = y < 3 ? 200 : 40;
        rgba[i + 2] = 120;
        rgba[i + 3] = 255;
      }
    }

    const outRgba = downscaleRgba(rgba, sw, sh, 2, 2, { opaque: true });
    expect([...outRgba]).toEqual([
      255, 200, 120, 255,
      0, 200, 120, 255,
      255, 40, 120, 255,
      0, 40, 120, 255,
    ]);

    const outRgb = downscaleRgbaToRgb24(rgba, sw, sh, 2, 2);
    expect(outRgb.length).toBe(2 * 2 * 3);
    const png = await encodeRgb24ToPngAsync(outRgb, 2, 2, { level: 1, filter: "sub" });
    const dec = decodePngScanlines(png);
    expect(dec.colorType).toBe(2);
    expect([...dec.pixels]).toEqual([
      255, 200, 120,
      0, 200, 120,
      255, 40, 120,
      0, 40, 120,
    ]);
    const pngSync = encodeRgb24ToPng(outRgb, 2, 2, { level: 1, filter: "none" });
    expect(decodePngScanlines(pngSync).pixels).toEqual(dec.pixels);

    // Fractional ratios (13x9 -> 5x4 and 7x5 -> 3x2) hit shared boundary row caching (cachedSy/cachedRow)
    for (const [fw, fh, dw, dh] of [
      [13, 9, 5, 4],
      [7, 5, 3, 2],
    ] as const) {
      const grad = Buffer.alloc(fw * fh * 4);
      for (let y = 0; y < fh; y++) {
        for (let x = 0; x < fw; x++) {
          const i = (y * fw + x) * 4;
          grad[i] = Math.round((x * 255) / (fw - 1));
          grad[i + 1] = Math.round((y * 255) / (fh - 1));
          grad[i + 2] = ((x * 37 + y * 53) & 0xff);
          grad[i + 3] = 255;
        }
      }
      const fastRgb = downscaleRgbaToRgb24(grad, fw, fh, dw, dh);
      const fastRgba = downscaleRgba(grad, fw, fh, dw, dh, { opaque: true });
      for (let p = 0; p < dw * dh; p++) {
        expect(fastRgb[p * 3]).toBe(fastRgba[p * 4]);
        expect(fastRgb[p * 3 + 1]).toBe(fastRgba[p * 4 + 1]);
        expect(fastRgb[p * 3 + 2]).toBe(fastRgba[p * 4 + 2]);
        expect(fastRgba[p * 4 + 3]).toBe(255);
      }
    }

    // Upscaling path for downscaleRgbaToRgb24
    const up = downscaleRgbaToRgb24(Buffer.from([10, 20, 30, 255]), 1, 1, 2, 2);
    expect([...up]).toEqual([10, 20, 30, 10, 20, 30, 10, 20, 30, 10, 20, 30]);
  });

  it("rejects zero, negative, oversized, non-integer dimensions, and invalid filters", () => {
    expect(() => encodeRgbaToPng(Buffer.alloc(0), 0, 0)).toThrow(/Invalid PNG dimensions/);
    expect(() => encodeRgbaToPng(Buffer.alloc(0), 0x80000000, 1)).toThrow(/Invalid PNG dimensions/);
    expect(() => downscaleRgba(Buffer.alloc(16), 2, 2, 0, 1)).toThrow(/Invalid destination dimensions/);
    expect(() => downscaleRgba(Buffer.alloc(16), 2, 2, 1.5, 1)).toThrow(/Invalid destination dimensions/);
    expect(() =>
      encodeRgbaToPng(Buffer.alloc(4, 255), 1, 1, { filter: "paeth" as "sub" }),
    ).toThrow(/Invalid PNG filter/);
    expect(() =>
      encodeRgb24ToPng(Buffer.alloc(3, 255), 1, 1, { filter: "bad" as "none" }),
    ).toThrow(/Invalid PNG filter/);
  });
});
