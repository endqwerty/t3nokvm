import { describe, expect, it } from "vitest";
import { downscaleRgba, encodeRgbaToPng } from "../src/rfb/png.js";

describe("downscaleRgba and encodeRgbaToPng", () => {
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
    expect(png.subarray(0, 8).toString("hex")).toBe("89504e470d0a1a0a");
    expect(png.readUInt32BE(16)).toBe(1);
    expect(png.readUInt32BE(20)).toBe(1);
  });

  it("rejects zero, negative, or non-integer image dimensions", () => {
    expect(() => encodeRgbaToPng(Buffer.alloc(0), 0, 0)).toThrow(/Invalid PNG dimensions/);
    expect(() => downscaleRgba(Buffer.alloc(16), 2, 2, 0, 1)).toThrow(/Invalid destination dimensions/);
    expect(() => downscaleRgba(Buffer.alloc(16), 2, 2, 1.5, 1)).toThrow(/Invalid destination dimensions/);
  });
});
