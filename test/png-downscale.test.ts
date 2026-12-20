import { describe, expect, it } from "vitest";
import { downscaleRgba, encodeRgbaToPng } from "../src/rfb/png.js";

describe("downscaleRgba", () => {
  it("downscales an RGBA buffer and encodes a valid PNG", () => {
    const srcW = 8;
    const srcH = 4;
    const rgba = Buffer.alloc(srcW * srcH * 4);
    for (let i = 0; i < srcW * srcH; i++) {
      rgba[i * 4] = 40;
      rgba[i * 4 + 1] = 120;
      rgba[i * 4 + 2] = 200;
      rgba[i * 4 + 3] = 255;
    }

    const scaled = downscaleRgba(rgba, srcW, srcH, 4, 2);
    expect(scaled.length).toBe(4 * 2 * 4);
    expect(scaled[0]).toBe(40);
    expect(scaled[1]).toBe(120);
    expect(scaled[2]).toBe(200);
    expect(scaled[3]).toBe(255);

    const png = encodeRgbaToPng(scaled, 4, 2);
    expect(png.subarray(0, 8).toString("hex")).toBe("89504e470d0a1a0a");
    expect(png.readUInt32BE(16)).toBe(4);
    expect(png.readUInt32BE(20)).toBe(2);
  });
});
