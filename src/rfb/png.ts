import { deflateSync } from "node:zlib";

const PNG_SIGNATURE = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);

const CRC_TABLE = new Uint32Array(256);
for (let n = 0; n < 256; n++) {
  let c = n;
  for (let k = 0; k < 8; k++) {
    c = (c & 1) !== 0 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
  }
  CRC_TABLE[n] = c >>> 0;
}

function crc32(buf: Buffer): number {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) {
    c = CRC_TABLE[(c ^ buf[i]!) & 0xff]! ^ (c >>> 8);
  }
  return (c ^ 0xffffffff) >>> 0;
}

function makeChunk(type: string, data: Buffer): Buffer {
  const typeBuf = Buffer.from(type, "ascii");
  const lenBuf = Buffer.alloc(4);
  lenBuf.writeUInt32BE(data.length, 0);
  const crcInput = Buffer.concat([typeBuf, data]);
  const crcBuf = Buffer.alloc(4);
  crcBuf.writeUInt32BE(crc32(crcInput), 0);
  return Buffer.concat([lenBuf, typeBuf, data, crcBuf]);
}

function assertValidImageDims(width: number, height: number, label: string): void {
  if (!Number.isInteger(width) || !Number.isInteger(height) || width <= 0 || height <= 0) {
    throw new Error(`Invalid ${label} dimensions: ${width}x${height} (must be positive integers)`);
  }
}

export function encodeRgbaToPng(
  rgba: Uint8Array,
  width: number,
  height: number,
): Buffer {
  assertValidImageDims(width, height, "PNG");
  if (rgba.length !== width * height * 4) {
    throw new Error(
      `RGBA buffer size mismatch: expected ${width * height * 4}, got ${rgba.length}`,
    );
  }

  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(width, 0);
  ihdr.writeUInt32BE(height, 4);
  ihdr[8] = 8;
  ihdr[9] = 6;
  ihdr[10] = 0;
  ihdr[11] = 0;
  ihdr[12] = 0;

  const stride = width * 4;
  const rawScanlines = Buffer.alloc((stride + 1) * height);
  for (let y = 0; y < height; y++) {
    const destRow = y * (stride + 1);
    rawScanlines[destRow] = 0;
    const srcStart = y * stride;
    rawScanlines.set(rgba.subarray(srcStart, srcStart + stride), destRow + 1);
  }

  const compressed = deflateSync(rawScanlines, { level: 6 });

  return Buffer.concat([
    PNG_SIGNATURE,
    makeChunk("IHDR", ihdr),
    makeChunk("IDAT", compressed),
    makeChunk("IEND", Buffer.alloc(0)),
  ]);
}

/**
 * Resizes an RGBA buffer to (dstWidth, dstHeight).
 * Uses area averaging when downscaling to preserve text legibility at >2x Retina ratios,
 * and bilinear sampling when upscaling. Preserves the alpha channel using premultiplied RGB.
 */
export function downscaleRgba(
  rgba: Uint8Array,
  srcWidth: number,
  srcHeight: number,
  dstWidth: number,
  dstHeight: number,
): Buffer {
  assertValidImageDims(srcWidth, srcHeight, "source");
  assertValidImageDims(dstWidth, dstHeight, "destination");
  if (rgba.length !== srcWidth * srcHeight * 4) {
    throw new Error(
      `RGBA buffer size mismatch: expected ${srcWidth * srcHeight * 4}, got ${rgba.length}`,
    );
  }
  if (dstWidth === srcWidth && dstHeight === srcHeight) {
    return Buffer.from(rgba);
  }

  const out = Buffer.alloc(dstWidth * dstHeight * 4);
  const scaleX = srcWidth / dstWidth;
  const scaleY = srcHeight / dstHeight;

  if (dstWidth <= srcWidth && dstHeight <= srcHeight) {
    const xRanges = new Array<{ start: number; end: number; weights: number[] }>(dstWidth);
    for (let dx = 0; dx < dstWidth; dx++) {
      const sx0 = dx * scaleX;
      const sx1 = (dx + 1) * scaleX;
      const start = Math.floor(sx0);
      const end = Math.min(srcWidth, Math.ceil(sx1));
      const weights: number[] = [];
      for (let sx = start; sx < end; sx++) {
        weights.push(Math.max(0, Math.min(sx + 1, sx1) - Math.max(sx, sx0)));
      }
      xRanges[dx] = { start, end, weights };
    }

    for (let dy = 0; dy < dstHeight; dy++) {
      const sy0 = dy * scaleY;
      const sy1 = (dy + 1) * scaleY;
      const yStart = Math.floor(sy0);
      const yEnd = Math.min(srcHeight, Math.ceil(sy1));
      const dstRow = dy * dstWidth * 4;

      for (let dx = 0; dx < dstWidth; dx++) {
        const xr = xRanges[dx]!;
        let rSum = 0;
        let gSum = 0;
        let bSum = 0;
        let aSum = 0;
        let wSum = 0;

        for (let sy = yStart; sy < yEnd; sy++) {
          const wy = Math.max(0, Math.min(sy + 1, sy1) - Math.max(sy, sy0));
          const rowOff = sy * srcWidth * 4;
          for (let sx = xr.start, wi = 0; sx < xr.end; sx++, wi++) {
            const w = wy * xr.weights[wi]!;
            const idx = rowOff + sx * 4;
            const a = rgba[idx + 3]!;
            const aw = w * (a / 255);
            rSum += rgba[idx]! * aw;
            gSum += rgba[idx + 1]! * aw;
            bSum += rgba[idx + 2]! * aw;
            aSum += a * w;
            wSum += w;
          }
        }

        const d = dstRow + dx * 4;
        const outA = wSum > 0 ? aSum / wSum : 0;
        const outAlphaWeight = wSum > 0 ? outA / 255 : 0;
        if (outAlphaWeight > 0) {
          out[d] = Math.round(rSum / (wSum * outAlphaWeight));
          out[d + 1] = Math.round(gSum / (wSum * outAlphaWeight));
          out[d + 2] = Math.round(bSum / (wSum * outAlphaWeight));
        }
        out[d + 3] = Math.round(outA);
      }
    }
    return out;
  }

  for (let y = 0; y < dstHeight; y++) {
    const sy = (y + 0.5) * scaleY - 0.5;
    const y0 = Math.max(0, Math.min(srcHeight - 1, Math.floor(sy)));
    const y1 = Math.min(srcHeight - 1, y0 + 1);
    const fy = Math.max(0, Math.min(1, sy - y0));
    const row0 = y0 * srcWidth * 4;
    const row1 = y1 * srcWidth * 4;
    const dstRow = y * dstWidth * 4;

    for (let x = 0; x < dstWidth; x++) {
      const sx = (x + 0.5) * scaleX - 0.5;
      const x0 = Math.max(0, Math.min(srcWidth - 1, Math.floor(sx)));
      const x1 = Math.min(srcWidth - 1, x0 + 1);
      const fx = Math.max(0, Math.min(1, sx - x0));

      const i00 = row0 + x0 * 4;
      const i10 = row0 + x1 * 4;
      const i01 = row1 + x0 * 4;
      const i11 = row1 + x1 * 4;

      const w00 = (1 - fx) * (1 - fy);
      const w10 = fx * (1 - fy);
      const w01 = (1 - fx) * fy;
      const w11 = fx * fy;

      const a =
        rgba[i00 + 3]! * w00 +
        rgba[i10 + 3]! * w10 +
        rgba[i01 + 3]! * w01 +
        rgba[i11 + 3]! * w11;
      const d = dstRow + x * 4;
      if (a > 0) {
        const p00 = w00 * rgba[i00 + 3]!;
        const p10 = w10 * rgba[i10 + 3]!;
        const p01 = w01 * rgba[i01 + 3]!;
        const p11 = w11 * rgba[i11 + 3]!;
        out[d] = Math.round((rgba[i00]! * p00 + rgba[i10]! * p10 + rgba[i01]! * p01 + rgba[i11]! * p11) / a);
        out[d + 1] = Math.round((rgba[i00 + 1]! * p00 + rgba[i10 + 1]! * p10 + rgba[i01 + 1]! * p01 + rgba[i11 + 1]! * p11) / a);
        out[d + 2] = Math.round((rgba[i00 + 2]! * p00 + rgba[i10 + 2]! * p10 + rgba[i01 + 2]! * p01 + rgba[i11 + 2]! * p11) / a);
      }
      out[d + 3] = Math.round(a);
    }
  }
  return out;
}
