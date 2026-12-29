import { promisify } from "node:util";
import * as zlib from "node:zlib";

const deflateAsync = promisify(zlib.deflate);
const nativeCrc32: ((data: Uint8Array, value?: number) => number) | null =
  typeof (zlib as { crc32?: unknown }).crc32 === "function"
    ? (zlib as unknown as { crc32: (data: Uint8Array, value?: number) => number }).crc32
    : null;

const PNG_SIGNATURE = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
const TYPE_IHDR = Buffer.from("IHDR", "ascii");
const TYPE_IDAT = Buffer.from("IDAT", "ascii");
const IEND_CHUNK = Buffer.from([
  0x00, 0x00, 0x00, 0x00,
  0x49, 0x45, 0x4e, 0x44,
  0xae, 0x42, 0x60, 0x82,
]);

const CRC_TABLE = new Uint32Array(256);
for (let n = 0; n < 256; n++) {
  let c = n;
  for (let k = 0; k < 8; k++) {
    c = (c & 1) !== 0 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
  }
  CRC_TABLE[n] = c >>> 0;
}

export function crc32Js(buf: Uint8Array, seed = 0): number {
  let c = (seed ^ 0xffffffff) >>> 0;
  for (let i = 0; i < buf.length; i++) {
    c = CRC_TABLE[(c ^ buf[i]!) & 0xff]! ^ (c >>> 8);
  }
  return (c ^ 0xffffffff) >>> 0;
}

export function crc32Update(buf: Uint8Array, seed = 0): number {
  if (nativeCrc32) {
    return nativeCrc32(buf, seed) >>> 0;
  }
  return crc32Js(buf, seed);
}

const MAX_PNG_DIM = 0x7fffffff;

function assertValidImageDims(width: number, height: number, label: string): void {
  if (
    !Number.isInteger(width) ||
    !Number.isInteger(height) ||
    width <= 0 ||
    height <= 0 ||
    width > MAX_PNG_DIM ||
    height > MAX_PNG_DIM
  ) {
    throw new Error(
      `Invalid ${label} dimensions: ${width}x${height} (must be positive integers <= ${MAX_PNG_DIM})`,
    );
  }
}

function assertValidFilter(filter: string): asserts filter is "none" | "sub" {
  if (filter !== "none" && filter !== "sub") {
    throw new Error(`Invalid PNG filter "${filter}": expected "none" or "sub"`);
  }
}

export function isOpaqueRgba(rgba: Uint8Array): boolean {
  for (let i = 3; i < rgba.length; i += 4) {
    if (rgba[i] !== 255) return false;
  }
  return true;
}

export interface EncodePngOptions {
  /** Skip alpha scanning and emit RGB24 (colorType 2) when true, or force RGBA (colorType 6) when false. */
  opaque?: boolean;
  /** zlib compression level (0-9). Default 2 for fast interactive screenshots. */
  level?: number;
  /** PNG scanline filter: 'sub' (default, smaller & faster on UI frames) or 'none'. */
  filter?: "none" | "sub";
}

function buildScanlinesFromRgba(
  rgba: Uint8Array,
  width: number,
  height: number,
  opaque: boolean,
  filter: "none" | "sub",
): Buffer {
  const bpp = opaque ? 3 : 4;
  const stride = width * bpp;
  const raw = Buffer.allocUnsafe((stride + 1) * height);
  const srcStride = width * 4;

  if (filter === "none") {
    for (let y = 0; y < height; y++) {
      let dst = y * (stride + 1);
      raw[dst++] = 0;
      const srcStart = y * srcStride;
      if (opaque) {
        let src = srcStart;
        for (let x = 0; x < width; x++, src += 4) {
          raw[dst++] = rgba[src]!;
          raw[dst++] = rgba[src + 1]!;
          raw[dst++] = rgba[src + 2]!;
        }
      } else {
        raw.set(rgba.subarray(srcStart, srcStart + srcStride), dst);
      }
    }
    return raw;
  }

  for (let y = 0; y < height; y++) {
    let dst = y * (stride + 1);
    raw[dst++] = 1;
    let src = y * srcStride;
    if (opaque) {
      let pr = 0;
      let pg = 0;
      let pb = 0;
      for (let x = 0; x < width; x++, src += 4) {
        const cr = rgba[src]!;
        const cg = rgba[src + 1]!;
        const cb = rgba[src + 2]!;
        raw[dst++] = (cr - pr) & 0xff;
        raw[dst++] = (cg - pg) & 0xff;
        raw[dst++] = (cb - pb) & 0xff;
        pr = cr;
        pg = cg;
        pb = cb;
      }
    } else {
      let pr = 0;
      let pg = 0;
      let pb = 0;
      let pa = 0;
      for (let x = 0; x < width; x++, src += 4) {
        const cr = rgba[src]!;
        const cg = rgba[src + 1]!;
        const cb = rgba[src + 2]!;
        const ca = rgba[src + 3]!;
        raw[dst++] = (cr - pr) & 0xff;
        raw[dst++] = (cg - pg) & 0xff;
        raw[dst++] = (cb - pb) & 0xff;
        raw[dst++] = (ca - pa) & 0xff;
        pr = cr;
        pg = cg;
        pb = cb;
        pa = ca;
      }
    }
  }
  return raw;
}

function buildScanlinesFromRgb24(
  rgb: Uint8Array,
  width: number,
  height: number,
  filter: "none" | "sub",
): Buffer {
  const stride = width * 3;
  const raw = Buffer.allocUnsafe((stride + 1) * height);

  if (filter === "none") {
    for (let y = 0; y < height; y++) {
      const dst = y * (stride + 1);
      raw[dst] = 0;
      const srcStart = y * stride;
      raw.set(rgb.subarray(srcStart, srcStart + stride), dst + 1);
    }
    return raw;
  }

  for (let y = 0; y < height; y++) {
    let dst = y * (stride + 1);
    raw[dst++] = 1;
    let src = y * stride;
    let pr = 0;
    let pg = 0;
    let pb = 0;
    for (let x = 0; x < width; x++, src += 3) {
      const cr = rgb[src]!;
      const cg = rgb[src + 1]!;
      const cb = rgb[src + 2]!;
      raw[dst++] = (cr - pr) & 0xff;
      raw[dst++] = (cg - pg) & 0xff;
      raw[dst++] = (cb - pb) & 0xff;
      pr = cr;
      pg = cg;
      pb = cb;
    }
  }
  return raw;
}

function assemblePng(
  width: number,
  height: number,
  colorType: 2 | 6,
  compressed: Buffer,
): Buffer {
  const totalLen = 8 + 25 + 12 + compressed.length + 12;
  const out = Buffer.allocUnsafe(totalLen);
  let off = 0;

  PNG_SIGNATURE.copy(out, off);
  off += 8;

  // IHDR chunk (length 13)
  out.writeUInt32BE(13, off);
  off += 4;
  TYPE_IHDR.copy(out, off);
  const ihdrStart = off;
  off += 4;
  out.writeUInt32BE(width, off);
  out.writeUInt32BE(height, off + 4);
  out[off + 8] = 8; // bit depth
  out[off + 9] = colorType;
  out[off + 10] = 0; // compression
  out[off + 11] = 0; // filter
  out[off + 12] = 0; // interlace
  off += 13;
  out.writeUInt32BE(crc32Update(out.subarray(ihdrStart, off)), off);
  off += 4;

  // IDAT chunk
  out.writeUInt32BE(compressed.length, off);
  off += 4;
  TYPE_IDAT.copy(out, off);
  off += 4;
  compressed.copy(out, off);
  off += compressed.length;
  const idatCrc = crc32Update(compressed, crc32Update(TYPE_IDAT));
  out.writeUInt32BE(idatCrc, off);
  off += 4;

  // IEND chunk
  IEND_CHUNK.copy(out, off);
  return out;
}

export function encodeRgbaToPng(
  rgba: Uint8Array,
  width: number,
  height: number,
  opts: EncodePngOptions = {},
): Buffer {
  assertValidImageDims(width, height, "PNG");
  if (rgba.length !== width * height * 4) {
    throw new Error(
      `RGBA buffer size mismatch: expected ${width * height * 4}, got ${rgba.length}`,
    );
  }
  const opaque = opts.opaque ?? isOpaqueRgba(rgba);
  const level = opts.level ?? 2;
  const filter = opts.filter ?? "sub";
  assertValidFilter(filter);
  const rawScanlines = buildScanlinesFromRgba(rgba, width, height, opaque, filter);
  const compressed = zlib.deflateSync(rawScanlines, { level });
  return assemblePng(width, height, opaque ? 2 : 6, compressed);
}

export async function encodeRgbaToPngAsync(
  rgba: Uint8Array,
  width: number,
  height: number,
  opts: EncodePngOptions = {},
): Promise<Buffer> {
  assertValidImageDims(width, height, "PNG");
  if (rgba.length !== width * height * 4) {
    throw new Error(
      `RGBA buffer size mismatch: expected ${width * height * 4}, got ${rgba.length}`,
    );
  }
  const opaque = opts.opaque ?? isOpaqueRgba(rgba);
  const level = opts.level ?? 2;
  const filter = opts.filter ?? "sub";
  assertValidFilter(filter);
  // Populate scanlines synchronously so borrowed framebuffer views are safe across await.
  const rawScanlines = buildScanlinesFromRgba(rgba, width, height, opaque, filter);
  const compressed = (await deflateAsync(rawScanlines, { level })) as Buffer;
  return assemblePng(width, height, opaque ? 2 : 6, compressed);
}

export function encodeRgb24ToPng(
  rgb: Uint8Array,
  width: number,
  height: number,
  opts: Pick<EncodePngOptions, "level" | "filter"> = {},
): Buffer {
  assertValidImageDims(width, height, "PNG");
  if (rgb.length !== width * height * 3) {
    throw new Error(
      `RGB24 buffer size mismatch: expected ${width * height * 3}, got ${rgb.length}`,
    );
  }
  const filter = opts.filter ?? "sub";
  assertValidFilter(filter);
  const rawScanlines = buildScanlinesFromRgb24(rgb, width, height, filter);
  const compressed = zlib.deflateSync(rawScanlines, { level: opts.level ?? 2 });
  return assemblePng(width, height, 2, compressed);
}

export async function encodeRgb24ToPngAsync(
  rgb: Uint8Array,
  width: number,
  height: number,
  opts: Pick<EncodePngOptions, "level" | "filter"> = {},
): Promise<Buffer> {
  assertValidImageDims(width, height, "PNG");
  if (rgb.length !== width * height * 3) {
    throw new Error(
      `RGB24 buffer size mismatch: expected ${width * height * 3}, got ${rgb.length}`,
    );
  }
  const filter = opts.filter ?? "sub";
  assertValidFilter(filter);
  const rawScanlines = buildScanlinesFromRgb24(rgb, width, height, filter);
  const compressed = (await deflateAsync(rawScanlines, { level: opts.level ?? 2 })) as Buffer;
  return assemblePng(width, height, 2, compressed);
}

interface HorizontalKernel {
  starts: Int32Array;
  ends: Int32Array;
  weights: Float32Array[];
}

function buildHorizontalKernel(srcWidth: number, dstWidth: number): HorizontalKernel {
  const scaleX = srcWidth / dstWidth;
  const starts = new Int32Array(dstWidth);
  const ends = new Int32Array(dstWidth);
  const weights = new Array<Float32Array>(dstWidth);
  for (let dx = 0; dx < dstWidth; dx++) {
    const sx0 = dx * scaleX;
    const sx1 = (dx + 1) * scaleX;
    const start = Math.floor(sx0);
    const end = Math.min(srcWidth, Math.ceil(sx1));
    starts[dx] = start;
    ends[dx] = end;
    const w = new Float32Array(end - start);
    let sum = 0;
    for (let sx = start; sx < end; sx++) {
      const ov = Math.max(0, Math.min(sx + 1, sx1) - Math.max(sx, sx0));
      w[sx - start] = ov;
      sum += ov;
    }
    if (sum > 0) {
      for (let i = 0; i < w.length; i++) w[i] = w[i]! / sum;
    }
    weights[dx] = w;
  }
  return { starts, ends, weights };
}

function downscaleOpaqueSeparable(
  rgba: Uint8Array,
  srcWidth: number,
  srcHeight: number,
  dstWidth: number,
  dstHeight: number,
  outChannels: 3 | 4,
): Buffer {
  const out = Buffer.allocUnsafe(dstWidth * dstHeight * outChannels);
  const kernel = buildHorizontalKernel(srcWidth, dstWidth);
  const scaleY = srcHeight / dstHeight;
  const rowLen = dstWidth * 3;
  const hScratch = new Float32Array(rowLen);
  const vAcc = new Float32Array(rowLen);
  // Reuse the last horizontal row across adjacent output rows sharing a boundary source row.
  let cachedSy = -1;
  const cachedRow = new Float32Array(rowLen);

  const resampleRow = (sy: number, target: Float32Array): void => {
    const rowOff = sy * srcWidth * 4;
    for (let dx = 0; dx < dstWidth; dx++) {
      const s = kernel.starts[dx]!;
      const e = kernel.ends[dx]!;
      const w = kernel.weights[dx]!;
      let r = 0;
      let g = 0;
      let b = 0;
      for (let sx = s, wi = 0; sx < e; sx++, wi++) {
        const wt = w[wi]!;
        const idx = rowOff + (sx << 2);
        r += rgba[idx]! * wt;
        g += rgba[idx + 1]! * wt;
        b += rgba[idx + 2]! * wt;
      }
      const td = dx * 3;
      target[td] = r;
      target[td + 1] = g;
      target[td + 2] = b;
    }
  };

  for (let dy = 0; dy < dstHeight; dy++) {
    const sy0 = dy * scaleY;
    const sy1 = (dy + 1) * scaleY;
    const yStart = Math.floor(sy0);
    const yEnd = Math.min(srcHeight, Math.ceil(sy1));
    vAcc.fill(0);

    let wySum = 0;
    for (let sy = yStart; sy < yEnd; sy++) {
      const wy = Math.max(0, Math.min(sy + 1, sy1) - Math.max(sy, sy0));
      wySum += wy;
      let hRow: Float32Array;
      if (sy === cachedSy) {
        hRow = cachedRow;
      } else {
        const dest = sy === yEnd - 1 ? cachedRow : hScratch;
        resampleRow(sy, dest);
        if (dest === cachedRow) cachedSy = sy;
        hRow = dest;
      }
      for (let i = 0; i < rowLen; i++) {
        vAcc[i] = vAcc[i]! + hRow[i]! * wy;
      }
    }

    const invWy = wySum > 0 ? 1 / wySum : 0;
    const dstRow = dy * dstWidth * outChannels;
    if (outChannels === 3) {
      for (let dx = 0; dx < dstWidth; dx++) {
        const s = dx * 3;
        const d = dstRow + s;
        out[d] = Math.round(vAcc[s]! * invWy);
        out[d + 1] = Math.round(vAcc[s + 1]! * invWy);
        out[d + 2] = Math.round(vAcc[s + 2]! * invWy);
      }
    } else {
      for (let dx = 0; dx < dstWidth; dx++) {
        const s = dx * 3;
        const d = dstRow + (dx << 2);
        out[d] = Math.round(vAcc[s]! * invWy);
        out[d + 1] = Math.round(vAcc[s + 1]! * invWy);
        out[d + 2] = Math.round(vAcc[s + 2]! * invWy);
        out[d + 3] = 255;
      }
    }
  }
  return out;
}

/**
 * Downscales an opaque RGBA buffer directly into packed RGB24 bytes using a row-streaming
 * separable area filter (minimal intermediate memory even at 5K/6K resolutions).
 */
export function downscaleRgbaToRgb24(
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
    const out = Buffer.allocUnsafe(srcWidth * srcHeight * 3);
    for (let s = 0, d = 0; s < rgba.length; s += 4, d += 3) {
      out[d] = rgba[s]!;
      out[d + 1] = rgba[s + 1]!;
      out[d + 2] = rgba[s + 2]!;
    }
    return out;
  }
  if (dstWidth <= srcWidth && dstHeight <= srcHeight) {
    return downscaleOpaqueSeparable(rgba, srcWidth, srcHeight, dstWidth, dstHeight, 3);
  }
  const rgbaScaled = downscaleRgba(rgba, srcWidth, srcHeight, dstWidth, dstHeight, { opaque: true });
  const out = Buffer.allocUnsafe(dstWidth * dstHeight * 3);
  for (let s = 0, d = 0; s < rgbaScaled.length; s += 4, d += 3) {
    out[d] = rgbaScaled[s]!;
    out[d + 1] = rgbaScaled[s + 1]!;
    out[d + 2] = rgbaScaled[s + 2]!;
  }
  return out;
}

/**
 * Resizes an RGBA buffer to (dstWidth, dstHeight).
 * Uses area averaging when downscaling to preserve text legibility at >2x Retina ratios,
 * and bilinear sampling when upscaling. Preserves the alpha channel using premultiplied RGB,
 * unless `opts.opaque` is `true`, which skips alpha scanning and emits alpha `255` on the
 * fast separable downscale path.
 */
export function downscaleRgba(
  rgba: Uint8Array,
  srcWidth: number,
  srcHeight: number,
  dstWidth: number,
  dstHeight: number,
  opts: { opaque?: boolean } = {},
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

  const scaleX = srcWidth / dstWidth;
  const scaleY = srcHeight / dstHeight;

  if (dstWidth <= srcWidth && dstHeight <= srcHeight) {
    const opaque = opts.opaque ?? isOpaqueRgba(rgba);
    if (opaque) {
      return downscaleOpaqueSeparable(rgba, srcWidth, srcHeight, dstWidth, dstHeight, 4);
    }

    const out = Buffer.alloc(dstWidth * dstHeight * 4);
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
      const yWeights = new Float32Array(yEnd - yStart);
      for (let sy = yStart; sy < yEnd; sy++) {
        yWeights[sy - yStart] = Math.max(0, Math.min(sy + 1, sy1) - Math.max(sy, sy0));
      }
      const dstRow = dy * dstWidth * 4;

      for (let dx = 0; dx < dstWidth; dx++) {
        const xr = xRanges[dx]!;
        let rSum = 0;
        let gSum = 0;
        let bSum = 0;
        let aSum = 0;
        let wSum = 0;

        for (let sy = yStart, yi = 0; sy < yEnd; sy++, yi++) {
          const wy = yWeights[yi]!;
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

  const out = Buffer.alloc(dstWidth * dstHeight * 4);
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
