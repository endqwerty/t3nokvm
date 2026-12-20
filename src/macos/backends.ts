import { isAbsolute } from "node:path";
import type { BackendType, TargetConfig } from "../config/schema.js";
import {
  RFB_TYPE_DELAY_MS_NORMAL,
  RFB_TYPE_DELAY_MS_PROTECTED,
} from "../rfb/client.js";
import {
  downscaleRgbaToRgb24,
  encodeRgb24ToPngAsync,
  encodeRgbaToPngAsync,
} from "../rfb/png.js";
import { resolveSecret } from "../security/secrets.js";
import {
  isLocalExecutable,
  isLocalSocket,
  shellQuote,
  targetConnectionFingerprint,
  type TargetExecutor,
} from "../transport/target.js";
import { inspectScreenLocked, type MacHealthReport } from "./health.js";
import {
  inspectActivePrompts,
  inspectFocus,
  type FocusInspectionResult,
} from "./prompts.js";

const KARABINER_SOCK =
  "/Library/Application Support/org.pqrs/tmp/rootonly/karabiner_virtual_hid_device_service.sock";
const DRIVERKIT_PROBE_TTL_MS = 45_000;
const driverKitProbeCache = new Map<string, { available: boolean; expiresAt: number }>();

export function invalidateDriverKitCache(target?: TargetConfig): void {
  if (!target) {
    driverKitProbeCache.clear();
    return;
  }
  const fp = targetConnectionFingerprint(target);
  const vhidPath = target.vhidHelperPath ?? "/usr/local/bin/t3nokvm-vhid";
  driverKitProbeCache.delete(`${fp}:${vhidPath}`);
}

async function execDriverKit(
  exec: TargetExecutor,
  args: string[],
  options: { stdin?: string; timeoutMs?: number },
) {
  try {
    const res = await exec.execBinary("/usr/bin/sudo", args, options);
    if (res.exitCode !== 0) {
      invalidateDriverKitCache(exec.target);
    }
    return res;
  } catch (err) {
    invalidateDriverKitCache(exec.target);
    throw err;
  }
}

export type CoordinateSpace = "logical" | "framebuffer" | "image";

export interface CaptureGeometry {
  imageWidth: number;
  imageHeight: number;
  framebufferWidth?: number;
  framebufferHeight?: number;
  logicalWidth?: number;
  logicalHeight?: number;
}

export interface CaptureResult {
  backendUsed: "rfb" | "screencapturekit";
  width: number;
  height: number;
  framebufferWidth?: number;
  framebufferHeight?: number;
  logicalWidth?: number;
  logicalHeight?: number;
  scaleFactor?: number;
  imageScaleToLogical?: number;
  imageScaleToFramebuffer?: number;
  pngBase64: string;
  byteLength: number;
  desktopName?: string;
}

const logicalSizeCache = new Map<
  string,
  { value: { width: number; height: number } | null; expiresAt: number }
>();
const lastCaptureGeometry = new Map<string, CaptureGeometry>();

export function invalidateLogicalSizeCache(targetId?: string): void {
  if (targetId) {
    logicalSizeCache.delete(targetId);
    lastCaptureGeometry.delete(targetId);
  } else {
    logicalSizeCache.clear();
    lastCaptureGeometry.clear();
  }
}

export function recordCaptureGeometry(targetId: string, geom: CaptureGeometry): void {
  lastCaptureGeometry.set(targetId, geom);
}

export function mapToRfbCoords(
  x: number,
  y: number,
  coordinateSpace: CoordinateSpace,
  rfbWidth: number,
  rfbHeight: number,
  logical: { width: number; height: number } | null,
  captureGeom?: CaptureGeometry | null,
): { x: number; y: number } {
  if (coordinateSpace === "framebuffer") {
    return { x, y };
  }
  if (coordinateSpace === "image") {
    if (!captureGeom || captureGeom.imageWidth <= 0 || captureGeom.imageHeight <= 0) {
      throw new Error(
        "No cached mac_screenshot geometry for coordinateSpace='image'. Call mac_screenshot first.",
      );
    }
    return {
      x: Math.round((x * rfbWidth) / captureGeom.imageWidth),
      y: Math.round((y * rfbHeight) / captureGeom.imageHeight),
    };
  }
  if (!logical || logical.width <= 0 || logical.height <= 0) {
    return { x, y };
  }
  return {
    x: Math.round((x * rfbWidth) / logical.width),
    y: Math.round((y * rfbHeight) / logical.height),
  };
}

export function mapToLogicalCoords(
  x: number,
  y: number,
  coordinateSpace: CoordinateSpace,
  logical: { width: number; height: number } | null,
  captureGeom?: CaptureGeometry | null,
): { x: number; y: number } {
  if (coordinateSpace === "logical") {
    return { x, y };
  }
  if (coordinateSpace === "image") {
    if (!captureGeom || captureGeom.imageWidth <= 0 || captureGeom.imageHeight <= 0) {
      throw new Error(
        "No cached mac_screenshot geometry for coordinateSpace='image'. Call mac_screenshot first.",
      );
    }
    const targetW =
      logical?.width ??
      captureGeom.logicalWidth ??
      captureGeom.framebufferWidth ??
      captureGeom.imageWidth;
    const targetH =
      logical?.height ??
      captureGeom.logicalHeight ??
      captureGeom.framebufferHeight ??
      captureGeom.imageHeight;
    return {
      x: Math.round((x * targetW) / captureGeom.imageWidth),
      y: Math.round((y * targetH) / captureGeom.imageHeight),
    };
  }
  if (!logical || !captureGeom?.framebufferWidth || !captureGeom?.framebufferHeight) {
    return { x, y };
  }
  return {
    x: Math.round((x * logical.width) / captureGeom.framebufferWidth),
    y: Math.round((y * logical.height) / captureGeom.framebufferHeight),
  };
}

export async function getLogicalDisplaySize(
  exec: TargetExecutor,
): Promise<{ width: number; height: number } | null> {
  const cached = logicalSizeCache.get(exec.target.id);
  if (cached && cached.expiresAt > Date.now()) {
    return cached.value;
  }

  const helperPath = exec.target.macosHelperPath ?? "/usr/local/bin/t3nokvm-macos";
  let helperOut = "";
  let helperExit = 127;
  if (exec.target.mode === "local" && isAbsolute(helperPath)) {
    if (isLocalExecutable(helperPath)) {
      try {
        const helperRes = await exec.execBinary(helperPath, ["display-size"], { timeoutMs: 4000 });
        helperOut = helperRes.stdout;
        helperExit = helperRes.exitCode;
      } catch (err) {
        const code = (err as NodeJS.ErrnoException).code;
        if (code !== "ENOENT" && code !== "EACCES") {
          throw err;
        }
      }
    }
  } else {
    const helperRes = await exec.execShell(
      `if [ -x ${shellQuote(helperPath)} ]; then ${shellQuote(helperPath)} display-size 2>/dev/null || true; fi`,
      { timeoutMs: 4000 },
    );
    helperOut = helperRes.stdout;
    helperExit = helperRes.exitCode;
  }
  if (helperExit === 0 && helperOut.trim().startsWith("{")) {
    try {
      const parsed = JSON.parse(helperOut.trim()) as { width?: number; height?: number };
      if (parsed.width && parsed.width > 0 && parsed.height && parsed.height > 0) {
        const value = { width: parsed.width, height: parsed.height };
        logicalSizeCache.set(exec.target.id, { value, expiresAt: Date.now() + 60_000 });
        return value;
      }
    } catch {}
  }

  const res = await exec.execShell(
    `swift -e 'import CoreGraphics; let s = CGDisplayBounds(CGMainDisplayID()).size; print(Int(s.width.rounded()), Int(s.height.rounded()))' 2>/dev/null || true`,
    { timeoutMs: 6000 },
  );
  const parts = res.stdout.trim().split(/\s+/).map(Number);
  if (parts.length === 2 && parts[0]! > 0 && parts[1]! > 0) {
    const value = { width: parts[0]!, height: parts[1]! };
    logicalSizeCache.set(exec.target.id, { value, expiresAt: Date.now() + 60_000 });
    return value;
  }
  logicalSizeCache.set(exec.target.id, { value: null, expiresAt: Date.now() + 15_000 });
  return null;
}

async function resolveRfbCoords(
  exec: TargetExecutor,
  rfbWidth: number,
  rfbHeight: number,
  x: number,
  y: number,
  coordinateSpace: CoordinateSpace,
): Promise<{ x: number; y: number }> {
  const logical = coordinateSpace === "logical" ? await getLogicalDisplaySize(exec) : null;
  return mapToRfbCoords(
    x,
    y,
    coordinateSpace,
    rfbWidth,
    rfbHeight,
    logical,
    lastCaptureGeometry.get(exec.target.id),
  );
}

async function resolveNonRfbCoords(
  exec: TargetExecutor,
  x: number,
  y: number,
  coordinateSpace: CoordinateSpace,
): Promise<{ x: number; y: number }> {
  if (coordinateSpace === "logical") {
    return { x, y };
  }
  const logical = await getLogicalDisplaySize(exec);
  return mapToLogicalCoords(
    x,
    y,
    coordinateSpace,
    logical,
    lastCaptureGeometry.get(exec.target.id),
  );
}

export interface InputResult {
  backendUsed: "rfb" | "driverkit" | "cgevent";
  action: string;
  details: string;
}

const MAX_TEXT_LENGTH = 4096;

function assertFiniteCoordinate(value: number, name: string): void {
  if (typeof value !== "number" || !Number.isFinite(value)) {
    throw new Error(`Invalid ${name} coordinate: must be a finite number.`);
  }
}

function validateClickCount(clickCount: number): number {
  if (!Number.isInteger(clickCount) || clickCount < 1 || clickCount > 3) {
    throw new Error(`Invalid clickCount: must be an integer between 1 and 3.`);
  }
  return clickCount;
}

function validateDeltaY(deltaY: number): number {
  if (typeof deltaY !== "number" || !Number.isFinite(deltaY) || deltaY < -50 || deltaY > 50) {
    throw new Error(`Invalid deltaY: must be a finite number between -50 and 50.`);
  }
  return deltaY;
}

export async function resolveEffectiveBackend(
  exec: TargetExecutor,
  requested: BackendType,
  isProtectedContext: boolean,
): Promise<"rfb" | "driverkit" | "cgevent"> {
  if (requested !== "auto") {
    return requested;
  }
  const preferred = exec.target.preferredBackend;
  if (preferred !== "auto") {
    return preferred;
  }

  // For protected contexts (TCC, Keychain, SecurityAgent, Lock Screen), prefer DriverKit
  // hardware HID if active+installed, otherwise native RFB (`screensharingd`).
  if (isProtectedContext) {
    const vhidPath = exec.target.vhidHelperPath ?? "/usr/local/bin/t3nokvm-vhid";
    if (exec.target.mode === "local") {
      return isLocalExecutable(vhidPath) && isLocalSocket(KARABINER_SOCK) ? "driverkit" : "rfb";
    }
    const cacheKey = `${targetConnectionFingerprint(exec.target)}:${vhidPath}`;
    const cached = driverKitProbeCache.get(cacheKey);
    if (cached && cached.expiresAt > Date.now()) {
      return cached.available ? "driverkit" : "rfb";
    }
    const check = await exec.execShell(
      `if [ -x ${shellQuote(vhidPath)} ] && [ -S ${shellQuote(KARABINER_SOCK)} ]; then echo DRIVERKIT; else echo RFB; fi`,
      { timeoutMs: 4000 },
    );
    const out = check.stdout.trim();
    if (check.exitCode === 0 && (out === "DRIVERKIT" || out === "RFB")) {
      const available = out === "DRIVERKIT";
      driverKitProbeCache.set(cacheKey, {
        available,
        expiresAt: Date.now() + DRIVERKIT_PROBE_TTL_MS,
      });
      return available ? "driverkit" : "rfb";
    }
    driverKitProbeCache.delete(cacheKey);
    return "rfb";
  }

  // Default reliable zero-driver backend across all macOS states: native RFB (`screensharingd`)
  return "rfb";
}

export async function captureScreenshot(
  exec: TargetExecutor,
  preferScreenCaptureKit = false,
  opts: { maxWidth?: number } = {},
): Promise<CaptureResult> {
  if (preferScreenCaptureKit) {
    const helperPath = exec.target.macosHelperPath ?? "/usr/local/bin/t3nokvm-macos";
    const maxWidthArg =
      opts.maxWidth && Number.isInteger(opts.maxWidth) && opts.maxWidth > 0
        ? ` --max-width ${opts.maxWidth}`
        : "";
    const res = await exec.execShell(
      `if [ -x ${shellQuote(helperPath)} ]; then ${shellQuote(helperPath)} screenshot --base64${maxWidthArg}; fi`,
      { timeoutMs: 12000 },
    );
    if (res.exitCode === 0 && res.stdout.trim().startsWith("{")) {
      const parsed = JSON.parse(res.stdout) as {
        width: number;
        height: number;
        pngBase64: string;
      };
      const logical = await getLogicalDisplaySize(exec).catch(() => null);
      const buf = Buffer.from(parsed.pngBase64, "base64");
      recordCaptureGeometry(exec.target.id, {
        imageWidth: parsed.width,
        imageHeight: parsed.height,
        logicalWidth: logical?.width ?? parsed.width,
        logicalHeight: logical?.height ?? parsed.height,
      });
      return {
        backendUsed: "screencapturekit",
        width: parsed.width,
        height: parsed.height,
        logicalWidth: logical?.width ?? parsed.width,
        logicalHeight: logical?.height ?? parsed.height,
        imageScaleToLogical:
          logical && parsed.width > 0
            ? Number((logical.width / parsed.width).toFixed(4))
            : 1,
        pngBase64: parsed.pngBase64,
        byteLength: buf.length,
      };
    }
  }

  const logical = await getLogicalDisplaySize(exec).catch(() => null);
  return exec.withRfb(async (client) => {
    const raw = await client.captureRawFrame(15000, { borrow: true });
    const maxWidth = opts.maxWidth ?? 0;
    let outWidth = raw.width;
    let outHeight = raw.height;
    let pngBuf: Buffer;

    if (maxWidth > 0 && raw.width > maxWidth) {
      outWidth = maxWidth;
      outHeight = Math.max(1, Math.round((raw.height * maxWidth) / raw.width));
      const rgb = downscaleRgbaToRgb24(raw.rgba, raw.width, raw.height, outWidth, outHeight);
      pngBuf = await encodeRgb24ToPngAsync(rgb, outWidth, outHeight, { level: 2, filter: "sub" });
    } else {
      pngBuf = await encodeRgbaToPngAsync(raw.rgba, raw.width, raw.height, {
        opaque: true,
        level: 2,
        filter: "sub",
      });
    }

    recordCaptureGeometry(exec.target.id, {
      imageWidth: outWidth,
      imageHeight: outHeight,
      framebufferWidth: raw.width,
      framebufferHeight: raw.height,
      logicalWidth: logical?.width,
      logicalHeight: logical?.height,
    });

    return {
      backendUsed: "rfb",
      width: outWidth,
      height: outHeight,
      framebufferWidth: raw.width,
      framebufferHeight: raw.height,
      logicalWidth: logical?.width,
      logicalHeight: logical?.height,
      scaleFactor:
        logical && logical.width > 0
          ? Number((raw.width / logical.width).toFixed(4))
          : undefined,
      imageScaleToLogical:
        logical && outWidth > 0
          ? Number((logical.width / outWidth).toFixed(4))
          : undefined,
      imageScaleToFramebuffer:
        outWidth > 0 ? Number((raw.width / outWidth).toFixed(4)) : undefined,
      pngBase64: pngBuf.toString("base64"),
      byteLength: pngBuf.length,
      desktopName: raw.desktopName,
    };
  });
}

export async function performClick(
  exec: TargetExecutor,
  opts: {
    x: number;
    y: number;
    button?: "left" | "middle" | "right";
    clickCount?: number;
    backend?: BackendType;
    isProtectedContext?: boolean;
    coordinateSpace?: CoordinateSpace;
  },
): Promise<InputResult> {
  assertFiniteCoordinate(opts.x, "x");
  assertFiniteCoordinate(opts.y, "y");
  const button = opts.button ?? "left";
  const clickCount = validateClickCount(opts.clickCount ?? 1);
  const coordSpace = opts.coordinateSpace ?? "logical";
  const backend = await resolveEffectiveBackend(
    exec,
    opts.backend ?? "auto",
    opts.isProtectedContext ?? false,
  );

  if (backend === "rfb") {
    let targetX = opts.x;
    let targetY = opts.y;
    await exec.withRfb(async (client) => {
      const mapped = await resolveRfbCoords(
        exec,
        client.width,
        client.height,
        opts.x,
        opts.y,
        coordSpace,
      );
      targetX = mapped.x;
      targetY = mapped.y;
      await client.click(targetX, targetY, button, clickCount);
    });
    return {
      backendUsed: "rfb",
      action: "click",
      details: `RFB ${button} click (x${clickCount}) at framebuffer (${targetX}, ${targetY}) [input ${coordSpace} (${opts.x}, ${opts.y})]`,
    };
  }

  const mapped = await resolveNonRfbCoords(exec, opts.x, opts.y, coordSpace);
  if (backend === "driverkit") {
    const vhidPath = exec.target.vhidHelperPath ?? "/usr/local/bin/t3nokvm-vhid";
    const res = await execDriverKit(
      exec,
      [
        "-n",
        vhidPath,
        "click",
        "--x",
        String(Math.round(mapped.x)),
        "--y",
        String(Math.round(mapped.y)),
        "--button",
        button,
        "--count",
        String(clickCount),
      ],
      { timeoutMs: 10000 },
    );
    if (res.exitCode !== 0) {
      throw new Error(`DriverKit HID click failed: ${res.stderr.trim() || res.stdout.trim()}`);
    }
    return {
      backendUsed: "driverkit",
      action: "click",
      details: `DriverKit VirtualHID ${button} click (x${clickCount}) at logical (${mapped.x}, ${mapped.y}) [input ${coordSpace} (${opts.x}, ${opts.y})]`,
    };
  }

  const helperPath = exec.target.macosHelperPath ?? "/usr/local/bin/t3nokvm-macos";
  const res = await exec.execBinary(
    helperPath,
    [
      "click",
      "--x",
      String(Math.round(mapped.x)),
      "--y",
      String(Math.round(mapped.y)),
      "--button",
      button,
      "--count",
      String(clickCount),
    ],
    { timeoutMs: 10000 },
  );
  if (res.exitCode !== 0) {
    throw new Error(`CGEvent click failed: ${res.stderr.trim() || res.stdout.trim()}`);
  }
  return {
    backendUsed: "cgevent",
    action: "click",
    details: `CGEvent ${button} click (x${clickCount}) at logical (${mapped.x}, ${mapped.y}) [input ${coordSpace} (${opts.x}, ${opts.y})]`,
  };
}

export async function performMove(
  exec: TargetExecutor,
  opts: {
    x: number;
    y: number;
    backend?: BackendType;
    coordinateSpace?: CoordinateSpace;
    isProtectedContext?: boolean;
  },
): Promise<InputResult> {
  assertFiniteCoordinate(opts.x, "x");
  assertFiniteCoordinate(opts.y, "y");
  const backend = await resolveEffectiveBackend(
    exec,
    opts.backend ?? "auto",
    opts.isProtectedContext ?? false,
  );
  const coordSpace = opts.coordinateSpace ?? "logical";
  if (backend === "rfb") {
    let targetX = opts.x;
    let targetY = opts.y;
    await exec.withRfb(async (client) => {
      const mapped = await resolveRfbCoords(
        exec,
        client.width,
        client.height,
        opts.x,
        opts.y,
        coordSpace,
      );
      targetX = mapped.x;
      targetY = mapped.y;
      await client.move(targetX, targetY);
    });
    return {
      backendUsed: "rfb",
      action: "move",
      details: `RFB move to framebuffer (${targetX}, ${targetY}) [input ${coordSpace} (${opts.x}, ${opts.y})]`,
    };
  }
  const mapped = await resolveNonRfbCoords(exec, opts.x, opts.y, coordSpace);
  if (backend === "driverkit") {
    const vhidPath = exec.target.vhidHelperPath ?? "/usr/local/bin/t3nokvm-vhid";
    const res = await execDriverKit(
      exec,
      ["-n", vhidPath, "move", "--x", String(Math.round(mapped.x)), "--y", String(Math.round(mapped.y))],
      { timeoutMs: 10000 },
    );
    if (res.exitCode !== 0) {
      throw new Error(`DriverKit move failed: ${res.stderr.trim()}`);
    }
    return {
      backendUsed: "driverkit",
      action: "move",
      details: `DriverKit VirtualHID move to logical (${mapped.x}, ${mapped.y}) [input ${coordSpace} (${opts.x}, ${opts.y})]`,
    };
  }
  const helperPath = exec.target.macosHelperPath ?? "/usr/local/bin/t3nokvm-macos";
  const res = await exec.execBinary(
    helperPath,
    ["move", "--x", String(Math.round(mapped.x)), "--y", String(Math.round(mapped.y))],
    { timeoutMs: 10000 },
  );
  if (res.exitCode !== 0) {
    throw new Error(`CGEvent move failed: ${res.stderr.trim()}`);
  }
  return {
    backendUsed: "cgevent",
    action: "move",
    details: `CGEvent move to logical (${mapped.x}, ${mapped.y}) [input ${coordSpace} (${opts.x}, ${opts.y})]`,
  };
}

export async function performScroll(
  exec: TargetExecutor,
  opts: {
    x: number;
    y: number;
    deltaY: number;
    backend?: BackendType;
    coordinateSpace?: CoordinateSpace;
    isProtectedContext?: boolean;
  },
): Promise<InputResult> {
  assertFiniteCoordinate(opts.x, "x");
  assertFiniteCoordinate(opts.y, "y");
  const deltaY = validateDeltaY(opts.deltaY);
  const backend = await resolveEffectiveBackend(
    exec,
    opts.backend ?? "auto",
    opts.isProtectedContext ?? false,
  );
  const coordSpace = opts.coordinateSpace ?? "logical";
  if (backend === "rfb") {
    let targetX = opts.x;
    let targetY = opts.y;
    await exec.withRfb(async (client) => {
      const mapped = await resolveRfbCoords(
        exec,
        client.width,
        client.height,
        opts.x,
        opts.y,
        coordSpace,
      );
      targetX = mapped.x;
      targetY = mapped.y;
      await client.scroll(targetX, targetY, deltaY);
    });
    return {
      backendUsed: "rfb",
      action: "scroll",
      details: `RFB scroll deltaY=${deltaY} at framebuffer (${targetX}, ${targetY}) [input ${coordSpace} (${opts.x}, ${opts.y})]`,
    };
  }
  if (backend === "driverkit") {
    throw new Error(
      "Scroll is not supported by the DriverKit VirtualHID backend. Use the RFB or CGEvent backend for scroll.",
    );
  }
  const mapped = await resolveNonRfbCoords(exec, opts.x, opts.y, coordSpace);
  const helperPath = exec.target.macosHelperPath ?? "/usr/local/bin/t3nokvm-macos";
  const res = await exec.execBinary(
    helperPath,
    [
      "scroll",
      "--x",
      String(Math.round(mapped.x)),
      "--y",
      String(Math.round(mapped.y)),
      "--dy",
      String(Math.round(deltaY)),
    ],
    { timeoutMs: 10000 },
  );
  if (res.exitCode !== 0) {
    throw new Error(`Scroll failed: ${res.stderr.trim()}`);
  }
  return {
    backendUsed: "cgevent",
    action: "scroll",
    details: `CGEvent scroll deltaY=${deltaY} at logical (${mapped.x}, ${mapped.y}) [input ${coordSpace} (${opts.x}, ${opts.y})]`,
  };
}

export async function performTypeText(
  exec: TargetExecutor,
  opts: {
    text: string;
    pressEnter?: boolean;
    backend?: BackendType;
    isProtectedContext?: boolean;
  },
): Promise<InputResult> {
  if (typeof opts.text !== "string" || opts.text.length > MAX_TEXT_LENGTH) {
    throw new Error(`Invalid text: must be at most ${MAX_TEXT_LENGTH} characters.`);
  }
  const backend = await resolveEffectiveBackend(
    exec,
    opts.backend ?? "auto",
    opts.isProtectedContext ?? false,
  );
  if (backend === "rfb") {
    const keyDelayMs = opts.isProtectedContext
      ? RFB_TYPE_DELAY_MS_PROTECTED
      : RFB_TYPE_DELAY_MS_NORMAL;
    await exec.withRfb(async (client) => {
      await client.typeText(opts.text, keyDelayMs);
      if (opts.pressEnter) {
        await client.pressShortcut("return");
      }
    });
    return {
      backendUsed: "rfb",
      action: "type",
      details: `RFB typed ${opts.text.length} chars${opts.pressEnter ? " + Return" : ""}`,
    };
  }

  if (backend === "driverkit") {
    const vhidPath = exec.target.vhidHelperPath ?? "/usr/local/bin/t3nokvm-vhid";
    const args = opts.pressEnter ? ["-n", vhidPath, "type", "--enter"] : ["-n", vhidPath, "type"];
    const res = await execDriverKit(exec, args, {
      stdin: opts.text,
      timeoutMs: 15000,
    });
    if (res.exitCode !== 0) {
      throw new Error(`DriverKit type failed: ${res.stderr.trim()}`);
    }
    return {
      backendUsed: "driverkit",
      action: "type",
      details: `DriverKit VirtualHID typed ${opts.text.length} chars${opts.pressEnter ? " + Return" : ""}`,
    };
  }

  const helperPath = exec.target.macosHelperPath ?? "/usr/local/bin/t3nokvm-macos";
  const args = opts.pressEnter ? ["type", "--enter"] : ["type"];
  const res = await exec.execBinary(helperPath, args, {
    stdin: opts.text,
    timeoutMs: 15000,
  });
  if (res.exitCode !== 0) {
    throw new Error(`CGEvent type failed: ${res.stderr.trim()}`);
  }
  return {
    backendUsed: "cgevent",
    action: "type",
    details: `CGEvent typed ${opts.text.length} chars${opts.pressEnter ? " + Return" : ""}`,
  };
}

export async function performKeyShortcut(
  exec: TargetExecutor,
  opts: {
    shortcut: string;
    backend?: BackendType;
    isProtectedContext?: boolean;
  },
): Promise<InputResult> {
  const backend = await resolveEffectiveBackend(
    exec,
    opts.backend ?? "auto",
    opts.isProtectedContext ?? false,
  );
  if (backend === "rfb") {
    await exec.withRfb(async (client) => {
      await client.pressShortcut(opts.shortcut);
    });
    return {
      backendUsed: "rfb",
      action: "key",
      details: `RFB shortcut "${opts.shortcut}"`,
    };
  }
  if (backend === "driverkit") {
    const vhidPath = exec.target.vhidHelperPath ?? "/usr/local/bin/t3nokvm-vhid";
    const res = await execDriverKit(exec, ["-n", vhidPath, "key", opts.shortcut], {
      timeoutMs: 10000,
    });
    if (res.exitCode !== 0) {
      throw new Error(`DriverKit key shortcut failed: ${res.stderr.trim()}`);
    }
    return {
      backendUsed: "driverkit",
      action: "key",
      details: `DriverKit VirtualHID shortcut "${opts.shortcut}"`,
    };
  }
  const helperPath = exec.target.macosHelperPath ?? "/usr/local/bin/t3nokvm-macos";
  const res = await exec.execBinary(helperPath, ["key", opts.shortcut], { timeoutMs: 10000 });
  if (res.exitCode !== 0) {
    throw new Error(`CGEvent key shortcut failed: ${res.stderr.trim()}`);
  }
  return {
    backendUsed: "cgevent",
    action: "key",
    details: `CGEvent shortcut "${opts.shortcut}"`,
  };
}

/**
 * Zero-exposure session/dialog unlock: resolves the owner's configured login password
 * inside the trusted process and injects it directly into the active Lock Screen,
 * LoginWindow, or code-verified SecurityAgent prompt, followed by Return. The password
 * NEVER enters LLM context, MCP arguments, or audit logs.
 */
export async function performBrokeredUnlock(
  exec: TargetExecutor,
  opts: {
    wakeDisplay?: boolean;
    backend?: BackendType;
    /**
     * Retained for API compatibility; protected-target verification is always enforced.
     */
    requireProtectedTarget?: boolean;
    /** Optional test seams for deterministic health & focus verification. */
    inspectHealthFn?: (exec: TargetExecutor) => Promise<Pick<MacHealthReport, "screenLocked">>;
    inspectFocusFn?: (exec: TargetExecutor) => Promise<FocusInspectionResult>;
  } = {},
): Promise<InputResult> {
  const inspectFocusFn = opts.inspectFocusFn ?? inspectFocus;
  const verifyFocus = async (phase: string): Promise<void> => {
    const focus = await inspectFocusFn(exec);
    if (
      !focus.available ||
      !focus.ownedByProtectedAuth ||
      !focus.isSecureTextField ||
      focus.verifiedCodeSignature === false
    ) {
      throw new Error(
        `Safety guard blocked mac_unlock_session (${phase}): screen is not locked and AX focus verification did not confirm a focused secure text field owned by a code-verified protected macOS auth process ` +
          `(available=${focus.available}, frontmostApp=${focus.frontmostApp || "unknown"}, focusedRole=${focus.focusedRole || "unknown"}, ` +
          `isSecureTextField=${focus.isSecureTextField}, ownedByProtectedAuth=${focus.ownedByProtectedAuth}, ` +
          `verifiedCodeSignature=${String(focus.verifiedCodeSignature ?? "unknown")}` +
          `${focus.error ? `, error=${focus.error}` : ""}). Refusing to type brokered password into an unverified window.`,
      );
    }
  };

  let screenLocked: boolean;
  if (opts.inspectHealthFn) {
    const health = await opts.inspectHealthFn(exec);
    screenLocked = health.screenLocked === true;
  } else {
    const prompts = await inspectActivePrompts(exec, { includeButtons: false }).catch(() => null);
    let lockedVal = prompts?.screenLocked;
    if (lockedVal === undefined) {
      lockedVal = await inspectScreenLocked(exec).catch(() => null);
    }
    screenLocked = lockedVal === true;
  }
  if (!screenLocked) {
    await verifyFocus("initial focus check");
  }

  const password = resolveSecret(
    exec.target.loginPasswordRef,
    `macOS login password for ${exec.target.id}`,
  );
  const backend = await resolveEffectiveBackend(exec, opts.backend ?? "auto", true);

  if (opts.wakeDisplay ?? true) {
    await exec.execShell("nohup caffeinate -u -t 5 </dev/null >/dev/null 2>&1 &", {
      timeoutMs: 5000,
    });
  }

  if (backend === "driverkit") {
    if (!screenLocked) {
      await verifyFocus("pre-injection focus re-check");
    }
    const vhidPath = exec.target.vhidHelperPath ?? "/usr/local/bin/t3nokvm-vhid";
    const res = await execDriverKit(exec, ["-n", vhidPath, "type", "--enter"], {
      stdin: password,
      timeoutMs: 15000,
    });
    if (res.exitCode !== 0) {
      throw new Error(`DriverKit brokered unlock failed: ${res.stderr.trim()}`);
    }
    return {
      backendUsed: "driverkit",
      action: "unlock-session",
      details: "Injected owner-brokered password + Return via DriverKit VirtualHID (secret redacted)",
    };
  }

  // Default: inject directly over native RFB (`screensharingd`) which attaches to LoginWindow & Lock Screen
  await exec.withRfb(async (client) => {
    if ((opts.wakeDisplay ?? true) && screenLocked) {
      await client.pressShortcut("shift");
      await new Promise((r) => setTimeout(r, 350));
    }
    if (!screenLocked) {
      await verifyFocus("pre-injection focus re-check");
    }
    await client.typeText(password, 25);
    await new Promise((r) => setTimeout(r, 120));
    await client.pressShortcut("return");
  });

  return {
    backendUsed: "rfb",
    action: "unlock-session",
    details: "Injected owner-brokered password + Return via native RFB screensharingd (secret redacted)",
  };
}

export async function manageVirtualDisplay(
  exec: TargetExecutor,
  action: "status" | "start" | "stop",
  opts: { width?: number; height?: number; hiDpi?: boolean } = {},
): Promise<{ ok: boolean; output: string }> {
  const helperPath = exec.target.macosHelperPath ?? "/usr/local/bin/t3nokvm-macos";
  if (action === "status") {
    const res = await exec.execShell(
      `pgrep -fl "t3nokvm-macos virtual-display" || true; system_profiler SPDisplaysDataType 2>/dev/null | grep -E "Display Type|Resolution|Main Display" || true`,
      { timeoutMs: 10000 },
    );
    return { ok: true, output: res.stdout.trim() || "No virtual display helper running." };
  }

  if (action === "stop") {
    const res = await exec.execShell(
      `pkill -f "[t]3nokvm-macos virtual-display" 2>/dev/null || true; echo stopped`,
      { timeoutMs: 6000 },
    );
    invalidateLogicalSizeCache(exec.target.id);
    return { ok: true, output: res.stdout.trim() };
  }

  const rawW = opts.width ?? 1920;
  const rawH = opts.height ?? 1080;
  if (!Number.isInteger(rawW) || rawW < 800 || rawW > 5120) {
    throw new Error(`Invalid virtual display width ${rawW}: expected integer between 800 and 5120.`);
  }
  if (!Number.isInteger(rawH) || rawH < 600 || rawH > 2880) {
    throw new Error(`Invalid virtual display height ${rawH}: expected integer between 600 and 2880.`);
  }
  const hidpiFlag = opts.hiDpi === false ? "" : "--hidpi";
  const res = await exec.execShell(
    `if [ ! -x ${shellQuote(helperPath)} ]; then echo "MISSING_HELPER"; exit 1; fi; nohup ${shellQuote(helperPath)} virtual-display --width ${rawW} --height ${rawH} ${hidpiFlag} >/tmp/t3nokvm-virtual-display.log 2>&1 & sleep 1; pgrep -fl "t3nokvm-macos virtual-display"`,
    { timeoutMs: 10000 },
  );
  invalidateLogicalSizeCache(exec.target.id);
  return {
    ok: res.exitCode === 0,
    output: (res.stdout + "\n" + res.stderr).trim(),
  };
}
