import type { BackendType } from "../config/schema.js";
import { downscaleRgba, encodeRgbaToPng } from "../rfb/png.js";
import { resolveSecret } from "../security/secrets.js";
import { shellQuote, type TargetExecutor } from "../transport/target.js";
import { inspectMacHealth } from "./health.js";
import { inspectActivePrompts } from "./prompts.js";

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
    const targetW = logical?.width ?? captureGeom.logicalWidth ?? captureGeom.framebufferWidth ?? captureGeom.imageWidth;
    const targetH = logical?.height ?? captureGeom.logicalHeight ?? captureGeom.framebufferHeight ?? captureGeom.imageHeight;
    return {
      x: Math.round((x * targetW) / captureGeom.imageWidth),
      y: Math.round((y * targetH) / captureGeom.imageHeight),
    };
  }
  if (
    !logical ||
    !captureGeom?.framebufferWidth ||
    !captureGeom?.framebufferHeight
  ) {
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
  const helperRes = await exec.execShell(
    `if [ -x ${shellQuote(helperPath)} ]; then ${shellQuote(helperPath)} display-size 2>/dev/null || true; fi`,
    { timeoutMs: 4000 },
  );
  if (helperRes.exitCode === 0 && helperRes.stdout.trim().startsWith("{")) {
    try {
      const parsed = JSON.parse(helperRes.stdout.trim()) as { width?: number; height?: number };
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
  const logical =
    coordinateSpace === "logical" ? await getLogicalDisplaySize(exec) : null;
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
    const check = await exec.execShell(
      `if [ -x ${shellQuote(vhidPath)} ] && [ -S "/Library/Application Support/org.pqrs/tmp/rootonly/karabiner_virtual_hid_device_service.sock" ]; then echo DRIVERKIT; else echo RFB; fi`,
      { timeoutMs: 4000 },
    );
    return check.stdout.trim() === "DRIVERKIT" ? "driverkit" : "rfb";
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
    const frame = await client.captureFrame(15000);
    const maxWidth = opts.maxWidth ?? 0;
    let outWidth = frame.width;
    let outHeight = frame.height;
    let pngBuf = frame.png;

    if (maxWidth > 0 && frame.width > maxWidth) {
      outWidth = maxWidth;
      outHeight = Math.max(1, Math.round((frame.height * maxWidth) / frame.width));
      const scaled = downscaleRgba(frame.rgba, frame.width, frame.height, outWidth, outHeight);
      pngBuf = encodeRgbaToPng(scaled, outWidth, outHeight);
    }

    recordCaptureGeometry(exec.target.id, {
      imageWidth: outWidth,
      imageHeight: outHeight,
      framebufferWidth: frame.width,
      framebufferHeight: frame.height,
      logicalWidth: logical?.width,
      logicalHeight: logical?.height,
    });

    return {
      backendUsed: "rfb",
      width: outWidth,
      height: outHeight,
      framebufferWidth: frame.width,
      framebufferHeight: frame.height,
      logicalWidth: logical?.width,
      logicalHeight: logical?.height,
      scaleFactor:
        logical && logical.width > 0
          ? Number((frame.width / logical.width).toFixed(4))
          : undefined,
      imageScaleToLogical:
        logical && outWidth > 0
          ? Number((logical.width / outWidth).toFixed(4))
          : undefined,
      imageScaleToFramebuffer:
        outWidth > 0
          ? Number((frame.width / outWidth).toFixed(4))
          : undefined,
      pngBase64: pngBuf.toString("base64"),
      byteLength: pngBuf.length,
      desktopName: frame.desktopName,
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
  const backend = await resolveEffectiveBackend(
    exec,
    opts.backend ?? "auto",
    opts.isProtectedContext ?? false,
  );
  const button = opts.button ?? "left";
  const clickCount = Math.max(1, Math.min(3, Math.round(opts.clickCount ?? 1)));
  const coordSpace = opts.coordinateSpace ?? "logical";

  if (backend === "rfb") {
    let targetX = opts.x;
    let targetY = opts.y;
    await exec.withRfb(async (client) => {
      const mapped = await resolveRfbCoords(exec, client.width, client.height, opts.x, opts.y, coordSpace);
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
    const res = await exec.execShell(
      `sudo -n ${shellQuote(vhidPath)} click --x ${Math.round(mapped.x)} --y ${Math.round(mapped.y)} --button ${button} --count ${clickCount}`,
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
  const res = await exec.execShell(
    `${shellQuote(helperPath)} click --x ${Math.round(mapped.x)} --y ${Math.round(mapped.y)} --button ${button} --count ${clickCount}`,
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
  opts: { x: number; y: number; backend?: BackendType; coordinateSpace?: CoordinateSpace },
): Promise<InputResult> {
  const backend = await resolveEffectiveBackend(exec, opts.backend ?? "auto", false);
  const coordSpace = opts.coordinateSpace ?? "logical";
  if (backend === "rfb") {
    let targetX = opts.x;
    let targetY = opts.y;
    await exec.withRfb(async (client) => {
      const mapped = await resolveRfbCoords(exec, client.width, client.height, opts.x, opts.y, coordSpace);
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
    const res = await exec.execShell(
      `sudo -n ${shellQuote(vhidPath)} move --x ${Math.round(mapped.x)} --y ${Math.round(mapped.y)}`,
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
  const res = await exec.execShell(
    `${shellQuote(helperPath)} move --x ${Math.round(mapped.x)} --y ${Math.round(mapped.y)}`,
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
  opts: { x: number; y: number; deltaY: number; backend?: BackendType; coordinateSpace?: CoordinateSpace },
): Promise<InputResult> {
  const backend = await resolveEffectiveBackend(exec, opts.backend ?? "auto", false);
  const coordSpace = opts.coordinateSpace ?? "logical";
  if (backend === "rfb") {
    let targetX = opts.x;
    let targetY = opts.y;
    await exec.withRfb(async (client) => {
      const mapped = await resolveRfbCoords(exec, client.width, client.height, opts.x, opts.y, coordSpace);
      targetX = mapped.x;
      targetY = mapped.y;
      await client.scroll(targetX, targetY, opts.deltaY);
    });
    return {
      backendUsed: "rfb",
      action: "scroll",
      details: `RFB scroll deltaY=${opts.deltaY} at framebuffer (${targetX}, ${targetY}) [input ${coordSpace} (${opts.x}, ${opts.y})]`,
    };
  }
  const mapped = await resolveNonRfbCoords(exec, opts.x, opts.y, coordSpace);
  const helperPath = exec.target.macosHelperPath ?? "/usr/local/bin/t3nokvm-macos";
  const res = await exec.execShell(
    `${shellQuote(helperPath)} scroll --x ${Math.round(mapped.x)} --y ${Math.round(mapped.y)} --dy ${Math.round(opts.deltaY)}`,
    { timeoutMs: 10000 },
  );
  if (res.exitCode !== 0) {
    throw new Error(`Scroll failed: ${res.stderr.trim()}`);
  }
  return {
    backendUsed: "cgevent",
    action: "scroll",
    details: `CGEvent scroll deltaY=${opts.deltaY} at logical (${mapped.x}, ${mapped.y}) [input ${coordSpace} (${opts.x}, ${opts.y})]`,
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
  const backend = await resolveEffectiveBackend(
    exec,
    opts.backend ?? "auto",
    opts.isProtectedContext ?? false,
  );
  if (backend === "rfb") {
    await exec.withRfb(async (client) => {
      await client.typeText(opts.text);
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
    const enterFlag = opts.pressEnter ? " --enter" : "";
    const res = await exec.execShell(
      `sudo -n ${shellQuote(vhidPath)} type${enterFlag}`,
      { stdin: opts.text, timeoutMs: 15000 },
    );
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
  const enterFlag = opts.pressEnter ? " --enter" : "";
  const res = await exec.execShell(
    `${shellQuote(helperPath)} type${enterFlag}`,
    { stdin: opts.text, timeoutMs: 15000 },
  );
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
    const res = await exec.execShell(
      `sudo -n ${shellQuote(vhidPath)} key ${shellQuote(opts.shortcut)}`,
      { timeoutMs: 10000 },
    );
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
  const res = await exec.execShell(
    `${shellQuote(helperPath)} key ${shellQuote(opts.shortcut)}`,
    { timeoutMs: 10000 },
  );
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
 * LoginWindow, or SecurityAgent prompt, followed by Return. The password NEVER enters
 * LLM context, MCP arguments, or audit logs.
 */
export async function performBrokeredUnlock(
  exec: TargetExecutor,
  opts: {
    wakeDisplay?: boolean;
    backend?: BackendType;
    /**
     * Safety guard (default true): refuses to type the brokered password unless macOS
     * is actually locked (`CGSSessionScreenIsLocked == true`) or a protected auth sheet
     * (`SecurityAgent` / `CoreAuthUI` / `loginwindow`) is active, preventing accidental
     * password entry into chat apps, editors, or terminals.
     */
    requireProtectedTarget?: boolean;
  } = {},
): Promise<InputResult> {
  if (opts.requireProtectedTarget ?? true) {
    const [health, prompts] = await Promise.all([
      inspectMacHealth(exec),
      inspectActivePrompts(exec).catch(() => ({ hasProtectedPrompt: false, prompts: [] })),
    ]);
    const hasAuthTarget =
      health.screenLocked === true ||
      prompts.prompts.some(
        (p) =>
          p.kind === "security-agent" ||
          p.kind === "keychain" ||
          p.kind === "loginwindow",
      );
    if (!hasAuthTarget) {
      throw new Error(
        "Safety guard blocked mac_unlock_session: screen is unlocked and no SecurityAgent, Keychain, or LoginWindow password prompt is active. Refusing to type brokered password into an arbitrary focused window.",
      );
    }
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
    const vhidPath = exec.target.vhidHelperPath ?? "/usr/local/bin/t3nokvm-vhid";
    const res = await exec.execShell(
      `sudo -n ${shellQuote(vhidPath)} type --enter`,
      { stdin: password, timeoutMs: 15000 },
    );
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
    if (opts.wakeDisplay ?? true) {
      await client.pressShortcut("shift");
      await new Promise((r) => setTimeout(r, 350));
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
