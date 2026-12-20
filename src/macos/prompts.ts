import { isAbsolute } from "node:path";
import { isLocalExecutable, shellQuote, type TargetExecutor } from "../transport/target.js";

export interface PromptButton {
  title: string;
  x: number;
  y: number;
  width: number;
  height: number;
}

export interface DetectedPrompt {
  kind:
    | "security-agent"
    | "tcc-consent"
    | "keychain"
    | "system-settings-privacy"
    | "loginwindow"
    | "other-system-alert";
  ownerName: string;
  windowTitle: string;
  pid: number;
  bounds: { x: number; y: number; width: number; height: number };
  buttons: PromptButton[];
  requiresElevatedBackend: boolean;
}

export interface PromptInspectionResult {
  source: "t3nokvm-macos-helper" | "quartz-window-list" | "unavailable";
  available: boolean;
  axTrusted?: boolean;
  screenLocked?: boolean | null;
  hasProtectedPrompt: boolean;
  prompts: DetectedPrompt[];
  error?: string;
}

export interface ProtectedPromptDetection {
  protectedActive: boolean;
  available: boolean;
  failClosed: boolean;
  reason: string;
  inspection?: PromptInspectionResult;
}

export interface FocusInspectionResult {
  available: boolean;
  frontmostApp: string;
  frontmostPid: number;
  focusedRole: string;
  isSecureTextField: boolean;
  ownedByProtectedAuth: boolean;
  verifiedCodeSignature?: boolean;
  signingIdentifier?: string | null;
  error?: string;
}

export interface QuartzWindowEntry {
  ownerName: string;
  windowTitle: string;
  pid: number;
  layer: number;
  alpha?: number;
  bounds: { x: number; y: number; width: number; height: number };
}

const PROTECTED_OWNERS: Record<string, DetectedPrompt["kind"]> = {
  SecurityAgent: "security-agent",
  CoreServicesUIAgent: "tcc-consent",
  UserNotificationCenter: "tcc-consent",
  universalAccessAuthWarn: "tcc-consent",
  CoreAuthUI: "security-agent",
  LocalAuthenticationUIAgent: "security-agent",
  LocalAuthenticationRemoteService: "security-agent",
  LocalAuthenticationRemoteServic: "security-agent",
  AuthenticationServicesAgent: "security-agent",
  loginwindow: "loginwindow",
  "Keychain Circle Notification": "keychain",
};

const CHROME_OWNERS = new Set([
  "Window Server",
  "Wallpaper",
  "Dock",
  "Control Center",
  "Notification Center",
]);

export function classifyQuartzWindows(
  onscreen: QuartzWindowEntry[],
  remoteAuthWindows: QuartzWindowEntry[] = [],
): DetectedPrompt[] {
  const prompts: DetectedPrompt[] = [];

  for (const item of onscreen) {
    if (item.bounds.width <= 80 || item.bounds.height <= 40) continue;
    let kind: DetectedPrompt["kind"] | null = PROTECTED_OWNERS[item.ownerName] ?? null;
    if (
      !kind &&
      (item.ownerName === "System Settings" || item.ownerName === "System Preferences") &&
      /Privacy|Security|Accessibility|Protection Override|Screen|Disk|Extensions/i.test(
        item.windowTitle,
      )
    ) {
      kind = "system-settings-privacy";
    }
    if (kind === "security-agent" && /keychain/i.test(item.windowTitle)) {
      kind = "keychain";
    }
    // Ignore background loginwindow wallpaper layers (layer < 0)
    if (kind === "loginwindow" && item.layer < 0) {
      continue;
    }
    if (kind) {
      prompts.push({
        kind,
        ownerName: item.ownerName,
        windowTitle: item.windowTitle,
        pid: item.pid,
        bounds: item.bounds,
        buttons: [],
        requiresElevatedBackend: true,
      });
    }
  }

  const hasAuthPrompt = prompts.some(
    (p) => p.kind === "security-agent" || p.kind === "keychain",
  );
  if (!hasAuthPrompt && remoteAuthWindows.length > 0) {
    const topmostDialog = onscreen.find((w) => {
      const alpha = w.alpha ?? 1;
      return (
        w.layer >= 0 &&
        w.layer < 20 &&
        alpha > 0 &&
        !CHROME_OWNERS.has(w.ownerName) &&
        w.bounds.width > 80 &&
        w.bounds.height > 40
      );
    });
    if (topmostDialog && topmostDialog.bounds.width <= 900 && topmostDialog.bounds.height <= 800) {
      const top = topmostDialog.bounds;
      const hosted = remoteAuthWindows.some((w) => {
        const alpha = w.alpha ?? 1;
        const b = w.bounds;
        if (!w.ownerName.startsWith("LocalAuthenticationRemoteServic") || alpha <= 0) {
          return false;
        }
        if (b.width < 80 || b.height < 20) return false;
        if (b.x === 0 && b.width === 500 && b.height === 500) return false;
        return (
          b.x >= top.x - 4 &&
          b.y >= top.y - 4 &&
          b.x + b.width <= top.x + top.width + 4 &&
          b.y + b.height <= top.y + top.height + 4
        );
      });
      if (hosted) {
        prompts.push({
          kind: "security-agent",
          ownerName: "LocalAuthenticationRemoteService",
          windowTitle: topmostDialog.windowTitle || topmostDialog.ownerName,
          pid: topmostDialog.pid,
          bounds: top,
          buttons: [],
          requiresElevatedBackend: true,
        });
      }
    }
  }

  return prompts;
}

export async function inspectActivePrompts(
  exec: TargetExecutor,
  opts: { includeButtons?: boolean } = {},
): Promise<PromptInspectionResult> {
  const helperPath = exec.target.macosHelperPath ?? "/usr/local/bin/t3nokvm-macos";
  const helperArgs =
    opts.includeButtons === false ? ["inspect-prompts", "--no-buttons"] : ["inspect-prompts"];

  // 1. Prefer native Swift helper (`t3nokvm-macos inspect-prompts`) if installed (includes SecCode verification & AX buttons)
  let helperOut = "";
  let helperExit = 127;
  if (exec.target.mode === "local" && isAbsolute(helperPath)) {
    if (isLocalExecutable(helperPath)) {
      try {
        const helperRes = await exec.execBinary(helperPath, helperArgs, { timeoutMs: 8000 });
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
    const flagStr = opts.includeButtons === false ? " --no-buttons" : "";
    const helperRes = await exec.execShell(
      `if [ -x ${shellQuote(helperPath)} ]; then ${shellQuote(helperPath)} inspect-prompts${flagStr}; fi`,
      { timeoutMs: 8000 },
    );
    helperOut = helperRes.stdout;
    helperExit = helperRes.exitCode;
  }

  if (helperExit === 0 && helperOut.trim().startsWith("{")) {
    try {
      const parsed = JSON.parse(helperOut) as Partial<PromptInspectionResult>;
      if (Array.isArray(parsed.prompts)) {
        const available = parsed.available !== false;
        const result: PromptInspectionResult = {
          source: available ? "t3nokvm-macos-helper" : "unavailable",
          available,
          hasProtectedPrompt: Boolean(parsed.hasProtectedPrompt),
          prompts: parsed.prompts,
          error: parsed.error,
        };
        if (typeof parsed.axTrusted === "boolean") {
          result.axTrusted = parsed.axTrusted;
        }
        if (parsed.screenLocked === true || parsed.screenLocked === false || parsed.screenLocked === null) {
          result.screenLocked = parsed.screenLocked;
        }
        return result;
      }
    } catch {
      // Fall through to Quartz window list fallback
    }
  }

  // 2. Fallback: inspect on-screen + hosted remote auth window list via macOS system python3 + Quartz
  const py = [
    "import json, sys",
    "try:",
    "    import Quartz",
    "    def conv(wins):",
    "        out = []",
    "        for w in wins:",
    "            b = w.get('kCGWindowBounds', {}) or {}",
    "            out.append({'ownerName': str(w.get('kCGWindowOwnerName', '')), 'windowTitle': str(w.get('kCGWindowName', '')), 'pid': int(w.get('kCGWindowOwnerPID', 0)), 'layer': int(w.get('kCGWindowLayer', 0)), 'alpha': float(w.get('kCGWindowAlpha', 1.0)), 'bounds': {'x': float(b.get('X', 0)), 'y': float(b.get('Y', 0)), 'width': float(b.get('Width', 0)), 'height': float(b.get('Height', 0))}})",
    "        return out",
    "    onscreen = Quartz.CGWindowListCopyWindowInfo(Quartz.kCGWindowListOptionOnScreenOnly, Quartz.kCGNullWindowID)",
    "    if onscreen is None:",
    "        print(json.dumps({'error': 'CGWindowListCopyWindowInfo returned None'}))",
    "        sys.exit(2)",
    "    all_wins = Quartz.CGWindowListCopyWindowInfo(Quartz.kCGWindowListOptionAll, Quartz.kCGNullWindowID) or []",
    "    remote = [w for w in conv(all_wins) if w['ownerName'].startswith('LocalAuthenticationRemoteServic')]",
    "    print(json.dumps({'onscreen': conv(onscreen), 'remote': remote}))",
    "except Exception as e:",
    "    print(json.dumps({'error': str(e)}))",
    "    sys.exit(2)",
  ].join("\n");

  const res = await exec.execShell(`/usr/bin/python3 -c ${shellQuote(py)}`, {
    timeoutMs: 8000,
  });

  if (res.exitCode !== 0) {
    return {
      source: "unavailable",
      available: false,
      hasProtectedPrompt: false,
      prompts: [],
      error: (res.stdout + " " + res.stderr).trim() || `exit ${res.exitCode}`,
    };
  }

  let raw: unknown;
  try {
    raw = JSON.parse(res.stdout.trim());
  } catch (err) {
    return {
      source: "unavailable",
      available: false,
      hasProtectedPrompt: false,
      prompts: [],
      error: `Failed to parse Quartz prompt inspection output: ${err instanceof Error ? err.message : String(err)}`,
    };
  }

  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    return {
      source: "unavailable",
      available: false,
      hasProtectedPrompt: false,
      prompts: [],
      error: "Unexpected Quartz prompt inspection response",
    };
  }

  const obj = raw as { error?: unknown; onscreen?: unknown; remote?: unknown };
  if ("error" in obj && obj.error !== undefined) {
    return {
      source: "unavailable",
      available: false,
      hasProtectedPrompt: false,
      prompts: [],
      error: String(obj.error),
    };
  }

  if (!Array.isArray(obj.onscreen)) {
    return {
      source: "unavailable",
      available: false,
      hasProtectedPrompt: false,
      prompts: [],
      error: "Missing onscreen window array in Quartz prompt inspection response",
    };
  }

  const prompts = classifyQuartzWindows(
    obj.onscreen as QuartzWindowEntry[],
    Array.isArray(obj.remote) ? (obj.remote as QuartzWindowEntry[]) : [],
  );

  return {
    source: "quartz-window-list",
    available: true,
    hasProtectedPrompt: prompts.length > 0,
    prompts,
  };
}

/**
 * Fail-closed server-side protected prompt check.
 * If prompt inspection throws, errors, or returns `available: false`, the display
 * is treated as protected (`protectedActive: true`).
 */
export async function detectProtectedPrompts(
  exec: TargetExecutor,
  inspector?: (exec: TargetExecutor) => Promise<PromptInspectionResult>,
  opts: { includeButtons?: boolean } = {},
): Promise<ProtectedPromptDetection> {
  try {
    const inspection = inspector
      ? await inspector(exec)
      : await inspectActivePrompts(exec, opts);
    if (!inspection || inspection.available !== true) {
      return {
        protectedActive: true,
        available: false,
        failClosed: true,
        reason: `Prompt inspection unavailable (fail-closed): ${inspection?.error ?? "inspector reported available=false"}`,
        inspection,
      };
    }
    if (inspection.hasProtectedPrompt) {
      return {
        protectedActive: true,
        available: true,
        failClosed: false,
        reason: `Protected macOS prompt active (${inspection.prompts.map((p) => p.ownerName).join(", ") || "detected"}).`,
        inspection,
      };
    }
    return {
      protectedActive: false,
      available: true,
      failClosed: false,
      reason: "No protected macOS prompt detected.",
      inspection,
    };
  } catch (err) {
    return {
      protectedActive: true,
      available: false,
      failClosed: true,
      reason: `Prompt inspection failed (fail-closed): ${err instanceof Error ? err.message : String(err)}`,
    };
  }
}

/**
 * Inspects the currently focused macOS application and Accessibility UI element via
 * `t3nokvm-macos inspect-focus`. Always fails closed (`available: false`) if the helper
 * is missing, exits non-zero, or returns invalid output.
 */
export async function inspectFocus(exec: TargetExecutor): Promise<FocusInspectionResult> {
  const helperPath = exec.target.macosHelperPath ?? "/usr/local/bin/t3nokvm-macos";
  try {
    let exitCode = 127;
    let stdout = "";
    let stderr = "";
    if (exec.target.mode === "local" && isAbsolute(helperPath)) {
      if (isLocalExecutable(helperPath)) {
        const res = await exec.execBinary(helperPath, ["inspect-focus"], { timeoutMs: 8000 });
        exitCode = res.exitCode;
        stdout = res.stdout;
        stderr = res.stderr;
      }
    } else {
      const res = await exec.execShell(
        `if [ -x ${shellQuote(helperPath)} ]; then ${shellQuote(helperPath)} inspect-focus; else exit 127; fi`,
        { timeoutMs: 8000 },
      );
      exitCode = res.exitCode;
      stdout = res.stdout;
      stderr = res.stderr;
    }

    if (exitCode === 127) {
      return {
        available: false,
        frontmostApp: "",
        frontmostPid: 0,
        focusedRole: "",
        isSecureTextField: false,
        ownedByProtectedAuth: false,
        error: `Native helper "${helperPath}" is not installed or not executable.`,
      };
    }
    if (exitCode !== 0 || !stdout.trim().startsWith("{")) {
      return {
        available: false,
        frontmostApp: "",
        frontmostPid: 0,
        focusedRole: "",
        isSecureTextField: false,
        ownedByProtectedAuth: false,
        error: (stdout + " " + stderr).trim() || `inspect-focus exited ${exitCode}`,
      };
    }

    const parsed = JSON.parse(stdout.trim()) as Partial<FocusInspectionResult>;
    const verifiedCodeSignature =
      typeof parsed.verifiedCodeSignature === "boolean"
        ? parsed.verifiedCodeSignature
        : undefined;
    const signingIdentifier =
      typeof parsed.signingIdentifier === "string"
        ? parsed.signingIdentifier
        : parsed.signingIdentifier === null
          ? null
          : undefined;
    return {
      available: parsed.available === true,
      frontmostApp: typeof parsed.frontmostApp === "string" ? parsed.frontmostApp : "",
      frontmostPid: typeof parsed.frontmostPid === "number" ? parsed.frontmostPid : 0,
      focusedRole: typeof parsed.focusedRole === "string" ? parsed.focusedRole : "",
      isSecureTextField: parsed.isSecureTextField === true,
      ownedByProtectedAuth:
        parsed.ownedByProtectedAuth === true && verifiedCodeSignature !== false,
      verifiedCodeSignature,
      signingIdentifier,
      error: typeof parsed.error === "string" ? parsed.error : undefined,
    };
  } catch (err) {
    return {
      available: false,
      frontmostApp: "",
      frontmostPid: 0,
      focusedRole: "",
      isSecureTextField: false,
      ownedByProtectedAuth: false,
      error: err instanceof Error ? err.message : String(err),
    };
  }
}
