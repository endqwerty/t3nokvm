import { shellQuote, type TargetExecutor } from "../transport/target.js";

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
  source: "t3nokvm-macos-helper" | "quartz-window-list";
  hasProtectedPrompt: boolean;
  prompts: DetectedPrompt[];
}

const PROTECTED_OWNERS: Record<string, DetectedPrompt["kind"]> = {
  SecurityAgent: "security-agent",
  CoreServicesUIAgent: "tcc-consent",
  UserNotificationCenter: "tcc-consent",
  universalAccessAuthWarn: "tcc-consent",
  CoreAuthUI: "security-agent",
  LocalAuthenticationUIAgent: "security-agent",
  AuthenticationServicesAgent: "security-agent",
  loginwindow: "loginwindow",
  "Keychain Circle Notification": "keychain",
};

export async function inspectActivePrompts(
  exec: TargetExecutor,
): Promise<PromptInspectionResult> {
  const helperPath = exec.target.macosHelperPath ?? "/usr/local/bin/t3nokvm-macos";

  // 1. Prefer native Swift helper (`t3nokvm-macos inspect-prompts`) if installed (includes AXUIElement buttons)
  const helperRes = await exec.execShell(
    `if [ -x ${shellQuote(helperPath)} ]; then ${shellQuote(helperPath)} inspect-prompts; fi`,
    { timeoutMs: 8000 },
  );
  if (helperRes.exitCode === 0 && helperRes.stdout.trim().startsWith("{")) {
    try {
      const parsed = JSON.parse(helperRes.stdout) as PromptInspectionResult;
      if (Array.isArray(parsed.prompts)) {
        return parsed;
      }
    } catch {
      // Fall through to Quartz window list fallback
    }
  }

  // 2. Fallback: inspect on-screen window list via macOS system python3 + Quartz (or osascript)
  const py = [
    "import json, sys",
    "try:",
    "    import Quartz",
    "    wins = Quartz.CGWindowListCopyWindowInfo(Quartz.kCGWindowListOptionOnScreenOnly, Quartz.kCGNullWindowID) or []",
    "    out = []",
    "    for w in wins:",
    "        owner = str(w.get('kCGWindowOwnerName', ''))",
    "        name = str(w.get('kCGWindowName', ''))",
    "        layer = int(w.get('kCGWindowLayer', 0))",
    "        b = w.get('kCGWindowBounds', {}) or {}",
    "        if owner in ('SecurityAgent', 'CoreServicesUIAgent', 'UserNotificationCenter', 'universalAccessAuthWarn', 'CoreAuthUI', 'LocalAuthenticationUIAgent', 'AuthenticationServicesAgent', 'loginwindow', 'System Settings', 'System Preferences') and float(b.get('Width', 0)) > 80 and float(b.get('Height', 0)) > 40:",
    "            out.append({'ownerName': owner, 'windowTitle': name, 'pid': int(w.get('kCGWindowOwnerPID', 0)), 'layer': layer, 'bounds': {'x': float(b.get('X', 0)), 'y': float(b.get('Y', 0)), 'width': float(b.get('Width', 0)), 'height': float(b.get('Height', 0))}})",
    "    print(json.dumps(out))",
    "except Exception as e:",
    "    print(json.dumps({'error': str(e)}))",
  ].join("\n");

  const res = await exec.execShell(`python3 -c ${shellQuote(py)}`, {
    timeoutMs: 8000,
  });
  if (res.exitCode !== 0) {
    throw new Error(
      `Prompt inspection failed (exit ${res.exitCode}): ${res.stderr.trim() || res.stdout.trim()}`,
    );
  }

  let raw: unknown;
  try {
    raw = JSON.parse(res.stdout.trim()) as unknown;
  } catch (err) {
    throw new Error(
      `Prompt inspection returned invalid JSON: ${err instanceof Error ? err.message : String(err)}`,
    );
  }
  if (!Array.isArray(raw)) {
    const errMsg =
      raw && typeof raw === "object" && "error" in raw
        ? String((raw as { error: unknown }).error)
        : "unexpected payload";
    throw new Error(`Prompt inspection failed: ${errMsg}`);
  }

  const prompts: DetectedPrompt[] = [];
  for (const item of raw as Array<{
    ownerName: string;
    windowTitle: string;
    pid: number;
    layer: number;
    bounds: { x: number; y: number; width: number; height: number };
  }>) {
    let kind: DetectedPrompt["kind"] | null =
      PROTECTED_OWNERS[item.ownerName] ?? null;
    if (
      !kind &&
      (item.ownerName === "System Settings" || item.ownerName === "System Preferences") &&
      /Privacy|Security|Accessibility|Screen|Disk|Extensions/i.test(item.windowTitle)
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

  return {
    source: "quartz-window-list",
    hasProtectedPrompt: prompts.length > 0,
    prompts,
  };
}
