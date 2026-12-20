import type { BackendType } from "../config/schema.js";
import { resolveSecret } from "../security/secrets.js";
import { shellQuote, type TargetExecutor } from "../transport/target.js";

export interface CaptureResult {
  backendUsed: "rfb" | "screencapturekit";
  width: number;
  height: number;
  pngBase64: string;
  byteLength: number;
  desktopName?: string;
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
    const vhidPath = exec.target.vhidHelperPath ?? "/usr/local/bin/nokvm-vhid";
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
): Promise<CaptureResult> {
  if (preferScreenCaptureKit) {
    const helperPath = exec.target.macosHelperPath ?? "/usr/local/bin/nokvm-macos";
    const res = await exec.execShell(
      `if [ -x ${shellQuote(helperPath)} ]; then ${shellQuote(helperPath)} screenshot --base64; fi`,
      { timeoutMs: 12000 },
    );
    if (res.exitCode === 0 && res.stdout.trim().startsWith("{")) {
      const parsed = JSON.parse(res.stdout) as {
        width: number;
        height: number;
        pngBase64: string;
      };
      const buf = Buffer.from(parsed.pngBase64, "base64");
      return {
        backendUsed: "screencapturekit",
        width: parsed.width,
        height: parsed.height,
        pngBase64: parsed.pngBase64,
        byteLength: buf.length,
      };
    }
  }

  return exec.withRfb(async (client) => {
    const frame = await client.captureFrame(15000);
    return {
      backendUsed: "rfb",
      width: frame.width,
      height: frame.height,
      pngBase64: frame.png.toString("base64"),
      byteLength: frame.png.length,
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
  },
): Promise<InputResult> {
  const backend = await resolveEffectiveBackend(
    exec,
    opts.backend ?? "auto",
    opts.isProtectedContext ?? false,
  );
  const button = opts.button ?? "left";
  const clickCount = opts.clickCount ?? 1;

  if (backend === "rfb") {
    await exec.withRfb(async (client) => {
      await client.click(opts.x, opts.y, button, clickCount);
    });
    return {
      backendUsed: "rfb",
      action: "click",
      details: `RFB ${button} click (x${clickCount}) at (${opts.x}, ${opts.y})`,
    };
  }

  if (backend === "driverkit") {
    const vhidPath = exec.target.vhidHelperPath ?? "/usr/local/bin/nokvm-vhid";
    const res = await exec.execShell(
      `sudo -n ${shellQuote(vhidPath)} click --x ${Math.round(opts.x)} --y ${Math.round(opts.y)} --button ${button} --count ${clickCount}`,
      { timeoutMs: 10000 },
    );
    if (res.exitCode !== 0) {
      throw new Error(`DriverKit HID click failed: ${res.stderr.trim() || res.stdout.trim()}`);
    }
    return {
      backendUsed: "driverkit",
      action: "click",
      details: `DriverKit VirtualHID ${button} click (x${clickCount}) at (${opts.x}, ${opts.y})`,
    };
  }

  const helperPath = exec.target.macosHelperPath ?? "/usr/local/bin/nokvm-macos";
  const res = await exec.execShell(
    `${shellQuote(helperPath)} click --x ${Math.round(opts.x)} --y ${Math.round(opts.y)} --button ${button} --count ${clickCount}`,
    { timeoutMs: 10000 },
  );
  if (res.exitCode !== 0) {
    throw new Error(`CGEvent click failed: ${res.stderr.trim() || res.stdout.trim()}`);
  }
  return {
    backendUsed: "cgevent",
    action: "click",
    details: `CGEvent ${button} click (x${clickCount}) at (${opts.x}, ${opts.y})`,
  };
}

export async function performMove(
  exec: TargetExecutor,
  opts: { x: number; y: number; backend?: BackendType },
): Promise<InputResult> {
  const backend = await resolveEffectiveBackend(exec, opts.backend ?? "auto", false);
  if (backend === "rfb") {
    await exec.withRfb(async (client) => {
      await client.move(opts.x, opts.y);
    });
    return {
      backendUsed: "rfb",
      action: "move",
      details: `RFB move to (${opts.x}, ${opts.y})`,
    };
  }
  if (backend === "driverkit") {
    const vhidPath = exec.target.vhidHelperPath ?? "/usr/local/bin/nokvm-vhid";
    const res = await exec.execShell(
      `sudo -n ${shellQuote(vhidPath)} move --x ${Math.round(opts.x)} --y ${Math.round(opts.y)}`,
      { timeoutMs: 10000 },
    );
    if (res.exitCode !== 0) {
      throw new Error(`DriverKit move failed: ${res.stderr.trim()}`);
    }
    return {
      backendUsed: "driverkit",
      action: "move",
      details: `DriverKit VirtualHID move to (${opts.x}, ${opts.y})`,
    };
  }
  const helperPath = exec.target.macosHelperPath ?? "/usr/local/bin/nokvm-macos";
  const res = await exec.execShell(
    `${shellQuote(helperPath)} move --x ${Math.round(opts.x)} --y ${Math.round(opts.y)}`,
    { timeoutMs: 10000 },
  );
  if (res.exitCode !== 0) {
    throw new Error(`CGEvent move failed: ${res.stderr.trim()}`);
  }
  return {
    backendUsed: "cgevent",
    action: "move",
    details: `CGEvent move to (${opts.x}, ${opts.y})`,
  };
}

export async function performScroll(
  exec: TargetExecutor,
  opts: { x: number; y: number; deltaY: number; backend?: BackendType },
): Promise<InputResult> {
  const backend = await resolveEffectiveBackend(exec, opts.backend ?? "auto", false);
  if (backend === "rfb") {
    await exec.withRfb(async (client) => {
      await client.scroll(opts.x, opts.y, opts.deltaY);
    });
    return {
      backendUsed: "rfb",
      action: "scroll",
      details: `RFB scroll deltaY=${opts.deltaY} at (${opts.x}, ${opts.y})`,
    };
  }
  const helperPath = exec.target.macosHelperPath ?? "/usr/local/bin/nokvm-macos";
  const res = await exec.execShell(
    `${shellQuote(helperPath)} scroll --x ${Math.round(opts.x)} --y ${Math.round(opts.y)} --dy ${Math.round(opts.deltaY)}`,
    { timeoutMs: 10000 },
  );
  if (res.exitCode !== 0) {
    throw new Error(`Scroll failed: ${res.stderr.trim()}`);
  }
  return {
    backendUsed: "cgevent",
    action: "scroll",
    details: `CGEvent scroll deltaY=${opts.deltaY} at (${opts.x}, ${opts.y})`,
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
    const vhidPath = exec.target.vhidHelperPath ?? "/usr/local/bin/nokvm-vhid";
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

  const helperPath = exec.target.macosHelperPath ?? "/usr/local/bin/nokvm-macos";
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
    const vhidPath = exec.target.vhidHelperPath ?? "/usr/local/bin/nokvm-vhid";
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
  const helperPath = exec.target.macosHelperPath ?? "/usr/local/bin/nokvm-macos";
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
  } = {},
): Promise<InputResult> {
  const password = resolveSecret(
    exec.target.loginPasswordRef,
    `macOS login password for ${exec.target.id}`,
  );
  const backend = await resolveEffectiveBackend(exec, opts.backend ?? "auto", true);

  if (opts.wakeDisplay ?? true) {
    await exec.execShell("caffeinate -u -t 5 >/dev/null 2>&1 || true", {
      timeoutMs: 5000,
    });
  }

  if (backend === "driverkit") {
    const vhidPath = exec.target.vhidHelperPath ?? "/usr/local/bin/nokvm-vhid";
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
  const helperPath = exec.target.macosHelperPath ?? "/usr/local/bin/nokvm-macos";
  if (action === "status") {
    const res = await exec.execShell(
      `pgrep -fl "nokvm-macos virtual-display" || true; system_profiler SPDisplaysDataType 2>/dev/null | grep -E "Display Type|Resolution|Main Display" || true`,
      { timeoutMs: 10000 },
    );
    return { ok: true, output: res.stdout.trim() || "No virtual display helper running." };
  }

  if (action === "stop") {
    const res = await exec.execShell(
      `pkill -f "nokvm-macos virtual-display" 2>/dev/null || true; echo stopped`,
      { timeoutMs: 6000 },
    );
    return { ok: true, output: res.stdout.trim() };
  }

  const w = opts.width ?? 1920;
  const h = opts.height ?? 1080;
  const hidpiFlag = opts.hiDpi === false ? "" : "--hidpi";
  const res = await exec.execShell(
    `if [ ! -x ${shellQuote(helperPath)} ]; then echo "MISSING_HELPER"; exit 1; fi; nohup ${shellQuote(helperPath)} virtual-display --width ${w} --height ${h} ${hidpiFlag} >/tmp/nokvm-virtual-display.log 2>&1 & sleep 1; pgrep -fl "nokvm-macos virtual-display"`,
    { timeoutMs: 10000 },
  );
  return {
    ok: res.exitCode === 0,
    output: (res.stdout + "\n" + res.stderr).trim(),
  };
}
