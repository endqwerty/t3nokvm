import { chmodSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { TargetConfigSchema } from "../src/config/schema.js";
import {
  classifyQuartzWindows,
  inspectActivePrompts,
  type QuartzWindowEntry,
} from "../src/macos/prompts.js";
import { TargetExecutor } from "../src/transport/target.js";

describe("classifyQuartzWindows", () => {
  const chromeWindows: QuartzWindowEntry[] = [
    {
      ownerName: "Notification Center",
      windowTitle: "",
      pid: 628,
      layer: 23,
      alpha: 1,
      bounds: { x: 0, y: 0, width: 2560, height: 1080 },
    },
    {
      ownerName: "Dock",
      windowTitle: "",
      pid: 525,
      layer: 20,
      alpha: 1,
      bounds: { x: 0, y: 0, width: 2560, height: 1080 },
    },
  ];

  it("detects LocalAuthenticationRemoteServic hosted inside the topmost System Settings sheet", () => {
    const onscreen: QuartzWindowEntry[] = [
      ...chromeWindows,
      {
        ownerName: "System Settings",
        windowTitle: "",
        pid: 88978,
        layer: 0,
        alpha: 1,
        bounds: { x: 1876, y: 308, width: 260, height: 401 },
      },
      {
        ownerName: "System Settings",
        windowTitle: "",
        pid: 88978,
        layer: 0,
        alpha: 1,
        bounds: { x: 1736, y: 248, width: 540, height: 730 },
      },
    ];
    const remoteAuth: QuartzWindowEntry[] = [
      {
        ownerName: "LocalAuthenticationRemoteServic",
        windowTitle: "",
        pid: 95240,
        layer: 0,
        alpha: 1,
        bounds: { x: 0, y: 580, width: 500, height: 500 },
      },
      {
        ownerName: "LocalAuthenticationRemoteServic",
        windowTitle: "",
        pid: 95240,
        layer: 0,
        alpha: 1,
        bounds: { x: 1889, y: 582, width: 234, height: 35 },
      },
    ];

    const prompts = classifyQuartzWindows(onscreen, remoteAuth);
    expect(prompts).toEqual([
      {
        kind: "security-agent",
        ownerName: "LocalAuthenticationRemoteService",
        windowTitle: "System Settings",
        pid: 88978,
        bounds: { x: 1876, y: 308, width: 260, height: 401 },
        buttons: [],
        requiresElevatedBackend: true,
      },
    ]);
  });

  it("ignores the offscreen 500x500 XPC bridge window even inside an oversized window", () => {
    const onscreen: QuartzWindowEntry[] = [
      ...chromeWindows,
      {
        ownerName: "Finder",
        windowTitle: "",
        pid: 400,
        layer: 0,
        alpha: 1,
        bounds: { x: 0, y: 0, width: 2560, height: 1080 },
      },
    ];
    const remoteAuth: QuartzWindowEntry[] = [
      {
        ownerName: "LocalAuthenticationRemoteServic",
        windowTitle: "",
        pid: 95240,
        layer: 0,
        alpha: 1,
        bounds: { x: 0, y: 580, width: 500, height: 500 },
      },
    ];

    expect(classifyQuartzWindows(onscreen, remoteAuth)).toEqual([]);
  });

  it("does not fire when the topmost window is oversized or does not contain the remote auth view", () => {
    const oversizedTop: QuartzWindowEntry[] = [
      ...chromeWindows,
      {
        ownerName: "ChatGPT",
        windowTitle: "",
        pid: 70925,
        layer: 0,
        alpha: 1,
        bounds: { x: 190, y: 30, width: 1717, height: 936 },
      },
      {
        ownerName: "System Settings",
        windowTitle: "",
        pid: 88978,
        layer: 0,
        alpha: 1,
        bounds: { x: 1876, y: 308, width: 260, height: 401 },
      },
    ];
    const remoteAuth: QuartzWindowEntry[] = [
      {
        ownerName: "LocalAuthenticationRemoteServic",
        windowTitle: "",
        pid: 95240,
        layer: 0,
        alpha: 1,
        bounds: { x: 1889, y: 582, width: 234, height: 35 },
      },
    ];
    expect(classifyQuartzWindows(oversizedTop, remoteAuth)).toEqual([]);

    const disjointTop: QuartzWindowEntry[] = [
      ...chromeWindows,
      {
        ownerName: "System Settings",
        windowTitle: "",
        pid: 88978,
        layer: 0,
        alpha: 1,
        bounds: { x: 100, y: 100, width: 300, height: 300 },
      },
    ];
    expect(classifyQuartzWindows(disjointTop, remoteAuth)).toEqual([]);
  });

  it("classifies System & App Protection Override as system-settings-privacy", () => {
    const onscreen: QuartzWindowEntry[] = [
      {
        ownerName: "System Settings",
        windowTitle: "System & App Protection Override",
        pid: 88978,
        layer: 0,
        alpha: 1,
        bounds: { x: 1636, y: 196, width: 740, height: 625 },
      },
    ];

    expect(classifyQuartzWindows(onscreen)).toEqual([
      {
        kind: "system-settings-privacy",
        ownerName: "System Settings",
        windowTitle: "System & App Protection Override",
        pid: 88978,
        bounds: { x: 1636, y: 196, width: 740, height: 625 },
        buttons: [],
        requiresElevatedBackend: true,
      },
    ]);
  });

  it("passes --no-buttons and preserves screenLocked from direct local helper execution", async () => {
    const dir = mkdtempSync(join(tmpdir(), "t3nokvm-helper-"));
    try {
      const helper = join(dir, "mock-helper");
      writeFileSync(
        helper,
        `#!/bin/sh
if [ "$2" = "--no-buttons" ]; then
  echo '{"source":"t3nokvm-macos-helper","axTrusted":true,"screenLocked":false,"hasProtectedPrompt":false,"prompts":[]}'
else
  echo '{"source":"t3nokvm-macos-helper","axTrusted":true,"screenLocked":true,"hasProtectedPrompt":true,"prompts":[]}'
fi
`,
      );
      chmodSync(helper, 0o755);

      const target = TargetConfigSchema.parse({
        id: "local-test",
        mode: "local",
        host: "127.0.0.1",
        macosHelperPath: helper,
      });
      const exec = new TargetExecutor(target);
      const fast = await inspectActivePrompts(exec, { includeButtons: false });
      expect(fast.screenLocked).toBe(false);
      expect(fast.hasProtectedPrompt).toBe(false);

      const full = await inspectActivePrompts(exec);
      expect(full.screenLocked).toBe(true);
      expect(full.hasProtectedPrompt).toBe(true);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
