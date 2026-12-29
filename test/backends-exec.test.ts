import { afterEach, describe, expect, it, vi } from "vitest";
import { TargetConfigSchema } from "../src/config/schema.js";
import {
  invalidateDriverKitCache,
  performBrokeredUnlock,
  performClick,
  performKeyShortcut,
  performMove,
  performTypeText,
  resolveEffectiveBackend,
} from "../src/macos/backends.js";
import { TargetExecutor } from "../src/transport/target.js";

afterEach(() => {
  invalidateDriverKitCache();
  delete process.env["T3NOKVM_TEST_PASS"];
});

describe("resolveEffectiveBackend and execDriverKit cache invalidation", () => {
  it("caches SSH DriverKit probe only on exitCode=0 with exact DRIVERKIT or RFB output", async () => {
    const target = TargetConfigSchema.parse({
      id: "dk-probe",
      mode: "ssh",
      host: "mac.local",
    });
    const exec = new TargetExecutor(target);
    const spy = vi
      .spyOn(exec, "execShell")
      .mockResolvedValueOnce({ stdout: "DRIVERKIT\n", stderr: "warn", exitCode: 1 })
      .mockResolvedValueOnce({ stdout: "UNEXPECTED\n", stderr: "", exitCode: 0 })
      .mockResolvedValueOnce({ stdout: "DRIVERKIT\n", stderr: "", exitCode: 0 });

    expect(await resolveEffectiveBackend(exec, "auto", true)).toBe("rfb");
    expect(await resolveEffectiveBackend(exec, "auto", true)).toBe("rfb");
    expect(await resolveEffectiveBackend(exec, "auto", true)).toBe("driverkit");
    // Fourth call uses cached result
    expect(await resolveEffectiveBackend(exec, "auto", true)).toBe("driverkit");
    expect(spy).toHaveBeenCalledTimes(3);
    spy.mockRestore();
  });

  it("invalidates DriverKit cache on both non-zero exitCode and thrown error across all 5 actions", async () => {
    process.env["T3NOKVM_TEST_PASS"] = "dummy-test-pass";
    const target = TargetConfigSchema.parse({
      id: "dk-exec",
      mode: "ssh",
      host: "mac.local",
      loginPasswordRef: { source: "env", varName: "T3NOKVM_TEST_PASS" },
    });
    const exec = new TargetExecutor(target);
    const probeSpy = vi.spyOn(exec, "execShell").mockResolvedValue({
      stdout: "DRIVERKIT\n",
      stderr: "",
      exitCode: 0,
    });

    vi.spyOn(await import("../src/macos/desktop.js"), "getDesktopOrigin").mockResolvedValue({ x: 0, y: 0 });
    const cases: Array<{ name: string; run: () => Promise<unknown> }> = [
      {
        name: "click",
        run: () => performClick(exec, { x: 10, y: 10, isProtectedContext: true }),
      },
      {
        name: "move",
        run: () => performMove(exec, { x: 10, y: 10, backend: "driverkit" }),
      },
      {
        name: "type",
        run: () => performTypeText(exec, { text: "hi", isProtectedContext: true }),
      },
      {
        name: "key",
        run: () => performKeyShortcut(exec, { shortcut: "return", isProtectedContext: true }),
      },
      {
        name: "unlock",
        run: () =>
          performBrokeredUnlock(exec, {
            wakeDisplay: false,
            backend: "driverkit",
            requireProtectedTarget: false,
            inspectHealthFn: async () => ({ screenLocked: true, restoreMachineState: "0" }),
          }),
      },
    ];

    for (const c of cases) {
      // Seed cache
      invalidateDriverKitCache(target);
      probeSpy.mockClear();
      expect(await resolveEffectiveBackend(exec, "auto", true)).toBe("driverkit");
      expect(probeSpy).toHaveBeenCalledTimes(1);

      // Non-zero exit invalidates cache
      const failExit = vi.spyOn(exec, "execBinary").mockResolvedValueOnce({
        stdout: "",
        stderr: "failed",
        exitCode: 1,
      });
      await expect(c.run(), `${c.name} exit=1`).rejects.toThrow();
      failExit.mockRestore();
      expect(await resolveEffectiveBackend(exec, "auto", true)).toBe("driverkit");
      expect(probeSpy).toHaveBeenCalledTimes(2);

      // Thrown error invalidates cache
      const failThrow = vi.spyOn(exec, "execBinary").mockRejectedValueOnce(new Error("boom"));
      await expect(c.run(), `${c.name} throw`).rejects.toThrow("boom");
      failThrow.mockRestore();
      expect(await resolveEffectiveBackend(exec, "auto", true)).toBe("driverkit");
      expect(probeSpy).toHaveBeenCalledTimes(3);
    }

    probeSpy.mockRestore();
  });
});
