import { afterEach, describe, expect, it, vi } from "vitest";
import { TargetConfigSchema } from "../src/config/schema.js";
import {
  inspectMacHealth,
  inspectScreenLocked,
  invalidateHealthCache,
} from "../src/macos/health.js";
import { TargetExecutor } from "../src/transport/target.js";

afterEach(() => {
  invalidateHealthCache();
});

describe("inspectMacHealth caching and probe guards", () => {
  it("caches static host info only when valid, discards pbpaste output, and checks netstat exit", async () => {
    const target = TargetConfigSchema.parse({
      id: "health-test",
      mode: "ssh",
      host: "mac.local",
      rfbPort: 5900,
    });
    const exec = new TargetExecutor(target);
    const calls: string[] = [];
    const spy = vi.spyOn(exec, "execShell").mockImplementation(async (script) => {
      calls.push(script);
      expect(script).toContain("pbpaste >/dev/null");
      expect(script).toContain("NS_OUT=$(netstat -an -p tcp");
      expect(script).toContain("kCGSessionLoginDoneKey");
      if (calls.length === 1) {
        return {
          stdout: [
            "HOST=",
            "VER=27.4",
            "ARCH=arm64",
            "CONSOLE_USER=daniel",
            "SS_RUNNING=true",
            "RFB_LISTEN=true",
            "PBOARD_PID=123",
            "PBOARD_OK=true",
            "SCREEN_LOCKED=false",
            "RESTORE_STATE=0",
            "KARABINER_ACTIVE=false",
            "HELPER_OK=true",
            "VHID_OK=false",
          ].join("\n"),
          stderr: "",
          exitCode: 0,
        };
      }
      return {
        stdout: [
          "CONSOLE_USER=daniel",
          "SS_RUNNING=true",
          "RFB_LISTEN=true",
          "PBOARD_PID=123",
          "PBOARD_OK=true",
          "SCREEN_LOCKED=unknown",
          "RESTORE_STATE=0",
          "KARABINER_ACTIVE=false",
          "HELPER_OK=true",
          "VHID_OK=false",
        ].join("\n"),
        stderr: "",
        exitCode: 0,
      };
    });

    const first = await inspectMacHealth(exec);
    expect(first.hostname).toBe("mac.local"); // falls back to target.host when HOST= is empty
    expect(first.macosVersion).toBe("27.4");
    expect(first.screenLocked).toBe(false);
    expect(first.issues).toEqual([]);
    expect(calls[0]).toContain("sw_vers -productVersion");

    const second = await inspectMacHealth(exec);
    expect(second.hostname).toBe("mac.local");
    expect(second.screenLocked).toBeNull();
    expect(calls[1]).not.toContain("sw_vers -productVersion");

    await inspectMacHealth(exec, { bypassCache: true });
    expect(calls[2]).toContain("sw_vers -productVersion");
    spy.mockRestore();
  });

  it("maps inspectScreenLocked output strictly", async () => {
    const target = TargetConfigSchema.parse({ id: "lock-test", mode: "local", host: "127.0.0.1" });
    const exec = new TargetExecutor(target);
    const spy = vi
      .spyOn(exec, "execShell")
      .mockResolvedValueOnce({ stdout: "true\n", stderr: "", exitCode: 0 })
      .mockResolvedValueOnce({ stdout: "false\n", stderr: "", exitCode: 0 })
      .mockResolvedValueOnce({ stdout: "unknown\n", stderr: "", exitCode: 0 });
    expect(await inspectScreenLocked(exec)).toBe(true);
    expect(await inspectScreenLocked(exec)).toBe(false);
    expect(await inspectScreenLocked(exec)).toBeNull();
    spy.mockRestore();
  });
});

import type { ExecResult } from "../src/transport/ssh.js";

function fakeExec(result: ExecResult, rfbPort = 5900): { exec: TargetExecutor; scripts: string[] } {
  const scripts: string[] = [];
  const target = TargetConfigSchema.parse({ id: "mac", mode: "ssh", host: "10.0.0.7", rfbPort });
  const exec = {
    target,
    execShell: async (script: string) => {
      scripts.push(script);
      return result;
    },
  } as unknown as TargetExecutor;
  return { exec, scripts };
}

describe("inspectMacHealth", () => {
  it("reports an SSH failure instead of fake Screen Sharing and pboard issues", async () => {
    const { exec } = fakeExec({
      stdout: "",
      stderr: "ssh: connect to host 10.0.0.7 port 22: Connection refused",
      exitCode: 255,
    });
    await expect(inspectMacHealth(exec)).rejects.toThrow(
      /Could not reach 10\.0\.0\.7 over SSH \(exit 255\).*Connection refused.*Remote Login/,
    );
  });

  it("says how to fix SSH sign-in problems", async () => {
    const failure = (stderr: string) =>
      inspectMacHealth(fakeExec({ stdout: "", stderr, exitCode: 255 }).exec).catch((e: Error) => e.message);
    expect(await failure("omar@10.0.0.7: Permission denied (publickey).")).toContain("`ssh-copy-id ");
    expect(await failure("Host key verification failed.")).toMatch(/Run `ssh .*10\.0\.0\.7` once/);
  });

  it("probes the configured RFB port", async () => {
    const { exec, scripts } = fakeExec(
      { stdout: "HOST=mac\nRFB_LISTEN=false\nPBOARD_OK=true\n", stderr: "", exitCode: 0 },
      5901,
    );
    const report = await inspectMacHealth(exec);
    expect(scripts[0]).toContain("127.0.0.1 5901");
    expect(scripts[0]).not.toContain("5900");
    expect(report.issues.join("\n")).toContain("TCP 5901");
  });
});
