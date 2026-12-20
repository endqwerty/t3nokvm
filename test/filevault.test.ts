import { afterEach, describe, expect, it, vi } from "vitest";
import { TargetConfigSchema } from "../src/config/schema.js";
import {
  getFileVaultStatus,
  invalidateFileVaultCache,
  unlockPrebootFileVaultOverSsh,
} from "../src/macos/filevault.js";
import { TargetExecutor } from "../src/transport/target.js";

afterEach(() => {
  invalidateFileVaultCache();
});

describe("getFileVaultStatus caching and safety gates", () => {
  it("gates fast-path cache hits and writes on FV_RC=0 and valid FileVault status text", async () => {
    const target = TargetConfigSchema.parse({
      id: "fv-test",
      mode: "local",
      host: "127.0.0.1",
    });
    const exec = new TargetExecutor(target);
    const scripts: string[] = [];
    const spy = vi.spyOn(exec, "execShell").mockImplementation(async (script) => {
      scripts.push(script);
      if (scripts.length === 1) {
        expect(script).toContain('case "$MAJOR"');
        expect(script).toContain('tr "\\r\\n" "  "');
        return {
          stdout: "ARCH=arm64\nVER=27.4\nFV_RC=0\nFV=FileVault is On.\nAUTH_RESTART=true\nPREBOOT_MAN=\n",
          stderr: "",
          exitCode: 0,
        };
      }
      if (scripts.length === 2) {
        return {
          stdout: "FV_RC=0\nFV=FileVault is On.\n",
          stderr: "",
          exitCode: 0,
        };
      }
      if (scripts.length === 3) {
        // Non-zero FV_RC invalidates cache and falls through to full query
        return {
          stdout: "FV_RC=1\nFV=FileVault is On.\n",
          stderr: "",
          exitCode: 0,
        };
      }
      return {
        stdout: "ARCH=arm64\nVER=27.4\nFV_RC=1\nFV=Error: permission denied\nAUTH_RESTART=false\nPREBOOT_MAN=\n",
        stderr: "",
        exitCode: 0,
      };
    });

    const first = await getFileVaultStatus(exec);
    expect(first.enabled).toBe(true);
    expect(first.prebootSshSupported).toBe(true);
    expect(first.supportsAuthRestart).toBe(true);

    const cached = await getFileVaultStatus(exec);
    expect(cached.enabled).toBe(true);
    expect(scripts[1]).not.toContain("sw_vers -productVersion");

    // Failed fast-path falls through to full query, throws fail-closed (v0.3.0), and does not cache bad result
    await expect(getFileVaultStatus(exec)).rejects.toThrow(/Unable to determine FileVault status/);
    expect(scripts.length).toBe(4);
    spy.mockRestore();
  });

  it("refuses unlockPrebootFileVaultOverSsh when allowSsh=false", async () => {
    const target = TargetConfigSchema.parse({
      id: "fv-ssh",
      mode: "ssh",
      host: "10.0.0.2",
    });
    await expect(
      unlockPrebootFileVaultOverSsh(target, { allowSsh: false }),
    ).rejects.toThrow(/allowSsh=false/);
  });
});
