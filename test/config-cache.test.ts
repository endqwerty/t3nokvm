import { mkdtempSync, rmSync, unlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { T3NoKVMConfigSchema } from "../src/config/schema.js";
import { clearConfigCache, getConfigPath, loadConfig, saveConfig } from "../src/config/store.js";

const dirs: string[] = [];
const prevConfigDir = process.env["T3NOKVM_CONFIG_DIR"];

afterEach(() => {
  clearConfigCache();
  if (prevConfigDir === undefined) delete process.env["T3NOKVM_CONFIG_DIR"];
  else process.env["T3NOKVM_CONFIG_DIR"] = prevConfigDir;
  while (dirs.length) rmSync(dirs.pop()!, { recursive: true, force: true });
});

describe("loadConfig caching and invalidation", () => {
  it("caches deeply frozen config per path and handles saveConfig, external edits, ENOENT, and errors", () => {
    const dirA = mkdtempSync(join(tmpdir(), "t3nokvm-cfg-a-"));
    const dirB = mkdtempSync(join(tmpdir(), "t3nokvm-cfg-b-"));
    dirs.push(dirA, dirB);

    process.env["T3NOKVM_CONFIG_DIR"] = dirA;
    expect(loadConfig().policyMode).toBe("owner-approved");

    saveConfig(T3NoKVMConfigSchema.parse({ policyMode: "observe", allowSsh: false }));
    const first = loadConfig();
    const second = loadConfig();
    expect(first).toBe(second);
    expect(first.policyMode).toBe("observe");
    expect(first.allowSsh).toBe(false);
    expect(Object.isFrozen(first)).toBe(true);
    expect(Object.isFrozen(first.targets)).toBe(true);
    expect(Object.isFrozen(first.targets["local"])).toBe(true);
    expect(() => {
      (first as { policyMode: string }).policyMode = "autonomous-lab";
    }).toThrow();

    saveConfig(T3NoKVMConfigSchema.parse({ policyMode: "autonomous-lab" }));
    expect(loadConfig().policyMode).toBe("autonomous-lab");

    // Deleting cached config file falls back cleanly to schema defaults (ENOENT)
    unlinkSync(getConfigPath());
    expect(loadConfig().policyMode).toBe("owner-approved");

    // Parse error and schema error invalidate cache and throw
    writeFileSync(getConfigPath(), "{invalid-json");
    expect(() => loadConfig()).toThrow(/Failed to parse t3nokvm config/);
    writeFileSync(getConfigPath(), JSON.stringify({ version: 1, policyMode: "bogus" }));
    expect(() => loadConfig()).toThrow();

    // Switching T3NOKVM_CONFIG_DIR isolates cache entries
    saveConfig(T3NoKVMConfigSchema.parse({ policyMode: "autonomous-lab" }));
    process.env["T3NOKVM_CONFIG_DIR"] = dirB;
    expect(loadConfig().policyMode).toBe("owner-approved");
    writeFileSync(getConfigPath(), JSON.stringify({ version: 1, policyMode: "observe" }));
    expect(loadConfig().policyMode).toBe("observe");

    process.env["T3NOKVM_CONFIG_DIR"] = dirA;
    expect(loadConfig().policyMode).toBe("autonomous-lab");
  });
});
