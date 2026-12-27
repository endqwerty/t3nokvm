import { mkdtempSync, readFileSync, rmSync, statSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, expect, it, vi } from "vitest";
import { T3NoKVMConfigSchema } from "../src/config/schema.js";
import { saveConfig } from "../src/config/store.js";
import { runCli } from "../src/cli.js";
import { PolicyEngine } from "../src/security/policy.js";
import { TargetExecutor } from "../src/transport/target.js";
import { runMacVerificationSuite } from "../src/verify/runner.js";

vi.mock("../src/macos/health.js", async (importOriginal) => ({
  ...await importOriginal<typeof import("../src/macos/health.js")>(),
  inspectMacHealth: vi.fn(async () => ({ hostname: "test", macosVersion: "test", arch: "test" })),
}));

vi.mock("../src/macos/backends.js", async (importOriginal) => ({
  ...await importOriginal<typeof import("../src/macos/backends.js")>(),
  manageVirtualDisplay: vi.fn(async () => { throw new Error("Unexpected live operation"); }),
}));

const dirs: string[] = [];
const previousConfigDir = process.env.T3NOKVM_CONFIG_DIR;
afterEach(() => {
  if (previousConfigDir === undefined) delete process.env.T3NOKVM_CONFIG_DIR;
  else process.env.T3NOKVM_CONFIG_DIR = previousConfigDir;
  for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true });
  vi.restoreAllMocks();
});
function fixture() {
  const dir = mkdtempSync(join(tmpdir(), "verify-security-"));
  dirs.push(dir);
  const config = T3NoKVMConfigSchema.parse({
    defaultTarget: "mac",
    policyMode: "owner-approved",
    killSwitchFile: join(dir, "kill"),
    auditLogFile: join(dir, "audit"),
    leasesFile: join(dir, "leases"),
    targets: { mac: { id: "mac", mode: "ssh", host: "127.0.0.1" } },
  });
  return { dir, config };
}

it("denies CLI verification when the selected scenario lacks its capability", async () => {
  const { dir, config } = fixture();
  process.env.T3NOKVM_CONFIG_DIR = dir;
  saveConfig(config);
  vi.spyOn(PolicyEngine.prototype, "evaluate").mockImplementation((capability) => ({
    allowed: capability === "protected-prompt",
    reason: capability,
  }));
  await expect(runCli(
    ["verify", "--scenarios", "virtual-display-headless", "--out", join(dir, "cli-report")],
    { stdout: () => {}, stderr: () => {} },
  )).rejects.toThrow(/virtual-display/);
});

it.skipIf(process.platform === "win32")("creates private reports and refuses existing files and symlinks", async () => {
  const { dir, config } = fixture();
  const exec = new TargetExecutor(config.targets.mac!, { allowSsh: config.allowSsh });
  const outputDir = join(dir, "reports");
  const options = { outputDir, scenarioIds: ["pboard-hang-immunity-and-recovery"] };
  await runMacVerificationSuite(exec, options);
  expect(statSync(outputDir).mode & 0o777).toBe(0o700);
  expect(statSync(join(outputDir, "report.json")).mode & 0o777).toBe(0o600);
  await expect(runMacVerificationSuite(exec, options)).rejects.toMatchObject({ code: "EEXIST" });
  const victim = join(dir, "victim");
  writeFileSync(victim, "unchanged");
  rmSync(join(outputDir, "report.json"));
  symlinkSync(victim, join(outputDir, "report.json"));
  await expect(runMacVerificationSuite(exec, options)).rejects.toMatchObject({ code: "EEXIST" });
  expect(readFileSync(victim, "utf8")).toBe("unchanged");
});
