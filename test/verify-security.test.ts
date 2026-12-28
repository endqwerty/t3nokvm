import { mkdtempSync, readFileSync, rmSync, statSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, expect, it, vi } from "vitest";
import { T3NoKVMConfigSchema } from "../src/config/schema.js";
import { saveConfig } from "../src/config/store.js";
import { runCli } from "../src/cli.js";
import { PolicyEngine } from "../src/security/policy.js";
import { TargetExecutor } from "../src/transport/target.js";
import { inspectMacHealth } from "../src/macos/health.js";
import { captureScreenshot, performBrokeredUnlock } from "../src/macos/backends.js";
import { runMacVerificationSuite } from "../src/verify/runner.js";

vi.mock("../src/macos/health.js", async (importOriginal) => ({
  ...await importOriginal<typeof import("../src/macos/health.js")>(),
  inspectMacHealth: vi.fn(async () => ({ hostname: "test", macosVersion: "test", arch: "test" })),
}));

vi.mock("../src/macos/backends.js", async (importOriginal) => ({
  ...await importOriginal<typeof import("../src/macos/backends.js")>(),
  manageVirtualDisplay: vi.fn(async () => { throw new Error("Unexpected live operation"); }),
  captureScreenshot: vi.fn(async () => { throw new Error("Unexpected capture"); }),
  performBrokeredUnlock: vi.fn(async () => ({ backendUsed: "mock" })),
}));

const dirs: string[] = [];
const previousConfigDir = process.env.T3NOKVM_CONFIG_DIR;
afterEach(() => {
  if (previousConfigDir === undefined) delete process.env.T3NOKVM_CONFIG_DIR;
  else process.env.T3NOKVM_CONFIG_DIR = previousConfigDir;
  for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true });
  vi.useRealTimers();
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
  const symlinkOutput = join(dir, "symlink-report");
  vi.mocked(inspectMacHealth).mockImplementationOnce(async () => {
    symlinkSync(victim, join(symlinkOutput, "report.json"));
    return { hostname: "test", macosVersion: "test", arch: "test" } as Awaited<ReturnType<typeof inspectMacHealth>>;
  });
  await expect(runMacVerificationSuite(exec, { ...options, outputDir: symlinkOutput }))
    .rejects.toMatchObject({ code: "EEXIST" });
  expect(readFileSync(victim, "utf8")).toBe("unchanged");
});

it("rejects an existing output directory before inspecting the target", async () => {
  const { dir, config } = fixture();
  const exec = new TargetExecutor(config.targets.mac!, { allowSsh: config.allowSsh });
  vi.mocked(inspectMacHealth).mockClear();
  await expect(runMacVerificationSuite(exec, {
    outputDir: dir,
    scenarioIds: ["pboard-hang-immunity-and-recovery"],
  })).rejects.toMatchObject({ code: "EEXIST" });
  expect(inspectMacHealth).not.toHaveBeenCalled();
});

it.each(["capture", "write"])("attempts unlock when lock screenshot %s fails", async (failure) => {
  const { dir, config } = fixture();
  const target = { ...config.targets.mac!, loginPasswordRef: { source: "env" as const, varName: "TEST" } };
  const exec = new TargetExecutor(target, { allowSsh: config.allowSsh });
  vi.spyOn(exec, "execShell").mockResolvedValue({ stdout: "", stderr: "", exitCode: 0 });
  const outputDir = join(dir, "lock");
  vi.mocked(captureScreenshot).mockImplementation(async () => {
    if (failure === "capture") throw new Error("capture failed");
    writeFileSync(join(outputDir, "06-lock-screen.png"), "occupied");
    return { pngBase64: "", width: 1, height: 1, byteLength: 0, backendUsed: "rfb" };
  });
  vi.mocked(performBrokeredUnlock).mockClear();
  vi.useFakeTimers();
  const run = runMacVerificationSuite(exec, {
    outputDir, includeDestructive: true, scenarioIds: ["lock-screen-capture-and-unlock"],
  });
  await vi.runAllTimersAsync();
  const { report } = await run;
  expect(performBrokeredUnlock).toHaveBeenCalledOnce();
  expect(report.results[0]?.status).toBe("fail");
});
