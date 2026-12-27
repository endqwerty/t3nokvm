import { afterEach, expect, it, vi } from "vitest";
import { runCli } from "../src/cli.js";
import { T3NoKVMConfigSchema } from "../src/config/schema.js";
import * as store from "../src/config/store.js";
import * as backends from "../src/macos/backends.js";
import * as prompts from "../src/macos/prompts.js";
import { AuditLogger } from "../src/security/audit.js";
import { PolicyEngine } from "../src/security/policy.js";

vi.mock("../src/macos/prompts.js", async (importOriginal) => ({
  ...await importOriginal<typeof import("../src/macos/prompts.js")>(),
  detectProtectedPrompts: vi.fn(),
  inspectFocus: vi.fn(),
}));

afterEach(() => vi.restoreAllMocks());

it("denies CLI input when a secure field has focus without a protected lease", async () => {
  vi.spyOn(store, "loadConfig").mockReturnValue(T3NoKVMConfigSchema.parse({
    defaultTarget: "mac",
    policyMode: "standard",
    targets: { mac: { id: "mac", mode: "local" } },
  }));
  vi.spyOn(PolicyEngine.prototype, "isKilled").mockReturnValue(false);
  vi.spyOn(PolicyEngine.prototype, "evaluate").mockImplementation((capability) => ({
    allowed: capability === "input",
    reason: capability,
  }));
  vi.spyOn(AuditLogger.prototype, "record").mockImplementation((event) => ({ ...event, timestamp: "2026-01-01T00:00:00.000Z" }));
  vi.mocked(prompts.detectProtectedPrompts).mockResolvedValue({
    protectedActive: false, available: true, failClosed: false, reason: "No prompt",
  });
  vi.mocked(prompts.inspectFocus).mockResolvedValue({
    available: true, frontmostApp: "App", frontmostPid: 1, focusedRole: "AXTextField",
    isSecureTextField: true, ownedByProtectedAuth: false,
  });
  const input = vi.spyOn(backends, "performTypeText").mockRejectedValue(new Error("input reached"));

  await expect(runCli(["type", "--text", "hello"])).rejects.toThrow(/protected-prompt/);
  expect(input).not.toHaveBeenCalled();
});
