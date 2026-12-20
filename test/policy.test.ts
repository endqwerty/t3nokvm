import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { AuditLogger } from "../src/security/audit.js";
import { PolicyEngine } from "../src/security/policy.js";

const tempDirs: string[] = [];
function makeTempDir(): string {
  const d = mkdtempSync(join(tmpdir(), "t3nokvm-policy-"));
  tempDirs.push(d);
  return d;
}

afterEach(() => {
  while (tempDirs.length) {
    rmSync(tempDirs.pop()!, { recursive: true, force: true });
  }
});

describe("PolicyEngine and AuditLogger", () => {
  it("enforces owner-approved leases and kill switch", () => {
    const dir = makeTempDir();
    const killFile = join(dir, "KILL");
    const leasesFile = join(dir, "leases.json");
    const policy = new PolicyEngine("owner-approved", killFile, leasesFile);

    expect(policy.evaluate("observe", "mac").allowed).toBe(true);
    expect(policy.evaluate("protected-prompt", "mac").allowed).toBe(false);

    const lease = policy.grantLease({
      capabilities: ["protected-prompt", "unlock-session"],
      target: "mac",
      durationSeconds: 300,
    });
    expect(policy.evaluate("protected-prompt", "mac").allowed).toBe(true);
    expect(policy.evaluate("protected-prompt", "mac").leaseId).toBe(lease.id);
    expect(policy.evaluate("filevault", "mac").allowed).toBe(false);

    // Kill switch overrides even active leases and observe!
    policy.engageKillSwitch("test panic");
    expect(policy.evaluate("protected-prompt", "mac").allowed).toBe(false);
    expect(policy.evaluate("observe", "mac").allowed).toBe(false);

    policy.disengageKillSwitch();
    expect(policy.evaluate("protected-prompt", "mac").allowed).toBe(true);
  });

  it("allows standard input in standard mode while gating elevated capabilities", () => {
    const dir = makeTempDir();
    const policy = new PolicyEngine("standard", join(dir, "KILL"), join(dir, "leases.json"));

    expect(policy.evaluate("input", "mac").allowed).toBe(true);
    expect(policy.evaluate("service-recovery", "mac").allowed).toBe(true);
    expect(policy.evaluate("keychain", "mac").allowed).toBe(false);
    expect(policy.evaluate("protected-prompt", "mac").allowed).toBe(false);
  });

  it("redacts secret keys and secret values in JSONL audit logs", () => {
    const dir = makeTempDir();
    const logPath = join(dir, "audit.jsonl");
    const audit = new AuditLogger(logPath);

    audit.record(
      {
        actor: "t3-code",
        target: "mac",
        action: "mac_unlock_session",
        capability: "unlock-session",
        decision: "allow",
        metadata: {
          password: "SuperSecretPassword123",
          note: "Tried SuperSecretPassword123 on login",
        },
      },
      ["SuperSecretPassword123"],
    );

    const raw = readFileSync(logPath, "utf8");
    expect(raw).not.toContain("SuperSecretPassword123");
    expect(raw).toContain("[REDACTED]");
  });

  it("rejects non-finite or non-positive lease durations and uses hex entropy IDs", () => {
    const dir = makeTempDir();
    const policy = new PolicyEngine("owner-approved", join(dir, "KILL"), join(dir, "leases.json"));
    expect(() =>
      policy.grantLease({ capabilities: ["input"], target: "mac", durationSeconds: Number.POSITIVE_INFINITY }),
    ).toThrow(/durationSeconds/);
    expect(() =>
      policy.grantLease({ capabilities: ["input"], target: "mac", durationSeconds: 0 }),
    ).toThrow(/durationSeconds/);
    const lease = policy.grantLease({ capabilities: ["input"], target: "mac", durationSeconds: 60 });
    expect(lease.id).toMatch(/^lease_\d+_[0-9a-f]{12}$/);
  });
});
