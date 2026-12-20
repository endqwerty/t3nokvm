import { existsSync, mkdirSync, readFileSync, unlinkSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import type { PolicyMode } from "../config/schema.js";

export type Capability =
  | "observe"
  | "input"
  | "protected-prompt"
  | "unlock-session"
  | "keychain"
  | "filevault"
  | "service-recovery"
  | "virtual-display"
  | "clipboard"
  | "power-cycle";

export interface CapabilityLease {
  id: string;
  capabilities: Capability[];
  target: string;
  grantedBy: string;
  grantedAt: string;
  expiresAt: string;
  reason?: string;
}

export interface PolicyDecision {
  allowed: boolean;
  reason: string;
  leaseId?: string;
}

const ELEVATED_CAPABILITIES = new Set<Capability>([
  "protected-prompt",
  "unlock-session",
  "keychain",
  "filevault",
  "clipboard",
  "power-cycle",
]);

export class PolicyEngine {
  constructor(
    private readonly mode: PolicyMode,
    private readonly killSwitchFile: string,
    private readonly leasesFile: string,
  ) {}

  isKilled(): boolean {
    return existsSync(this.killSwitchFile);
  }

  engageKillSwitch(reason = "Owner engaged kill switch"): void {
    mkdirSync(dirname(this.killSwitchFile), { recursive: true });
    writeFileSync(
      this.killSwitchFile,
      JSON.stringify({ killedAt: new Date().toISOString(), reason }) + "\n",
      { mode: 0o600 },
    );
  }

  disengageKillSwitch(): void {
    if (existsSync(this.killSwitchFile)) {
      unlinkSync(this.killSwitchFile);
    }
  }

  listActiveLeases(now = new Date()): CapabilityLease[] {
    if (!existsSync(this.leasesFile)) return [];
    try {
      const parsed = JSON.parse(readFileSync(this.leasesFile, "utf8")) as CapabilityLease[];
      if (!Array.isArray(parsed)) return [];
      const nowMs = now.getTime();
      return parsed.filter((l) => Date.parse(l.expiresAt) > nowMs);
    } catch {
      return [];
    }
  }

  grantLease(input: {
    capabilities: Capability[];
    target: string;
    durationSeconds: number;
    grantedBy?: string;
    reason?: string;
  }): CapabilityLease {
    const now = new Date();
    const active = this.listActiveLeases(now);
    const lease: CapabilityLease = {
      id: `lease_${now.getTime()}_${Math.random().toString(36).slice(2, 8)}`,
      capabilities: input.capabilities,
      target: input.target,
      grantedBy: input.grantedBy ?? "owner-cli",
      grantedAt: now.toISOString(),
      expiresAt: new Date(now.getTime() + input.durationSeconds * 1000).toISOString(),
      reason: input.reason,
    };
    active.push(lease);
    mkdirSync(dirname(this.leasesFile), { recursive: true });
    writeFileSync(this.leasesFile, JSON.stringify(active, null, 2) + "\n", {
      mode: 0o600,
    });
    return lease;
  }

  revokeAllLeases(): void {
    if (existsSync(this.leasesFile)) {
      writeFileSync(this.leasesFile, "[]\n", { mode: 0o600 });
    }
  }

  evaluate(capability: Capability, target: string, now = new Date()): PolicyDecision {
    if (this.isKilled()) {
      return {
        allowed: false,
        reason: `Kill switch is active (${this.killSwitchFile}). Run \`t3nokvm unkill\` locally as the owner to resume.`,
      };
    }

    if (capability === "observe") {
      return { allowed: true, reason: "Read-only observation is permitted." };
    }

    if (this.mode === "observe") {
      return {
        allowed: false,
        reason: `Policy mode is "observe" (read-only). Capability "${capability}" requires owner policy upgrade or lease.`,
      };
    }

    if (this.mode === "autonomous-lab") {
      return {
        allowed: true,
        reason: 'Policy mode is "autonomous-lab" (owner opted in for unattended lab host).',
      };
    }

    if (this.mode === "standard") {
      if (!ELEVATED_CAPABILITIES.has(capability)) {
        return {
          allowed: true,
          reason: `Standard non-elevated capability "${capability}" allowed.`,
        };
      }
      const lease = this.findMatchingLease(capability, target, now);
      if (lease) {
        return {
          allowed: true,
          reason: `Allowed by active owner lease ${lease.id} (expires ${lease.expiresAt}).`,
          leaseId: lease.id,
        };
      }
      return {
        allowed: false,
        reason: `Capability "${capability}" requires an owner lease in "standard" mode. Run \`t3nokvm grant --target ${target} --cap ${capability} --minutes 15\` on the owner machine.`,
      };
    }

    // "owner-approved" mode: requires an active owner lease for any mutating capability
    const lease = this.findMatchingLease(capability, target, now);
    if (lease) {
      return {
        allowed: true,
        reason: `Allowed by active owner lease ${lease.id} (expires ${lease.expiresAt}).`,
        leaseId: lease.id,
      };
    }
    return {
      allowed: false,
      reason: `Policy mode is "owner-approved". Capability "${capability}" on "${target}" requires an active owner lease. Run \`t3nokvm grant --target ${target} --cap ${capability} --minutes 15\` locally.`,
    };
  }

  private findMatchingLease(
    capability: Capability,
    target: string,
    now: Date,
  ): CapabilityLease | undefined {
    const active = this.listActiveLeases(now);
    return active.find(
      (lease) =>
        (lease.target === "*" || lease.target === target) &&
        lease.capabilities.includes(capability),
    );
  }
}
