import {
  createHmac,
  createPrivateKey,
  createPublicKey,
  sign as cryptoSign,
  timingSafeEqual,
  verify as cryptoVerify,
} from "node:crypto";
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

export const ALL_CAPABILITIES: readonly Capability[] = [
  "observe",
  "input",
  "protected-prompt",
  "unlock-session",
  "keychain",
  "filevault",
  "service-recovery",
  "virtual-display",
  "clipboard",
  "power-cycle",
] as const;

export const MAX_LEASE_MINUTES = 60;

const VALID_CAPABILITY_SET = new Set<string>(ALL_CAPABILITIES);

export function isValidCapability(value: string): value is Capability {
  return VALID_CAPABILITY_SET.has(value);
}

/**
 * Validates explicit individual capabilities. Rejects wildcard "all", "*",
 * empty lists, or any unrecognized capability name.
 */
export function parseScopedCapabilities(input: unknown): Capability[] {
  if (typeof input === "string") {
    const trimmed = input.trim();
    if (!trimmed || trimmed === "all" || trimmed === "*") {
      throw new Error(
        `Wildcard "${trimmed || "all"}" is not permitted. Specify explicit capabilities from: ${ALL_CAPABILITIES.join(", ")}`,
      );
    }
    return parseScopedCapabilities(trimmed.split(",").map((s) => s.trim()));
  }

  if (!Array.isArray(input) || input.length === 0) {
    throw new Error(
      `Capabilities must be a non-empty list of explicit capabilities from: ${ALL_CAPABILITIES.join(", ")}`,
    );
  }

  const out: Capability[] = [];
  const seen = new Set<Capability>();
  for (const item of input) {
    if (typeof item !== "string") {
      throw new Error(`Invalid capability value: ${String(item)}`);
    }
    const name = item.trim();
    if (name === "all" || name === "*") {
      throw new Error(
        `Wildcard "${name}" is not permitted. Specify explicit individual capabilities from: ${ALL_CAPABILITIES.join(", ")}`,
      );
    }
    if (!isValidCapability(name)) {
      throw new Error(
        `Unrecognized capability "${name}". Valid capabilities: ${ALL_CAPABILITIES.join(", ")}`,
      );
    }
    if (!seen.has(name)) {
      seen.add(name);
      out.push(name);
    }
  }

  return out;
}

export interface CapabilityLease {
  id: string;
  capabilities: Capability[];
  target: string;
  grantedBy: string;
  grantedAt: string;
  expiresAt: string;
  reason?: string;
}

export interface SignedLeasesEnvelope {
  version: 1;
  algorithm: "ed25519" | "hmac-sha256";
  leases: CapabilityLease[];
  signature: string;
}

export interface LeasesIntegrityStatus {
  valid: boolean;
  signed: boolean;
  keyConfigured: boolean;
  reason: string;
}

export interface PolicyDecision {
  allowed: boolean;
  reason: string;
  leaseId?: string;
}

export interface PolicyEngineOptions {
  systemKillSwitchFile?: string;
  ownerKeyFile?: string;
  ownerPublicKeyFile?: string;
}

const ELEVATED_CAPABILITIES = new Set<Capability>([
  "protected-prompt",
  "unlock-session",
  "keychain",
  "filevault",
  "clipboard",
  "power-cycle",
]);

function canonicalizeJson(value: unknown): string {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalizeJson(item)).join(",")}]`;
  }
  const record = value as Record<string, unknown>;
  const keys = Object.keys(record)
    .filter((k) => record[k] !== undefined)
    .sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalizeJson(record[k])}`).join(",")}}`;
}

function isPemPrivateKey(raw: string): boolean {
  return raw.includes("BEGIN PRIVATE KEY");
}

function isPemPublicKey(raw: string): boolean {
  return raw.includes("BEGIN PUBLIC KEY");
}

export function computeLeasesEd25519(leases: CapabilityLease[], privateKeyPem: string): string {
  const privateKey = createPrivateKey(privateKeyPem);
  return cryptoSign(null, Buffer.from(canonicalizeJson(leases), "utf8"), privateKey).toString("base64");
}

export function verifyLeasesEd25519(
  leases: CapabilityLease[],
  signatureBase64: string,
  publicKeyPem: string,
): boolean {
  try {
    const publicKey = isPemPrivateKey(publicKeyPem)
      ? createPublicKey(createPrivateKey(publicKeyPem))
      : createPublicKey(publicKeyPem);
    const sig = Buffer.from(signatureBase64, "base64");
    if (sig.length !== 64) return false;
    return cryptoVerify(null, Buffer.from(canonicalizeJson(leases), "utf8"), publicKey, sig);
  } catch {
    return false;
  }
}

export function computeLeasesHmac(leases: CapabilityLease[], key: string): string {
  return createHmac("sha256", key).update(canonicalizeJson(leases), "utf8").digest("hex");
}

export function verifyLeasesHmac(
  leases: CapabilityLease[],
  signatureHex: string,
  key: string,
): boolean {
  if (!/^[0-9a-f]{64}$/i.test(signatureHex)) {
    return false;
  }
  const expected = computeLeasesHmac(leases, key);
  const a = Buffer.from(expected, "hex");
  const b = Buffer.from(signatureHex.toLowerCase(), "hex");
  if (a.length !== b.length) return false;
  return timingSafeEqual(a, b);
}

export function readOwnerSigningKey(ownerKeyFile: string): string | null {
  try {
    if (!existsSync(ownerKeyFile)) return null;
    const raw = readFileSync(ownerKeyFile, "utf8").trim();
    return raw.length > 0 ? raw : null;
  } catch {
    return null;
  }
}

function isSignedEnvelope(parsed: unknown): parsed is SignedLeasesEnvelope {
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    return false;
  }
  const obj = parsed as Record<string, unknown>;
  return (
    obj["version"] === 1 &&
    (obj["algorithm"] === "ed25519" || obj["algorithm"] === "hmac-sha256") &&
    Array.isArray(obj["leases"]) &&
    typeof obj["signature"] === "string"
  );
}

export class PolicyEngine {
  private readonly systemKillSwitchFile?: string;
  private readonly ownerKeyFile?: string;
  private readonly ownerPublicKeyFile?: string;

  constructor(
    private readonly mode: PolicyMode,
    private readonly killSwitchFile: string,
    private readonly leasesFile: string,
    options: PolicyEngineOptions = {},
  ) {
    this.systemKillSwitchFile = options.systemKillSwitchFile;
    this.ownerKeyFile = options.ownerKeyFile;
    this.ownerPublicKeyFile = options.ownerPublicKeyFile;
  }

  isSystemKilled(): boolean {
    return Boolean(this.systemKillSwitchFile && existsSync(this.systemKillSwitchFile));
  }

  getActiveKillSwitchPath(): string | null {
    if (this.systemKillSwitchFile && existsSync(this.systemKillSwitchFile)) {
      return this.systemKillSwitchFile;
    }
    if (existsSync(this.killSwitchFile)) {
      return this.killSwitchFile;
    }
    return null;
  }

  isKilled(): boolean {
    return this.getActiveKillSwitchPath() !== null;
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

  verifyLeasesIntegrity(): LeasesIntegrityStatus {
    const keyConfigured = Boolean(this.ownerPublicKeyFile || this.ownerKeyFile);
    if (!existsSync(this.leasesFile)) {
      return {
        valid: true,
        signed: false,
        keyConfigured,
        reason: "No leases file present.",
      };
    }

    let parsed: unknown;
    try {
      parsed = JSON.parse(readFileSync(this.leasesFile, "utf8")) as unknown;
    } catch {
      return {
        valid: false,
        signed: false,
        keyConfigured,
        reason: "Failed to parse leases.json (fail-closed).",
      };
    }

    if (this.ownerPublicKeyFile) {
      const pubKey = readOwnerSigningKey(this.ownerPublicKeyFile);
      if (!pubKey || !isPemPublicKey(pubKey)) {
        return {
          valid: false,
          signed: isSignedEnvelope(parsed),
          keyConfigured: true,
          reason: `Owner Ed25519 public key is unreadable or invalid at ${this.ownerPublicKeyFile} (fail-closed).`,
        };
      }
      if (!isSignedEnvelope(parsed) || parsed.algorithm !== "ed25519") {
        return {
          valid: false,
          signed: isSignedEnvelope(parsed),
          keyConfigured: true,
          reason: "leases.json is not signed with Ed25519 while an owner public key is configured (fail-closed).",
        };
      }
      if (!verifyLeasesEd25519(parsed.leases, parsed.signature, pubKey)) {
        return {
          valid: false,
          signed: true,
          keyConfigured: true,
          reason: "Ed25519 signature verification failed for leases.json (possible tampering; fail-closed).",
        };
      }
      return {
        valid: true,
        signed: true,
        keyConfigured: true,
        reason: "Ed25519 signature verified.",
      };
    }

    if (this.ownerKeyFile) {
      const key = readOwnerSigningKey(this.ownerKeyFile);
      if (!key) {
        return {
          valid: false,
          signed: isSignedEnvelope(parsed),
          keyConfigured: true,
          reason: `Owner signing key is unreadable or missing at ${this.ownerKeyFile} (fail-closed).`,
        };
      }
      if (!isSignedEnvelope(parsed)) {
        return {
          valid: false,
          signed: false,
          keyConfigured: true,
          reason: "leases.json is unsigned while an owner signing key is configured (fail-closed).",
        };
      }
      if (isPemPrivateKey(key)) {
        if (parsed.algorithm !== "ed25519" || !verifyLeasesEd25519(parsed.leases, parsed.signature, key)) {
          return {
            valid: false,
            signed: true,
            keyConfigured: true,
            reason: "Ed25519 signature verification failed for leases.json (possible tampering; fail-closed).",
          };
        }
        return {
          valid: true,
          signed: true,
          keyConfigured: true,
          reason: "Ed25519 signature verified.",
        };
      }
      if (parsed.algorithm !== "hmac-sha256" || !verifyLeasesHmac(parsed.leases, parsed.signature, key)) {
        return {
          valid: false,
          signed: true,
          keyConfigured: true,
          reason: "HMAC-SHA256 signature verification failed for leases.json (possible tampering; fail-closed).",
        };
      }
      return {
        valid: true,
        signed: true,
        keyConfigured: true,
        reason: "HMAC-SHA256 signature verified.",
      };
    }

    if (isSignedEnvelope(parsed)) {
      return {
        valid: true,
        signed: true,
        keyConfigured: false,
        reason: "Signed envelope present (no owner signing key configured for verification).",
      };
    }
    if (Array.isArray(parsed)) {
      return {
        valid: true,
        signed: false,
        keyConfigured: false,
        reason: "Unsigned leases file (same-user mode without owner signing key).",
      };
    }
    return {
      valid: false,
      signed: false,
      keyConfigured: false,
      reason: "Invalid leases.json format.",
    };
  }

  listActiveLeases(now = new Date()): CapabilityLease[] {
    if (!existsSync(this.leasesFile)) return [];
    const integrity = this.verifyLeasesIntegrity();
    if (!integrity.valid) {
      return [];
    }
    try {
      const parsed = JSON.parse(readFileSync(this.leasesFile, "utf8")) as unknown;
      const leases: CapabilityLease[] = isSignedEnvelope(parsed)
        ? parsed.leases
        : Array.isArray(parsed)
          ? (parsed as CapabilityLease[])
          : [];

      const nowMs = now.getTime();
      return leases.filter(
        (l) =>
          l &&
          typeof l.expiresAt === "string" &&
          Array.isArray(l.capabilities) &&
          Date.parse(l.expiresAt) > nowMs,
      );
    } catch {
      return [];
    }
  }

  private writeLeasesFile(leases: CapabilityLease[]): void {
    mkdirSync(dirname(this.leasesFile), { recursive: true });
    if (this.ownerKeyFile || this.ownerPublicKeyFile) {
      if (!this.ownerKeyFile) {
        throw new Error(
          `Cannot write signed leases without owner private key (only public key ${this.ownerPublicKeyFile} is configured).`,
        );
      }
      const key = readOwnerSigningKey(this.ownerKeyFile);
      if (!key) {
        throw new Error(
          `Cannot write signed leases: owner signing key at ${this.ownerKeyFile} is missing or unreadable.`,
        );
      }
      const envelope: SignedLeasesEnvelope = isPemPrivateKey(key)
        ? {
            version: 1,
            algorithm: "ed25519",
            leases,
            signature: computeLeasesEd25519(leases, key),
          }
        : {
            version: 1,
            algorithm: "hmac-sha256",
            leases,
            signature: computeLeasesHmac(leases, key),
          };
      writeFileSync(this.leasesFile, JSON.stringify(envelope, null, 2) + "\n", {
        mode: 0o644,
      });
      return;
    }
    writeFileSync(this.leasesFile, JSON.stringify(leases, null, 2) + "\n", {
      mode: 0o600,
    });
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
    this.writeLeasesFile(active);
    return lease;
  }

  revokeAllLeases(): void {
    if (existsSync(this.leasesFile)) {
      this.writeLeasesFile([]);
    }
  }

  evaluate(capability: Capability, target: string, now = new Date()): PolicyDecision {
    const activeKillPath = this.getActiveKillSwitchPath();
    if (activeKillPath) {
      const isSystem = activeKillPath === this.systemKillSwitchFile;
      return {
        allowed: false,
        reason: isSystem
          ? `System kill switch is active (${activeKillPath}). Remove it as root/owner to resume.`
          : `Kill switch is active (${activeKillPath}). Run \`t3nokvm unkill\` locally as the owner to resume.`,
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
