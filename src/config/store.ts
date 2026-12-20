import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join } from "node:path";
import { T3NoKVMConfigSchema, type T3NoKVMConfig, type TargetConfig } from "./schema.js";

export const SYSTEM_STATE_DIR = "/var/db/t3nokvm";

export function getConfigDir(): string {
  if (process.env["T3NOKVM_CONFIG_DIR"]) {
    return process.env["T3NOKVM_CONFIG_DIR"];
  }
  return join(homedir(), ".config", "t3nokvm");
}

export function getStateDir(): string {
  if (process.env["T3NOKVM_STATE_DIR"]) {
    return process.env["T3NOKVM_STATE_DIR"];
  }
  if (process.platform !== "win32" && existsSync(SYSTEM_STATE_DIR)) {
    return SYSTEM_STATE_DIR;
  }
  return getConfigDir();
}

export function getConfigPath(): string {
  return join(getConfigDir(), "config.json");
}

export function getKillSwitchPath(config?: T3NoKVMConfig): string {
  return config?.killSwitchFile ?? join(getConfigDir(), "KILL");
}

export function getSystemKillSwitchPath(config?: T3NoKVMConfig): string | undefined {
  if (config?.systemKillSwitchFile) {
    return config.systemKillSwitchFile;
  }
  if (process.env["T3NOKVM_SYSTEM_KILL_FILE"]) {
    return process.env["T3NOKVM_SYSTEM_KILL_FILE"];
  }
  if (process.platform !== "win32") {
    return join(SYSTEM_STATE_DIR, "KILL");
  }
  return undefined;
}

export function getOwnerKeyPath(config?: T3NoKVMConfig): string | undefined {
  if (config?.ownerKeyFile) {
    return config.ownerKeyFile;
  }
  if (process.env["T3NOKVM_OWNER_KEY_FILE"]) {
    return process.env["T3NOKVM_OWNER_KEY_FILE"];
  }
  if (process.platform !== "win32") {
    const defaultKey = join(SYSTEM_STATE_DIR, "owner.key");
    if (existsSync(defaultKey)) {
      return defaultKey;
    }
  }
  return undefined;
}

export function getOwnerPublicKeyPath(config?: T3NoKVMConfig): string | undefined {
  if (config?.ownerPublicKeyFile) {
    return config.ownerPublicKeyFile;
  }
  if (process.env["T3NOKVM_OWNER_PUBLIC_KEY_FILE"]) {
    return process.env["T3NOKVM_OWNER_PUBLIC_KEY_FILE"];
  }
  if (process.platform !== "win32") {
    const defaultPub = join(SYSTEM_STATE_DIR, "owner.pub");
    if (existsSync(defaultPub)) {
      return defaultPub;
    }
  }
  return undefined;
}

export function getAuditLogPath(config?: T3NoKVMConfig): string {
  return config?.auditLogFile ?? join(getConfigDir(), "audit.jsonl");
}

export function getLeasesPath(config?: T3NoKVMConfig): string {
  return config?.leasesFile ?? join(getStateDir(), "leases.json");
}

export function loadConfig(): T3NoKVMConfig {
  const path = getConfigPath();
  if (!existsSync(path)) {
    return T3NoKVMConfigSchema.parse({});
  }
  const raw = JSON.parse(readFileSync(path, "utf8")) as unknown;
  return T3NoKVMConfigSchema.parse(raw);
}

export function saveConfig(config: T3NoKVMConfig): void {
  const path = getConfigPath();
  mkdirSync(dirname(path), { recursive: true });
  const validated = T3NoKVMConfigSchema.parse(config);
  writeFileSync(path, JSON.stringify(validated, null, 2) + "\n", {
    mode: 0o600,
  });
}

export function resolveTarget(config: T3NoKVMConfig, targetId?: string): TargetConfig {
  const id = targetId ?? config.defaultTarget;
  const target = config.targets[id];
  if (!target) {
    const known = Object.keys(config.targets).join(", ") || "(none)";
    throw new Error(`Unknown target "${id}". Configured targets: ${known}`);
  }
  return target;
}
