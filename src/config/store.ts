import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join } from "node:path";
import { NoKVMConfigSchema, type NoKVMConfig, type TargetConfig } from "./schema.js";

export function getConfigDir(): string {
  if (process.env["NOKVM_CONFIG_DIR"]) {
    return process.env["NOKVM_CONFIG_DIR"];
  }
  return join(homedir(), ".config", "nokvm");
}

export function getConfigPath(): string {
  return join(getConfigDir(), "config.json");
}

export function getKillSwitchPath(config?: NoKVMConfig): string {
  return config?.killSwitchFile ?? join(getConfigDir(), "KILL");
}

export function getAuditLogPath(config?: NoKVMConfig): string {
  return config?.auditLogFile ?? join(getConfigDir(), "audit.jsonl");
}

export function getLeasesPath(config?: NoKVMConfig): string {
  return config?.leasesFile ?? join(getConfigDir(), "leases.json");
}

export function loadConfig(): NoKVMConfig {
  const path = getConfigPath();
  if (!existsSync(path)) {
    return NoKVMConfigSchema.parse({});
  }
  const raw = JSON.parse(readFileSync(path, "utf8")) as unknown;
  return NoKVMConfigSchema.parse(raw);
}

export function saveConfig(config: NoKVMConfig): void {
  const path = getConfigPath();
  mkdirSync(dirname(path), { recursive: true });
  const validated = NoKVMConfigSchema.parse(config);
  writeFileSync(path, JSON.stringify(validated, null, 2) + "\n", {
    mode: 0o600,
  });
}

export function resolveTarget(config: NoKVMConfig, targetId?: string): TargetConfig {
  const id = targetId ?? config.defaultTarget;
  const target = config.targets[id];
  if (!target) {
    const known = Object.keys(config.targets).join(", ") || "(none)";
    throw new Error(`Unknown target "${id}". Configured targets: ${known}`);
  }
  return target;
}
