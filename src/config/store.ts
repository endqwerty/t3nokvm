import { randomBytes } from "node:crypto";
import {
  chmodSync,
  existsSync,
  mkdirSync,
  readFileSync,
  renameSync,
  writeFileSync,
} from "node:fs";
import { homedir } from "node:os";
import { dirname, join } from "node:path";
import { T3NoKVMConfigSchema, type T3NoKVMConfig, type TargetConfig } from "./schema.js";

export function getConfigDir(): string {
  if (process.env["T3NOKVM_CONFIG_DIR"]) {
    return process.env["T3NOKVM_CONFIG_DIR"];
  }
  return join(homedir(), ".config", "t3nokvm");
}

export function getConfigPath(): string {
  return join(getConfigDir(), "config.json");
}

export function getKillSwitchPath(config?: T3NoKVMConfig): string {
  return config?.killSwitchFile ?? join(getConfigDir(), "KILL");
}

export function getAuditLogPath(config?: T3NoKVMConfig): string {
  return config?.auditLogFile ?? join(getConfigDir(), "audit.jsonl");
}

export function getLeasesPath(config?: T3NoKVMConfig): string {
  return config?.leasesFile ?? join(getConfigDir(), "leases.json");
}

export function loadConfig(): T3NoKVMConfig {
  const path = getConfigPath();
  if (!existsSync(path)) {
    return T3NoKVMConfigSchema.parse({});
  }
  let raw: unknown;
  try {
    raw = JSON.parse(readFileSync(path, "utf8")) as unknown;
  } catch (err) {
    throw new Error(
      `Failed to parse t3nokvm config at ${path}: ${err instanceof Error ? err.message : String(err)}`,
    );
  }
  return T3NoKVMConfigSchema.parse(raw);
}

export function saveConfig(config: T3NoKVMConfig): void {
  const path = getConfigPath();
  mkdirSync(dirname(path), { recursive: true, mode: 0o700 });
  const validated = T3NoKVMConfigSchema.parse(config);
  const tmpPath = `${path}.${process.pid}.${randomBytes(4).toString("hex")}.tmp`;
  writeFileSync(tmpPath, JSON.stringify(validated, null, 2) + "\n", {
    mode: 0o600,
  });
  chmodSync(tmpPath, 0o600);
  renameSync(tmpPath, path);
}

export function resolveTarget(config: T3NoKVMConfig, targetId?: string): TargetConfig {
  const id = targetId ?? config.defaultTarget;
  if (!Object.hasOwn(config.targets, id)) {
    const known = Object.keys(config.targets).join(", ") || "(none)";
    throw new Error(`Unknown target "${id}". Configured targets: ${known}`);
  }
  return config.targets[id]!;
}
