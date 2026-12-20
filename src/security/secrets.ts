import { execFileSync } from "node:child_process";
import { existsSync, readFileSync, statSync } from "node:fs";
import type { SecretRef, TargetConfig } from "../config/schema.js";

/**
 * Resolves owner-configured secrets strictly inside the trusted local process.
 * Resolved values must NEVER be serialized into MCP tool outputs, error messages,
 * audit logs, or CLI argv arrays.
 */
export function resolveSecret(ref: SecretRef | undefined, label: string): string {
  if (!ref) {
    throw new Error(
      `Missing secret reference for ${label}. Configure it in ~/.config/t3nokvm/config.json (env, file, keychain, or op).`,
    );
  }

  switch (ref.source) {
    case "env": {
      const value = process.env[ref.varName];
      if (!value) {
        throw new Error(
          `Environment variable ${ref.varName} for ${label} is not set.`,
        );
      }
      return value;
    }
    case "file": {
      const raw = readFileSync(ref.path, "utf8");
      const trimmed = raw.replace(/\r?\n$/, "");
      if (!trimmed) {
        throw new Error(`Secret file for ${label} is empty.`);
      }
      return trimmed;
    }
    case "keychain": {
      if (process.platform !== "darwin") {
        throw new Error(
          `macOS Keychain secret source is only supported on darwin hosts (requested for ${label}).`,
        );
      }
      const out = execFileSync(
        "/usr/bin/security",
        ["find-generic-password", "-s", ref.service, "-a", ref.account, "-w"],
        { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] },
      );
      const trimmed = out.replace(/\r?\n$/, "");
      if (!trimmed) {
        throw new Error(`Keychain item for ${label} returned empty value.`);
      }
      return trimmed;
    }
    case "op": {
      const out = execFileSync("op", ["read", ref.reference], {
        encoding: "utf8",
        stdio: ["ignore", "pipe", "pipe"],
      });
      const trimmed = out.replace(/\r?\n$/, "");
      if (!trimmed) {
        throw new Error(`1Password CLI reference for ${label} returned empty value.`);
      }
      return trimmed;
    }
  }
}

export function inspectSecretRefWarnings(ref: SecretRef | undefined, label: string): string[] {
  if (!ref) return [];
  const warnings: string[] = [];
  if (ref.source === "env") {
    warnings.push(
      `Security warning (${label}): secret source "env" (${ref.varName}) exposes credentials to child processes and co-located agents sharing the environment. Prefer macOS "keychain", 1Password "op", or a mode 0600 "file" secret ref.`,
    );
  } else if (ref.source === "file" && process.platform !== "win32" && existsSync(ref.path)) {
    try {
      const mode = statSync(ref.path).mode & 0o777;
      if ((mode & 0o077) !== 0) {
        warnings.push(
          `Security warning (${label}): secret file "${ref.path}" has overly permissive mode 0${mode.toString(8)}. Run \`chmod 0600 ${ref.path}\`.`,
        );
      }
    } catch {
      // Ignore stat failures in advisory warning check
    }
  }
  return warnings;
}

export function inspectTargetSecretWarnings(target: TargetConfig): string[] {
  return [
    ...inspectSecretRefWarnings(target.loginPasswordRef, `${target.id}.loginPasswordRef`),
    ...inspectSecretRefWarnings(target.rfbPasswordRef, `${target.id}.rfbPasswordRef`),
    ...inspectSecretRefWarnings(
      target.powerPlug?.authTokenRef,
      `${target.id}.powerPlug.authTokenRef`,
    ),
  ];
}
