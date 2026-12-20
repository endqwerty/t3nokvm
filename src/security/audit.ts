import { appendFileSync, chmodSync, mkdirSync } from "node:fs";
import { dirname } from "node:path";

export interface AuditEvent {
  timestamp: string;
  actor: string;
  target: string;
  action: string;
  capability: string;
  decision: "allow" | "deny" | "error";
  reason?: string;
  backend?: string;
  metadata?: Record<string, unknown>;
}

const SENSITIVE_KEY_PATTERN = /(pass(word|phrase)?|secret|token|credential|auth|key)/i;

function scrubString(input: string, knownSecrets: string[]): string {
  let sanitized = input;
  for (const secret of knownSecrets) {
    if (secret.length >= 3) {
      sanitized = sanitized.split(secret).join("[REDACTED]");
    }
  }
  return sanitized;
}

function redactValue(value: unknown, knownSecrets: string[]): unknown {
  if (typeof value === "string") {
    return scrubString(value, knownSecrets);
  }
  if (Array.isArray(value)) {
    return value.map((item) => redactValue(item, knownSecrets));
  }
  if (value && typeof value === "object") {
    return redactMetadata(value as Record<string, unknown>, knownSecrets);
  }
  return value;
}

export function redactMetadata(
  input: Record<string, unknown> | undefined,
  knownSecrets: string[] = [],
): Record<string, unknown> | undefined {
  if (!input) return undefined;
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(input)) {
    if (SENSITIVE_KEY_PATTERN.test(k)) {
      out[k] = "[REDACTED]";
      continue;
    }
    out[k] = redactValue(v, knownSecrets);
  }
  return out;
}

export class AuditLogger {
  constructor(private readonly filePath: string) {}

  record(
    event: Omit<AuditEvent, "timestamp">,
    knownSecrets: string[] = [],
  ): AuditEvent {
    const entry: AuditEvent = {
      timestamp: new Date().toISOString(),
      ...event,
      reason: event.reason !== undefined ? scrubString(event.reason, knownSecrets) : undefined,
      metadata: redactMetadata(event.metadata, knownSecrets),
    };
    mkdirSync(dirname(this.filePath), { recursive: true, mode: 0o700 });
    appendFileSync(this.filePath, JSON.stringify(entry) + "\n", {
      mode: 0o600,
    });
    try {
      chmodSync(this.filePath, 0o600);
    } catch {}
    return entry;
  }
}
