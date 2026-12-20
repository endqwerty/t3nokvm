import { appendFileSync, mkdirSync } from "node:fs";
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
    if (typeof v === "string") {
      let sanitized = v;
      for (const secret of knownSecrets) {
        if (secret.length >= 3) {
          sanitized = sanitized.split(secret).join("[REDACTED]");
        }
      }
      out[k] = sanitized;
    } else if (v && typeof v === "object" && !Array.isArray(v)) {
      out[k] = redactMetadata(v as Record<string, unknown>, knownSecrets);
    } else {
      out[k] = v;
    }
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
      metadata: redactMetadata(event.metadata, knownSecrets),
    };
    mkdirSync(dirname(this.filePath), { recursive: true });
    appendFileSync(this.filePath, JSON.stringify(entry) + "\n", {
      mode: 0o600,
    });
    return entry;
  }
}
