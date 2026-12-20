import { z } from "zod";

export const PolicyModeSchema = z.enum([
  "observe",
  "standard",
  "owner-approved",
  "autonomous-lab",
]);

export type PolicyMode = z.infer<typeof PolicyModeSchema>;

export const BackendTypeSchema = z.enum([
  "auto",
  "rfb",
  "driverkit",
  "cgevent",
]);

export type BackendType = z.infer<typeof BackendTypeSchema>;

export const SecretRefSchema = z.discriminatedUnion("source", [
  z.object({
    source: z.literal("env"),
    varName: z.string().min(1),
  }),
  z.object({
    source: z.literal("file"),
    path: z.string().min(1),
  }),
  z.object({
    source: z.literal("keychain"),
    service: z.string().min(1),
    account: z.string().min(1),
  }),
  z.object({
    source: z.literal("op"),
    reference: z.string().startsWith("op://"),
  }),
]);

export type SecretRef = z.infer<typeof SecretRefSchema>;

export const PowerPlugConfigSchema = z.object({
  provider: z.enum(["shelly-gen2", "tasmota", "home-assistant", "generic-http"]),
  url: z.string().url(),
  switchId: z.number().int().min(0).max(16).optional(),
  entityId: z.string().optional(),
  authTokenRef: SecretRefSchema.optional(),
});

export type PowerPlugConfig = z.infer<typeof PowerPlugConfigSchema>;

export const TargetConfigSchema = z.object({
  id: z.string().min(1).regex(/^[a-zA-Z0-9._-]+$/),
  mode: z.enum(["local", "ssh"]).default("local"),
  host: z.string().default("127.0.0.1"),
  sshUser: z.string().optional(),
  sshPort: z.number().int().min(1).max(65535).default(22),
  sshIdentityFile: z.string().optional(),
  sshHostKeyStrict: z.boolean().default(true),
  macAddress: z.string().optional(),
  wolBroadcastAddress: z.string().optional(),
  powerPlug: PowerPlugConfigSchema.optional(),
  rfbHost: z.string().default("127.0.0.1"),
  rfbPort: z.number().int().min(1).max(65535).default(5900),
  rfbTunnelOverSsh: z.boolean().default(true),
  rfbAllowInsecureAuth: z.boolean().default(false),
  rfbUsername: z.string().optional(),
  rfbPasswordRef: SecretRefSchema.optional(),
  loginPasswordRef: SecretRefSchema.optional(),
  keychainPath: z.string().default("~/Library/Keychains/login.keychain-db"),
  preferredBackend: BackendTypeSchema.default("auto"),
  macosHelperPath: z.string().optional(),
  vhidHelperPath: z.string().optional(),
});

export type TargetConfig = z.infer<typeof TargetConfigSchema>;

export const T3NoKVMConfigSchema = z.object({
  version: z.literal(1).default(1),
  defaultTarget: z.string().default("local"),
  policyMode: PolicyModeSchema.default("owner-approved"),
  killSwitchFile: z.string().optional(),
  systemKillSwitchFile: z.string().optional(),
  ownerKeyFile: z.string().optional(),
  ownerPublicKeyFile: z.string().optional(),
  auditLogFile: z.string().optional(),
  leasesFile: z.string().optional(),
  targets: z.record(z.string(), TargetConfigSchema).default({
    local: {
      id: "local",
      mode: "local",
      host: "127.0.0.1",
      sshPort: 22,
      sshHostKeyStrict: true,
      rfbHost: "127.0.0.1",
      rfbPort: 5900,
      rfbTunnelOverSsh: false,
      rfbAllowInsecureAuth: false,
      keychainPath: "~/Library/Keychains/login.keychain-db",
      preferredBackend: "auto",
    },
  }),
});

export type T3NoKVMConfig = z.infer<typeof T3NoKVMConfigSchema>;
