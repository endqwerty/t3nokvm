#!/usr/bin/env node
import { execFileSync } from "node:child_process";
import { timingSafeEqual } from "node:crypto";
import {
  accessSync,
  chmodSync,
  constants as fsConstants,
  existsSync,
  mkdirSync,
  realpathSync,
  writeFileSync,
} from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import {
  PolicyModeSchema,
  T3NoKVMConfigSchema,
  type PolicyMode,
  type SecretRef,
  type TargetConfig,
} from "./config/schema.js";
import {
  getAuditLogPath,
  getConfigDir,
  getConfigPath,
  getKillSwitchPath,
  getLeasesPath,
  getOwnerKeyPath,
  getOwnerPublicKeyPath,
  getSystemKillSwitchPath,
  loadConfig,
  resolveTarget,
  saveConfig,
} from "./config/store.js";
import { captureScreenshot } from "./macos/backends.js";
import { getFileVaultStatus, unlockPrebootFileVaultOverSsh } from "./macos/filevault.js";
import { inspectMacHealth, recoverMacServices } from "./macos/health.js";
import { getKeychainStatus } from "./macos/keychain.js";
import { inspectMacPowerCapabilities } from "./macos/power.js";
import { startStdioMcpServer } from "./mcp/server.js";
import { sendWakeOnLan } from "./power/wol.js";
import {
  ALL_CAPABILITIES,
  MAX_LEASE_MINUTES,
  PolicyEngine,
  parseScopedCapabilities,
  readOwnerSigningKey,
} from "./security/policy.js";
import { inspectTargetSecretWarnings } from "./security/secrets.js";
import { TargetExecutor } from "./transport/target.js";
import { startWebUiServer } from "./ui/server.js";
import { runMacVerificationSuite } from "./verify/runner.js";
import { VERIFICATION_SCENARIOS } from "./verify/scenarios.js";

export interface CliRuntimeIo {
  stdinIsTTY?: boolean;
  stdoutIsTTY?: boolean;
  platform?: NodeJS.Platform;
  env?: NodeJS.ProcessEnv;
  stdout?: (line: string) => void;
  stderr?: (line: string) => void;
  runBiometricAuth?: (helperPath: string, reason: string) => boolean;
  waitForever?: boolean;
}

export function parseFlags(args: string[]): { positional: string[]; flags: Map<string, string> } {
  const positional: string[] = [];
  const flags = new Map<string, string>();
  for (let i = 0; i < args.length; i++) {
    const a = args[i]!;
    if (a.startsWith("--")) {
      const eq = a.indexOf("=");
      if (eq > 0) {
        flags.set(a.slice(2, eq), a.slice(eq + 1));
      } else {
        const next = args[i + 1];
        if (next !== undefined && !next.startsWith("--")) {
          flags.set(a.slice(2), next);
          i++;
        } else {
          flags.set(a.slice(2), "true");
        }
      }
    } else {
      positional.push(a);
    }
  }
  return { positional, flags };
}

function isExecutableFile(filePath: string): boolean {
  try {
    accessSync(filePath, fsConstants.X_OK);
    return true;
  } catch {
    return false;
  }
}

function verifyOwnerAuthToken(token: string | undefined, ownerKeyFile: string | undefined): boolean {
  if (!token || !ownerKeyFile) return false;
  const expected = readOwnerSigningKey(ownerKeyFile);
  if (!expected) return false;
  const a = Buffer.from(token.trim(), "utf8");
  const b = Buffer.from(expected, "utf8");
  if (a.length !== b.length) return false;
  return timingSafeEqual(a, b);
}

function defaultRunBiometricAuth(helperPath: string, reason: string): boolean {
  try {
    const out = execFileSync(helperPath, ["authorize-owner", "--reason", reason], {
      encoding: "utf8",
      stdio: ["inherit", "pipe", "pipe"],
    });
    const parsed = JSON.parse(out.trim()) as { authorized?: boolean };
    return parsed.authorized === true;
  } catch {
    return false;
  }
}

export function verifyOwnerCliAuthorization(opts: {
  action: "grant" | "unkill";
  stdinIsTTY: boolean;
  stdoutIsTTY: boolean;
  env: NodeJS.ProcessEnv;
  ownerKeyFile?: string;
  platform: NodeJS.Platform;
  macosHelperPath: string;
  skipBiometric: boolean;
  reason: string;
  runBiometricAuth?: (helperPath: string, reason: string) => boolean;
}): void {
  const interactiveTty = opts.stdinIsTTY && opts.stdoutIsTTY;
  const tokenValid = verifyOwnerAuthToken(opts.env["T3NOKVM_OWNER_AUTH_TOKEN"], opts.ownerKeyFile);

  if (!interactiveTty && !tokenValid) {
    throw new Error(
      `Refusing non-interactive \`t3nokvm ${opts.action}\`: owner commands require an interactive TTY ` +
        `(or a valid T3NOKVM_OWNER_AUTH_TOKEN matching the configured owner signing key).`,
    );
  }

  if (opts.platform === "darwin" && !opts.skipBiometric && isExecutableFile(opts.macosHelperPath)) {
    const runner = opts.runBiometricAuth ?? defaultRunBiometricAuth;
    const ok = runner(opts.macosHelperPath, opts.reason);
    if (!ok) {
      throw new Error(
        `macOS owner authentication (${opts.macosHelperPath} authorize-owner) denied or failed for \`t3nokvm ${opts.action}\`. ` +
          `Pass --skip-biometric only in explicit headless/test setups.`,
      );
    }
  }
}

function buildPrintT3ConfigPayload(cliEntryPath: string): Record<string, unknown> {
  return {
    name: "t3nokvm",
    server: {
      enabled: true,
      command: "node",
      args: [cliEntryPath, "mcp"],
    },
  };
}

function formatHelp(): string {
  return `t3nokvm - Software-first macOS KVM & Control Plane for AI Agents (T3 Code MCP)

Usage:
  t3nokvm mcp                                Start stdio MCP server for T3 Code
  t3nokvm ui [--target <id>] [--host <ip>] [--port <n>] [--token-file <path>] [--unsafe-allow-non-loopback]
                                             Start live Web KVM + Owner Approval Console (loopback-only by default)
  t3nokvm init [--target <id>] [--host <ip>] [--user <macuser>] [--policy <mode>]
               [--password-file <path> | --password-keychain <service:account> | --password-env <VAR>]
                                             Create or update ~/.config/t3nokvm/config.json
  t3nokvm doctor [--target <id>]             Check macOS RFB, pboard, Keychain, FileVault, DriverKit, and secret safety
  t3nokvm grant --cap <cap1,cap2> [--target <id>] [--minutes <1..60>] [--reason <text>] [--skip-biometric]
                                             Grant a scoped, time-boxed owner authorization lease (TTY + Touch ID gated)
  t3nokvm revoke                             Revoke all active owner leases
  t3nokvm kill [--reason <text>]             Engage instant local kill switch (blocks all agent control)
  t3nokvm unkill [--skip-biometric]          Disengage local kill switch (TTY + Touch ID gated)
  t3nokvm screenshot [--target <id>] [--out <file.png>]
                                             Capture macOS screen over RFB (works at Lock Screen)
  t3nokvm recover [--target <id>] [--screensharing] [--restore-state]
                                             Heal hung pboard / Screen Sharing without rebooting
  t3nokvm wol [--target <id>] [--mac <aa:bb:...>]
                                             Send Wake-on-LAN magic packets to wake a sleeping Mac
  t3nokvm power [--target <id>]              Inspect macOS power, autorestart, WoL, and freeze settings
  t3nokvm unlock-filevault [--target <id>]   Unlock macOS 26+ Apple Silicon FileVault over strict-host-key SSH
  t3nokvm verify [--target <id>] [--out <dir>] [--include-destructive]
                                             Run empirical macOS prompt & capability verification suite
  t3nokvm scenarios                          List all verification scenarios
  t3nokvm print-t3-config                    Print T3 Code MCP server registration payload (no password env vars)
`;
}

export async function runCli(argv: string[], io: CliRuntimeIo = {}): Promise<void> {
  const stdout = io.stdout ?? ((line: string) => console.log(line));
  const stderr = io.stderr ?? ((line: string) => console.error(line));
  const stdinIsTTY = io.stdinIsTTY ?? Boolean(process.stdin.isTTY);
  const stdoutIsTTY = io.stdoutIsTTY ?? Boolean(process.stdout.isTTY);
  const platform = io.platform ?? process.platform;
  const env = io.env ?? process.env;

  const [cmd, ...rest] = argv;
  if (!cmd || cmd === "-h" || cmd === "--help" || cmd === "help") {
    stdout(formatHelp());
    return;
  }

  const { flags } = parseFlags(rest);

  if (cmd === "mcp") {
    await startStdioMcpServer();
    return;
  }

  if (cmd === "ui") {
    const tokenFile = flags.get("token-file");
    if (!tokenFile && !stdoutIsTTY) {
      throw new Error(
        "Refusing to print raw owner token to non-TTY stdout. Run `t3nokvm ui` in an interactive terminal or pass `--token-file <path>` (written with mode 0600).",
      );
    }

    const ui = await startWebUiServer({
      targetId: flags.get("target"),
      host: flags.get("host") ?? "127.0.0.1",
      port: Number.parseInt(flags.get("port") ?? "4777", 10),
      ownerToken: flags.get("token"),
      unsafeAllowNonLoopback: flags.get("unsafe-allow-non-loopback") === "true",
    });

    if (tokenFile) {
      const resolvedTokenFile = resolve(tokenFile);
      mkdirSync(dirname(resolvedTokenFile), { recursive: true });
      writeFileSync(resolvedTokenFile, ui.ownerToken + "\n", { mode: 0o600 });
      if (platform !== "win32") {
        chmodSync(resolvedTokenFile, 0o600);
      }
      stdout(`t3nokvm Web KVM & Owner Approval Console listening at ${ui.url}`);
      stdout(`Owner token written to ${resolvedTokenFile} (mode 0600).`);
    } else {
      stdout(`t3nokvm Web KVM & Owner Approval Console listening at ${ui.url}`);
      stdout(`Authenticated Owner URL (open in T3 Code preview or browser):`);
      stdout(`  ${ui.authUrl}`);
    }
    stdout("Press Ctrl+C to stop.");

    if (io.waitForever === false) {
      await ui.close();
      return;
    }
    await new Promise(() => {});
  }

  if (cmd === "scenarios") {
    for (const s of VERIFICATION_SCENARIOS) {
      stdout(`- ${s.id} [${s.category}]: ${s.title}`);
      stdout(`  ${s.description}`);
    }
    return;
  }

  if (cmd === "print-t3-config") {
    const cliPath = resolve(process.argv[1] ?? "t3nokvm");
    const payload = buildPrintT3ConfigPayload(cliPath);
    stdout(JSON.stringify(payload, null, 2));
    stderr(
      "Note: Configure credentials in ~/.config/t3nokvm/config.json using a macOS Keychain secret ref or a chmod 0600 secret file instead of environment variables.",
    );
    return;
  }

  if (cmd === "init") {
    const existing = loadConfig();
    const targetId = flags.get("target") ?? "mac";
    const host = flags.get("host") ?? "127.0.0.1";
    const user = flags.get("user") ?? env["USER"];
    const mode = host === "127.0.0.1" || host === "localhost" ? "local" : "ssh";
    const policyMode = PolicyModeSchema.parse(
      flags.get("policy") ?? existing.policyMode ?? "owner-approved",
    ) as PolicyMode;

    let loginPasswordRef: SecretRef;
    if (flags.has("password-file")) {
      loginPasswordRef = { source: "file", path: flags.get("password-file")! };
    } else if (flags.has("password-keychain")) {
      const rawKc = flags.get("password-keychain")!;
      const idx = rawKc.indexOf(":");
      const service = idx > 0 ? rawKc.slice(0, idx) : rawKc;
      const account = idx > 0 ? rawKc.slice(idx + 1) : (user ?? targetId);
      loginPasswordRef = { source: "keychain", service, account };
    } else if (flags.has("password-env")) {
      const varName = flags.get("password-env")!;
      loginPasswordRef = { source: "env", varName };
      stderr(
        `Warning: "env" secret ref (${varName}) exposes credentials to child processes sharing the environment. Prefer macOS "keychain" or a mode 0600 "file" ref.`,
      );
    } else if (platform === "darwin") {
      loginPasswordRef = {
        source: "keychain",
        service: "t3nokvm",
        account: user ?? targetId,
      };
    } else {
      loginPasswordRef = {
        source: "file",
        path: join(getConfigDir(), `${targetId}.secret`),
      };
    }

    const sshHostKeyStrict = flags.get("ssh-host-key-strict") !== "false";
    const rfbAllowInsecureAuth = flags.get("rfb-allow-insecure-auth") === "true";

    const targetCfg: TargetConfig = {
      id: targetId,
      mode,
      host,
      sshUser: user,
      sshPort: Number.parseInt(flags.get("ssh-port") ?? "22", 10),
      sshIdentityFile: flags.get("ssh-key"),
      sshHostKeyStrict,
      rfbHost: "127.0.0.1",
      rfbPort: Number.parseInt(flags.get("rfb-port") ?? "5900", 10),
      rfbTunnelOverSsh: mode === "ssh",
      rfbAllowInsecureAuth,
      rfbUsername: user,
      loginPasswordRef,
      keychainPath: "~/Library/Keychains/login.keychain-db",
      preferredBackend: "auto",
    };

    const next = T3NoKVMConfigSchema.parse({
      ...existing,
      defaultTarget: targetId,
      policyMode,
      targets: {
        ...existing.targets,
        [targetId]: targetCfg,
      },
    });
    saveConfig(next);
    stdout(`Saved t3nokvm config to ${getConfigPath()}`);
    stdout(
      `Default target: ${targetId} (${mode} -> ${host}), policyMode: ${policyMode}, sshHostKeyStrict: ${sshHostKeyStrict}`,
    );
    if (loginPasswordRef.source === "keychain") {
      stdout(
        `Secret ref: keychain:${loginPasswordRef.service}/${loginPasswordRef.account} (store with \`security add-generic-password -s ${loginPasswordRef.service} -a ${loginPasswordRef.account} -w\`)`,
      );
    } else if (loginPasswordRef.source === "file") {
      stdout(
        `Secret ref: file:${loginPasswordRef.path} (create with chmod 0600 so only your owner account can read it)`,
      );
    } else if (loginPasswordRef.source === "env") {
      stdout(`Secret ref: env:${loginPasswordRef.varName} (not recommended; prefer keychain or 0600 file)`);
    }
    return;
  }

  const config = loadConfig();
  const ownerKeyFile = getOwnerKeyPath(config);
  const ownerPublicKeyFile = getOwnerPublicKeyPath(config);
  const systemKillSwitchFile = getSystemKillSwitchPath(config);
  const policy = new PolicyEngine(
    config.policyMode,
    getKillSwitchPath(config),
    getLeasesPath(config),
    { systemKillSwitchFile, ownerKeyFile, ownerPublicKeyFile },
  );

  if (cmd === "kill") {
    policy.engageKillSwitch(flags.get("reason") ?? "Owner invoked `t3nokvm kill`");
    policy.revokeAllLeases();
    stdout(`Kill switch ENGAGED at ${getKillSwitchPath(config)}. All agent control blocked.`);
    return;
  }

  if (cmd === "unkill") {
    const defaultTarget = config.targets[config.defaultTarget];
    verifyOwnerCliAuthorization({
      action: "unkill",
      stdinIsTTY,
      stdoutIsTTY,
      env,
      ownerKeyFile,
      platform,
      macosHelperPath: defaultTarget?.macosHelperPath ?? "/usr/local/bin/t3nokvm-macos",
      skipBiometric: flags.get("skip-biometric") === "true",
      reason: "Disengage t3nokvm kill switch",
      runBiometricAuth: io.runBiometricAuth,
    });
    policy.disengageKillSwitch();
    if (policy.isSystemKilled()) {
      stderr(
        `Local kill switch removed, but root-owned system kill switch is still active at ${systemKillSwitchFile}. Remove it as root/owner to resume.`,
      );
    } else {
      stdout(`Kill switch disengaged (${getKillSwitchPath(config)} removed).`);
    }
    return;
  }

  if (cmd === "grant") {
    const targetId = flags.get("target") ?? config.defaultTarget;
    const capArg = flags.get("cap");
    if (!capArg) {
      throw new Error(
        `Missing required --cap <cap1,cap2> flag. Wildcard "all" is forbidden. Valid capabilities: ${ALL_CAPABILITIES.join(", ")}`,
      );
    }
    const caps = parseScopedCapabilities(capArg);

    const minutes = Number.parseFloat(flags.get("minutes") ?? "15");
    if (!Number.isFinite(minutes) || minutes <= 0) {
      throw new Error(`Invalid --minutes value "${flags.get("minutes")}". Must be between 1 and ${MAX_LEASE_MINUTES}.`);
    }
    if (minutes > MAX_LEASE_MINUTES) {
      throw new Error(
        `Requested lease duration (${minutes}m) exceeds maximum allowed TTL of ${MAX_LEASE_MINUTES} minutes.`,
      );
    }

    const targetCfg = config.targets[targetId];
    verifyOwnerCliAuthorization({
      action: "grant",
      stdinIsTTY,
      stdoutIsTTY,
      env,
      ownerKeyFile,
      platform,
      macosHelperPath: targetCfg?.macosHelperPath ?? "/usr/local/bin/t3nokvm-macos",
      skipBiometric: flags.get("skip-biometric") === "true",
      reason: `Grant t3nokvm lease [${caps.join(", ")}] on ${targetId} for ${minutes}m`,
      runBiometricAuth: io.runBiometricAuth,
    });

    const lease = policy.grantLease({
      capabilities: caps,
      target: targetId,
      durationSeconds: Math.max(30, Math.round(minutes * 60)),
      reason: flags.get("reason") ?? "Owner CLI grant",
    });
    stdout(JSON.stringify(lease, null, 2));
    return;
  }

  if (cmd === "revoke") {
    policy.revokeAllLeases();
    stdout("All active owner capability leases revoked.");
    return;
  }

  const target = resolveTarget(config, flags.get("target"));
  const exec = new TargetExecutor(target);

  if (cmd === "doctor") {
    const [health, kc, fv] = await Promise.all([
      inspectMacHealth(exec),
      getKeychainStatus(exec).catch((e) => ({ error: String(e) })),
      getFileVaultStatus(exec).catch((e) => ({ error: String(e) })),
    ]);
    const securityWarnings = inspectTargetSecretWarnings(target);
    if (!target.sshHostKeyStrict && target.mode === "ssh") {
      securityWarnings.push(
        `Security warning (${target.id}): sshHostKeyStrict is false. Enable sshHostKeyStrict: true for strict SSH host key verification.`,
      );
    }
    if (target.rfbAllowInsecureAuth) {
      securityWarnings.push(
        `Security warning (${target.id}): rfbAllowInsecureAuth is true. Disable it to enforce Apple DH (Type 30) RFB authentication.`,
      );
    }
    stdout(
      JSON.stringify(
        {
          configPath: getConfigPath(),
          auditLogPath: getAuditLogPath(config),
          leasesPath: getLeasesPath(config),
          systemKillSwitchPath: systemKillSwitchFile ?? null,
          ownerKeyConfigured: Boolean(ownerKeyFile),
          leasesIntegrity: policy.verifyLeasesIntegrity(),
          policyMode: config.policyMode,
          killSwitchActive: policy.isKilled(),
          activeLeases: policy.listActiveLeases(),
          securityWarnings,
          target: target.id,
          health,
          keychain: kc,
          filevault: fv,
        },
        null,
        2,
      ),
    );
    return;
  }

  if (cmd === "screenshot") {
    const cap = await captureScreenshot(exec, flags.get("sck") === "true");
    const outPath = flags.get("out") ?? `./t3nokvm-${target.id}.png`;
    writeFileSync(outPath, Buffer.from(cap.pngBase64, "base64"));
    stdout(
      `Saved ${cap.width}x${cap.height} screenshot (${cap.byteLength} bytes via ${cap.backendUsed}) to ${outPath}`,
    );
    return;
  }

  if (cmd === "recover") {
    const res = await recoverMacServices(exec, {
      restartPboard: true,
      restartScreenSharing: flags.get("screensharing") === "true",
      disableRestoreMachineState: flags.get("restore-state") === "true",
      keepAwakeSeconds: flags.has("keep-awake")
        ? Number.parseInt(flags.get("keep-awake")!, 10)
        : undefined,
    });
    stdout(JSON.stringify(res, null, 2));
    return;
  }

  if (cmd === "wol") {
    const mac = flags.get("mac") ?? target.macAddress;
    if (!mac) {
      throw new Error(`No MAC address provided (--mac) or configured on target "${target.id}".`);
    }
    const res = await sendWakeOnLan({
      macAddress: mac,
      broadcastAddress: flags.get("broadcast") ?? target.wolBroadcastAddress,
    });
    stdout(JSON.stringify(res, null, 2));
    return;
  }

  if (cmd === "power") {
    const res = await inspectMacPowerCapabilities(exec);
    stdout(JSON.stringify(res, null, 2));
    return;
  }

  if (cmd === "unlock-filevault") {
    const res = await unlockPrebootFileVaultOverSsh(target);
    stdout(JSON.stringify(res, null, 2));
    if (res.state === "failed" || res.state === "unreachable") {
      process.exitCode = 1;
    }
    return;
  }

  if (cmd === "verify") {
    const outDir = flags.get("out") ?? `./verify-reports/${target.id}-${Date.now()}`;
    const scenarioIds = flags.has("scenarios")
      ? flags.get("scenarios")!.split(",").map((s) => s.trim())
      : undefined;
    const { report, jsonPath, markdownPath } = await runMacVerificationSuite(exec, {
      outputDir: outDir,
      includeDestructive: flags.get("include-destructive") === "true",
      scenarioIds,
    });
    stdout(`Verification report written to:\n- ${markdownPath}\n- ${jsonPath}\n`);
    for (const r of report.results) {
      stdout(`[${r.status.toUpperCase()}] ${r.id}: ${r.evidence}`);
    }
    return;
  }

  stderr(`Unknown command: ${cmd}`);
  stdout(formatHelp());
  process.exitCode = 1;
}

function isMainEntryPoint(): boolean {
  if (!process.argv[1]) return false;
  try {
    const entry = existsSync(process.argv[1])
      ? realpathSync(process.argv[1])
      : resolve(process.argv[1]);
    const self = realpathSync(fileURLToPath(import.meta.url));
    return entry === self;
  } catch {
    return resolve(process.argv[1]) === fileURLToPath(import.meta.url);
  }
}

if (isMainEntryPoint()) {
  runCli(process.argv.slice(2)).catch((err) => {
    console.error(err instanceof Error ? err.message : String(err));
    process.exitCode = 1;
  });
}
