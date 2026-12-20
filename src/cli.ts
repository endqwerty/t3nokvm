#!/usr/bin/env node
import { writeFileSync } from "node:fs";
import { resolve } from "node:path";
import {
  NoKVMConfigSchema,
  PolicyModeSchema,
  type PolicyMode,
  type TargetConfig,
} from "./config/schema.js";
import {
  getAuditLogPath,
  getConfigPath,
  getKillSwitchPath,
  getLeasesPath,
  loadConfig,
  resolveTarget,
  saveConfig,
} from "./config/store.js";
import { captureScreenshot } from "./macos/backends.js";
import { getFileVaultStatus, unlockPrebootFileVaultOverSsh } from "./macos/filevault.js";
import { inspectMacHealth, recoverMacServices } from "./macos/health.js";
import { getKeychainStatus } from "./macos/keychain.js";
import { startStdioMcpServer } from "./mcp/server.js";
import { startWebUiServer } from "./ui/server.js";
import { PolicyEngine, type Capability } from "./security/policy.js";
import { TargetExecutor } from "./transport/target.js";
import { runMacVerificationSuite } from "./verify/runner.js";
import { VERIFICATION_SCENARIOS } from "./verify/scenarios.js";

const ALL_CAPABILITIES: Capability[] = [
  "observe",
  "input",
  "protected-prompt",
  "unlock-session",
  "keychain",
  "filevault",
  "service-recovery",
  "virtual-display",
];

function parseFlags(args: string[]): { positional: string[]; flags: Map<string, string> } {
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

function printHelp(): void {
  console.log(`nokvm - Software-first macOS KVM & Control Plane for AI Agents (T3 Code MCP)

Usage:
  nokvm mcp                                Start stdio MCP server for T3 Code
  nokvm ui [--target <id>] [--host <ip>] [--port <n>]
                                           Start live Web KVM + Owner Approval Console (for T3 Code preview or phone)
  nokvm init [--target <id>] [--host <ip>] [--user <macuser>] [--policy <mode>]
                                           Create or update ~/.config/nokvm/config.json
  nokvm doctor [--target <id>]             Check macOS RFB, pboard, Keychain, FileVault, DriverKit
  nokvm grant [--target <id>] [--cap <cap|all>] [--minutes <n>] [--reason <text>]
                                           Grant a time-boxed owner authorization lease
  nokvm revoke                             Revoke all active owner leases
  nokvm kill [--reason <text>]             Engage instant local kill switch (blocks all agent control)
  nokvm unkill                             Disengage local kill switch
  nokvm screenshot [--target <id>] [--out <file.png>]
                                           Capture macOS screen over RFB (works at Lock Screen)
  nokvm recover [--target <id>] [--screensharing] [--restore-state]
                                           Heal hung pboard / Screen Sharing without rebooting
  nokvm unlock-filevault [--target <id>]   Unlock macOS 26+ Apple Silicon FileVault over pre-boot SSH
  nokvm verify [--target <id>] [--out <dir>] [--include-destructive]
                                           Run empirical macOS prompt & capability verification suite
  nokvm scenarios                          List all verification scenarios
  nokvm print-t3-config                    Print T3 Code MCP server registration payload
`);
}

async function main(): Promise<void> {
  const [cmd, ...rest] = process.argv.slice(2);
  if (!cmd || cmd === "-h" || cmd === "--help" || cmd === "help") {
    printHelp();
    return;
  }

  const { flags } = parseFlags(rest);

  if (cmd === "mcp") {
    await startStdioMcpServer();
    return;
  }

  if (cmd === "ui") {
    const ui = await startWebUiServer({
      targetId: flags.get("target"),
      host: flags.get("host") ?? "127.0.0.1",
      port: Number.parseInt(flags.get("port") ?? "4777", 10),
    });
    console.log(`nokvm Web KVM & Owner Approval Console running at ${ui.url}`);
    console.log("Open this URL in T3 Code's preview browser panel or a local browser. Press Ctrl+C to stop.");
    await new Promise(() => {});
  }

  if (cmd === "scenarios") {
    for (const s of VERIFICATION_SCENARIOS) {
      console.log(`- ${s.id} [${s.category}]: ${s.title}`);
      console.log(`  ${s.description}`);
    }
    return;
  }

  if (cmd === "print-t3-config") {
    const cliPath = resolve(process.argv[1] ?? "nokvm");
    const payload = {
      name: "nokvm",
      server: {
        enabled: true,
        command: "node",
        args: [cliPath, "mcp"],
        env: {
          NOKVM_MAC_PASSWORD: "${NOKVM_MAC_PASSWORD}",
        },
      },
    };
    console.log(JSON.stringify(payload, null, 2));
    return;
  }

  if (cmd === "init") {
    const existing = loadConfig();
    const targetId = flags.get("target") ?? "mac";
    const host = flags.get("host") ?? "127.0.0.1";
    const user = flags.get("user") ?? process.env["USER"];
    const mode = host === "127.0.0.1" || host === "localhost" ? "local" : "ssh";
    const policyMode = PolicyModeSchema.parse(
      flags.get("policy") ?? existing.policyMode ?? "owner-approved",
    ) as PolicyMode;
    const passwordEnv = flags.get("password-env") ?? "NOKVM_MAC_PASSWORD";

    const targetCfg: TargetConfig = {
      id: targetId,
      mode,
      host,
      sshUser: user,
      sshPort: Number.parseInt(flags.get("ssh-port") ?? "22", 10),
      sshIdentityFile: flags.get("ssh-key"),
      rfbHost: "127.0.0.1",
      rfbPort: Number.parseInt(flags.get("rfb-port") ?? "5900", 10),
      rfbTunnelOverSsh: mode === "ssh",
      rfbUsername: user,
      loginPasswordRef: { source: "env", varName: passwordEnv },
      keychainPath: "~/Library/Keychains/login.keychain-db",
      preferredBackend: "auto",
    };

    const next = NoKVMConfigSchema.parse({
      ...existing,
      defaultTarget: targetId,
      policyMode,
      targets: {
        ...existing.targets,
        [targetId]: targetCfg,
      },
    });
    saveConfig(next);
    console.log(`Saved nokvm config to ${getConfigPath()}`);
    console.log(`Default target: ${targetId} (${mode} -> ${host}), policyMode: ${policyMode}`);
    console.log(`Secret ref: env:${passwordEnv} (never exposed to LLM agents)`);
    return;
  }

  const config = loadConfig();
  const policy = new PolicyEngine(
    config.policyMode,
    getKillSwitchPath(config),
    getLeasesPath(config),
  );

  if (cmd === "kill") {
    policy.engageKillSwitch(flags.get("reason") ?? "Owner invoked `nokvm kill`");
    policy.revokeAllLeases();
    console.log(`Kill switch ENGAGED at ${getKillSwitchPath(config)}. All agent control blocked.`);
    return;
  }

  if (cmd === "unkill") {
    policy.disengageKillSwitch();
    console.log(`Kill switch disengaged (${getKillSwitchPath(config)} removed).`);
    return;
  }

  if (cmd === "grant") {
    const targetId = flags.get("target") ?? config.defaultTarget;
    const capArg = flags.get("cap") ?? "all";
    const minutes = Number.parseFloat(flags.get("minutes") ?? "15");
    const caps: Capability[] =
      capArg === "all"
        ? ALL_CAPABILITIES
        : (capArg.split(",").map((s) => s.trim()) as Capability[]);
    const lease = policy.grantLease({
      capabilities: caps,
      target: targetId,
      durationSeconds: Math.max(30, Math.round(minutes * 60)),
      reason: flags.get("reason") ?? "Owner CLI grant",
    });
    console.log(JSON.stringify(lease, null, 2));
    return;
  }

  if (cmd === "revoke") {
    policy.revokeAllLeases();
    console.log("All active owner capability leases revoked.");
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
    console.log(
      JSON.stringify(
        {
          configPath: getConfigPath(),
          auditLogPath: getAuditLogPath(config),
          policyMode: config.policyMode,
          killSwitchActive: policy.isKilled(),
          activeLeases: policy.listActiveLeases(),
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
    const outPath = flags.get("out") ?? `./nokvm-${target.id}.png`;
    writeFileSync(outPath, Buffer.from(cap.pngBase64, "base64"));
    console.log(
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
    console.log(JSON.stringify(res, null, 2));
    return;
  }

  if (cmd === "unlock-filevault") {
    const res = await unlockPrebootFileVaultOverSsh(target);
    console.log(JSON.stringify(res, null, 2));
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
    console.log(`Verification report written to:\n- ${markdownPath}\n- ${jsonPath}\n`);
    for (const r of report.results) {
      console.log(`[${r.status.toUpperCase()}] ${r.id}: ${r.evidence}`);
    }
    return;
  }

  console.error(`Unknown command: ${cmd}`);
  printHelp();
  process.exitCode = 1;
}

main().catch((err) => {
  console.error(err instanceof Error ? err.message : String(err));
  process.exitCode = 1;
});
