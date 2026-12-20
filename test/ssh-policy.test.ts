import { readFileSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { afterEach, describe, expect, it } from "vitest";
import { T3NoKVMConfigSchema, TargetConfigSchema } from "../src/config/schema.js";
import { createNoKvmMcpServer } from "../src/mcp/server.js";
import * as ssh from "../src/transport/ssh.js";
import { TargetExecutor } from "../src/transport/target.js";

const dirs: string[] = [];

afterEach(() => {
  while (dirs.length) rmSync(dirs.pop()!, { recursive: true, force: true });
});

describe("SSH ControlMaster removal and allowSsh policy enforcement", () => {
  it("explicitly disables ControlMaster and exports no multiplex helpers", () => {
    const target = TargetConfigSchema.parse({
      id: "remote",
      mode: "ssh",
      host: "10.0.0.42",
      sshUser: "daniel",
      sshPort: 2222,
    });
    const args = ssh.buildSshBaseArgs(target);
    expect(args).toContain("ControlMaster=no");
    expect(args).toContain("ControlPath=none");
    expect(args.join(" ")).not.toContain("ControlMaster=auto");
    expect(args.join(" ")).not.toContain("ControlPersist");
    expect("closeAllSshControlMasters" in ssh).toBe(false);
    expect("getSshControlSocketPath" in ssh).toBe(false);

    const fvSource = readFileSync(new URL("../src/macos/filevault.ts", import.meta.url), "utf8");
    expect(fvSource).toContain("'ControlMaster=no', '-o', 'ControlPath=none'");
  });

  it("blocks SSH targets in TargetExecutor and MCP guard while writing deny audit entries", async () => {
    const dir = mkdtempSync(join(tmpdir(), "t3nokvm-ssh-policy-"));
    dirs.push(dir);
    const auditLogFile = join(dir, "audit.jsonl");

    const sshTarget = TargetConfigSchema.parse({
      id: "remote",
      mode: "ssh",
      host: "10.0.0.42",
      rfbTunnelOverSsh: true,
    });
    const exec = new TargetExecutor(sshTarget, { allowSsh: false });
    await expect(exec.execShell("echo hi")).rejects.toThrow(/allowSsh=false/);
    await expect(exec.execBinary("/usr/bin/true", [])).rejects.toThrow(/allowSsh=false/);
    await expect(exec.withRfb(async () => {})).rejects.toThrow(/allowSsh=false/);

    const config = T3NoKVMConfigSchema.parse({
      defaultTarget: "remote",
      policyMode: "autonomous-lab",
      allowSsh: false,
      auditLogFile,
      killSwitchFile: join(dir, "KILL"),
      leasesFile: join(dir, "leases.json"),
      targets: {
        remote: sshTarget,
        local: {
          id: "local",
          mode: "local",
          host: "127.0.0.1",
          rfbTunnelOverSsh: false,
        },
      },
    });
    const server = createNoKvmMcpServer({ config });
    const client = new Client({ name: "test-ssh-policy", version: "1.0.0" });
    const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
    await Promise.all([server.connect(serverTransport), client.connect(clientTransport)]);
    try {
      const r1 = await client.callTool({ name: "mac_status", arguments: { target: "remote" } });
      expect(r1.isError).toBe(true);
      expect((r1.content as Array<{ text?: string }>)[0]?.text ?? "").toMatch(/allowSsh=false/);

      const r2 = await client.callTool({ name: "mac_click", arguments: { target: "remote", x: 1, y: 1 } });
      expect(r2.isError).toBe(true);
      expect((r2.content as Array<{ text?: string }>)[0]?.text ?? "").toMatch(/allowSsh=false/);

      const r3 = await client.callTool({
        name: "mac_filevault_unlock",
        arguments: { target: "local", action: "preboot-unlock" },
      });
      expect(r3.isError).toBe(true);
      expect((r3.content as Array<{ text?: string }>)[0]?.text ?? "").toMatch(/allowSsh=false/);
    } finally {
      await client.close();
      await server.close();
    }

    const lines = readFileSync(auditLogFile, "utf8").trim().split("\n").map((l) => JSON.parse(l) as { action: string; decision: string });
    expect(lines.length).toBe(3);
    expect(lines.every((l) => l.decision === "deny")).toBe(true);
    expect(lines.map((l) => l.action)).toEqual([
      "mac_status",
      "mac_click",
      "mac_filevault_preboot-unlock",
    ]);
  });
});
