import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { afterEach, describe, expect, it } from "vitest";
import { T3NoKVMConfigSchema } from "../src/config/schema.js";
import { resolveTarget } from "../src/config/store.js";
import { createNoKvmMcpServer } from "../src/mcp/server.js";
import { AuditLogger } from "../src/security/audit.js";

const dirs: string[] = [];
afterEach(() => {
  while (dirs.length) rmSync(dirs.pop()!, { recursive: true, force: true });
});

describe("Security and config hardening", () => {
  it("rejects prototype keys in resolveTarget and mismatched target keys in schema", () => {
    const config = T3NoKVMConfigSchema.parse({});
    expect(() => resolveTarget(config, "toString")).toThrow(/Unknown target/);
    expect(() => resolveTarget(config, "__proto__")).toThrow(/Unknown target/);

    expect(() =>
      T3NoKVMConfigSchema.parse({
        defaultTarget: "mac",
        targets: {
          mac: { id: "other", mode: "local" },
        },
      }),
    ).toThrow(/must match target\.id/);

    expect(() =>
      T3NoKVMConfigSchema.parse({
        defaultTarget: "missing",
        targets: {
          mac: { id: "mac", mode: "local" },
        },
      }),
    ).toThrow(/not defined in targets/);
  });

  it("redacts secrets inside metadata arrays and audit reason", () => {
    const dir = mkdtempSync(join(tmpdir(), "t3nokvm-audit-"));
    dirs.push(dir);
    const logPath = join(dir, "audit.jsonl");
    const audit = new AuditLogger(logPath);

    audit.record(
      {
        actor: "agent",
        target: "mac",
        action: "test",
        capability: "unlock-session",
        decision: "error",
        reason: "Failed with TopSecretVal",
        metadata: {
          items: ["ok", "nested TopSecretVal", { password: "pw", nested: "TopSecretVal" }],
        },
      },
      ["TopSecretVal"],
    );

    const raw = readFileSync(logPath, "utf8");
    expect(raw).not.toContain("TopSecretVal");
    expect(raw).not.toContain('"pw"');
  });

  it("fails closed on mac_type and mac_key when prompt probe fails in standard mode", async () => {
    const dir = mkdtempSync(join(tmpdir(), "t3nokvm-mcp-guard-"));
    dirs.push(dir);

    const config = T3NoKVMConfigSchema.parse({
      defaultTarget: "mac",
      policyMode: "standard",
      killSwitchFile: join(dir, "KILL"),
      auditLogFile: join(dir, "audit.jsonl"),
      leasesFile: join(dir, "leases.json"),
      targets: {
        mac: {
          id: "mac",
          mode: "ssh",
          host: "127.0.0.1",
          sshPort: 1,
          rfbHost: "127.0.0.1",
          rfbPort: 1,
          rfbTunnelOverSsh: false,
        },
      },
    });

    const server = createNoKvmMcpServer({ config });
    const client = new Client({ name: "test-guard", version: "1.0.0" });
    const [ct, st] = InMemoryTransport.createLinkedPair();
    await Promise.all([server.connect(st), client.connect(ct)]);

    const typeRes = await client.callTool({
      name: "mac_type",
      arguments: { target: "mac", text: "hello", isProtectedPrompt: false },
    });
    expect(typeRes.isError).toBe(true);
    expect((typeRes.content as Array<{ text?: string }>)[0]?.text ?? "").toMatch(/protected-prompt/);

    const keyRes = await client.callTool({
      name: "mac_key",
      arguments: { target: "mac", shortcut: "return" },
    });
    expect(keyRes.isError).toBe(true);
    expect((keyRes.content as Array<{ text?: string }>)[0]?.text ?? "").toMatch(/protected-prompt/);

    await client.close();
    await server.close();
  });
});
