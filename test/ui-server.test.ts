import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { saveConfig } from "../src/config/store.js";
import { T3NoKVMConfigSchema } from "../src/config/schema.js";
import { startWebUiServer } from "../src/ui/server.js";

const dirs: string[] = [];
const prevConfigDir = process.env["T3NOKVM_CONFIG_DIR"];

afterEach(() => {
  if (prevConfigDir === undefined) delete process.env["T3NOKVM_CONFIG_DIR"];
  else process.env["T3NOKVM_CONFIG_DIR"] = prevConfigDir;
  while (dirs.length) rmSync(dirs.pop()!, { recursive: true, force: true });
});

describe("t3nokvm Web KVM & Owner Approval Console", () => {
  it("blocks unauthenticated requests (401) and allows owner-authenticated lease/kill operations", async () => {
    const dir = mkdtempSync(join(tmpdir(), "t3nokvm-ui-"));
    dirs.push(dir);
    process.env["T3NOKVM_CONFIG_DIR"] = dir;

    saveConfig(
      T3NoKVMConfigSchema.parse({
        defaultTarget: "mac",
        policyMode: "owner-approved",
        targets: {
          mac: {
            id: "mac",
            mode: "ssh",
            host: "127.0.0.1",
            rfbHost: "127.0.0.1",
            rfbPort: 5900,
            rfbTunnelOverSsh: false,
          },
        },
      }),
    );

    const ui = await startWebUiServer({ targetId: "mac", host: "127.0.0.1", port: 0 });
    try {
      // Unauthenticated access MUST be rejected with 401
      const unauthHtml = await fetch(ui.url + "/");
      expect(unauthHtml.status).toBe(401);

      const unauthGrant = await fetch(ui.url + "/api/grant", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ minutes: 10 }),
      });
      expect(unauthGrant.status).toBe(401);

      // Authenticated Bearer requests succeed
      const authHeaders = {
        Authorization: `Bearer ${ui.ownerToken}`,
        "Content-Type": "application/json",
      };

      const htmlRes = await fetch(ui.url + "/", { headers: authHeaders });
      expect(htmlRes.status).toBe(200);
      const html = await htmlRes.text();
      expect(html).toContain("KILL SWITCH");
      expect(html).toContain("Brokered Unlock");
      expect(html).toContain("/api/stream");

      const grantRes = await fetch(ui.url + "/api/grant", {
        method: "POST",
        headers: authHeaders,
        body: JSON.stringify({ minutes: 10 }),
      });
      expect(grantRes.status).toBe(200);
      const grantData = (await grantRes.json()) as { ok: boolean; lease: { id: string } };
      expect(grantData.ok).toBe(true);
      expect(grantData.lease.id).toMatch(/^lease_/);

      // Kill switch terminates active control and blocks mutating routes (423)
      const killRes = await fetch(ui.url + "/api/kill", { method: "POST", headers: authHeaders });
      expect(killRes.status).toBe(200);

      const blockedClick = await fetch(ui.url + "/api/pointer", {
        method: "POST",
        headers: authHeaders,
        body: JSON.stringify({ x: 10, y: 10, mask: 1 }),
      });
      expect(blockedClick.status).toBe(423);

      const unkillRes = await fetch(ui.url + "/api/unkill", { method: "POST", headers: authHeaders });
      expect(unkillRes.status).toBe(200);
    } finally {
      await ui.close();
    }
  });
});
