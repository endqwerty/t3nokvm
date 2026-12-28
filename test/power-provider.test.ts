import { mkdtempSync, rmSync, existsSync } from "node:fs";
import { createServer, type Server } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { executePowerCycle } from "../src/power/provider.js";

const state = vi.hoisted(() => ({ dir: "" }));
vi.mock("../src/config/store.js", async (importOriginal) => ({
  ...await importOriginal<typeof import("../src/config/store.js")>(),
  getStateDir: () => state.dir,
}));

let server: Server | null = null;
beforeEach(() => {
  state.dir = mkdtempSync(join(tmpdir(), "t3nokvm-power-test-"));
});
afterEach(async () => {
  vi.unstubAllGlobals();
  rmSync(state.dir, { recursive: true });
  if (server) {
    await new Promise<void>((resolve) => server!.close(() => resolve()));
    server = null;
  }
});

describe("Optional smart-plug power cycle providers", () => {
  it("blocks link-local and embedded blocked addresses before making a request", async () => {
    const fetch = vi.fn();
    vi.stubGlobal("fetch", fetch);
    for (const host of [
      "[fe80::1]", "[fe90::1]", "[febf::1]", "[::ffff:169.254.169.254]",
      "[::169.254.1.1]", "[::ffff:0.0.0.0]", "169.254.1.1",
      "metadata.google.internal", "0.0.0.0", "[::]",
    ]) {
      await expect(executePowerCycle("blocked", { provider: "generic-http", url: `http://${host}` }))
        .rejects.toThrow(/blocked/);
    }
    expect(fetch).not.toHaveBeenCalled();
  });

  it("allows local and neighboring IPv6 addresses", async () => {
    const fetch = vi.fn().mockResolvedValue(new Response(null, { status: 200 }));
    vi.stubGlobal("fetch", fetch);
    for (const host of ["127.0.0.1", "192.168.1.2", "[::1]", "[fe7f::1]", "[fec0::1]", "[::ffff:192.168.1.2]"]) {
      await expect(executePowerCycle(host, { provider: "generic-http", url: `http://${host}` }, { cooldownSeconds: 0 }))
        .resolves.toMatchObject({ ok: true });
    }
    expect(fetch).toHaveBeenCalledTimes(6);
    expect(existsSync(join(state.dir, "power-cooldowns.json"))).toBe(true);
  });

  it("sends Shelly Gen2 Switch.Set with device-side auto-return timer and enforces cooldown", async () => {
    const requests: Array<{ url: string; body: string }> = [];
    server = createServer(async (req, res) => {
      const chunks: Buffer[] = [];
      for await (const c of req) chunks.push(Buffer.isBuffer(c) ? c : Buffer.from(c));
      requests.push({ url: req.url ?? "", body: Buffer.concat(chunks).toString("utf8") });
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end('{"was_on":true}');
    });

    await new Promise<void>((resolve) => server!.listen(0, "127.0.0.1", resolve));
    const addr = server.address();
    const port = typeof addr === "object" && addr ? addr.port : 0;

    const targetId = `mac-mini-${Date.now()}`;
    const res = await executePowerCycle(
      targetId,
      {
        provider: "shelly-gen2",
        url: `http://127.0.0.1:${port}`,
        switchId: 0,
      },
      { offSeconds: 6, cooldownSeconds: 60 },
    );

    expect(res.ok).toBe(true);
    expect(requests.length).toBe(1);
    expect(requests[0]!.url).toBe("/rpc/Switch.Set");
    expect(JSON.parse(requests[0]!.body)).toEqual({ id: 0, on: false, toggle_after: 6 });

    // Immediate retry must be blocked by cooldown interlock
    await expect(
      executePowerCycle(
        targetId,
        { provider: "shelly-gen2", url: `http://127.0.0.1:${port}`, switchId: 0 },
        { offSeconds: 6, cooldownSeconds: 60 },
      ),
    ).rejects.toThrow(/cooldown active/i);
  });
});
