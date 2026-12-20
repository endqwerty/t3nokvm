import { createServer, type Server } from "node:http";
import { afterEach, describe, expect, it } from "vitest";
import { executePowerCycle } from "../src/power/provider.js";

let server: Server | null = null;
afterEach(async () => {
  if (server) {
    await new Promise<void>((resolve) => server!.close(() => resolve()));
    server = null;
  }
});

describe("Optional smart-plug power cycle providers", () => {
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
