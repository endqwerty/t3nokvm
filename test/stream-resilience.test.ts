import { randomBytes } from "node:crypto";
import { appendFileSync, mkdtempSync, rmSync } from "node:fs";
import { once } from "node:events";
import { get } from "node:http";
import { createServer, type AddressInfo, type Socket } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { T3NoKVMConfigSchema, TargetConfigSchema } from "../src/config/schema.js";
import { getAuditLogPath, saveConfig } from "../src/config/store.js";
import { performDrag } from "../src/macos/backends.js";
import { RfbClient } from "../src/rfb/client.js";
import { charToKeysym } from "../src/rfb/keysyms.js";
import { openRfbConnection, TargetExecutor } from "../src/transport/target.js";
import {
  makePatternRgba,
  rfbUpdateMsg,
  startScriptedRfbServer,
} from "./helpers/scripted-rfb-server.js";

const cleanups: Array<() => Promise<void> | void> = [];

function pretendMacosVersion(version: string): void {
  const execShell = vi
    .spyOn(TargetExecutor.prototype, "execShell")
    .mockResolvedValue({ stdout: `${version}\n`, stderr: "", exitCode: 0 });
  cleanups.push(() => execShell.mockRestore());
}
const prevConfigDir = process.env["T3NOKVM_CONFIG_DIR"];

afterEach(async () => {
  while (cleanups.length) await cleanups.pop()!();
  if (prevConfigDir === undefined) delete process.env["T3NOKVM_CONFIG_DIR"];
  else process.env["T3NOKVM_CONFIG_DIR"] = prevConfigDir;
});

function noiseRgba(width: number, height: number): Buffer {
  const buf = randomBytes(width * height * 4);
  for (let i = 3; i < buf.length; i += 4) buf[i] = 255;
  return buf;
}

describe("Updates that barely change the screen", () => {
  it("reports only changed pixels, and nothing when the server resends an identical region", async () => {
    const [w, h] = [40, 30];
    const base = makePatternRgba(w, h);
    const edited = Buffer.from(base);
    for (const [x, y] of [[7, 5], [12, 9]] as const) edited[(y * w + x) * 4]! ^= 0xff;
    const full = (pixels: Buffer) =>
      rfbUpdateMsg([{ kind: "raw", x: 0, y: 0, w, h, pixels }]);
    const rfb = await startScriptedRfbServer(w, h, full(base));
    cleanups.push(() => rfb.close());
    const client = new RfbClient();
    cleanups.push(() => client.close());
    await client.connect({ host: "127.0.0.1", port: rfb.port, allowInsecureAuth: true });
    await client.requestUpdate(false);
    await client.readNextUpdate();

    rfb.pushIncremental(full(base));
    await client.requestUpdate(true);
    expect(await client.readNextUpdate()).toMatchObject({ updated: false, dirtyRects: [] });

    rfb.pushIncremental(full(edited));
    await client.requestUpdate(true);
    const update = await client.readNextUpdate();
    expect(update.dirtyRects).toEqual([{ x: 7, y: 5, width: 6, height: 5 }]);
    expect(client.snapshot().rgba.equals(edited)).toBe(true);
  });
});

describe("Idle desktops", () => {
  it("still fails when the server no longer answers the liveness probe", async () => {
    const rfb = await startScriptedRfbServer(8, 8, Buffer.alloc(0));
    cleanups.push(() => rfb.close());
    const client = new RfbClient();
    cleanups.push(() => client.close());
    await client.connect({ host: "127.0.0.1", port: rfb.port, allowInsecureAuth: true });
    rfb.goSilent();
    await expect(
      client.waitForUpdate({ idleProbeMs: 20, probeTimeoutMs: 40 }),
    ).rejects.toThrow(/timeout/i);
  });
});

describe("One-shot input", () => {
  async function startInputServer(macosVersion = "15.7.4") {
    pretendMacosVersion(macosVersion);
    const pixels = makePatternRgba(16, 16);
    const server = await startScriptedRfbServer(
      16,
      16,
      rfbUpdateMsg([{ kind: "raw", x: 0, y: 0, w: 16, h: 16, pixels }]),
    );
    cleanups.push(server.close);
    const executor = new TargetExecutor(
      TargetConfigSchema.parse({
        id: "mock",
        mode: "local",
        host: "127.0.0.1",
        rfbHost: "127.0.0.1",
        rfbPort: server.port,
        rfbAllowInsecureAuth: true,
      }),
    );
    return { server, executor };
  }

  it("does not hang up until the Mac has read the last event", async () => {
    const { server, executor } = await startInputServer();
    await executor.withRfb((client) => client.move(7, 9));
    expect(server.inputs).toEqual([{ x: 7, y: 9, mask: 0 }]);
  });

  it("holds input back while macOS 26 would ignore it", async () => {
    const { server, executor } = await startInputServer("26.7.3");
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout", "Date"] });
    cleanups.push(() => void vi.useRealTimers());
    const network = () => new Promise((r) => setImmediate(r));
    let connected = false;
    const typing = executor.withRfb(async (client) => {
      connected = true;
      await client.move(7, 9);
    });
    while (!connected) await network();
    await vi.advanceTimersByTimeAsync(2000);
    for (let i = 0; i < 20; i++) await network();
    expect(server.inputs).toEqual([]);
    await vi.advanceTimersByTimeAsync(1000);
    await typing;
    expect(server.inputs).toEqual([{ x: 7, y: 9, mask: 0 }]);
  });

  it("reports input the Mac never confirmed instead of claiming success", async () => {
    const { server } = await startInputServer();
    const client = new RfbClient();
    cleanups.push(() => client.close());
    await client.connect({ host: "127.0.0.1", port: server.port, allowInsecureAuth: true });
    server.goSilent();
    await client.move(7, 9);
    await expect(client.confirmInput(100)).rejects.toThrow(/did not confirm/);
  });

  it("drags by holding the button along the whole path and releasing at the end", async () => {
    const { server, executor } = await startInputServer();
    const drag = { fromX: 2, fromY: 3, toX: 12, toY: 8, durationMs: 60 };
    await performDrag(executor, { ...drag, coordinateSpace: "framebuffer" });
    const events = server.inputs as Array<{ x: number; y: number; mask: number }>;
    expect(events.slice(0, 2)).toEqual([
      { x: 2, y: 3, mask: 0 },
      { x: 2, y: 3, mask: 1 },
    ]);
    expect(events.slice(1, -1).every((e) => e.mask === 1)).toBe(true);
    expect(events.length).toBeGreaterThan(5);
    expect(events.at(-2)).toEqual({ x: 12, y: 8, mask: 1 });
    expect(events.at(-1)).toEqual({ x: 12, y: 8, mask: 0 });
    await expect(performDrag(executor, { ...drag, durationMs: 60_000 })).rejects.toThrow(/durationMs/);
  });

  it("types emoji as the two UTF-16 halves macOS accepts", async () => {
    const { server, executor } = await startInputServer();
    await executor.withRfb((client) => client.typeText("👍"));
    expect(server.inputs).toEqual([
      { keysym: charToKeysym("\ud83d"), down: true },
      { keysym: charToKeysym("\ud83d"), down: false },
      { keysym: charToKeysym("\udc4d"), down: true },
      { keysym: charToKeysym("\udc4d"), down: false },
    ]);
  });
});

describe("Connecting while the Mac's clipboard service is frozen", () => {
  async function connectToSilentServer(pbpasteExitCode: number) {
    const server = createServer();
    await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
    const accepted = once(server, "connection") as Promise<[Socket]>;
    const probe = vi
      .spyOn(TargetExecutor.prototype, "execShell")
      .mockResolvedValue({ stdout: "", stderr: "", exitCode: pbpasteExitCode });
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
    cleanups.push(() => {
      vi.useRealTimers();
      probe.mockRestore();
      server.close();
    });
    const connecting = openRfbConnection(
      TargetConfigSchema.parse({
        id: "mac",
        mode: "local",
        host: "127.0.0.1",
        rfbHost: "127.0.0.1",
        rfbPort: (server.address() as AddressInfo).port,
      }),
    );
    const failure = connecting.then(
      () => "connected",
      (err: Error) => err.message,
    );
    const [socket] = await accepted;
    cleanups.push(() => void socket.destroy());
    await vi.advanceTimersByTimeAsync(4500);
    return { failure, socket };
  }

  it("says how to fix it within seconds instead of hanging", async () => {
    const { failure } = await connectToSilentServer(124);
    expect(await failure).toMatch(/pboard.*frozen.*t3nokvm recover --target mac/);
  });

  it("keeps waiting for a slow Mac whose clipboard works", async () => {
    const { failure, socket } = await connectToSilentServer(0);
    expect(await Promise.race([failure, Promise.resolve("still waiting")])).toBe("still waiting");
    socket.destroy();
    expect(await failure).toMatch(/closed/);
  });
});

describe("RFB Zlib rectangles", () => {
  it("accepts a full-screen Zlib rectangle whose compressed size exceeds 1 MiB", async () => {
    const [w, h] = [1000, 700];
    const pixels = noiseRgba(w, h);
    const rfb = await startScriptedRfbServer(
      w,
      h,
      rfbUpdateMsg([{ kind: "zlib", x: 0, y: 0, w, h, pixels }]),
    );
    cleanups.push(() => rfb.close());
    const client = new RfbClient();
    cleanups.push(() => client.close());
    await client.connect({ host: "127.0.0.1", port: rfb.port, allowInsecureAuth: true });
    const frame = await client.captureRawFrame();
    expect(frame.rgba.equals(pixels)).toBe(true);
  });
});
