import { createServer, type Server, type Socket } from "node:net";
import { afterEach, describe, expect, it } from "vitest";
import { TargetConfigSchema } from "../src/config/schema.js";
import { evictRfbPool, TargetExecutor } from "../src/transport/target.js";

function startMockRfbServer(): Promise<{
  server: Server;
  port: number;
  getConnectionCount: () => number;
  closeAll: () => Promise<void>;
}> {
  const sockets = new Set<Socket>();
  let connections = 0;
  const server = createServer((socket) => {
    connections += 1;
    sockets.add(socket);
    socket.on("close", () => sockets.delete(socket));
    let stage: "ver" | "sec" | "init" | "loop" = "ver";
    let buf = Buffer.alloc(0);
    socket.write("RFB 003.008\n");
    socket.on("data", (chunk: Buffer) => {
      buf = Buffer.concat([buf, chunk]);
      while (true) {
        if (stage === "ver") {
          if (buf.length < 12) return;
          buf = buf.subarray(12);
          socket.write(Buffer.from([1, 1]));
          stage = "sec";
        } else if (stage === "sec") {
          if (buf.length < 1) return;
          buf = buf.subarray(1);
          socket.write(Buffer.alloc(4, 0));
          stage = "init";
        } else if (stage === "init") {
          if (buf.length < 1) return;
          buf = buf.subarray(1);
          const init = Buffer.alloc(28);
          init.writeUInt16BE(2, 0);
          init.writeUInt16BE(2, 2);
          init.writeUInt32BE(4, 20);
          Buffer.from("Mac!").copy(init, 24);
          socket.write(init);
          stage = "loop";
        } else {
          if (buf.length < 1) return;
          const t = buf[0]!;
          if (t === 0) {
            if (buf.length < 20) return;
            buf = buf.subarray(20);
          } else if (t === 2) {
            if (buf.length < 4) return;
            const n = buf.readUInt16BE(2);
            if (buf.length < 4 + n * 4) return;
            buf = buf.subarray(4 + n * 4);
          } else if (t === 3) {
            if (buf.length < 10) return;
            buf = buf.subarray(10);
            const hdr = Buffer.alloc(16);
            hdr[0] = 0;
            hdr.writeUInt16BE(1, 2);
            hdr.writeUInt16BE(0, 4);
            hdr.writeUInt16BE(0, 6);
            hdr.writeUInt16BE(2, 8);
            hdr.writeUInt16BE(2, 10);
            hdr.writeInt32BE(0, 12);
            socket.write(Buffer.concat([hdr, Buffer.alloc(16, 180)]));
          } else {
            return;
          }
        }
      }
    });
  });

  return new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address() as { port: number };
      resolve({
        server,
        port: addr.port,
        getConnectionCount: () => connections,
        closeAll: () =>
          new Promise((res) => {
            for (const s of sockets) s.destroy();
            server.close(() => res());
          }),
      });
    });
  });
}

const cleanups: Array<() => Promise<void>> = [];
afterEach(async () => {
  evictRfbPool();
  while (cleanups.length) {
    await cleanups.pop()!();
  }
});

describe("TargetExecutor RFB pool", () => {
  it("serializes concurrent first connects and reuses one RFB connection", async () => {
    const srv = await startMockRfbServer();
    cleanups.push(srv.closeAll);
    const target = TargetConfigSchema.parse({
      id: "pool-reuse",
      mode: "local",
      host: "127.0.0.1",
      rfbHost: "127.0.0.1",
      rfbPort: srv.port,
      rfbTunnelOverSsh: false,
      rfbAllowInsecureAuth: true,
    });
    const exec = new TargetExecutor(target, { poolRfb: true });

    const [a, b, c] = await Promise.all([
      exec.withRfb((client) => client.captureFrame(3000)),
      exec.withRfb((client) => client.captureFrame(3000)),
      exec.withRfb((client) => client.captureFrame(3000)),
    ]);

    expect(a.width).toBe(2);
    expect(b.width).toBe(2);
    expect(c.width).toBe(2);
    expect(srv.getConnectionCount()).toBe(1);
  });

  it("evicts a failed connection and reconnects cleanly for the next queued caller", async () => {
    const srv = await startMockRfbServer();
    cleanups.push(srv.closeAll);
    const target = TargetConfigSchema.parse({
      id: "pool-recover",
      mode: "local",
      host: "127.0.0.1",
      rfbHost: "127.0.0.1",
      rfbPort: srv.port,
      rfbTunnelOverSsh: false,
      rfbAllowInsecureAuth: true,
    });
    const exec = new TargetExecutor(target, { poolRfb: true });

    const first = exec.withRfb(async () => {
      throw new Error("boom");
    });
    const second = exec.withRfb((client) => client.captureFrame(3000));

    await expect(first).rejects.toThrow("boom");
    const frame = await second;
    expect(frame.width).toBe(2);
    expect(srv.getConnectionCount()).toBe(2);
  });

  it("reconnects when target connection fingerprint changes", async () => {
    const srv1 = await startMockRfbServer();
    const srv2 = await startMockRfbServer();
    cleanups.push(srv1.closeAll, srv2.closeAll);

    const exec1 = new TargetExecutor(
      TargetConfigSchema.parse({
        id: "pool-fp",
        mode: "local",
        host: "127.0.0.1",
        rfbHost: "127.0.0.1",
        rfbPort: srv1.port,
        rfbTunnelOverSsh: false,
      rfbAllowInsecureAuth: true,
      }),
      { poolRfb: true },
    );
    const exec2 = new TargetExecutor(
      TargetConfigSchema.parse({
        id: "pool-fp",
        mode: "local",
        host: "127.0.0.1",
        rfbHost: "127.0.0.1",
        rfbPort: srv2.port,
        rfbTunnelOverSsh: false,
      rfbAllowInsecureAuth: true,
      }),
      { poolRfb: true },
    );

    await exec1.withRfb((client) => client.captureFrame(3000));
    await exec2.withRfb((client) => client.captureFrame(3000));
    expect(srv1.getConnectionCount()).toBe(1);
    expect(srv2.getConnectionCount()).toBe(1);
  });

  it("closes pooled connections when evictRfbPool() is called", async () => {
    const srv = await startMockRfbServer();
    cleanups.push(srv.closeAll);
    const target = TargetConfigSchema.parse({
      id: "pool-evict",
      mode: "local",
      host: "127.0.0.1",
      rfbHost: "127.0.0.1",
      rfbPort: srv.port,
      rfbTunnelOverSsh: false,
      rfbAllowInsecureAuth: true,
    });
    const exec = new TargetExecutor(target, { poolRfb: true });

    await exec.withRfb((client) => client.captureFrame(3000));
    evictRfbPool("pool-evict");
    await exec.withRfb((client) => client.captureFrame(3000));
    expect(srv.getConnectionCount()).toBe(2);
  });

  it("discards a connection that finishes opening after evictRfbPool() ran", async () => {
    const sockets = new Set<Socket>();
    let releaseInit: (() => void) | null = null;
    let connCount = 0;
    const server = createServer((socket) => {
      connCount += 1;
      sockets.add(socket);
      socket.on("close", () => sockets.delete(socket));
      socket.write("RFB 003.008\n");
      let stage: "ver" | "sec" | "init" = "ver";
      let buf = Buffer.alloc(0);
      socket.on("data", (chunk: Buffer) => {
        buf = Buffer.concat([buf, chunk]);
        if (stage === "ver" && buf.length >= 12) {
          buf = buf.subarray(12);
          socket.write(Buffer.from([1, 1]));
          stage = "sec";
        } else if (stage === "sec" && buf.length >= 1) {
          buf = buf.subarray(1);
          socket.write(Buffer.alloc(4, 0));
          stage = "init";
        } else if (stage === "init" && buf.length >= 1) {
          buf = buf.subarray(1);
          releaseInit = () => {
            const init = Buffer.alloc(28);
            init.writeUInt16BE(2, 0);
            init.writeUInt16BE(2, 2);
            init.writeUInt32BE(4, 20);
            Buffer.from("Mac!").copy(init, 24);
            socket.write(init);
          };
        }
      });
    });
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    const port = (server.address() as { port: number }).port;
    cleanups.push(
      () =>
        new Promise((res) => {
          for (const s of sockets) s.destroy();
          server.close(() => res());
        }),
    );

    const exec = new TargetExecutor(
      TargetConfigSchema.parse({
        id: "pool-evict-inflight",
        mode: "local",
        host: "127.0.0.1",
        rfbHost: "127.0.0.1",
        rfbPort: port,
        rfbTunnelOverSsh: false,
      rfbAllowInsecureAuth: true,
      }),
      { poolRfb: true },
    );

    const pending = exec.withRfb((client) => client.captureFrame(3000));
    await new Promise((r) => setTimeout(r, 80));
    evictRfbPool("pool-evict-inflight", { syncOnly: true });
    releaseInit?.();
    await expect(pending).rejects.toThrow(/evicted while connecting/i);
    expect(connCount).toBe(1);
  });
});
