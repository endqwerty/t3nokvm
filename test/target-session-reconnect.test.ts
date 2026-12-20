import { createServer, type Server, type Socket } from "node:net";
import { afterEach, describe, expect, it } from "vitest";
import { TargetConfigSchema } from "../src/config/schema.js";
import { TargetSession, type ReconnectEvent } from "../src/runtime/target-session.js";

function startMockRfbServer(port = 0): Promise<{
  server: Server;
  port: number;
  sockets: Set<Socket>;
  closeHard: () => Promise<void>;
}> {
  const sockets = new Set<Socket>();
  const server = createServer((socket) => {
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
          socket.write(Buffer.from([1, 1])); // None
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
            const inc = buf[1] === 1;
            buf = buf.subarray(10);
            if (!inc) {
              const hdr = Buffer.alloc(16);
              hdr[0] = 0;
              hdr.writeUInt16BE(1, 2);
              hdr.writeUInt16BE(0, 4);
              hdr.writeUInt16BE(0, 6);
              hdr.writeUInt16BE(2, 8);
              hdr.writeUInt16BE(2, 10);
              hdr.writeInt32BE(0, 12);
              socket.write(Buffer.concat([hdr, Buffer.alloc(16, 200)]));
            }
          } else {
            return;
          }
        }
      }
    });
  });

  return new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(port, "127.0.0.1", () => {
      const addr = server.address() as { port: number };
      resolve({
        server,
        port: addr.port,
        sockets,
        closeHard: () =>
          new Promise((res) => {
            for (const s of sockets) s.destroy();
            server.close(() => res());
          }),
      });
    });
  });
}

let activeClose: (() => Promise<void>) | null = null;
afterEach(async () => {
  if (activeClose) {
    await activeClose();
    activeClose = null;
  }
});

describe("TargetSession exponential-backoff auto-reconnect", () => {
  it("automatically reconnects after simulated Wi-Fi drop and cancels cleanly on close()", async () => {
    const srv1 = await startMockRfbServer(0);
    const port = srv1.port;
    activeClose = srv1.closeHard;

    const target = TargetConfigSchema.parse({
      id: "mac-wifi-test",
      mode: "local",
      host: "127.0.0.1",
      rfbHost: "127.0.0.1",
      rfbPort: port,
      rfbTunnelOverSsh: false,
    });

    const session = new TargetSession(target, {
      autoReconnect: true,
      initialReconnectDelayMs: 120,
      maxReconnectDelayMs: 400,
    });

    const reconnectEvents: ReconnectEvent[] = [];
    let reconnectedResolve: (() => void) | null = null;
    const reconnectedPromise = new Promise<void>((r) => {
      reconnectedResolve = r;
    });

    session.on("reconnecting", (ev: ReconnectEvent) => reconnectEvents.push(ev));
    session.on("reconnected", () => reconnectedResolve?.());

    await session.ensureConnected();
    expect(session.isActive()).toBe(true);
    expect(session.getLastFrame()?.seq).toBe(1);

    // Simulate Wi-Fi outage: hard drop server and sockets
    await srv1.closeHard();
    activeClose = null;
    await new Promise((r) => setTimeout(r, 220));
    expect(reconnectEvents.length).toBeGreaterThanOrEqual(1);

    // Simulate Wi-Fi returning: restart server on same port
    const srv2 = await startMockRfbServer(port);
    activeClose = srv2.closeHard;

    await Promise.race([
      reconnectedPromise,
      new Promise((_, rej) => setTimeout(() => rej(new Error("Did not auto-reconnect in time")), 4000)),
    ]);

    expect(session.isActive()).toBe(true);
    expect((session.getLastFrame()?.seq ?? 0)).toBeGreaterThanOrEqual(2);

    // Explicit close (e.g. Kill Switch) must stop reconnecting permanently
    await session.close();
    expect(session.isActive()).toBe(false);
  });

  it("aborts an in-flight connect when close() is called before handshake finishes", async () => {
    const sockets = new Set<Socket>();
    const server = createServer((socket) => {
      sockets.add(socket);
      socket.on("close", () => sockets.delete(socket));
      socket.write("RFB 003.008\n");
    });
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    const port = (server.address() as { port: number }).port;
    activeClose = () =>
      new Promise((res) => {
        for (const s of sockets) s.destroy();
        server.close(() => res());
      });

    const target = TargetConfigSchema.parse({
      id: "mac-close-during-connect",
      mode: "local",
      host: "127.0.0.1",
      rfbHost: "127.0.0.1",
      rfbPort: port,
      rfbTunnelOverSsh: false,
    });
    const session = new TargetSession(target, { autoReconnect: false });
    const connectPromise = session.ensureConnected().catch(() => null);
    await new Promise((r) => setTimeout(r, 50));
    await session.close();
    await connectPromise;
    expect(session.isActive()).toBe(false);
  });

  it("emits a trailing-edge frame when updates arrive within the throttle interval", async () => {
    let updateCount = 0;
    const sockets = new Set<Socket>();
    const server = createServer((socket) => {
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
              const inc = buf[1] === 1;
              buf = buf.subarray(10);
              if (!inc || updateCount === 0) {
                if (inc) updateCount += 1;
                const hdr = Buffer.alloc(16);
                hdr[0] = 0;
                hdr.writeUInt16BE(1, 2);
                hdr.writeUInt16BE(0, 4);
                hdr.writeUInt16BE(0, 6);
                hdr.writeUInt16BE(2, 8);
                hdr.writeUInt16BE(2, 10);
                hdr.writeInt32BE(0, 12);
                const val = inc ? 50 : 200;
                socket.write(Buffer.concat([hdr, Buffer.alloc(16, val)]));
              }
            } else {
              return;
            }
          }
        }
      });
    });
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    const port = (server.address() as { port: number }).port;
    activeClose = () =>
      new Promise((res) => {
        for (const s of sockets) s.destroy();
        server.close(() => res());
      });

    const target = TargetConfigSchema.parse({
      id: "mac-throttle-test",
      mode: "local",
      host: "127.0.0.1",
      rfbHost: "127.0.0.1",
      rfbPort: port,
      rfbTunnelOverSsh: false,
    });
    const session = new TargetSession(target, { autoReconnect: false });
    const frames: number[] = [];
    session.on("frame", (f: { seq: number }) => frames.push(f.seq));

    await session.ensureConnected();
    await new Promise((r) => setTimeout(r, 250));
    await session.close();
    expect(frames.length).toBeGreaterThanOrEqual(2);
  });
});
