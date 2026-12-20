import { createServer, type Server, type Socket } from "node:net";
import { afterEach, describe, expect, it } from "vitest";
import { RfbClient } from "../src/rfb/client.js";

let server: Server | null = null;
afterEach(async () => {
  if (server) {
    await new Promise<void>((resolve) => server!.close(() => resolve()));
    server = null;
  }
});

describe("RfbClient persistent incremental updates and automatic input release", () => {
  it("applies incremental updates and releases held modifiers and buttons on releaseAllInputs", async () => {
    const keyEvents: Array<{ down: boolean; keysym: number }> = [];
    const pointerEvents: Array<{ mask: number; x: number; y: number }> = [];

    server = createServer((socket: Socket) => {
      let stage: "ver" | "sec" | "init" | "loop" = "ver";
      let buf = Buffer.alloc(0);
      socket.write("RFB 003.008\n");

      socket.on("data", (chunk: Buffer) => {
        buf = Buffer.concat([buf, chunk]);
        while (true) {
          if (stage === "ver") {
            if (buf.length < 12) return;
            buf = buf.subarray(12);
            socket.write(Buffer.from([1, 1])); // Security Type 1 (None)
            stage = "sec";
          } else if (stage === "sec") {
            if (buf.length < 1) return;
            buf = buf.subarray(1);
            socket.write(Buffer.alloc(4, 0)); // SecurityResult OK
            stage = "init";
          } else if (stage === "init") {
            if (buf.length < 1) return;
            buf = buf.subarray(1);
            const init = Buffer.alloc(24 + 4);
            init.writeUInt16BE(2, 0);
            init.writeUInt16BE(2, 2);
            init.writeUInt32BE(4, 20);
            Buffer.from("Test").copy(init, 24);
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
              const incremental = buf[1] === 1;
              buf = buf.subarray(10);
              const hdr = Buffer.alloc(16);
              hdr[0] = 0;
              hdr.writeUInt16BE(1, 2);
              if (!incremental) {
                // Full 2x2 red frame
                hdr.writeUInt16BE(0, 4);
                hdr.writeUInt16BE(0, 6);
                hdr.writeUInt16BE(2, 8);
                hdr.writeUInt16BE(2, 10);
                hdr.writeInt32BE(0, 12);
                const pix = Buffer.alloc(16);
                for (let i = 0; i < 4; i++) { pix[i * 4] = 250; pix[i * 4 + 3] = 255; }
                socket.write(Buffer.concat([hdr, pix]));
              } else {
                // Incremental 1x1 green pixel at (1, 1)
                hdr.writeUInt16BE(1, 4);
                hdr.writeUInt16BE(1, 6);
                hdr.writeUInt16BE(1, 8);
                hdr.writeUInt16BE(1, 10);
                hdr.writeInt32BE(0, 12);
                socket.write(Buffer.concat([hdr, Buffer.from([0, 255, 0, 255])]));
              }
            } else if (t === 4) {
              if (buf.length < 8) return;
              keyEvents.push({ down: buf[1] === 1, keysym: buf.readUInt32BE(4) });
              buf = buf.subarray(8);
            } else if (t === 5) {
              if (buf.length < 6) return;
              pointerEvents.push({ mask: buf[1]!, x: buf.readUInt16BE(2), y: buf.readUInt16BE(4) });
              buf = buf.subarray(6);
            } else {
              return;
            }
          }
        }
      });
    });

    await new Promise<void>((resolve) => server!.listen(0, "127.0.0.1", resolve));
    const port = (server.address() as { port: number }).port;

    const client = new RfbClient();
    await client.connect({ host: "127.0.0.1", port, allowInsecureAuth: true });

    await client.requestUpdate(false);
    await client.readNextUpdate(5000);
    expect(client.snapshot().rgba[12]).toBe(250); // (1,1) R=250

    await client.requestUpdate(true);
    const inc = await client.readNextUpdate(5000);
    expect(inc.rectCount).toBe(1);
    const snap = client.snapshot();
    expect(snap.rgba[12]).toBe(0); // (1,1) updated to green!
    expect(snap.rgba[13]).toBe(255);

    // Hold Cmd + left mouse button, then call releaseAllInputs()
    await client.sendKeyEvent(0xffe7, true);
    await client.sendPointerEvent(1, 1, 1);
    await client.releaseAllInputs();
    await new Promise((r) => setTimeout(r, 60));
    client.close();

    expect(keyEvents).toEqual([
      { down: true, keysym: 0xffe7 },
      { down: false, keysym: 0xffe7 },
    ]);
    expect(pointerEvents[pointerEvents.length - 1]?.mask).toBe(0);
  });
});
