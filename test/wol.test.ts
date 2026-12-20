import { describe, expect, it } from "vitest";
import { buildMagicPacket } from "../src/power/wol.js";

describe("Wake-on-LAN magic packet", () => {
  it("constructs exact 102-byte magic packet (6x 0xFF + 16x MAC)", () => {
    const pkt = buildMagicPacket("aa:bb:cc:dd:ee:ff");
    expect(pkt.length).toBe(102);
    expect(pkt.subarray(0, 6).equals(Buffer.alloc(6, 0xff))).toBe(true);
    const mac = Buffer.from([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]);
    for (let i = 0; i < 16; i++) {
      expect(pkt.subarray(6 + i * 6, 12 + i * 6).equals(mac)).toBe(true);
    }
  });

  it("rejects malformed MAC addresses", () => {
    expect(() => buildMagicPacket("not-a-mac")).toThrow(/Invalid MAC address/i);
  });
});
