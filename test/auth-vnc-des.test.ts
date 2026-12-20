import { describe, expect, it } from "vitest";
import { computeVncDesResponse } from "../src/rfb/auth-vnc-des.js";

describe("RFC 6143 VNC DES Authentication (Security Type 2)", () => {
  it("produces deterministic 16-byte response matching known RFC 6143 DES test vector", () => {
    // Standard DES known vector with bit-reversed key:
    // Plaintext 0x00..00 with empty password (all-zero key) -> 0x8CA64DE9C1B123A7 per block
    const challenge = Buffer.alloc(16, 0x00);
    const resp = computeVncDesResponse(challenge, "");
    expect(resp.toString("hex")).toBe("8ca64de9c1b123a78ca64de9c1b123a7");
  });

  it("matches non-zero FIPS 46-3 DES vector using latin1 password bytes", () => {
    const challenge = Buffer.from("0123456789abcdef0123456789abcdef", "hex");
    const pw = Buffer.from("c82cea9ed93dfb8f", "hex").toString("latin1");
    const resp = computeVncDesResponse(challenge, pw);
    expect(resp.toString("hex")).toBe("85e813540f0ab40585e813540f0ab405");
  });

  it("differs when password changes and truncates beyond 8 bytes per RFC 6143", () => {
    const challenge = Buffer.from("0123456789abcdef0123456789abcdef", "hex");
    const a = computeVncDesResponse(challenge, "12345678");
    const b = computeVncDesResponse(challenge, "12345678EXTRA");
    const c = computeVncDesResponse(challenge, "87654321");
    expect(a.equals(b)).toBe(true);
    expect(a.equals(c)).toBe(false);
  });
});
