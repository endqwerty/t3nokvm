import { createDecipheriv, createHash, randomBytes } from "node:crypto";
import { describe, expect, it } from "vitest";
import {
  bigIntToFixedBytes,
  bytesToBigInt,
  computeAppleARDAuth,
  modPow,
} from "../src/rfb/auth-apple-dh.js";

// RFC 3526 1536-bit MODP prime (192 bytes) for realistic DH verification
const MODP_1536_HEX =
  "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1" +
  "29024E088A67CC74020BBEA63B139B22514A08798E3404DD" +
  "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245" +
  "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED" +
  "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D" +
  "C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F" +
  "83655D23DCA3AD961C62F356208552BB9ED529077096966D" +
  "670C354E4ABC9804F1746C08CA237327FFFFFFFFFFFFFFFF";

function serverVerifyARD(
  generator: number,
  prime: Buffer,
  serverPriv: bigint,
  payload: Buffer,
): { username: string; password: string } {
  const keyLength = prime.length;
  const p = bytesToBigInt(prime);
  const ciphertext = payload.subarray(0, 128);
  const clientPubBuf = payload.subarray(128, 128 + keyLength);
  const clientPub = bytesToBigInt(clientPubBuf);

  const shared = modPow(clientPub, serverPriv, p);
  const sharedBuf = bigIntToFixedBytes(shared, keyLength);
  const aesKey = createHash("md5").update(sharedBuf).digest();

  const decipher = createDecipheriv("aes-128-ecb", aesKey, null);
  decipher.setAutoPadding(false);
  const plain = Buffer.concat([decipher.update(ciphertext), decipher.final()]);

  const userBlock = plain.subarray(0, 64);
  const passBlock = plain.subarray(64, 128);
  const userEnd = userBlock.indexOf(0);
  const passEnd = passBlock.indexOf(0);

  return {
    username: userBlock.subarray(0, userEnd >= 0 ? userEnd : 64).toString("utf8"),
    password: passBlock.subarray(0, passEnd >= 0 ? passEnd : 64).toString("utf8"),
  };
}

describe("Apple RFB Security Type 30 (Diffie-Hellman + AES-128-ECB)", () => {
  it.each([2, 5])("round-trips credentials with generator %i", (generator) => {
    const prime = Buffer.from(MODP_1536_HEX, "hex");
    const p = bytesToBigInt(prime);
    const serverPriv = (bytesToBigInt(randomBytes(prime.length)) % (p - 2n)) + 2n;
    const serverPub = bigIntToFixedBytes(modPow(BigInt(generator), serverPriv, p), prime.length);

    const auth = computeAppleARDAuth(
      { generator, keyLength: prime.length, prime, serverPublicKey: serverPub },
      "omar-mac",
      "s3cr3t!Pass#2026",
    );

    expect(auth.ciphertext.length).toBe(128);
    expect(auth.clientPublicKey.length).toBe(prime.length);
    expect(auth.payload.length).toBe(128 + prime.length);

    const decoded = serverVerifyARD(generator, prime, serverPriv, auth.payload);
    expect(decoded.username).toBe("omar-mac");
    expect(decoded.password).toBe("s3cr3t!Pass#2026");
  });

  it("throws on mismatched prime/keyLength", () => {
    expect(() =>
      computeAppleARDAuth(
        {
          generator: 2,
          keyLength: 16,
          prime: Buffer.alloc(8, 1),
          serverPublicKey: Buffer.alloc(16, 1),
        },
        "user",
        "pass",
      ),
    ).toThrow(/length mismatch/i);
  });

  it("rejects out-of-range DH parameters and oversized credentials", () => {
    const prime = Buffer.from(MODP_1536_HEX, "hex");
    expect(() =>
      computeAppleARDAuth(
        {
          generator: 1,
          keyLength: prime.length,
          prime,
          serverPublicKey: Buffer.alloc(prime.length, 2),
        },
        "user",
        "pass",
      ),
    ).toThrow(/generator out of range/i);
    expect(() =>
      computeAppleARDAuth(
        {
          generator: 2,
          keyLength: prime.length,
          prime,
          serverPublicKey: Buffer.alloc(prime.length, 1).fill(0, 0, prime.length - 1),
        },
        "user",
        "pass",
      ),
    ).toThrow(/server public key/i);
    const serverPub = bigIntToFixedBytes(5n, prime.length);
    expect(() =>
      computeAppleARDAuth(
        { generator: 5, keyLength: prime.length, prime, serverPublicKey: serverPub },
        "user",
        "p".repeat(64),
      ),
    ).toThrow(/exceeds 63/i);
  });
});
