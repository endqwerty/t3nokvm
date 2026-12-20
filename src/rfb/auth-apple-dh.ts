import { createCipheriv, createHash, randomBytes } from "node:crypto";

export function bytesToBigInt(buf: Uint8Array): bigint {
  let result = 0n;
  for (const byte of buf) {
    result = (result << 8n) | BigInt(byte);
  }
  return result;
}

export function bigIntToFixedBytes(value: bigint, length: number): Buffer {
  if (value < 0n) {
    throw new Error("Cannot encode negative BigInt to unsigned bytes");
  }
  const out = Buffer.alloc(length, 0);
  let remaining = value;
  for (let i = length - 1; i >= 0; i--) {
    out[i] = Number(remaining & 0xffn);
    remaining >>= 8n;
  }
  if (remaining !== 0n) {
    throw new Error(`BigInt value overflows ${length} bytes`);
  }
  return out;
}

export function modPow(base: bigint, exponent: bigint, modulus: bigint): bigint {
  if (modulus <= 0n) {
    throw new Error(`Invalid DH modulus: must be > 0`);
  }
  if (exponent < 0n) {
    throw new Error(`Invalid DH exponent: must be >= 0`);
  }
  if (modulus === 1n) return 0n;
  let result = 1n;
  let b = base % modulus;
  let e = exponent;
  while (e > 0n) {
    if ((e & 1n) === 1n) {
      result = (result * b) % modulus;
    }
    e >>= 1n;
    b = (b * b) % modulus;
  }
  return result;
}

export interface AppleDHChallenge {
  generator: number;
  keyLength: number;
  prime: Buffer;
  serverPublicKey: Buffer;
}

export interface AppleDHResponse {
  ciphertext: Buffer;
  clientPublicKey: Buffer;
  /** Exact wire payload: 128-byte AES-128-ECB ciphertext followed by keyLength-byte client DH pubkey */
  payload: Buffer;
}

export function computeAppleARDAuth(
  challenge: AppleDHChallenge,
  username: string,
  password: string,
  clientPrivateKey?: Buffer,
): AppleDHResponse {
  const { generator, keyLength, prime, serverPublicKey } = challenge;
  if (!Number.isInteger(keyLength) || keyLength <= 0 || keyLength > 1024) {
    throw new Error(`Apple ARD DH invalid keyLength: ${keyLength}`);
  }
  if (prime.length !== keyLength || serverPublicKey.length !== keyLength) {
    throw new Error(
      `Apple ARD DH length mismatch: keyLength=${keyLength}, prime=${prime.length}, serverPub=${serverPublicKey.length}`,
    );
  }

  const g = BigInt(generator);
  const p = bytesToBigInt(prime);
  const serverPub = bytesToBigInt(serverPublicKey);
  if (p <= 3n) {
    throw new Error("Apple ARD DH prime must be > 3");
  }
  if (g < 2n || g >= p) {
    throw new Error(`Apple ARD DH generator out of range: ${generator}`);
  }
  if (serverPub < 2n || serverPub > p - 2n) {
    throw new Error("Apple ARD DH server public key is out of valid range");
  }

  const privBytes = clientPrivateKey ?? randomBytes(keyLength);
  let a = bytesToBigInt(privBytes) % (p - 2n);
  if (a < 2n) a += 2n;

  const clientPubBig = modPow(g, a, p);
  const sharedSecretBig = modPow(serverPub, a, p);

  const clientPublicKey = bigIntToFixedBytes(clientPubBig, keyLength);
  const sharedSecret = bigIntToFixedBytes(sharedSecretBig, keyLength);

  // Per libvncserver HandleARDAuth / Apple RFB Type 30: AES-128 key = MD5(sharedSecret)
  const aesKey = createHash("md5").update(sharedSecret).digest();

  // 128-byte plaintext block: { username[64], password[64] } null-terminated + random padding
  const userpass = randomBytes(128);
  const userBuf = Buffer.from(username, "utf8");
  const passBuf = Buffer.from(password, "utf8");
  if (userBuf.length > 63) {
    throw new Error(`Apple ARD username exceeds 63 UTF-8 bytes (${userBuf.length})`);
  }
  if (passBuf.length > 63) {
    throw new Error(`Apple ARD password exceeds 63 UTF-8 bytes (${passBuf.length})`);
  }

  userBuf.copy(userpass, 0);
  userpass[userBuf.length] = 0x00;

  passBuf.copy(userpass, 64);
  userpass[64 + passBuf.length] = 0x00;

  const cipher = createCipheriv("aes-128-ecb", aesKey, null);
  cipher.setAutoPadding(false);
  const ciphertext = Buffer.concat([cipher.update(userpass), cipher.final()]);

  return {
    ciphertext,
    clientPublicKey,
    payload: Buffer.concat([ciphertext, clientPublicKey]),
  };
}
