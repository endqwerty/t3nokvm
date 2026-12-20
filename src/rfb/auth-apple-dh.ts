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

const MIN_APPLE_DH_KEY_LENGTH = 128;
const MAX_APPLE_DH_KEY_LENGTH = 512;
const MIN_APPLE_DH_PRIME = 1n << 1023n;
const MAX_CREDENTIAL_BYTES = 63;

function validateAppleDhParameters(
  generator: number,
  keyLength: number,
  prime: Buffer,
  serverPublicKey: Buffer,
): { g: bigint; p: bigint; serverPub: bigint } {
  if (prime.length !== keyLength || serverPublicKey.length !== keyLength) {
    throw new Error(
      `Apple ARD DH length mismatch: keyLength=${keyLength}, prime=${prime.length}, serverPub=${serverPublicKey.length}`,
    );
  }
  if (
    !Number.isInteger(keyLength) ||
    keyLength < MIN_APPLE_DH_KEY_LENGTH ||
    keyLength > MAX_APPLE_DH_KEY_LENGTH
  ) {
    throw new Error(
      `Apple ARD DH keyLength mismatch: ${keyLength} is outside the supported range ${MIN_APPLE_DH_KEY_LENGTH}..${MAX_APPLE_DH_KEY_LENGTH}.`,
    );
  }
  if (generator !== 2 && generator !== 5) {
    throw new Error(`Apple ARD DH generator ${generator} is not allowed (expected 2 or 5).`);
  }
  const p = bytesToBigInt(prime);
  if ((p & 1n) === 0n || p < MIN_APPLE_DH_PRIME) {
    throw new Error(
      "Apple ARD DH prime is too small or invalid (must be odd and at least 1024 bits).",
    );
  }
  const serverPub = bytesToBigInt(serverPublicKey);
  if (serverPub <= 1n || serverPub >= p - 1n) {
    throw new Error("Apple ARD DH server public key is out of range.");
  }
  return { g: BigInt(generator), p, serverPub };
}

export function computeAppleARDAuth(
  challenge: AppleDHChallenge,
  username: string,
  password: string,
  clientPrivateKey?: Buffer,
): AppleDHResponse {
  const { generator, keyLength, prime, serverPublicKey } = challenge;
  const { g, p, serverPub } = validateAppleDhParameters(
    generator,
    keyLength,
    prime,
    serverPublicKey,
  );

  const userBuf = Buffer.from(username, "utf8");
  const passBuf = Buffer.from(password, "utf8");
  if (userBuf.length > MAX_CREDENTIAL_BYTES) {
    throw new Error(
      `Apple ARD username exceeds the ${MAX_CREDENTIAL_BYTES}-byte UTF-8 protocol field limit.`,
    );
  }
  if (passBuf.length > MAX_CREDENTIAL_BYTES) {
    throw new Error(
      `Apple ARD password exceeds the ${MAX_CREDENTIAL_BYTES}-byte UTF-8 protocol field limit.`,
    );
  }

  const privBytes = clientPrivateKey ?? randomBytes(keyLength);
  let a = bytesToBigInt(privBytes) % (p - 2n);
  if (a < 2n) a += 2n;

  const clientPubBig = modPow(g, a, p);
  if (clientPubBig <= 1n || clientPubBig >= p - 1n) {
    throw new Error("Apple ARD DH client public key is out of range.");
  }
  const sharedSecretBig = modPow(serverPub, a, p);
  if (sharedSecretBig <= 1n || sharedSecretBig >= p - 1n) {
    throw new Error("Apple ARD DH shared secret is out of range.");
  }

  const clientPublicKey = bigIntToFixedBytes(clientPubBig, keyLength);
  const sharedSecret = bigIntToFixedBytes(sharedSecretBig, keyLength);

  // Per libvncserver HandleARDAuth / Apple RFB Type 30: AES-128 key = MD5(sharedSecret)
  const aesKey = createHash("md5").update(sharedSecret).digest();

  // 128-byte plaintext block: { username[64], password[64] } null-terminated + random padding
  const userpass = randomBytes(128);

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
