import { createSocket } from "node:dgram";
import { isIPv4 } from "node:net";

export function buildMagicPacket(macAddress: string): Buffer {
  const hex = macAddress.replace(/[:-]/g, "").trim();
  if (!/^[0-9a-fA-F]{12}$/.test(hex)) {
    throw new Error(`Invalid MAC address: "${macAddress}" (expected AA:BB:CC:DD:EE:FF)`);
  }
  const macBytes = Buffer.from(hex, "hex");
  const header = Buffer.alloc(6, 0xff);
  const repeats = Array.from({ length: 16 }, () => macBytes);
  return Buffer.concat([header, ...repeats]);
}

function validateBroadcastAddress(address: string): void {
  if (typeof address !== "string" || !isIPv4(address)) {
    throw new Error(
      `Invalid Wake-on-LAN broadcast address: "${String(address)}" (expected an IPv4 address).`,
    );
  }
  const octets = address.split(".").map((part) => Number(part));
  const [first, second] = octets;
  if (
    address === "0.0.0.0" ||
    first === 127 ||
    (first === 169 && second === 254) ||
    (first !== undefined && first >= 224 && first <= 239)
  ) {
    throw new Error(`Wake-on-LAN broadcast address "${address}" is not an allowed destination.`);
  }
}

export async function sendWakeOnLan(options: {
  macAddress: string;
  broadcastAddress?: string;
  port?: number;
  count?: number;
}): Promise<{ packetsSent: number; broadcastAddress: string; port: number; macAddress: string }> {
  const packet = buildMagicPacket(options.macAddress);
  const broadcastAddress = options.broadcastAddress ?? "255.255.255.255";
  validateBroadcastAddress(broadcastAddress);
  const port = options.port ?? 9;
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error(`Invalid Wake-on-LAN port: ${String(port)} (expected 1..65535).`);
  }
  const rawCount = options.count ?? 3;
  if (!Number.isFinite(rawCount)) {
    throw new Error(`Invalid Wake-on-LAN packet count: ${String(rawCount)}.`);
  }
  const count = Math.max(1, Math.min(5, Math.trunc(rawCount)));

  const sock = createSocket("udp4");
  try {
    await new Promise<void>((resolve, reject) => {
      sock.once("error", reject);
      sock.bind(0, () => {
        try {
          sock.setBroadcast(true);
          resolve();
        } catch (err) {
          reject(err instanceof Error ? err : new Error(String(err)));
        }
      });
    });

    for (let i = 0; i < count; i++) {
      await new Promise<void>((resolve, reject) => {
        sock.send(packet, port, broadcastAddress, (err) => {
          if (err) reject(err);
          else resolve();
        });
      });
      if (i + 1 < count) {
        await new Promise((r) => setTimeout(r, 100));
      }
    }

    return {
      packetsSent: count,
      broadcastAddress,
      port,
      macAddress: options.macAddress,
    };
  } finally {
    try {
      sock.close();
    } catch {
      // Socket already closed.
    }
  }
}
