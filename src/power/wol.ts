import { createSocket } from "node:dgram";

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

export async function sendWakeOnLan(options: {
  macAddress: string;
  broadcastAddress?: string;
  port?: number;
  count?: number;
}): Promise<{ packetsSent: number; broadcastAddress: string; port: number; macAddress: string }> {
  const packet = buildMagicPacket(options.macAddress);
  const broadcastAddress = options.broadcastAddress ?? "255.255.255.255";
  const port = options.port ?? 9;
  const count = Math.max(1, Math.min(5, options.count ?? 3));

  const sock = createSocket("udp4");
  try {
    await new Promise<void>((resolve, reject) => {
      sock.once("error", reject);
      sock.bind(0, () => {
        sock.setBroadcast(true);
        resolve();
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
    sock.close();
  }
}
