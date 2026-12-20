import type { PowerPlugConfig } from "../config/schema.js";
import { resolveSecret } from "../security/secrets.js";

export interface PowerCycleResult {
  provider: string;
  ok: boolean;
  message: string;
  cooldownUntil: string;
}

const lastCycleByTarget = new Map<string, number>();

/**
 * Optional hardware-free-KVM smart-plug power cycle adapters (Shelly Gen2, Tasmota,
 * Home Assistant, Generic HTTPS). Uses device-side auto-return timers where available
 * so the Mac powers back on even if the controlling host disconnects mid-cycle.
 * Note: Cannot force-reboot a battery-powered MacBook while its battery is charged;
 * intended for AC-powered Mac mini / Mac Studio / Mac Pro hosts with `pmset autorestart 1`.
 */
export async function executePowerCycle(
  targetId: string,
  plug: PowerPlugConfig,
  options: { offSeconds?: number; cooldownSeconds?: number } = {},
): Promise<PowerCycleResult> {
  const cooldownMs = (options.cooldownSeconds ?? 120) * 1000;
  const now = Date.now();
  const prev = lastCycleByTarget.get(targetId) ?? 0;
  if (now - prev < cooldownMs) {
    const remaining = Math.ceil((cooldownMs - (now - prev)) / 1000);
    throw new Error(
      `Power-cycle cooldown active for target "${targetId}" (${remaining}s remaining).`,
    );
  }

  const offSeconds = Math.max(3, Math.min(30, options.offSeconds ?? 5));
  const authToken = plug.authTokenRef
    ? resolveSecret(plug.authTokenRef, `smart plug auth token for ${targetId}`)
    : undefined;

  let res: Response;
  if (plug.provider === "shelly-gen2") {
    // Shelly Gen2 RPC: Switch.Set with toggle_after turns OFF then automatically back ON device-side!
    const switchId = plug.switchId ?? 0;
    const endpoint = `${plug.url.replace(/\/$/, "")}/rpc/Switch.Set`;
    res = await fetch(endpoint, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        ...(authToken ? { Authorization: `Bearer ${authToken}` } : {}),
      },
      body: JSON.stringify({ id: switchId, on: false, toggle_after: offSeconds }),
    });
  } else if (plug.provider === "tasmota") {
    // Tasmota Backlog: Power Off -> Delay (in 0.1s ticks) -> Power On (device-side!)
    const ticks = offSeconds * 10;
    const cmnd = encodeURIComponent(`Backlog Power1 0; Delay ${ticks}; Power1 1`);
    const endpoint = `${plug.url.replace(/\/$/, "")}/cm?cmnd=${cmnd}`;
    res = await fetch(endpoint, {
      method: "GET",
      headers: authToken ? { Authorization: `Bearer ${authToken}` } : {},
    });
  } else if (plug.provider === "home-assistant") {
    if (!plug.entityId) {
      throw new Error("Home Assistant power provider requires entityId (e.g. script.cycle_mac_mini).");
    }
    const domain = plug.entityId.split(".")[0] ?? "script";
    const service = domain === "script" ? "turn_on" : "toggle";
    const endpoint = `${plug.url.replace(/\/$/, "")}/api/services/${domain}/${service}`;
    res = await fetch(endpoint, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        ...(authToken ? { Authorization: `Bearer ${authToken}` } : {}),
      },
      body: JSON.stringify({ entity_id: plug.entityId }),
    });
  } else {
    // generic-http webhook
    res = await fetch(plug.url, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        ...(authToken ? { Authorization: `Bearer ${authToken}` } : {}),
      },
      body: JSON.stringify({ target: targetId, action: "power-cycle", offSeconds }),
    });
  }

  const bodyText = await res.text().catch(() => "");
  if (!res.ok) {
    throw new Error(
      `Power provider "${plug.provider}" failed (HTTP ${res.status}): ${bodyText.slice(0, 200)}`,
    );
  }

  lastCycleByTarget.set(targetId, now);
  return {
    provider: plug.provider,
    ok: true,
    message: `Triggered ${plug.provider} power cycle (${offSeconds}s off, auto-restore).`,
    cooldownUntil: new Date(now + cooldownMs).toISOString(),
  };
}
