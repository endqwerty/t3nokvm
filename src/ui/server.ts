import { existsSync, readFileSync } from "node:fs";
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import {
  getAuditLogPath,
  getKillSwitchPath,
  getLeasesPath,
  getOwnerKeyPath,
  getOwnerPublicKeyPath,
  getSystemKillSwitchPath,
  loadConfig,
  resolveTarget,
} from "../config/store.js";
import {
  manageVirtualDisplay,
  performBrokeredUnlock,
} from "../macos/backends.js";
import { pullMacClipboard, pushMacClipboard } from "../macos/clipboard.js";
import { inspectMacHealth, recoverMacServices } from "../macos/health.js";
import { unlockKeychain } from "../macos/keychain.js";
import { inspectActivePrompts } from "../macos/prompts.js";
import { sendWakeOnLan } from "../power/wol.js";
import { keyNameToKeysym } from "../rfb/keysyms.js";
import { TargetSessionManager, type StreamFramePayload } from "../runtime/target-session.js";
import { AuditLogger } from "../security/audit.js";
import { OwnerSessionAuth } from "../security/owner-session.js";
import {
  ALL_CAPABILITIES,
  MAX_LEASE_MINUTES,
  PolicyEngine,
  parseScopedCapabilities,
  type Capability,
} from "../security/policy.js";
import { TargetExecutor } from "../transport/target.js";
import { renderHtml } from "./html.js";

export function isLoopbackHost(host: string): boolean {
  const normalized = host.trim().toLowerCase();
  return (
    normalized === "127.0.0.1" ||
    normalized === "::1" ||
    normalized === "[::1]" ||
    normalized === "localhost"
  );
}

async function readJsonBody(req: IncomingMessage): Promise<Record<string, unknown>> {
  const chunks: Buffer[] = [];
  for await (const c of req) {
    chunks.push(Buffer.isBuffer(c) ? c : Buffer.from(c));
  }
  const raw = Buffer.concat(chunks).toString("utf8").trim();
  if (!raw) return {};
  return JSON.parse(raw) as Record<string, unknown>;
}

function sendJson(res: ServerResponse, status: number, payload: unknown): void {
  const body = JSON.stringify(payload);
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
  });
  res.end(body);
}

function readRecentAudit(filePath: string, limit = 30): unknown[] {
  if (!existsSync(filePath)) return [];
  const lines = readFileSync(filePath, "utf8")
    .split(/\r?\n/)
    .filter(Boolean)
    .slice(-limit);
  return lines
    .map((l) => {
      try {
        return JSON.parse(l) as unknown;
      } catch {
        return null;
      }
    })
    .filter(Boolean)
    .reverse();
}

function browserKeyToKeysym(key: string): number | null {
  const map: Record<string, string> = {
    Enter: "return",
    Escape: "escape",
    Tab: "tab",
    Backspace: "backspace",
    Delete: "delete",
    ArrowLeft: "left",
    ArrowRight: "right",
    ArrowUp: "up",
    ArrowDown: "down",
    Home: "home",
    End: "end",
    PageUp: "pageup",
    PageDown: "pagedown",
    Meta: "cmd",
    Control: "ctrl",
    Alt: "alt",
    Shift: "shift",
    " ": "space",
  };
  try {
    if (key in map) return keyNameToKeysym(map[key]!);
    if (key.length === 1) return keyNameToKeysym(key);
    if (/^F([1-9]|1[0-2])$/.test(key)) return keyNameToKeysym(key.toLowerCase());
  } catch {
    return null;
  }
  return null;
}

export interface StartUiOptions {
  targetId?: string;
  host?: string;
  port?: number;
  ownerToken?: string;
  unsafeAllowNonLoopback?: boolean;
}

export async function startWebUiServer(options: StartUiOptions = {}): Promise<{
  url: string;
  authUrl: string;
  ownerToken: string;
  close: () => Promise<void>;
}> {
  const host = options.host ?? "127.0.0.1";
  if (!isLoopbackHost(host) && !options.unsafeAllowNonLoopback) {
    throw new Error(
      `Refusing to bind plain HTTP Web Console to non-loopback host "${host}". ` +
        `Bind to 127.0.0.1 / ::1 / localhost and tunnel via SSH (-L 4777:127.0.0.1:4777) or Tailscale Serve HTTPS, ` +
        `or pass --unsafe-allow-non-loopback explicitly to override.`,
    );
  }
  const port = options.port ?? 4777;
  const auth = new OwnerSessionAuth(options.ownerToken);
  const sessionManager = new TargetSessionManager();
  const sseClients = new Set<ServerResponse>();

  const getContext = () => {
    const config = loadConfig();
    const target = resolveTarget(config, options.targetId);
    const exec = new TargetExecutor(target);
    const policy = new PolicyEngine(
      config.policyMode,
      getKillSwitchPath(config),
      getLeasesPath(config),
      {
        systemKillSwitchFile: getSystemKillSwitchPath(config),
        ownerKeyFile: getOwnerKeyPath(config),
        ownerPublicKeyFile: getOwnerPublicKeyPath(config),
      },
    );
    const audit = new AuditLogger(getAuditLogPath(config));
    return { config, target, exec, policy, audit };
  };

  const server = createServer(async (req, res) => {
    try {
      const url = new URL(req.url ?? "/", `http://${host}:${port}`);

      // Owner token bootstrap: GET /?token=<ownerToken> sets HttpOnly cookie and strips token from URL
      if (req.method === "GET" && url.pathname === "/") {
        const qToken = url.searchParams.get("token");
        if (qToken && auth.verifyToken(qToken)) {
          res.writeHead(302, {
            Location: "/",
            "Set-Cookie": auth.makeCookieHeader(),
            "Cache-Control": "no-store",
          });
          res.end();
          return;
        }
        if (!auth.isAuthorized(req, url)) {
          res.writeHead(401, { "Content-Type": "text/plain; charset=utf-8" });
          res.end("Unauthorized: open the authenticated URL printed by `t3nokvm ui` (/?token=...).");
          return;
        }
        const { target } = getContext();
        res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
        res.end(renderHtml(target.id));
        return;
      }

      // Every /api/* route strictly requires independent owner authentication
      if (!auth.isAuthorized(req, url)) {
        sendJson(res, 401, {
          error: "Unauthorized: valid owner Bearer token or session cookie required.",
        });
        return;
      }

      const { config, target, exec, policy, audit } = getContext();

      if (req.method === "GET" && url.pathname === "/api/stream") {
        if (policy.isKilled()) {
          sendJson(res, 423, { error: "Kill switch active. Disengage kill switch to resume stream." });
          return;
        }
        res.writeHead(200, {
          "Content-Type": "text/event-stream",
          "Cache-Control": "no-cache",
          Connection: "keep-alive",
        });
        sseClients.add(res);
        const session = sessionManager.getOrCreate(target);

        const onFrame = (frame: StreamFramePayload) => {
          if (!res.writableEnded) {
            res.write(`event: frame\ndata: ${JSON.stringify(frame)}\n\n`);
          }
        };
        const onDisconnected = (msg: string) => {
          if (!res.writableEnded) {
            res.write(`event: status\ndata: disconnected (${msg})\n\n`);
          }
        };
        const onReconnecting = (ev: { attempt: number; delayMs: number }) => {
          if (!res.writableEnded) {
            res.write(`event: status\ndata: reconnecting (attempt #${ev.attempt} in ${Math.round(ev.delayMs / 1000)}s)...\n\n`);
          }
        };
        const onReconnected = () => {
          if (!res.writableEnded) {
            res.write(`event: status\ndata: reconnected\n\n`);
          }
        };
        session.on("frame", onFrame);
        session.on("disconnected", onDisconnected);
        session.on("reconnecting", onReconnecting);
        session.on("reconnected", onReconnected);

        const cached = session.getLastFrame();
        if (cached) onFrame(cached);
        void session.ensureConnected().catch((err) => {
          onDisconnected(err instanceof Error ? err.message : String(err));
        });

        req.on("close", () => {
          session.off("frame", onFrame);
          session.off("disconnected", onDisconnected);
          session.off("reconnecting", onReconnecting);
          session.off("reconnected", onReconnected);
          sseClients.delete(res);
        });
        return;
      }

      if (req.method === "GET" && url.pathname === "/api/status") {
        const session = sessionManager.getOrCreate(target);
        const [health, prompts] = await Promise.all([
          inspectMacHealth(exec).catch((e) => ({ error: String(e) })),
          inspectActivePrompts(exec).catch(() => ({ hasProtectedPrompt: false, prompts: [] })),
        ]);
        sendJson(res, 200, {
          target: target.id,
          policyMode: config.policyMode,
          killSwitchActive: policy.isKilled(),
          streamConnected: session.isActive(),
          activeLeases: policy.listActiveLeases(),
          health,
          prompts,
          audit: readRecentAudit(getAuditLogPath(config), 25),
        });
        return;
      }

      if (req.method === "GET" && url.pathname === "/api/frame") {
        if (policy.isKilled()) {
          sendJson(res, 423, { error: "Kill switch active." });
          return;
        }
        const session = sessionManager.getOrCreate(target);
        const frame = await session.snapshotNow();
        sendJson(res, 200, frame);
        return;
      }

      // Owner-authenticated kill/unkill/grant/revoke routes
      if (req.method === "POST" && url.pathname === "/api/grant") {
        const body = await readJsonBody(req);
        const rawMinutes = body["minutes"] === undefined ? 15 : Number(body["minutes"]);
        if (!Number.isFinite(rawMinutes) || rawMinutes <= 0) {
          sendJson(res, 400, { error: "minutes must be a positive number (max 60)." });
          return;
        }
        const minutes = Math.max(1, Math.min(MAX_LEASE_MINUTES, rawMinutes));

        let capabilities: Capability[];
        if (body["capabilities"] === undefined) {
          capabilities = ["protected-prompt"];
        } else {
          try {
            capabilities = parseScopedCapabilities(body["capabilities"]);
          } catch (err) {
            sendJson(res, 400, {
              error: err instanceof Error ? err.message : String(err),
              validCapabilities: ALL_CAPABILITIES,
            });
            return;
          }
        }

        const lease = policy.grantLease({
          capabilities,
          target: target.id,
          durationSeconds: Math.round(minutes * 60),
          grantedBy: "owner-ui",
          reason:
            typeof body["reason"] === "string" && body["reason"].trim()
              ? body["reason"].trim()
              : "Granted from authenticated t3nokvm web console",
        });
        sendJson(res, 200, {
          ok: true,
          message: `Granted ${minutes}m lease for [${capabilities.join(", ")}] (${lease.id})`,
          lease,
        });
        return;
      }

      if (req.method === "POST" && url.pathname === "/api/revoke") {
        policy.revokeAllLeases();
        sendJson(res, 200, { ok: true, message: "All agent leases revoked." });
        return;
      }

      if (req.method === "POST" && url.pathname === "/api/kill") {
        policy.engageKillSwitch("Owner engaged kill switch in t3nokvm web console");
        policy.revokeAllLeases();
        await sessionManager.killAll();
        for (const client of sseClients) {
          client.write("event: status\ndata: killed\n\n");
          client.end();
        }
        sseClients.clear();
        sendJson(res, 200, { ok: true, message: "Kill switch ENGAGED. All active streams and leases terminated." });
        return;
      }

      if (req.method === "POST" && url.pathname === "/api/unkill") {
        policy.disengageKillSwitch();
        sendJson(res, 200, { ok: true, message: "Kill switch disengaged." });
        return;
      }

      // Block all mutating/control actions immediately if kill switch is active
      if (policy.isKilled()) {
        sendJson(res, 423, { error: "Kill switch is active. Disengage kill switch first." });
        return;
      }

      if (req.method === "POST" && url.pathname === "/api/pointer") {
        const body = await readJsonBody(req);
        const session = sessionManager.getOrCreate(target);
        await session.pointer(Number(body["x"] ?? 0), Number(body["y"] ?? 0), Number(body["mask"] ?? 0));
        sendJson(res, 200, { ok: true });
        return;
      }

      if (req.method === "POST" && url.pathname === "/api/scroll") {
        const body = await readJsonBody(req);
        const session = sessionManager.getOrCreate(target);
        await session.scroll(Number(body["x"] ?? 0), Number(body["y"] ?? 0), Number(body["deltaY"] ?? 0));
        sendJson(res, 200, { ok: true });
        return;
      }

      if (req.method === "POST" && url.pathname === "/api/key-raw") {
        const body = await readJsonBody(req);
        const ks = browserKeyToKeysym(String(body["key"] ?? ""));
        if (ks !== null) {
          const session = sessionManager.getOrCreate(target);
          await session.keyEvent(ks, Boolean(body["down"]));
        }
        sendJson(res, 200, { ok: true });
        return;
      }

      if (req.method === "POST" && url.pathname === "/api/release-inputs") {
        const session = sessionManager.getOrCreate(target);
        await session.releaseAllInputs();
        sendJson(res, 200, { ok: true, message: "Released held keys and mouse buttons." });
        return;
      }

      if (req.method === "POST" && url.pathname === "/api/type") {
        const body = await readJsonBody(req);
        const text = String(body["text"] ?? "");
        const session = sessionManager.getOrCreate(target);
        audit.record({ actor: "owner-ui", target: target.id, action: "ui_type", capability: "input", decision: "allow", metadata: { length: text.length } });
        await session.typeText(text);
        if (body["pressEnter"]) await session.pressShortcut("return");
        sendJson(res, 200, { ok: true, message: `Typed ${text.length} chars` });
        return;
      }

      if (req.method === "POST" && url.pathname === "/api/key") {
        const body = await readJsonBody(req);
        const shortcut = String(body["shortcut"] ?? "return");
        const session = sessionManager.getOrCreate(target);
        await session.pressShortcut(shortcut);
        sendJson(res, 200, { ok: true, message: `Sent ${shortcut}` });
        return;
      }

      if (req.method === "POST" && url.pathname === "/api/unlock-session") {
        audit.record({ actor: "owner-ui", target: target.id, action: "ui_unlock_session", capability: "unlock-session", decision: "allow" });
        const out = await performBrokeredUnlock(exec, { wakeDisplay: false, backend: "rfb", requireProtectedTarget: true });
        sendJson(res, 200, { ok: true, message: out.details });
        return;
      }

      if (req.method === "POST" && url.pathname === "/api/recover-pboard") {
        const out = await recoverMacServices(exec, { restartPboard: true });
        sendJson(res, 200, { ok: out.warnings.length === 0, message: [...out.recovered, ...out.warnings].join("; ") });
        return;
      }

      if (req.method === "POST" && url.pathname === "/api/unlock-keychain") {
        const out = await unlockKeychain(exec);
        sendJson(res, 200, { ok: out.unlocked, message: out.message });
        return;
      }

      if (req.method === "POST" && url.pathname === "/api/clipboard/pull") {
        const out = await pullMacClipboard(exec);
        audit.record({ actor: "owner-ui", target: target.id, action: "ui_clipboard_pull", capability: "clipboard", decision: "allow", metadata: { length: out.text.length } });
        sendJson(res, 200, { ok: true, text: out.text, message: `Pulled ${out.text.length} chars from Mac clipboard` });
        return;
      }

      if (req.method === "POST" && url.pathname === "/api/clipboard/push") {
        const body = await readJsonBody(req);
        const text = String(body["text"] ?? "");
        const out = await pushMacClipboard(exec, text);
        audit.record({ actor: "owner-ui", target: target.id, action: "ui_clipboard_push", capability: "clipboard", decision: "allow", metadata: { bytes: out.byteLength } });
        sendJson(res, 200, { ok: true, message: `Pushed ${out.byteLength} bytes to Mac clipboard` });
        return;
      }

      if (req.method === "POST" && url.pathname === "/api/virtual-display") {
        const body = await readJsonBody(req);
        const action = body["action"] === "stop" ? "stop" : "start";
        const out = await manageVirtualDisplay(exec, action, {
          width: Number(body["width"] ?? 1920),
          height: Number(body["height"] ?? 1080),
          hiDpi: body["hiDpi"] !== false,
        });
        sendJson(res, 200, { ok: out.ok, message: out.output });
        return;
      }

      if (req.method === "POST" && url.pathname === "/api/wol") {
        if (!target.macAddress) {
          sendJson(res, 400, { error: `No macAddress configured for target "${target.id}".` });
          return;
        }
        const out = await sendWakeOnLan({
          macAddress: target.macAddress,
          broadcastAddress: target.wolBroadcastAddress,
        });
        sendJson(res, 200, { ok: true, message: `Sent ${out.packetsSent} Wake-on-LAN magic packets to ${out.macAddress}` });
        return;
      }

      sendJson(res, 404, { error: "Not found" });
    } catch (err) {
      sendJson(res, 500, { error: err instanceof Error ? err.message : String(err) });
    }
  });

  await new Promise<void>((resolve) => server.listen(port, host, resolve));
  const addr = server.address();
  const actualPort = typeof addr === "object" && addr ? addr.port : port;
  const baseUrl = `http://${host}:${actualPort}`;
  const authUrl = `${baseUrl}/?token=${encodeURIComponent(auth.token)}`;

  return {
    url: baseUrl,
    authUrl,
    ownerToken: auth.token,
    close: async () => {
      for (const c of sseClients) c.end();
      sseClients.clear();
      await sessionManager.killAll();
      await new Promise<void>((resolve, reject) =>
        server.close((e) => (e ? reject(e) : resolve())),
      );
    },
  };
}
