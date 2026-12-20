import { closeSync, existsSync, openSync, readSync, statSync } from "node:fs";
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import {
  getAuditLogPath,
  getKillSwitchPath,
  getLeasesPath,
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
import { PolicyEngine, type Capability } from "../security/policy.js";
import { TargetExecutor } from "../transport/target.js";
import { renderHtml } from "./html.js";

const ALL_CAPS: Capability[] = [
  "observe",
  "input",
  "protected-prompt",
  "unlock-session",
  "keychain",
  "filevault",
  "service-recovery",
  "virtual-display",
  "clipboard",
  "power-cycle",
];

const MAX_BODY_BYTES = 1024 * 1024;
const AUDIT_TAIL_BYTES = 64 * 1024;
const SSE_HEARTBEAT_MS = 25_000;

class HttpError extends Error {
  constructor(
    public readonly status: number,
    message: string,
  ) {
    super(message);
  }
}

async function readJsonBody(req: IncomingMessage): Promise<Record<string, unknown>> {
  const chunks: Buffer[] = [];
  let total = 0;
  for await (const c of req) {
    const buf = Buffer.isBuffer(c) ? c : Buffer.from(c);
    total += buf.length;
    if (total > MAX_BODY_BYTES) {
      throw new HttpError(413, `Request body exceeds ${MAX_BODY_BYTES} byte limit.`);
    }
    chunks.push(buf);
  }
  const raw = Buffer.concat(chunks).toString("utf8").trim();
  if (!raw) return {};

  const contentType = String(req.headers["content-type"] ?? "").toLowerCase();
  const hasBearer =
    typeof req.headers["authorization"] === "string" &&
    req.headers["authorization"].startsWith("Bearer ");
  if (!hasBearer && !contentType.includes("application/json")) {
    throw new HttpError(415, "Content-Type must be application/json.");
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw new HttpError(400, "Malformed JSON request body.");
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new HttpError(400, "Request body must be a JSON object.");
  }
  return parsed as Record<string, unknown>;
}

function requireFiniteNumber(
  value: unknown,
  label: string,
  fallback?: number,
): number {
  const candidate = value === undefined && fallback !== undefined ? fallback : value;
  const num = Number(candidate);
  if (!Number.isFinite(num)) {
    throw new HttpError(400, `Invalid ${label}: expected a finite number.`);
  }
  return num;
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
  const size = statSync(filePath).size;
  if (size === 0) return [];
  const readSize = Math.min(size, AUDIT_TAIL_BYTES);
  const start = size - readSize;
  const buf = Buffer.alloc(readSize);
  const fd = openSync(filePath, "r");
  try {
    readSync(fd, buf, 0, readSize, start);
  } finally {
    closeSync(fd);
  }
  const text = buf.toString("utf8");
  const lines = text.split(/\r?\n/);
  if (start > 0) lines.shift();
  return lines
    .filter(Boolean)
    .slice(-limit)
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

const EXTRA_KEYSYMS: Record<string, number> = {
  CapsLock: 0xffe5,
  Insert: 0xff63,
  F13: 0xffca,
  F14: 0xffcb,
  F15: 0xffcc,
  F16: 0xffcd,
  F17: 0xffce,
  F18: 0xffcf,
  F19: 0xffd0,
  F20: 0xffd1,
};

function browserKeyToKeysym(key: string): number | null {
  if (key in EXTRA_KEYSYMS) return EXTRA_KEYSYMS[key]!;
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

function formatUrlHost(host: string): string {
  return host.includes(":") && !host.startsWith("[") ? `[${host}]` : host;
}

function isAllowedHostHeader(hostHeader: string | undefined, boundHost: string, boundPort: number): boolean {
  if (!hostHeader) return false;
  const trimmed = hostHeader.trim().toLowerCase();
  if (!trimmed || trimmed.includes("/") || trimmed.includes("@")) return false;
  let parsed: URL;
  try {
    parsed = new URL(`http://${trimmed}`);
  } catch {
    return false;
  }
  const effectivePort = parsed.port ? Number(parsed.port) : 80;
  if (effectivePort !== boundPort) return false;
  const reqHost = parsed.hostname.toLowerCase();

  const normalizedBind = boundHost.toLowerCase();
  if (normalizedBind === "0.0.0.0" || normalizedBind === "::" || normalizedBind === "[::]") {
    return true;
  }
  const isLoopbackBind =
    normalizedBind === "127.0.0.1" ||
    normalizedBind === "localhost" ||
    normalizedBind === "::1" ||
    normalizedBind === "[::1]";
  if (isLoopbackBind) {
    return reqHost === "127.0.0.1" || reqHost === "localhost" || reqHost === "[::1]";
  }
  return reqHost === formatUrlHost(normalizedBind);
}

function verifyCookiePostOrigin(req: IncomingMessage, boundHost: string, boundPort: number): void {
  const authHeader = req.headers["authorization"];
  if (typeof authHeader === "string" && authHeader.startsWith("Bearer ")) {
    return;
  }
  const hostHeader = typeof req.headers["host"] === "string" ? req.headers["host"] : undefined;
  if (!isAllowedHostHeader(hostHeader, boundHost, boundPort)) {
    throw new HttpError(403, "Forbidden: invalid Host header.");
  }
  const origin = req.headers["origin"];
  const expectedOrigin = `http://${hostHeader!.trim().toLowerCase()}`;
  if (typeof origin !== "string" || origin.trim().toLowerCase() !== expectedOrigin) {
    throw new HttpError(403, "Forbidden: cross-origin cookie request rejected.");
  }
}

export interface StartUiOptions {
  targetId?: string;
  host?: string;
  port?: number;
  ownerToken?: string;
}

export async function startWebUiServer(options: StartUiOptions = {}): Promise<{
  url: string;
  authUrl: string;
  ownerToken: string;
  close: () => Promise<void>;
}> {
  const host = options.host ?? "127.0.0.1";
  const port = options.port ?? 4777;
  let actualPort = port;
  const auth = new OwnerSessionAuth(options.ownerToken);
  const sessionManager = new TargetSessionManager();
  const sseClients = new Map<ServerResponse, string>();

  const countClientsForTarget = (targetId: string): number => {
    let n = 0;
    for (const id of sseClients.values()) {
      if (id === targetId) n += 1;
    }
    return n;
  };

  const getContext = () => {
    const config = loadConfig();
    const target = resolveTarget(config, options.targetId);
    const exec = new TargetExecutor(target);
    const policy = new PolicyEngine(
      config.policyMode,
      getKillSwitchPath(config),
      getLeasesPath(config),
    );
    const audit = new AuditLogger(getAuditLogPath(config));
    return { config, target, exec, policy, audit };
  };

  const safeWriteSse = (client: ServerResponse, chunk: string) => {
    if (!client.writableEnded && !client.destroyed) {
      try {
        client.write(chunk);
      } catch {}
    }
  };

  const server = createServer(async (req, res) => {
    try {
      let url: URL;
      try {
        url = new URL(req.url ?? "/", `http://${formatUrlHost(host)}:${actualPort}`);
      } catch {
        throw new HttpError(400, "Malformed request URL.");
      }

      if (req.method === "GET" && url.pathname === "/") {
        const qToken = url.searchParams.get("token");
        if (qToken && auth.verifyToken(qToken)) {
          res.writeHead(302, {
            Location: "/",
            "Set-Cookie": auth.makeCookieHeader(),
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "no-referrer",
          });
          res.end();
          return;
        }
        if (!auth.isAuthorized(req, url)) {
          res.writeHead(401, {
            "Content-Type": "text/plain; charset=utf-8",
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff",
          });
          res.end("Unauthorized: open the authenticated URL printed by `t3nokvm ui` (/?token=...).");
          return;
        }
        const { target } = getContext();
        res.writeHead(200, {
          "Content-Type": "text/html; charset=utf-8",
          "Cache-Control": "no-store",
          "X-Content-Type-Options": "nosniff",
          "Referrer-Policy": "no-referrer",
        });
        res.end(renderHtml(target.id));
        return;
      }

      if (!auth.isAuthorized(req, url, { allowQueryToken: false })) {
        sendJson(res, 401, {
          error: "Unauthorized: valid owner Bearer token or session cookie required.",
        });
        return;
      }

      if (req.method === "POST") {
        verifyCookiePostOrigin(req, host, actualPort);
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
        sseClients.set(res, target.id);
        const session = sessionManager.getOrCreate(target);
        session.setMaxListeners(50);

        const onFrame = (frame: StreamFramePayload) => {
          safeWriteSse(res, `event: frame\ndata: ${JSON.stringify(frame)}\n\n`);
        };
        const onDisconnected = (msg: string) => {
          const clean = msg.replace(/\r?\n/g, " ");
          safeWriteSse(res, `event: status\ndata: disconnected (${clean})\n\n`);
        };
        const onReconnecting = (ev: { attempt: number; delayMs: number }) => {
          safeWriteSse(
            res,
            `event: status\ndata: reconnecting (attempt #${ev.attempt} in ${Math.round(ev.delayMs / 1000)}s)...\n\n`,
          );
        };
        const onReconnected = () => {
          safeWriteSse(res, `event: status\ndata: reconnected\n\n`);
        };
        const heartbeat = setInterval(() => {
          safeWriteSse(res, ": ping\n\n");
        }, SSE_HEARTBEAT_MS);
        heartbeat.unref();

        let cleaned = false;
        const cleanup = () => {
          if (cleaned) return;
          cleaned = true;
          clearInterval(heartbeat);
          session.off("frame", onFrame);
          session.off("disconnected", onDisconnected);
          session.off("reconnecting", onReconnecting);
          session.off("reconnected", onReconnected);
          sseClients.delete(res);
          if (countClientsForTarget(target.id) === 0) {
            void session.releaseAllInputs().catch(() => {});
          }
        };

        session.on("frame", onFrame);
        session.on("disconnected", onDisconnected);
        session.on("reconnecting", onReconnecting);
        session.on("reconnected", onReconnected);
        res.on("close", cleanup);
        res.on("error", cleanup);

        const cached = session.getLastFrame();
        if (cached) onFrame(cached);
        void session.ensureConnected().catch((err) => {
          onDisconnected(err instanceof Error ? err.message : String(err));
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

      if (req.method === "POST" && url.pathname === "/api/grant") {
        const body = await readJsonBody(req);
        const rawMinutes = requireFiniteNumber(body["minutes"], "minutes", 15);
        const minutes = Math.max(1, Math.min(240, rawMinutes));
        const lease = policy.grantLease({
          capabilities: ALL_CAPS,
          target: target.id,
          durationSeconds: Math.round(minutes * 60),
          grantedBy: "owner-ui",
          reason: "Granted from authenticated t3nokvm web console",
        });
        audit.record({ actor: "owner-ui", target: target.id, action: "ui_grant", capability: "policy", decision: "allow", metadata: { minutes, leaseId: lease.id } });
        sendJson(res, 200, { ok: true, message: `Granted ${minutes}m lease (${lease.id})`, lease });
        return;
      }

      if (req.method === "POST" && url.pathname === "/api/revoke") {
        policy.revokeAllLeases();
        audit.record({ actor: "owner-ui", target: target.id, action: "ui_revoke", capability: "policy", decision: "allow" });
        sendJson(res, 200, { ok: true, message: "All agent leases revoked." });
        return;
      }

      if (req.method === "POST" && url.pathname === "/api/kill") {
        policy.engageKillSwitch("Owner engaged kill switch in t3nokvm web console");
        policy.revokeAllLeases();
        await sessionManager.killAll();
        for (const client of sseClients.keys()) {
          safeWriteSse(client, "event: status\ndata: killed\n\n");
          if (!client.writableEnded && !client.destroyed) {
            try {
              client.end();
            } catch {}
          }
        }
        sseClients.clear();
        audit.record({ actor: "owner-ui", target: target.id, action: "ui_kill", capability: "policy", decision: "allow" });
        sendJson(res, 200, { ok: true, message: "Kill switch ENGAGED. All active streams and leases terminated." });
        return;
      }

      if (req.method === "POST" && url.pathname === "/api/unkill") {
        policy.disengageKillSwitch();
        audit.record({ actor: "owner-ui", target: target.id, action: "ui_unkill", capability: "policy", decision: "allow" });
        sendJson(res, 200, { ok: true, message: "Kill switch disengaged." });
        return;
      }

      if (policy.isKilled()) {
        sendJson(res, 423, { error: "Kill switch is active. Disengage kill switch first." });
        return;
      }

      if (req.method === "POST" && url.pathname === "/api/pointer") {
        const body = await readJsonBody(req);
        const x = requireFiniteNumber(body["x"], "x", 0);
        const y = requireFiniteNumber(body["y"], "y", 0);
        const mask = requireFiniteNumber(body["mask"], "mask", 0);
        const session = sessionManager.getOrCreate(target);
        await session.pointer(x, y, mask);
        sendJson(res, 200, { ok: true });
        return;
      }

      if (req.method === "POST" && url.pathname === "/api/scroll") {
        const body = await readJsonBody(req);
        const x = requireFiniteNumber(body["x"], "x", 0);
        const y = requireFiniteNumber(body["y"], "y", 0);
        const deltaY = requireFiniteNumber(body["deltaY"], "deltaY", 0);
        const session = sessionManager.getOrCreate(target);
        await session.scroll(x, y, deltaY);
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
        audit.record({ actor: "owner-ui", target: target.id, action: "ui_key", capability: "input", decision: "allow", metadata: { shortcut } });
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
        audit.record({ actor: "owner-ui", target: target.id, action: "ui_recover_pboard", capability: "service-recovery", decision: "allow" });
        const out = await recoverMacServices(exec, { restartPboard: true });
        sendJson(res, 200, { ok: out.warnings.length === 0, message: [...out.recovered, ...out.warnings].join("; ") });
        return;
      }

      if (req.method === "POST" && url.pathname === "/api/unlock-keychain") {
        audit.record({ actor: "owner-ui", target: target.id, action: "ui_unlock_keychain", capability: "keychain", decision: "allow" });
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
        const width = requireFiniteNumber(body["width"], "width", 1920);
        const height = requireFiniteNumber(body["height"], "height", 1080);
        if (!Number.isInteger(width) || width < 800 || width > 5120) {
          throw new HttpError(400, "Invalid width: expected integer between 800 and 5120.");
        }
        if (!Number.isInteger(height) || height < 600 || height > 2880) {
          throw new HttpError(400, "Invalid height: expected integer between 600 and 2880.");
        }
        audit.record({ actor: "owner-ui", target: target.id, action: `ui_virtual_display_${action}`, capability: "virtual-display", decision: "allow", metadata: { width, height, hiDpi: body["hiDpi"] !== false } });
        const out = await manageVirtualDisplay(exec, action, {
          width,
          height,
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
        audit.record({ actor: "owner-ui", target: target.id, action: "ui_wol", capability: "service-recovery", decision: "allow" });
        const out = await sendWakeOnLan({
          macAddress: target.macAddress,
          broadcastAddress: target.wolBroadcastAddress,
        });
        sendJson(res, 200, { ok: true, message: `Sent ${out.packetsSent} Wake-on-LAN magic packets to ${out.macAddress}` });
        return;
      }

      sendJson(res, 404, { error: "Not found" });
    } catch (err) {
      if (res.headersSent || res.writableEnded || res.destroyed) {
        try {
          res.end();
        } catch {}
        return;
      }
      const status = err instanceof HttpError ? err.status : 500;
      sendJson(res, status, { error: err instanceof Error ? err.message : String(err) });
    }
  });

  await new Promise<void>((resolve) => server.listen(port, host, resolve));
  const addr = server.address();
  actualPort = typeof addr === "object" && addr ? addr.port : port;
  const baseUrl = `http://${formatUrlHost(host)}:${actualPort}`;
  const authUrl = `${baseUrl}/?token=${encodeURIComponent(auth.token)}`;

  return {
    url: baseUrl,
    authUrl,
    ownerToken: auth.token,
    close: async () => {
      for (const c of sseClients.keys()) {
        if (!c.writableEnded && !c.destroyed) {
          try {
            c.end();
          } catch {}
        }
      }
      sseClients.clear();
      await sessionManager.killAll();
      server.closeAllConnections?.();
      await new Promise<void>((resolve, reject) =>
        server.close((e) => (e ? reject(e) : resolve())),
      );
    },
  };
}
