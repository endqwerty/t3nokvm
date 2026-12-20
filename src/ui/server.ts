import { closeSync, existsSync, openSync, readSync, statSync } from "node:fs";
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
import {
  TargetSessionManager,
  type StreamFramePayload,
  type TargetSession,
} from "../runtime/target-session.js";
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

const MAX_JSON_BODY_BYTES = 128 * 1024;
const MAX_SSE_CLIENTS = 8;
const MAX_SSE_BACKLOG_BYTES = 4 * 1024 * 1024;
const AUDIT_TAIL_BYTES = 64 * 1024;
const KILL_MONITOR_INTERVAL_MS = 500;
const UI_SESSION_IDLE_MS = 60_000;

const SECURITY_HEADERS: Record<string, string> = {
  "Content-Security-Policy":
    "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
  "X-Frame-Options": "DENY",
  "X-Content-Type-Options": "nosniff",
  "Referrer-Policy": "no-referrer",
  "Cache-Control": "no-store",
};

export function isLoopbackHost(host: string): boolean {
  const normalized = host.trim().toLowerCase();
  return (
    normalized === "127.0.0.1" ||
    normalized === "::1" ||
    normalized === "[::1]" ||
    normalized === "localhost"
  );
}

function formatHostForUrl(host: string): string {
  const trimmed = host.trim();
  if (trimmed.includes(":") && !trimmed.startsWith("[")) {
    return `[${trimmed}]`;
  }
  return trimmed;
}

function normalizeHostname(host: string): string {
  const trimmed = host.trim().toLowerCase();
  if (trimmed.startsWith("[") && trimmed.endsWith("]")) {
    return trimmed.slice(1, -1);
  }
  return trimmed;
}

function parseHostHeader(value: string): { hostname: string; port: string | null } | null {
  const trimmed = value.trim().toLowerCase();
  if (!trimmed) return null;
  if (trimmed.startsWith("[")) {
    const end = trimmed.indexOf("]");
    if (end < 0) return null;
    const hostname = trimmed.slice(1, end);
    if (!hostname) return null;
    const rest = trimmed.slice(end + 1);
    if (!rest) return { hostname, port: null };
    if (!rest.startsWith(":")) return null;
    const port = rest.slice(1);
    if (!/^\d+$/.test(port)) return null;
    return { hostname, port };
  }
  const firstColon = trimmed.indexOf(":");
  if (firstColon < 0) return { hostname: trimmed, port: null };
  if (trimmed.indexOf(":", firstColon + 1) >= 0) return null;
  const hostname = trimmed.slice(0, firstColon);
  const port = trimmed.slice(firstColon + 1);
  if (!hostname || !port || !/^\d+$/.test(port)) return null;
  return { hostname, port };
}

class HttpError extends Error {
  constructor(
    public readonly status: number,
    message: string,
  ) {
    super(message);
    this.name = "HttpError";
  }
}

async function readJsonBody(req: IncomingMessage): Promise<Record<string, unknown>> {
  const contentLengthHeader = req.headers["content-length"];
  if (typeof contentLengthHeader === "string") {
    const contentLength = Number(contentLengthHeader);
    if (Number.isFinite(contentLength) && contentLength > MAX_JSON_BODY_BYTES) {
      throw new HttpError(413, "Request body too large.");
    }
  }
  const raw = await new Promise<string>((resolve, reject) => {
    const chunks: Buffer[] = [];
    let total = 0;
    let settled = false;
    const cleanup = () => {
      req.off("data", onData);
      req.off("end", onEnd);
      req.off("error", onError);
    };
    const onData = (chunk: Buffer | string) => {
      if (settled) return;
      const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      total += buf.length;
      if (total > MAX_JSON_BODY_BYTES) {
        settled = true;
        cleanup();
        req.resume();
        reject(new HttpError(413, "Request body too large."));
        return;
      }
      chunks.push(buf);
    };
    const onEnd = () => {
      if (settled) return;
      settled = true;
      cleanup();
      resolve(Buffer.concat(chunks).toString("utf8").trim());
    };
    const onError = (err: Error) => {
      if (settled) return;
      settled = true;
      cleanup();
      reject(err);
    };
    req.on("data", onData);
    req.on("end", onEnd);
    req.on("error", onError);
  });
  if (!raw) return {};
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw new HttpError(400, "Invalid JSON body.");
  }
  if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new HttpError(400, "JSON body must be an object.");
  }
  return parsed as Record<string, unknown>;
}

function sendJson(res: ServerResponse, status: number, payload: unknown): void {
  const body = JSON.stringify(payload);
  res.writeHead(status, {
    ...SECURITY_HEADERS,
    "Content-Type": "application/json; charset=utf-8",
  });
  res.end(body);
}

interface SseClient {
  targetId: string;
  res: ServerResponse;
  cleanup: () => void;
  pendingChunk: string | null;
  draining: boolean;
  onDrain: () => void;
}

function closeSseForKill(client: SseClient): void {
  client.cleanup();
  const { res } = client;
  if (res.writableEnded || res.destroyed) return;
  try {
    res.write("event: status\ndata: killed\n\n");
  } catch {}
  if (!res.writableEnded) {
    res.end();
  }
}

function evictSseClient(client: SseClient): void {
  client.cleanup();
  if (!client.res.writableEnded && !client.res.destroyed) {
    client.res.destroy();
  }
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
  const lines = buf.toString("utf8").split(/\r?\n/);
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
  idleCloseMs?: number;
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
  const idleCloseMs = options.idleCloseMs ?? UI_SESSION_IDLE_MS;
  const auth = new OwnerSessionAuth(options.ownerToken);
  const sseClients = new Set<SseClient>();
  const idleTimers = new Map<string, NodeJS.Timeout>();
  type BroadcasterState = {
    session: TargetSession;
    listener: (frame: StreamFramePayload) => void;
    seq: number;
    chunk: string;
  };
  const frameBroadcasts = new Map<string, BroadcasterState>();
  const allowedHostnames = isLoopbackHost(host)
    ? new Set(["127.0.0.1", "localhost", "::1"])
    : new Set([normalizeHostname(host)]);
  let boundPort = port;

  const getContext = () => {
    const config = loadConfig();
    const target = resolveTarget(config, options.targetId);
    const exec = new TargetExecutor(target, { allowSsh: config.allowSsh });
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
    const assertSshAllowed = () => {
      if (!config.allowSsh && target.mode === "ssh") {
        throw new HttpError(403, "SSH access is disabled by configuration (allowSsh=false).");
      }
    };
    return { config, target, exec, policy, audit, assertSshAllowed };
  };

  const sessionManager = new TargetSessionManager({
    isKilled: () => {
      try {
        return getContext().policy.isKilled();
      } catch {
        return false;
      }
    },
  });

  const countClientsForTarget = (targetId: string): number => {
    let n = 0;
    for (const c of sseClients) {
      if (c.targetId === targetId) n += 1;
    }
    return n;
  };

  const clearIdleTimer = (targetId: string) => {
    const t = idleTimers.get(targetId);
    if (t) {
      clearTimeout(t);
      idleTimers.delete(targetId);
    }
  };

  const detachBroadcaster = (targetId: string, expectedSession?: TargetSession) => {
    const entry = frameBroadcasts.get(targetId);
    if (!entry) return;
    if (expectedSession && entry.session !== expectedSession) return;
    entry.session.off("frame", entry.listener);
    frameBroadcasts.delete(targetId);
  };

  const armIdleClose = (targetId: string, session: TargetSession) => {
    if (countClientsForTarget(targetId) > 0) return;
    clearIdleTimer(targetId);
    const t = setTimeout(() => {
      idleTimers.delete(targetId);
      if (countClientsForTarget(targetId) === 0) {
        detachBroadcaster(targetId, session);
        void session.close().catch(() => {});
      }
    }, idleCloseMs);
    t.unref?.();
    idleTimers.set(targetId, t);
  };

  const enqueueSseFrame = (client: SseClient, chunk: string) => {
    const { res } = client;
    if (res.writableEnded || res.destroyed) {
      client.cleanup();
      return;
    }
    if (res.writableLength > MAX_SSE_BACKLOG_BYTES) {
      evictSseClient(client);
      return;
    }
    if (client.draining || res.writableNeedDrain) {
      client.pendingChunk = chunk;
      if (!client.draining) {
        client.draining = true;
        res.once("drain", client.onDrain);
      }
      return;
    }
    try {
      const ok = res.write(chunk);
      if (res.writableLength > MAX_SSE_BACKLOG_BYTES) {
        evictSseClient(client);
        return;
      }
      if (!ok) {
        client.draining = true;
        res.once("drain", client.onDrain);
      }
    } catch {
      client.cleanup();
    }
  };

  const formatFrameChunk = (
    targetId: string,
    session: TargetSession,
    frame: StreamFramePayload,
  ): string => {
    const cached = frameBroadcasts.get(targetId);
    if (cached && cached.session === session && cached.seq === frame.seq) {
      return cached.chunk;
    }
    const chunk = `event: frame\ndata: ${JSON.stringify(frame)}\n\n`;
    if (cached && cached.session === session) {
      cached.seq = frame.seq;
      cached.chunk = chunk;
    }
    return chunk;
  };

  const ensureBroadcaster = (targetId: string, session: TargetSession) => {
    const prev = frameBroadcasts.get(targetId);
    if (prev?.session === session) return;
    if (prev) {
      prev.session.off("frame", prev.listener);
      frameBroadcasts.delete(targetId);
    }
    const listener = (frame: StreamFramePayload) => {
      const current = frameBroadcasts.get(targetId);
      if (!current || current.session !== session || current.listener !== listener) return;
      if (countClientsForTarget(targetId) === 0) return;
      try {
        if (getContext().policy.isKilled()) {
          for (const client of [...sseClients]) {
            if (client.targetId === targetId) closeSseForKill(client);
          }
          return;
        }
      } catch {}
      const chunk = formatFrameChunk(targetId, session, frame);
      for (const client of [...sseClients]) {
        if (client.targetId === targetId) {
          enqueueSseFrame(client, chunk);
        }
      }
    };
    frameBroadcasts.set(targetId, { session, listener, seq: -1, chunk: "" });
    session.on("frame", listener);
  };

  const isAllowedHost = (hostHeader: string | undefined): boolean => {
    if (typeof hostHeader !== "string") return false;
    const parsed = parseHostHeader(hostHeader);
    if (!parsed) return false;
    if (!allowedHostnames.has(parsed.hostname)) return false;
    if (parsed.port !== null && boundPort > 0 && parsed.port !== String(boundPort)) {
      return false;
    }
    return true;
  };

  const server = createServer(async (req, res) => {
    try {
      const hostHeader = req.headers["host"];
      if (!isAllowedHost(hostHeader)) {
        sendJson(res, 403, { error: "Forbidden host." });
        return;
      }
      const rawUrl = req.url ?? "/";
      if (!rawUrl.startsWith("/") || rawUrl.startsWith("//")) {
        sendJson(res, 403, { error: "Forbidden request target." });
        return;
      }
      const url = new URL(rawUrl, `http://${formatHostForUrl(host)}:${boundPort}`);

      if (req.method === "GET" && url.pathname === "/") {
        const qToken = url.searchParams.get("token");
        if (qToken && auth.verifyToken(qToken)) {
          res.writeHead(302, {
            ...SECURITY_HEADERS,
            Location: "/",
            "Set-Cookie": auth.makeCookieHeader({
              secure: req.headers["x-forwarded-proto"] === "https",
            }),
          });
          res.end();
          return;
        }
        if (!auth.isAuthorized(req, url)) {
          res.writeHead(401, {
            ...SECURITY_HEADERS,
            "Content-Type": "text/plain; charset=utf-8",
          });
          res.end("Unauthorized: open the authenticated URL printed by `t3nokvm ui` (/?token=...).");
          return;
        }
        const { target } = getContext();
        res.writeHead(200, {
          ...SECURITY_HEADERS,
          "Content-Type": "text/html; charset=utf-8",
        });
        res.end(renderHtml(target.id));
        return;
      }

      if (!auth.isAuthorized(req, url)) {
        sendJson(res, 401, {
          error: "Unauthorized: valid owner Bearer token or session cookie required.",
        });
        return;
      }

      if (req.method === "POST" && url.pathname.startsWith("/api/")) {
        const origin = req.headers["origin"];
        if (origin !== undefined) {
          const scheme = req.headers["x-forwarded-proto"] === "https" ? "https" : "http";
          const expectedOrigin = `${scheme}://${String(hostHeader).trim().toLowerCase()}`;
          if (typeof origin !== "string" || origin.toLowerCase() !== expectedOrigin) {
            sendJson(res, 403, { error: "Cross-origin request rejected." });
            return;
          }
        }
        const secFetchSite = req.headers["sec-fetch-site"];
        if (secFetchSite !== undefined) {
          const siteValue = Array.isArray(secFetchSite) ? secFetchSite[0] : secFetchSite;
          if (siteValue !== "same-origin" && siteValue !== "none") {
            sendJson(res, 403, { error: "Cross-site request rejected." });
            return;
          }
        }
        const contentType = req.headers["content-type"];
        if (
          typeof contentType !== "string" ||
          !contentType.toLowerCase().startsWith("application/json")
        ) {
          sendJson(res, 415, { error: "Content-Type must be application/json." });
          return;
        }
      }

      const { config, target, exec, policy, audit, assertSshAllowed } = getContext();

      const rejectIfKilled = (): boolean => {
        if (!policy.isKilled()) return false;
        sendJson(res, 423, { error: "Kill switch is active. Disengage kill switch first." });
        return true;
      };

      if (req.method === "GET" && url.pathname === "/api/stream") {
        assertSshAllowed();
        if (policy.isKilled()) {
          sendJson(res, 423, { error: "Kill switch active. Disengage kill switch to resume stream." });
          return;
        }
        if (sseClients.size >= MAX_SSE_CLIENTS) {
          sendJson(res, 429, { error: "Too many active stream connections." });
          return;
        }
        res.writeHead(200, {
          ...SECURITY_HEADERS,
          "Content-Type": "text/event-stream",
          Connection: "keep-alive",
        });
        res.flushHeaders?.();
        clearIdleTimer(target.id);
        const session = sessionManager.getOrCreate(target, { allowSsh: config.allowSsh });
        ensureBroadcaster(target.id, session);
        let cleaned = false;
        let client: SseClient;
        const cleanup = () => {
          if (cleaned) return;
          cleaned = true;
          res.off("drain", client.onDrain);
          client.pendingChunk = null;
          session.off("disconnected", onDisconnected);
          session.off("reconnecting", onReconnecting);
          session.off("reconnected", onReconnected);
          sseClients.delete(client);
          if (countClientsForTarget(target.id) === 0) {
            void session.releaseAllInputs().catch(() => {});
            armIdleClose(target.id, session);
          }
        };
        const onDrain = () => {
          client.draining = false;
          const pending = client.pendingChunk;
          client.pendingChunk = null;
          if (pending !== null && !res.writableEnded && !res.destroyed) {
            enqueueSseFrame(client, pending);
          }
        };
        client = { targetId: target.id, res, cleanup, pendingChunk: null, draining: false, onDrain };

        const writeStatus = (data: string) => {
          if (res.writableEnded || res.destroyed) {
            cleanup();
            return;
          }
          if (res.writableLength > MAX_SSE_BACKLOG_BYTES) {
            evictSseClient(client);
            return;
          }
          if (!client.draining && !res.writableNeedDrain) {
            try {
              const ok = res.write(`event: status\ndata: ${data}\n\n`);
              if (!ok) {
                client.draining = true;
                res.once("drain", client.onDrain);
              }
            } catch {
              cleanup();
            }
          }
        };
        function onDisconnected(msg: string): void {
          if (policy.isKilled()) {
            closeSseForKill(client);
            return;
          }
          writeStatus(`disconnected (${msg.replace(/\r?\n/g, " ")})`);
        }
        function onReconnecting(ev: { attempt: number; delayMs: number }): void {
          if (policy.isKilled()) {
            closeSseForKill(client);
            return;
          }
          writeStatus(`reconnecting (attempt #${ev.attempt} in ${Math.round(ev.delayMs / 1000)}s)...`);
        }
        function onReconnected(): void {
          if (policy.isKilled()) {
            closeSseForKill(client);
            return;
          }
          writeStatus("reconnected");
        }

        sseClients.add(client);
        res.on("close", cleanup);
        res.on("error", cleanup);
        req.on("close", cleanup);
        session.on("disconnected", onDisconnected);
        session.on("reconnecting", onReconnecting);
        session.on("reconnected", onReconnected);

        const cached = session.getLastFrame();
        if (cached) {
          enqueueSseFrame(client, formatFrameChunk(target.id, session, cached));
        }
        if (!cleaned) {
          void session.ensureConnected().catch((err) => {
            if (!cleaned) {
              onDisconnected(err instanceof Error ? err.message : String(err));
            }
          });
        }
        return;
      }

      if (req.method === "GET" && url.pathname === "/api/status") {
        assertSshAllowed();
        const session = sessionManager.getOrCreate(target, { allowSsh: config.allowSsh });
        const [health, prompts] = await Promise.all([
          inspectMacHealth(exec).catch((e) => ({ error: String(e) })),
          inspectActivePrompts(exec, { includeButtons: false }).catch(() => ({
            hasProtectedPrompt: false,
            prompts: [],
          })),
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
        assertSshAllowed();
        if (policy.isKilled()) {
          sendJson(res, 423, { error: "Kill switch active." });
          return;
        }
        const session = sessionManager.getOrCreate(target, { allowSsh: config.allowSsh });
        clearIdleTimer(target.id);
        let frame: StreamFramePayload;
        try {
          frame = await session.snapshotNow();
        } finally {
          armIdleClose(target.id, session);
        }
        sendJson(res, 200, frame);
        return;
      }

      if (req.method === "POST" && url.pathname === "/api/grant") {
        if (policy.isKilled()) {
          audit.record({
            actor: "owner-ui",
            target: target.id,
            action: "ui_grant",
            capability: "owner-policy",
            decision: "deny",
            reason: "Kill switch active",
          });
          sendJson(res, 423, { error: "Kill switch is active. Disengage kill switch first." });
          return;
        }
        const body = await readJsonBody(req);
        if (rejectIfKilled()) return;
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
        audit.record({
          actor: "owner-ui",
          target: target.id,
          action: "ui_grant",
          capability: capabilities.join(","),
          decision: "allow",
          metadata: { minutes, leaseId: lease.id, capabilities },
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
        audit.record({
          actor: "owner-ui",
          target: target.id,
          action: "ui_revoke",
          capability: "owner-policy",
          decision: "allow",
        });
        sendJson(res, 200, { ok: true, message: "All agent leases revoked." });
        return;
      }

      if (req.method === "POST" && url.pathname === "/api/kill") {
        policy.engageKillSwitch("Owner engaged kill switch in t3nokvm web console");
        let revokeError: string | null = null;
        try {
          policy.revokeAllLeases();
        } catch (err) {
          revokeError = err instanceof Error ? err.message : String(err);
        }
        for (const t of idleTimers.values()) clearTimeout(t);
        idleTimers.clear();
        for (const targetId of [...frameBroadcasts.keys()]) {
          detachBroadcaster(targetId);
        }
        try {
          await sessionManager.killAll();
        } finally {
          for (const client of [...sseClients]) {
            closeSseForKill(client);
          }
        }
        audit.record({
          actor: "owner-ui",
          target: target.id,
          action: "ui_kill",
          capability: "owner-policy",
          decision: revokeError ? "error" : "allow",
          ...(revokeError ? { reason: `lease revocation failed: ${revokeError}` } : {}),
        });
        if (revokeError) {
          sendJson(res, 500, {
            error: `Kill switch ENGAGED and sessions terminated, but lease revocation failed: ${revokeError}`,
            killSwitchActive: true,
          });
          return;
        }
        sendJson(res, 200, { ok: true, message: "Kill switch ENGAGED. All active streams and leases terminated." });
        return;
      }

      if (req.method === "POST" && url.pathname === "/api/unkill") {
        policy.disengageKillSwitch();
        if (policy.isSystemKilled()) {
          audit.record({
            actor: "owner-ui",
            target: target.id,
            action: "ui_unkill",
            capability: "owner-policy",
            decision: "deny",
            reason: "System kill switch still active",
          });
          sendJson(res, 403, {
            error: "System kill switch is still active. System control remains blocked.",
            killSwitchActive: true,
          });
          return;
        }
        audit.record({
          actor: "owner-ui",
          target: target.id,
          action: "ui_unkill",
          capability: "owner-policy",
          decision: "allow",
        });
        sendJson(res, 200, { ok: true, message: "Kill switch disengaged." });
        return;
      }

      if (rejectIfKilled()) return;

      if (req.method === "POST" && url.pathname === "/api/pointer") {
        assertSshAllowed();
        const body = await readJsonBody(req);
        if (rejectIfKilled()) return;
        const session = sessionManager.getOrCreate(target, { allowSsh: config.allowSsh });
        clearIdleTimer(target.id);
        try {
          await session.pointer(Number(body["x"] ?? 0), Number(body["y"] ?? 0), Number(body["mask"] ?? 0));
        } finally {
          armIdleClose(target.id, session);
        }
        sendJson(res, 200, { ok: true });
        return;
      }

      if (req.method === "POST" && url.pathname === "/api/scroll") {
        assertSshAllowed();
        const body = await readJsonBody(req);
        if (rejectIfKilled()) return;
        const session = sessionManager.getOrCreate(target, { allowSsh: config.allowSsh });
        clearIdleTimer(target.id);
        try {
          await session.scroll(Number(body["x"] ?? 0), Number(body["y"] ?? 0), Number(body["deltaY"] ?? 0));
        } finally {
          armIdleClose(target.id, session);
        }
        sendJson(res, 200, { ok: true });
        return;
      }

      if (req.method === "POST" && url.pathname === "/api/key-raw") {
        assertSshAllowed();
        const body = await readJsonBody(req);
        if (rejectIfKilled()) return;
        const ks = browserKeyToKeysym(String(body["key"] ?? ""));
        if (ks !== null) {
          const session = sessionManager.getOrCreate(target, { allowSsh: config.allowSsh });
          clearIdleTimer(target.id);
          try {
            await session.keyEvent(ks, Boolean(body["down"]));
          } finally {
            armIdleClose(target.id, session);
          }
        }
        sendJson(res, 200, { ok: true });
        return;
      }

      if (req.method === "POST" && url.pathname === "/api/release-inputs") {
        assertSshAllowed();
        const session = sessionManager.getOrCreate(target, { allowSsh: config.allowSsh });
        clearIdleTimer(target.id);
        try {
          await session.releaseAllInputs();
        } finally {
          armIdleClose(target.id, session);
        }
        sendJson(res, 200, { ok: true, message: "Released held keys and mouse buttons." });
        return;
      }

      if (req.method === "POST" && url.pathname === "/api/type") {
        assertSshAllowed();
        const body = await readJsonBody(req);
        if (rejectIfKilled()) return;
        const text = String(body["text"] ?? "");
        const session = sessionManager.getOrCreate(target, { allowSsh: config.allowSsh });
        audit.record({ actor: "owner-ui", target: target.id, action: "ui_type", capability: "input", decision: "allow", metadata: { length: text.length } });
        clearIdleTimer(target.id);
        try {
          await session.typeText(text);
          if (body["pressEnter"]) await session.pressShortcut("return");
        } finally {
          armIdleClose(target.id, session);
        }
        sendJson(res, 200, { ok: true, message: `Typed ${text.length} chars` });
        return;
      }

      if (req.method === "POST" && url.pathname === "/api/key") {
        assertSshAllowed();
        const body = await readJsonBody(req);
        if (rejectIfKilled()) return;
        const shortcut = String(body["shortcut"] ?? "return");
        const session = sessionManager.getOrCreate(target, { allowSsh: config.allowSsh });
        clearIdleTimer(target.id);
        try {
          await session.pressShortcut(shortcut);
        } finally {
          armIdleClose(target.id, session);
        }
        sendJson(res, 200, { ok: true, message: `Sent ${shortcut}` });
        return;
      }

      if (req.method === "POST" && url.pathname === "/api/unlock-session") {
        assertSshAllowed();
        audit.record({ actor: "owner-ui", target: target.id, action: "ui_unlock_session", capability: "unlock-session", decision: "allow" });
        const out = await performBrokeredUnlock(exec, { wakeDisplay: false, backend: "rfb", requireProtectedTarget: true });
        sendJson(res, 200, { ok: true, message: out.details });
        return;
      }

      if (req.method === "POST" && url.pathname === "/api/recover-pboard") {
        assertSshAllowed();
        const out = await recoverMacServices(exec, { restartPboard: true });
        sendJson(res, 200, { ok: out.warnings.length === 0, message: [...out.recovered, ...out.warnings].join("; ") });
        return;
      }

      if (req.method === "POST" && url.pathname === "/api/unlock-keychain") {
        assertSshAllowed();
        const out = await unlockKeychain(exec);
        sendJson(res, 200, { ok: out.unlocked, message: out.message });
        return;
      }

      if (req.method === "POST" && url.pathname === "/api/clipboard/pull") {
        assertSshAllowed();
        const out = await pullMacClipboard(exec);
        audit.record({ actor: "owner-ui", target: target.id, action: "ui_clipboard_pull", capability: "clipboard", decision: "allow", metadata: { length: out.text.length } });
        sendJson(res, 200, { ok: true, text: out.text, message: `Pulled ${out.text.length} chars from Mac clipboard` });
        return;
      }

      if (req.method === "POST" && url.pathname === "/api/clipboard/push") {
        assertSshAllowed();
        const body = await readJsonBody(req);
        if (rejectIfKilled()) return;
        const text = String(body["text"] ?? "");
        const out = await pushMacClipboard(exec, text);
        audit.record({ actor: "owner-ui", target: target.id, action: "ui_clipboard_push", capability: "clipboard", decision: "allow", metadata: { bytes: out.byteLength } });
        sendJson(res, 200, { ok: true, message: `Pushed ${out.byteLength} bytes to Mac clipboard` });
        return;
      }

      if (req.method === "POST" && url.pathname === "/api/virtual-display") {
        assertSshAllowed();
        const body = await readJsonBody(req);
        if (rejectIfKilled()) return;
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
      if (res.headersSent || res.writableEnded || res.destroyed) {
        try {
          res.end();
        } catch {}
        return;
      }
      if (err instanceof HttpError) {
        sendJson(res, err.status, { error: err.message });
        return;
      }
      sendJson(res, 500, { error: err instanceof Error ? err.message : String(err) });
    }
  });

  await new Promise<void>((resolve) => server.listen(port, host, resolve));
  const addr = server.address();
  boundPort = typeof addr === "object" && addr ? addr.port : port;
  const baseUrl = `http://${formatHostForUrl(host)}:${boundPort}`;
  const authUrl = `${baseUrl}/?token=${encodeURIComponent(auth.token)}`;

  let killMonitorRunning = false;
  const killMonitor = setInterval(() => {
    if (killMonitorRunning) return;
    killMonitorRunning = true;
    void (async () => {
      try {
        const { policy } = getContext();
        if (!policy.isKilled()) return;
        for (const t of idleTimers.values()) clearTimeout(t);
        idleTimers.clear();
        for (const targetId of [...frameBroadcasts.keys()]) {
          detachBroadcaster(targetId);
        }
        for (const client of [...sseClients]) {
          closeSseForKill(client);
        }
        await sessionManager.killAll();
      } catch {
        // Ignore transient monitor errors; the next tick will retry.
      } finally {
        killMonitorRunning = false;
      }
    })();
  }, KILL_MONITOR_INTERVAL_MS);
  killMonitor.unref?.();

  return {
    url: baseUrl,
    authUrl,
    ownerToken: auth.token,
    close: async () => {
      clearInterval(killMonitor);
      for (const t of idleTimers.values()) clearTimeout(t);
      idleTimers.clear();
      for (const targetId of [...frameBroadcasts.keys()]) {
        detachBroadcaster(targetId);
      }
      for (const client of [...sseClients]) {
        client.cleanup();
        if (!client.res.writableEnded) {
          client.res.end();
        }
      }
      sseClients.clear();
      await sessionManager.killAll();
      await new Promise<void>((resolve, reject) =>
        server.close((e) => (e ? reject(e) : resolve())),
      );
    },
  };
}
