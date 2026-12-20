import { existsSync, readFileSync } from "node:fs";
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

function renderHtml(targetId: string): string {
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>t3nokvm console · ${targetId}</title>
  <style>
    :root {
      --bg: #0c0e12;
      --surface: #141820;
      --border: #252b36;
      --text: #e6ebf2;
      --muted: #8b95a5;
      --accent: #3b82f6;
      --ok: #22c55e;
      --warn: #f59e0b;
      --danger: #ef4444;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      background: var(--bg);
      color: var(--text);
      font: 13px/1.45 ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      display: grid;
      grid-template-rows: auto 1fr;
      height: 100vh;
    }
    header {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 10px;
      padding: 10px 14px;
      border-bottom: 1px solid var(--border);
      background: var(--surface);
    }
    .brand { display: flex; align-items: center; gap: 10px; font-weight: 700; }
    .dot { width: 9px; height: 9px; border-radius: 50%; background: var(--ok); display: inline-block; }
    .dot.danger { background: var(--danger); }
    .dot.warn { background: var(--warn); }
    .controls { display: flex; flex-wrap: wrap; gap: 6px; align-items: center; }
    button {
      background: #1d2330;
      color: var(--text);
      border: 1px solid var(--border);
      border-radius: 5px;
      padding: 6px 10px;
      font: inherit;
      cursor: pointer;
    }
    button:hover { border-color: var(--accent); }
    button.primary { background: var(--accent); border-color: var(--accent); color: #fff; }
    button.active { background: #1e3a5f; border-color: var(--accent); color: #dbeafe; }
    button.danger { background: #3b1318; border-color: var(--danger); color: #fecaca; font-weight: 700; }
    button.danger.active { background: var(--danger); color: #fff; }
    main {
      display: grid;
      grid-template-columns: 1fr 350px;
      min-height: 0;
    }
    @media (max-width: 960px) {
      main { grid-template-columns: 1fr; grid-template-rows: 55vh 1fr; }
    }
    .stage {
      display: flex;
      flex-direction: column;
      min-height: 0;
      background: #050608;
      border-right: 1px solid var(--border);
    }
    .canvas-wrap {
      flex: 1;
      display: flex;
      align-items: center;
      justify-content: center;
      overflow: auto;
      padding: 8px;
      outline: none;
    }
    .canvas-wrap:focus { box-shadow: inset 0 0 0 2px var(--accent); }
    #screen {
      max-width: 100%;
      max-height: 100%;
      object-fit: contain;
      cursor: crosshair;
      border: 1px solid var(--border);
      background: #000;
      user-select: none;
      -webkit-user-drag: none;
    }
    .input-bar {
      display: flex;
      flex-wrap: wrap;
      gap: 6px;
      padding: 8px 10px;
      border-top: 1px solid var(--border);
      background: var(--surface);
      align-items: center;
    }
    .input-bar input {
      flex: 1;
      min-width: 180px;
      background: var(--bg);
      color: var(--text);
      border: 1px solid var(--border);
      border-radius: 5px;
      padding: 6px 8px;
      font: inherit;
    }
    aside {
      display: flex;
      flex-direction: column;
      gap: 12px;
      padding: 12px;
      overflow-y: auto;
      background: var(--surface);
    }
    section { border-bottom: 1px solid var(--border); padding-bottom: 10px; }
    h3 { margin: 0 0 8px; font-size: 11px; text-transform: uppercase; letter-spacing: 0.08em; color: var(--muted); }
    .kv { display: grid; grid-template-columns: 118px 1fr; gap: 4px 8px; font-size: 12px; }
    .kv .k { color: var(--muted); }
    .prompt-banner {
      background: #2b1f09;
      border: 1px solid var(--warn);
      color: #fde68a;
      padding: 8px;
      border-radius: 5px;
      margin-bottom: 6px;
      font-size: 12px;
    }
    .audit-row {
      padding: 5px 0;
      border-bottom: 1px dashed #222834;
      font-size: 11px;
      color: var(--muted);
    }
    .audit-row strong { color: var(--text); }
    .audit-row.deny strong { color: var(--danger); }
    textarea {
      width: 100%;
      background: var(--bg);
      color: var(--text);
      border: 1px solid var(--border);
      border-radius: 5px;
      padding: 6px;
      font: 12px/1.35 inherit;
      resize: vertical;
      min-height: 48px;
    }
    #toast { font-size: 12px; color: var(--muted); }
  </style>
</head>
<body>
  <header>
    <div class="brand">
      <span id="statusDot" class="dot"></span>
      <span>t3nokvm · ${targetId}</span>
      <span id="streamState" style="font-size:11px;color:var(--muted)">stream: connecting</span>
      <span id="toast"></span>
    </div>
    <div class="controls">
      <button onclick="api('/api/unlock-session')">Brokered Unlock</button>
      <button onclick="api('/api/recover-pboard')">Heal pboard</button>
      <button onclick="api('/api/unlock-keychain')">Unlock Keychain</button>
      <button class="primary" onclick="api('/api/grant', { minutes: 15 })">Grant 15m Lease</button>
      <button onclick="api('/api/revoke')">Revoke</button>
      <button id="killBtn" class="danger" onclick="toggleKill()">KILL SWITCH</button>
    </div>
  </header>

  <main>
    <div class="stage">
      <div id="canvasWrap" class="canvas-wrap" tabindex="0" title="Click screen to focus direct keyboard input; right-click and drag supported">
        <img id="screen" alt="macOS live RFB stream" draggable="false" />
      </div>
      <div class="input-bar">
        <input id="textInput" placeholder="Type text to Mac (Enter submits)..." onkeydown="if(event.key==='Enter') sendTypedText()" />
        <button onclick="sendTypedText()">Type</button>
        <button onclick="sendKey('return')">Return</button>
        <button onclick="sendKey('escape')">Esc</button>
        <button onclick="sendKey('tab')">Tab</button>
        <button onclick="sendKey('cmd+space')">Cmd+Space</button>
        <button onclick="api('/api/release-inputs')">Release Keys</button>
      </div>
    </div>

    <aside>
      <section>
        <h3>Active Protected Prompts</h3>
        <div id="promptsBox">None detected</div>
      </section>
      <section>
        <h3>Host Telemetry</h3>
        <div id="telemetry" class="kv"></div>
      </section>
      <section>
        <h3>Owner Authorization</h3>
        <div id="authBox" class="kv"></div>
      </section>
      <section>
        <h3>Isolated Clipboard (Never Auto-Synced)</h3>
        <textarea id="clipBox" placeholder="Explicit clipboard text..."></textarea>
        <div class="controls" style="margin-top:6px">
          <button onclick="pullClip()">Pull from Mac</button>
          <button onclick="pushClip()">Push to Mac</button>
        </div>
      </section>
      <section>
        <h3>Display & Power</h3>
        <div class="controls">
          <button onclick="api('/api/virtual-display', { action: 'start', width: 1920, height: 1080, hiDpi: true })">Start 4K Display</button>
          <button onclick="api('/api/virtual-display', { action: 'stop' })">Stop Display</button>
          <button onclick="api('/api/wol')">Wake-on-LAN</button>
        </div>
      </section>
      <section style="border-bottom:none">
        <h3>Audit Log (Secrets Redacted)</h3>
        <div id="auditBox"></div>
      </section>
    </aside>
  </main>

  <script>
    let frameWidth = 0;
    let frameHeight = 0;
    let killed = false;
    let pointerMask = 0;
    let lastMoveSent = 0;
    const img = document.getElementById('screen');
    const wrap = document.getElementById('canvasWrap');
    const toast = document.getElementById('toast');
    const streamState = document.getElementById('streamState');

    function setToast(msg) { toast.textContent = msg; }

    async function api(url, body = {}) {
      const res = await fetch(url, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body),
      });
      const data = await res.json();
      if (!res.ok) {
        setToast('Error: ' + (data.error || res.status));
      } else if (data.message) {
        setToast(data.message);
      }
      refreshStatus();
      return data;
    }

    function connectStream() {
      const es = new EventSource('/api/stream');
      es.addEventListener('frame', (ev) => {
        const f = JSON.parse(ev.data);
        frameWidth = f.width;
        frameHeight = f.height;
        img.src = 'data:image/png;base64,' + f.pngBase64;
        streamState.textContent = 'stream: live (' + f.width + 'x' + f.height + ' #' + f.seq + ')';
      });
      es.addEventListener('status', (ev) => {
        streamState.textContent = 'stream: ' + ev.data;
      });
      es.onerror = () => {
        streamState.textContent = 'stream: reconnecting...';
      };
    }

    function toCoords(ev) {
      const rect = img.getBoundingClientRect();
      return {
        x: Math.max(0, Math.round(((ev.clientX - rect.left) / rect.width) * frameWidth)),
        y: Math.max(0, Math.round(((ev.clientY - rect.top) / rect.height) * frameHeight)),
      };
    }

    function buttonBit(btn) {
      if (btn === 0) return 1;
      if (btn === 1) return 2;
      if (btn === 2) return 4;
      return 0;
    }

    img.addEventListener('contextmenu', (e) => e.preventDefault());
    img.addEventListener('mousedown', (ev) => {
      if (!frameWidth || !frameHeight) return;
      ev.preventDefault();
      wrap.focus();
      pointerMask |= buttonBit(ev.button);
      const { x, y } = toCoords(ev);
      fetch('/api/pointer', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ x, y, mask: pointerMask }) });
    });
    window.addEventListener('mouseup', (ev) => {
      if (pointerMask === 0 || !frameWidth) return;
      pointerMask &= ~buttonBit(ev.button);
      const { x, y } = toCoords(ev);
      fetch('/api/pointer', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ x, y, mask: pointerMask }) });
    });
    img.addEventListener('mousemove', (ev) => {
      if (!frameWidth || (pointerMask === 0 && Date.now() - lastMoveSent < 120)) return;
      if (Date.now() - lastMoveSent < 40) return;
      lastMoveSent = Date.now();
      const { x, y } = toCoords(ev);
      fetch('/api/pointer', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ x, y, mask: pointerMask }) });
    });
    img.addEventListener('wheel', (ev) => {
      if (!frameWidth) return;
      ev.preventDefault();
      const { x, y } = toCoords(ev);
      const deltaY = ev.deltaY > 0 ? 3 : -3;
      fetch('/api/scroll', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ x, y, deltaY }) });
    }, { passive: false });

    wrap.addEventListener('keydown', (ev) => {
      ev.preventDefault();
      fetch('/api/key-raw', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ key: ev.key, down: true }) });
    });
    wrap.addEventListener('keyup', (ev) => {
      ev.preventDefault();
      fetch('/api/key-raw', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ key: ev.key, down: false }) });
    });
    window.addEventListener('blur', () => {
      pointerMask = 0;
      fetch('/api/release-inputs', { method: 'POST' });
    });

    async function pullClip() {
      const data = await api('/api/clipboard/pull');
      if (data.text !== undefined) document.getElementById('clipBox').value = data.text;
    }
    async function pushClip() {
      const text = document.getElementById('clipBox').value;
      await api('/api/clipboard/push', { text });
    }

    async function refreshStatus() {
      const res = await fetch('/api/status');
      if (!res.ok) return;
      const s = await res.json();
      killed = Boolean(s.killSwitchActive);
      const killBtn = document.getElementById('killBtn');
      const dot = document.getElementById('statusDot');
      killBtn.classList.toggle('active', killed);
      killBtn.textContent = killed ? 'KILL ACTIVE (RESUME)' : 'KILL SWITCH';
      dot.className = 'dot' + (killed ? ' danger' : (s.prompts?.hasProtectedPrompt ? ' warn' : ''));

      const h = s.health || {};
      document.getElementById('telemetry').innerHTML = [
        ['Host', h.hostname || '-'],
        ['macOS', (h.macosVersion || '-') + ' (' + (h.arch || '-') + ')'],
        ['RFB 5900', h.rfbListening ? 'listening' : 'DOWN'],
        ['pboard', h.pboardHealthy ? 'healthy' : 'HUNG'],
        ['Screen Lock', String(h.screenLocked)],
        ['Session', s.streamConnected ? 'persistent' : 'standby'],
      ].map(([k,v]) => '<div class="k">' + k + '</div><div>' + v + '</div>').join('');

      document.getElementById('authBox').innerHTML = [
        ['Policy', s.policyMode],
        ['Kill Switch', killed ? 'ENGAGED' : 'off'],
        ['Active Leases', String((s.activeLeases || []).length)],
      ].map(([k,v]) => '<div class="k">' + k + '</div><div>' + v + '</div>').join('');

      const prompts = s.prompts?.prompts || [];
      document.getElementById('promptsBox').innerHTML = prompts.length
        ? prompts.map(p => '<div class="prompt-banner"><strong>' + p.ownerName + '</strong> (' + p.kind + ') ' + (p.windowTitle || '') + '</div>').join('')
        : '<span style="color:var(--muted)">None detected</span>';

      document.getElementById('auditBox').innerHTML = (s.audit || []).map(a =>
        '<div class="audit-row ' + (a.decision || '') + '"><strong>' + a.action + '</strong> [' + a.decision + '] · ' + (a.timestamp || '').slice(11, 19) + '</div>'
      ).join('');
    }

    async function sendTypedText() {
      const el = document.getElementById('textInput');
      const text = el.value;
      if (!text) return;
      el.value = '';
      await api('/api/type', { text, pressEnter: false });
    }
    async function sendKey(shortcut) { await api('/api/key', { shortcut }); }
    async function toggleKill() { await api(killed ? '/api/unkill' : '/api/kill'); }

    refreshStatus();
    connectStream();
    setInterval(refreshStatus, 5000);
  </script>
</body>
</html>`;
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
        const minutes = Math.max(1, Math.min(240, Number(body["minutes"] ?? 15)));
        const lease = policy.grantLease({
          capabilities: ALL_CAPS,
          target: target.id,
          durationSeconds: Math.round(minutes * 60),
          grantedBy: "owner-ui",
          reason: "Granted from authenticated t3nokvm web console",
        });
        sendJson(res, 200, { ok: true, message: `Granted ${minutes}m lease (${lease.id})`, lease });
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
