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
  captureScreenshot,
  manageVirtualDisplay,
  performBrokeredUnlock,
  performClick,
  performKeyShortcut,
  performTypeText,
} from "../macos/backends.js";
import { inspectMacHealth, recoverMacServices } from "../macos/health.js";
import { unlockKeychain } from "../macos/keychain.js";
import { inspectActivePrompts } from "../macos/prompts.js";
import { AuditLogger } from "../security/audit.js";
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
    button.danger { background: #3b1318; border-color: var(--danger); color: #fecaca; font-weight: 700; }
    button.danger.active { background: var(--danger); color: #fff; }
    main {
      display: grid;
      grid-template-columns: 1fr 340px;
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
    }
    #screen {
      max-width: 100%;
      max-height: 100%;
      object-fit: contain;
      cursor: crosshair;
      border: 1px solid var(--border);
      background: #000;
    }
    .input-bar {
      display: flex;
      gap: 6px;
      padding: 8px 10px;
      border-top: 1px solid var(--border);
      background: var(--surface);
    }
    .input-bar input {
      flex: 1;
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
    .kv { display: grid; grid-template-columns: 120px 1fr; gap: 4px 8px; font-size: 12px; }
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
    #toast { font-size: 12px; color: var(--muted); }
  </style>
</head>
<body>
  <header>
    <div class="brand">
      <span id="statusDot" class="dot"></span>
      <span>t3nokvm · ${targetId}</span>
      <span id="toast">Connecting...</span>
    </div>
    <div class="controls">
      <button onclick="refreshFrame()">Refresh</button>
      <button id="autoBtn" onclick="toggleAuto()">Live: ON</button>
      <button onclick="api('/api/unlock-session')">Brokered Unlock</button>
      <button onclick="api('/api/recover-pboard')">Heal pboard</button>
      <button onclick="api('/api/unlock-keychain')">Unlock Keychain</button>
      <button class="primary" onclick="api('/api/grant', { minutes: 15 })">Grant 15m Agent Lease</button>
      <button onclick="api('/api/revoke')">Revoke</button>
      <button id="killBtn" class="danger" onclick="toggleKill()">KILL SWITCH</button>
    </div>
  </header>

  <main>
    <div class="stage">
      <div class="canvas-wrap">
        <img id="screen" alt="macOS RFB display" />
      </div>
      <div class="input-bar">
        <input id="textInput" placeholder="Type text to Mac (Enter submits)..." onkeydown="if(event.key==='Enter') sendTypedText()" />
        <button onclick="sendTypedText()">Type</button>
        <button onclick="sendKey('return')">Return</button>
        <button onclick="sendKey('escape')">Esc</button>
        <button onclick="sendKey('tab')">Tab</button>
        <button onclick="sendKey('cmd+space')">Cmd+Space</button>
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
        <h3>Headless Virtual Display</h3>
        <div class="controls">
          <button onclick="api('/api/virtual-display', { action: 'start', width: 1920, height: 1080, hiDpi: true })">Start 4K HiDPI</button>
          <button onclick="api('/api/virtual-display', { action: 'stop' })">Stop</button>
        </div>
      </section>
      <section style="border-bottom:none">
        <h3>Audit Log (Secrets Redacted)</h3>
        <div id="auditBox"></div>
      </section>
    </aside>
  </main>

  <script>
    let autoRefresh = true;
    let frameWidth = 0;
    let frameHeight = 0;
    let killed = false;
    let busy = false;
    const img = document.getElementById('screen');
    const toast = document.getElementById('toast');

    function setToast(msg) { toast.textContent = msg; }

    async function api(url, body = {}) {
      setToast('Running ' + url + '...');
      const res = await fetch(url, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body),
      });
      const data = await res.json();
      if (!res.ok) {
        setToast('Error: ' + (data.error || res.status));
      } else {
        setToast(data.message || 'OK');
      }
      await refreshStatus();
      setTimeout(refreshFrame, 350);
      return data;
    }

    async function refreshFrame() {
      if (busy) return;
      busy = true;
      try {
        const res = await fetch('/api/frame?t=' + Date.now());
        if (!res.ok) return;
        const data = await res.json();
        frameWidth = data.width;
        frameHeight = data.height;
        img.src = 'data:image/png;base64,' + data.pngBase64;
      } finally {
        busy = false;
      }
    }

    async function refreshStatus() {
      const res = await fetch('/api/status');
      if (!res.ok) return;
      const s = await res.json();
      killed = Boolean(s.killSwitchActive);
      const killBtn = document.getElementById('killBtn');
      const dot = document.getElementById('statusDot');
      killBtn.classList.toggle('active', killed);
      killBtn.textContent = killed ? 'KILL ACTIVE (CLICK TO RESUME)' : 'KILL SWITCH';
      dot.className = 'dot' + (killed ? ' danger' : (s.prompts?.hasProtectedPrompt ? ' warn' : ''));

      const h = s.health || {};
      document.getElementById('telemetry').innerHTML = [
        ['Host', h.hostname || '-'],
        ['macOS', (h.macosVersion || '-') + ' (' + (h.arch || '-') + ')'],
        ['RFB 5900', h.rfbListening ? 'listening' : 'DOWN'],
        ['pboard', h.pboardHealthy ? 'healthy' : 'HUNG'],
        ['Screen Lock', String(h.screenLocked)],
        ['RestoreState', String(h.restoreMachineState)],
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

    img.addEventListener('click', async (ev) => {
      if (!frameWidth || !frameHeight) return;
      const rect = img.getBoundingClientRect();
      const x = Math.round(((ev.clientX - rect.left) / rect.width) * frameWidth);
      const y = Math.round(((ev.clientY - rect.top) / rect.height) * frameHeight);
      await api('/api/click', { x, y, coordinateSpace: 'framebuffer' });
    });

    async function sendTypedText() {
      const el = document.getElementById('textInput');
      const text = el.value;
      if (!text) return;
      el.value = '';
      await api('/api/type', { text, pressEnter: false });
    }

    async function sendKey(shortcut) {
      await api('/api/key', { shortcut });
    }

    async function toggleKill() {
      await api(killed ? '/api/unkill' : '/api/kill');
    }

    function toggleAuto() {
      autoRefresh = !autoRefresh;
      document.getElementById('autoBtn').textContent = 'Live: ' + (autoRefresh ? 'ON' : 'OFF');
    }

    refreshStatus();
    refreshFrame();
    setInterval(() => { if (autoRefresh) refreshFrame(); }, 1800);
    setInterval(refreshStatus, 4000);
  </script>
</body>
</html>`;
}

export interface StartUiOptions {
  targetId?: string;
  host?: string;
  port?: number;
}

export async function startWebUiServer(options: StartUiOptions = {}): Promise<{
  url: string;
  close: () => Promise<void>;
}> {
  const host = options.host ?? "127.0.0.1";
  const port = options.port ?? 4777;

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
      const { config, target, exec, policy, audit } = getContext();

      if (req.method === "GET" && url.pathname === "/") {
        res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
        res.end(renderHtml(target.id));
        return;
      }

      if (req.method === "GET" && url.pathname === "/api/status") {
        const [health, prompts] = await Promise.all([
          inspectMacHealth(exec).catch((e) => ({ error: String(e) })),
          inspectActivePrompts(exec).catch(() => ({ hasProtectedPrompt: false, prompts: [] })),
        ]);
        sendJson(res, 200, {
          target: target.id,
          policyMode: config.policyMode,
          killSwitchActive: policy.isKilled(),
          activeLeases: policy.listActiveLeases(),
          health,
          prompts,
          audit: readRecentAudit(getAuditLogPath(config), 25),
        });
        return;
      }

      if (req.method === "GET" && url.pathname === "/api/frame") {
        const cap = await captureScreenshot(exec, false);
        sendJson(res, 200, cap);
        return;
      }

      if (req.method === "POST" && url.pathname === "/api/click") {
        const body = await readJsonBody(req);
        const x = Number(body["x"] ?? 0);
        const y = Number(body["y"] ?? 0);
        const coordinateSpace =
          body["coordinateSpace"] === "logical" ? "logical" : "framebuffer";
        audit.record({
          actor: "owner-ui",
          target: target.id,
          action: "ui_click",
          capability: "input",
          decision: "allow",
          metadata: { x, y, coordinateSpace },
        });
        const out = await performClick(exec, { x, y, backend: "rfb", coordinateSpace });
        sendJson(res, 200, { ok: true, message: out.details });
        return;
      }

      if (req.method === "POST" && url.pathname === "/api/type") {
        const body = await readJsonBody(req);
        const text = String(body["text"] ?? "");
        const pressEnter = Boolean(body["pressEnter"]);
        audit.record({
          actor: "owner-ui",
          target: target.id,
          action: "ui_type",
          capability: "input",
          decision: "allow",
          metadata: { length: text.length, pressEnter },
        });
        const out = await performTypeText(exec, { text, pressEnter, backend: "rfb" });
        sendJson(res, 200, { ok: true, message: out.details });
        return;
      }

      if (req.method === "POST" && url.pathname === "/api/key") {
        const body = await readJsonBody(req);
        const shortcut = String(body["shortcut"] ?? "return");
        audit.record({
          actor: "owner-ui",
          target: target.id,
          action: "ui_key",
          capability: "input",
          decision: "allow",
          metadata: { shortcut },
        });
        const out = await performKeyShortcut(exec, { shortcut, backend: "rfb" });
        sendJson(res, 200, { ok: true, message: out.details });
        return;
      }

      if (req.method === "POST" && url.pathname === "/api/unlock-session") {
        audit.record({
          actor: "owner-ui",
          target: target.id,
          action: "ui_unlock_session",
          capability: "unlock-session",
          decision: "allow",
        });
        const out = await performBrokeredUnlock(exec, {
          wakeDisplay: false,
          backend: "rfb",
          requireProtectedTarget: true,
        });
        sendJson(res, 200, { ok: true, message: out.details });
        return;
      }

      if (req.method === "POST" && url.pathname === "/api/recover-pboard") {
        const out = await recoverMacServices(exec, { restartPboard: true });
        sendJson(res, 200, { ok: true, message: out.recovered.join("; ") });
        return;
      }

      if (req.method === "POST" && url.pathname === "/api/unlock-keychain") {
        const out = await unlockKeychain(exec);
        sendJson(res, 200, { ok: out.unlocked, message: out.message });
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

      if (req.method === "POST" && url.pathname === "/api/grant") {
        const body = await readJsonBody(req);
        const minutes = Math.max(1, Math.min(240, Number(body["minutes"] ?? 15)));
        const lease = policy.grantLease({
          capabilities: ALL_CAPS,
          target: target.id,
          durationSeconds: Math.round(minutes * 60),
          grantedBy: "owner-ui",
          reason: "Granted from t3nokvm web console",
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
        sendJson(res, 200, { ok: true, message: "Kill switch ENGAGED. All agent control blocked." });
        return;
      }

      if (req.method === "POST" && url.pathname === "/api/unkill") {
        policy.disengageKillSwitch();
        sendJson(res, 200, { ok: true, message: "Kill switch disengaged." });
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
  const actualUrl = `http://${host}:${actualPort}`;

  return {
    url: actualUrl,
    close: () => new Promise<void>((resolve, reject) => server.close((e) => (e ? reject(e) : resolve()))),
  };
}
