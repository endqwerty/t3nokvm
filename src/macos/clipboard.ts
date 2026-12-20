import { shellQuote, type TargetExecutor } from "../transport/target.js";

const MAX_CLIPBOARD_BYTES = 64 * 1024;

/**
 * Explicit, isolated clipboard push/pull with strict 2-second deadline.
 * Never coupled to the RFB video/input loop, so a hung macOS `pboard` daemon
 * fails fast here without ever stalling screen control.
 */
export async function pullMacClipboard(
  exec: TargetExecutor,
  maxBytes = MAX_CLIPBOARD_BYTES,
): Promise<{ ok: boolean; text: string; truncated: boolean }> {
  const limit = Number.isFinite(maxBytes)
    ? Math.max(0, Math.min(Math.floor(maxBytes), MAX_CLIPBOARD_BYTES))
    : MAX_CLIPBOARD_BYTES;
  const py = [
    "import json, subprocess, sys",
    "try:",
    "    r = subprocess.run(['pbpaste'], timeout=2, capture_output=True)",
    "    if r.returncode != 0: sys.exit(r.returncode)",
    `    limit = ${limit}`,
    "    truncated = len(r.stdout) > limit",
    "    text = r.stdout[:limit].decode('utf-8', errors='replace')",
    "    print(json.dumps({'text': text, 'truncated': truncated}))",
    "except subprocess.TimeoutExpired:",
    "    sys.stderr.write('pboard timed out after 2s (pasteboard service may be hung)')",
    "    sys.exit(124)",
  ].join("\n");

  const res = await exec.execShell(`python3 -c ${shellQuote(py)}`, { timeoutMs: 5000 });
  if (res.exitCode !== 0) {
    throw new Error(`Clipboard pull failed: ${res.stderr.trim() || `exit ${res.exitCode}`}`);
  }
  const parsed = JSON.parse(res.stdout) as { text: string; truncated: boolean };
  return { ok: true, text: parsed.text, truncated: parsed.truncated };
}

export async function pushMacClipboard(
  exec: TargetExecutor,
  text: string,
): Promise<{ ok: boolean; byteLength: number }> {
  const bytes = Buffer.byteLength(text, "utf8");
  if (bytes > MAX_CLIPBOARD_BYTES) {
    throw new Error(`Clipboard payload exceeds ${MAX_CLIPBOARD_BYTES} byte limit (got ${bytes}).`);
  }

  const py = [
    "import subprocess, sys",
    "data = sys.stdin.buffer.read()",
    "try:",
    "    r = subprocess.run(['pbcopy'], input=data, timeout=2, capture_output=True)",
    "    if r.returncode != 0: sys.exit(r.returncode)",
    "except subprocess.TimeoutExpired:",
    "    sys.stderr.write('pboard timed out after 2s (pasteboard service may be hung)')",
    "    sys.exit(124)",
  ].join("\n");

  const res = await exec.execShell(`python3 -c ${shellQuote(py)}`, {
    stdin: text,
    timeoutMs: 5000,
  });
  if (res.exitCode !== 0) {
    throw new Error(`Clipboard push failed: ${res.stderr.trim() || `exit ${res.exitCode}`}`);
  }
  return { ok: true, byteLength: bytes };
}
