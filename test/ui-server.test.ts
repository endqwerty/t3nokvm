import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { saveConfig } from "../src/config/store.js";
import { T3NoKVMConfigSchema } from "../src/config/schema.js";
import { startWebUiServer } from "../src/ui/server.js";

const dirs: string[] = [];
const prevConfigDir = process.env["T3NOKVM_CONFIG_DIR"];

afterEach(() => {
  if (prevConfigDir === undefined) delete process.env["T3NOKVM_CONFIG_DIR"];
  else process.env["T3NOKVM_CONFIG_DIR"] = prevConfigDir;
  while (dirs.length) rmSync(dirs.pop()!, { recursive: true, force: true });
});

describe("t3nokvm Web KVM & Owner Approval Console", () => {
  it("blocks unauthenticated requests (401) and allows owner-authenticated lease/kill operations", async () => {
    const dir = mkdtempSync(join(tmpdir(), "t3nokvm-ui-"));
    dirs.push(dir);
    process.env["T3NOKVM_CONFIG_DIR"] = dir;

    saveConfig(
      T3NoKVMConfigSchema.parse({
        defaultTarget: "mac",
        policyMode: "owner-approved",
        targets: {
          mac: {
            id: "mac",
            mode: "ssh",
            host: "127.0.0.1",
            rfbHost: "127.0.0.1",
            rfbPort: 5900,
            rfbTunnelOverSsh: false,
          },
        },
      }),
    );

    const ui = await startWebUiServer({ targetId: "mac", host: "127.0.0.1", port: 0 });
    try {
      // Unauthenticated access MUST be rejected with 401
      const unauthHtml = await fetch(ui.url + "/");
      expect(unauthHtml.status).toBe(401);

      const unauthGrant = await fetch(ui.url + "/api/grant", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ minutes: 10 }),
      });
      expect(unauthGrant.status).toBe(401);

      // Authenticated Bearer requests succeed
      const authHeaders = {
        Authorization: `Bearer ${ui.ownerToken}`,
        "Content-Type": "application/json",
      };

      const htmlRes = await fetch(ui.url + "/", { headers: authHeaders });
      expect(htmlRes.status).toBe(200);
      const html = await htmlRes.text();
      expect(html).toContain("KILL SWITCH");
      expect(html).toContain("Brokered Unlock");
      expect(html).toContain("/api/stream");

      const grantRes = await fetch(ui.url + "/api/grant", {
        method: "POST",
        headers: authHeaders,
        body: JSON.stringify({ minutes: 10 }),
      });
      expect(grantRes.status).toBe(200);
      const grantData = (await grantRes.json()) as { ok: boolean; lease: { id: string } };
      expect(grantData.ok).toBe(true);
      expect(grantData.lease.id).toMatch(/^lease_/);

      // Kill switch terminates active control and blocks mutating routes (423)
      const killRes = await fetch(ui.url + "/api/kill", { method: "POST", headers: authHeaders });
      expect(killRes.status).toBe(200);

      const blockedClick = await fetch(ui.url + "/api/pointer", {
        method: "POST",
        headers: authHeaders,
        body: JSON.stringify({ x: 10, y: 10, mask: 1 }),
      });
      expect(blockedClick.status).toBe(423);

      const unkillRes = await fetch(ui.url + "/api/unkill", { method: "POST", headers: authHeaders });
      expect(unkillRes.status).toBe(200);

      // Query tokens are allowed only for GET / bootstrap redirect, never on /api/*
      const apiQueryToken = await fetch(`${ui.url}/api/status?token=${encodeURIComponent(ui.ownerToken)}`);
      expect(apiQueryToken.status).toBe(401);

      const bootstrap = await fetch(ui.authUrl, { redirect: "manual" });
      expect(bootstrap.status).toBe(302);
      expect(bootstrap.headers.get("referrer-policy")).toBe("no-referrer");
      const setCookie = bootstrap.headers.get("set-cookie") ?? "";
      expect(setCookie).toContain("t3nokvm_owner=");
      const cookiePair = setCookie.split(";")[0]!;

      // Cross-port cookie POST must be rejected with 403
      const csrfRes = await fetch(ui.url + "/api/grant", {
        method: "POST",
        headers: {
          Cookie: cookiePair,
          Origin: "http://127.0.0.1:9999",
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ minutes: 5 }),
      });
      expect(csrfRes.status).toBe(403);

      // Malformed JSON, non-finite minutes, and oversized body map to 400 / 413
      const badJson = await fetch(ui.url + "/api/grant", {
        method: "POST",
        headers: authHeaders,
        body: "{broken",
      });
      expect(badJson.status).toBe(400);

      const nanMinutes = await fetch(ui.url + "/api/grant", {
        method: "POST",
        headers: authHeaders,
        body: JSON.stringify({ minutes: "abc" }),
      });
      expect(nanMinutes.status).toBe(400);

      const hugeBody = await fetch(ui.url + "/api/type", {
        method: "POST",
        headers: authHeaders,
        body: JSON.stringify({ text: "x".repeat(1024 * 1024 + 10) }),
      });
      expect(hugeBody.status).toBe(413);

      // Opening SSE stream then triggering /api/kill terminates stream cleanly with 200
      const abort = new AbortController();
      const streamRes = await fetch(ui.url + "/api/stream", {
        headers: { Cookie: cookiePair },
        signal: abort.signal,
      });
      expect(streamRes.status).toBe(200);
      const killStreamRes = await fetch(ui.url + "/api/kill", {
        method: "POST",
        headers: {
          Cookie: cookiePair,
          Origin: ui.url,
          "Content-Type": "application/json",
        },
        body: "{}",
      });
      expect(killStreamRes.status).toBe(200);
      const streamText = await streamRes.text();
      expect(streamText).toContain("event: status\ndata: killed");
      abort.abort();
    } finally {
      await ui.close();
    }
  });

  it("allows same-origin cookie POST on wildcard 0.0.0.0 bind and handles IPv6 ::1 host URLs", async () => {
    const dir = mkdtempSync(join(tmpdir(), "t3nokvm-ui-wildcard-"));
    dirs.push(dir);
    process.env["T3NOKVM_CONFIG_DIR"] = dir;
    saveConfig(
      T3NoKVMConfigSchema.parse({
        defaultTarget: "mac",
        policyMode: "owner-approved",
        targets: {
          mac: {
            id: "mac",
            mode: "local",
            host: "127.0.0.1",
            rfbHost: "127.0.0.1",
            rfbPort: 5900,
            rfbTunnelOverSsh: false,
          },
        },
      }),
    );

    const uiWild = await startWebUiServer({ targetId: "mac", host: "0.0.0.0", port: 0 });
    try {
      const port = new URL(uiWild.url).port;
      const bootstrap = await fetch(`http://127.0.0.1:${port}/?token=${encodeURIComponent(uiWild.ownerToken)}`, {
        redirect: "manual",
      });
      const cookiePair = (bootstrap.headers.get("set-cookie") ?? "").split(";")[0]!;
      const okPost = await fetch(`http://127.0.0.1:${port}/api/unkill`, {
        method: "POST",
        headers: {
          Cookie: cookiePair,
          Origin: `http://127.0.0.1:${port}`,
          "Content-Type": "application/json",
        },
        body: "{}",
      });
      expect(okPost.status).toBe(200);

      const badPortOrigin = await fetch(`http://127.0.0.1:${port}/api/unkill`, {
        method: "POST",
        headers: {
          Cookie: cookiePair,
          Origin: `http://127.0.0.1:9999`,
          "Content-Type": "application/json",
        },
        body: "{}",
      });
      expect(badPortOrigin.status).toBe(403);
    } finally {
      await uiWild.close();
    }

    const uiV6 = await startWebUiServer({ targetId: "mac", host: "::1", port: 0 });
    try {
      expect(uiV6.url).toMatch(/^http:\/\/\[::1\]:\d+$/);
      const res = await fetch(uiV6.url + "/");
      expect(res.status).toBe(401);
    } finally {
      await uiV6.close();
    }
  });
});
