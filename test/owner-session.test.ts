import { describe, expect, it } from "vitest";
import { OwnerSessionAuth } from "../src/security/owner-session.js";

describe("OwnerSessionAuth", () => {
  it("generates high-entropy owner token and verifies with timing-safe comparison", () => {
    const auth = new OwnerSessionAuth();
    expect(auth.token).toMatch(/^t3nokvm_owner_[0-9a-f]{48}$/);
    expect(auth.verifyToken(auth.token)).toBe(true);
    const mutatedChar = auth.token.endsWith("0") ? "1" : "0";
    expect(auth.verifyToken(auth.token.slice(0, -1) + mutatedChar)).toBe(false);
    expect(auth.verifyToken("wrong")).toBe(false);
    expect(auth.verifyToken(undefined)).toBe(false);
  });

  it("sets HttpOnly SameSite=Strict cookie header", () => {
    const auth = new OwnerSessionAuth("t3nokvm_owner_testtoken");
    const cookie = auth.makeCookieHeader();
    expect(cookie).toContain("t3nokvm_owner=t3nokvm_owner_testtoken");
    expect(cookie).toContain("HttpOnly");
    expect(cookie).toContain("SameSite=Strict");
  });

  it("handles malformed cookies without throwing and honors allowQueryToken=false", () => {
    const auth = new OwnerSessionAuth("t3nokvm_owner_testtoken");
    const badCookieReq = {
      headers: { cookie: "t3nokvm_owner=%E0%A4%A" },
    } as never;
    const urlWithToken = new URL("http://127.0.0.1:4777/api/status?token=t3nokvm_owner_testtoken");
    expect(auth.isAuthorized(badCookieReq, new URL("http://127.0.0.1:4777/api/status"))).toBe(false);
    expect(auth.isAuthorized({ headers: {} } as never, urlWithToken, { allowQueryToken: false })).toBe(false);
    expect(auth.isAuthorized({ headers: {} } as never, urlWithToken, { allowQueryToken: true })).toBe(true);
  });
});
