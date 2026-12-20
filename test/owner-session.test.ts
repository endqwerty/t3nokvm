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

  it("sets HttpOnly SameSite=Strict cookie header and enforces minimum token length", () => {
    expect(() => new OwnerSessionAuth("short_token")).toThrow(/at least 32 characters/i);
    const token = "t3nokvm_owner_testtoken_0123456789abcdef";
    const auth = new OwnerSessionAuth(token);
    const cookie = auth.makeCookieHeader();
    expect(cookie).toContain(`t3nokvm_owner=${token}`);
    expect(cookie).toContain("HttpOnly");
    expect(cookie).toContain("SameSite=Strict");
    expect(auth.makeCookieHeader({ secure: true })).toContain("Secure");
  });
});
