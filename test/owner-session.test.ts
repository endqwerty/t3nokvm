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
});
