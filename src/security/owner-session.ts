import { randomBytes, timingSafeEqual } from "node:crypto";
import type { IncomingMessage } from "node:http";

export interface AuthorizeOptions {
  allowQueryToken?: boolean;
}

export interface CookieOptions {
  secure?: boolean;
}

const MIN_EXPLICIT_TOKEN_LENGTH = 32;

/**
 * Independent owner authentication for the local Web KVM & Approval Console.
 * Prevents arbitrary browser tabs or local processes from hitting /api/grant or /api/click.
 */
export class OwnerSessionAuth {
  public readonly token: string;
  private readonly tokenBuf: Buffer;

  constructor(explicitToken?: string) {
    if (explicitToken !== undefined && explicitToken.length < MIN_EXPLICIT_TOKEN_LENGTH) {
      throw new Error(
        `Explicit owner token must be at least ${MIN_EXPLICIT_TOKEN_LENGTH} characters long.`,
      );
    }
    this.token = explicitToken ?? `t3nokvm_owner_${randomBytes(24).toString("hex")}`;
    this.tokenBuf = Buffer.from(this.token, "utf8");
  }

  verifyToken(candidate: string | undefined | null): boolean {
    if (!candidate) return false;
    const candBuf = Buffer.from(candidate, "utf8");
    if (candBuf.length !== this.tokenBuf.length) return false;
    return timingSafeEqual(candBuf, this.tokenBuf);
  }

  private extractCookieCandidates(req: IncomingMessage): string[] {
    const cookieHeader = req.headers["cookie"];
    if (typeof cookieHeader !== "string") return [];
    const candidates: string[] = [];
    for (const part of cookieHeader.split(";")) {
      const trimmed = part.trim();
      const separator = trimmed.indexOf("=");
      if (separator < 0) continue;
      const key = trimmed.slice(0, separator).trim();
      if (key !== "t3nokvm_owner") continue;
      const rawValue = trimmed.slice(separator + 1);
      try {
        candidates.push(decodeURIComponent(rawValue));
      } catch {
        // Ignore malformed percent-encoded cookie values instead of failing the request.
      }
    }
    return candidates;
  }

  extractFromRequest(
    req: IncomingMessage,
    url: URL,
    opts: AuthorizeOptions = {},
  ): string | null {
    const authHeader = req.headers["authorization"];
    if (typeof authHeader === "string" && authHeader.startsWith("Bearer ")) {
      return authHeader.slice(7).trim();
    }
    if (opts.allowQueryToken) {
      const queryToken = url.searchParams.get("token");
      if (queryToken) return queryToken;
    }
    const candidates = this.extractCookieCandidates(req);
    return candidates[0] ?? null;
  }

  isAuthorized(req: IncomingMessage, url: URL, opts: AuthorizeOptions = {}): boolean {
    const authHeader = req.headers["authorization"];
    if (typeof authHeader === "string" && authHeader.startsWith("Bearer ")) {
      return this.verifyToken(authHeader.slice(7).trim());
    }
    if (opts.allowQueryToken) {
      const queryToken = url.searchParams.get("token");
      if (queryToken && this.verifyToken(queryToken)) return true;
    }
    for (const candidate of this.extractCookieCandidates(req)) {
      if (this.verifyToken(candidate)) return true;
    }
    return false;
  }

  makeCookieHeader(opts: CookieOptions = {}): string {
    const secure = opts.secure ? "; Secure" : "";
    return `t3nokvm_owner=${encodeURIComponent(this.token)}; HttpOnly; SameSite=Strict; Path=/${secure}`;
  }
}
