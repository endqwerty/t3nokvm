import { randomBytes, timingSafeEqual } from "node:crypto";
import type { IncomingMessage } from "node:http";

/**
 * Independent owner authentication for the local Web KVM & Approval Console.
 * Prevents arbitrary browser tabs or local processes from hitting /api/grant or /api/click.
 */
export class OwnerSessionAuth {
  public readonly token: string;
  private readonly tokenBuf: Buffer;

  constructor(explicitToken?: string) {
    this.token = explicitToken ?? `t3nokvm_owner_${randomBytes(24).toString("hex")}`;
    this.tokenBuf = Buffer.from(this.token, "utf8");
  }

  verifyToken(candidate: string | undefined | null): boolean {
    if (!candidate) return false;
    const candBuf = Buffer.from(candidate, "utf8");
    if (candBuf.length !== this.tokenBuf.length) return false;
    return timingSafeEqual(candBuf, this.tokenBuf);
  }

  extractFromRequest(req: IncomingMessage, url: URL): string | null {
    const authHeader = req.headers["authorization"];
    if (typeof authHeader === "string" && authHeader.startsWith("Bearer ")) {
      return authHeader.slice(7).trim();
    }
    const queryToken = url.searchParams.get("token");
    if (queryToken) return queryToken;

    const cookieHeader = req.headers["cookie"];
    if (typeof cookieHeader === "string") {
      for (const part of cookieHeader.split(";")) {
        const [k, ...rest] = part.trim().split("=");
        if (k === "t3nokvm_owner") {
          return decodeURIComponent(rest.join("="));
        }
      }
    }
    return null;
  }

  isAuthorized(req: IncomingMessage, url: URL): boolean {
    return this.verifyToken(this.extractFromRequest(req, url));
  }

  makeCookieHeader(): string {
    return `t3nokvm_owner=${encodeURIComponent(this.token)}; HttpOnly; SameSite=Strict; Path=/`;
  }
}
