import { createHash } from "node:crypto";
import type { FastifyRequest } from "fastify";
import type { PoolClient } from "pg";
import type { AppConfig } from "../../../../packages/core/src/config.ts";
import { can, UNAUTHENTICATED, withAuth, type AuthContext } from "../db/auth-context.ts";
import { parseCookie, verifyCsrfToken } from "./cookies.ts";
import { csrfFailed, forbidden, mfaEnrollmentRequired, unauthenticated } from "./errors.ts";

export function sha256Hex(value: string): string {
  return createHash("sha256").update(value).digest("hex");
}

export function clientIp(req: FastifyRequest): string | null {
  const ip = req.ip;
  return typeof ip === "string" && ip.length > 0 ? ip : null;
}

export function clientUserAgent(req: FastifyRequest): string | null {
  const ua = req.headers["user-agent"];
  return typeof ua === "string" && ua.length > 0 ? ua.slice(0, 512) : null;
}

export function requireAllowedOrigin(req: FastifyRequest, cfg: AppConfig): void {
  const origin = req.headers.origin;
  if (typeof origin !== "string" || origin.length === 0) {
    throw csrfFailed("Origin header is required.");
  }
  const allowed = new Set([cfg.origins.app, ...cfg.origins.cors]);
  if (!allowed.has(origin)) {
    throw csrfFailed("Origin header is not allowed.");
  }
}

export type AuthGuardOptions = {
  csrf?: boolean;
  fullScope?: boolean;
  permission?: string;
};

export async function runWithAuth<T>(
  req: FastifyRequest,
  cfg: AppConfig,
  opts: AuthGuardOptions,
  handler: (ctx: AuthContext, db: PoolClient) => Promise<T>,
): Promise<T> {
  const rawToken = parseCookie(req.headers.cookie, cfg.session.cookieName);
  const result = await withAuth(rawToken, async (ctx, db) => {
    if (opts.csrf) {
      requireAllowedOrigin(req, cfg);
      if (!verifyCsrfToken(cfg.keys.csrfSecret, ctx.sessionId, req.headers["x-csrf-token"])) {
        throw csrfFailed("Invalid or missing CSRF token.");
      }
    }
    if (opts.fullScope && ctx.scope !== "full") {
      throw mfaEnrollmentRequired();
    }
    if (opts.permission && !can(ctx.role, opts.permission)) {
      throw forbidden();
    }
    return handler(ctx, db);
  });

  if (result === UNAUTHENTICATED) {
    throw unauthenticated();
  }
  return result;
}
