import { createHash } from "node:crypto";
import type { FastifyRequest } from "fastify";
import type { PoolClient } from "pg";
import type { AppConfig } from "../../../../packages/core/src/config.ts";
import { can, UNAUTHENTICATED, withAuth, type AuthContext } from "../db/auth-context.ts";
import { rateLimitHit, recordAudit, type AuditEvent } from "../db/tenant-db.ts";
import type { Clock } from "../security/clock.ts";
import { recordAuthFailure } from "../security/lockout.ts";
import { parseCookie, verifyCsrfToken } from "./cookies.ts";
import {
  csrfFailed, forbidden, HttpError, mfaEnrollmentRequired, rateLimited, stepUpRequired, unauthenticated,
} from "./errors.ts";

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

export type RateLimitSpec = { key: string; windowSeconds: number; max: number };

export type AuthGuardOptions = {
  csrf?: boolean;
  /**
   * Let an `enroll_only` session call this route. The default is the safe one: a route is
   * `full`-only unless it says otherwise (contract 2.5). Only GET /me, logout and the
   * enrollment endpoints set this.
   */
  allowEnrollOnly?: boolean;
  permission?: string;
  /**
   * A rate limit that depends on who is calling. It is counted AFTER the guards pass and BEFORE
   * the handler's transaction is opened, on its own connection. Never call rateLimitHit() from
   * inside a handler: that takes a second pooled connection while the first is held, and enough
   * concurrent requests then exhaust the pool for good (docs/STAGE-1-AUDIT.md, H-1).
   */
  rateLimit?: (ctx: AuthContext) => RateLimitSpec;
  /**
   * Work that must be committed before the handler's transaction opens, for example reserving a
   * sign-in attempt. Runs after the guards and the rate limit, with no transaction open.
   */
  before?: (ctx: AuthContext) => Promise<void>;
};

/**
 * Authenticate, apply the guards, then run `handler` inside the caller's tenant transaction.
 *
 * Second-factor state is decided here on EVERY request, from the database, not from what was
 * true when the session was created (contract 2.5):
 *  - a session with no second-factor check, for a user who now has a confirmed enrollment, is
 *    refused whatever its scope: it was created before the second factor existed (or by a
 *    password login that raced with the enrollment);
 *  - a session is `enroll_only` if it was created as one, or if the policy now requires MFA and
 *    the user has none.
 */
export async function runWithAuth<T>(
  req: FastifyRequest,
  cfg: AppConfig,
  opts: AuthGuardOptions,
  handler: (ctx: AuthContext, db: PoolClient) => Promise<T>,
): Promise<T> {
  if (opts.rateLimit || opts.before) {
    // Guards only; this transaction ends before any counter is touched.
    const ctx = await guarded(req, cfg, opts, async (c) => c);
    if (opts.rateLimit) {
      const spec = opts.rateLimit(ctx);
      if (!(await rateLimitHit(spec.key, spec.windowSeconds, spec.max))) {
        throw rateLimited(spec.windowSeconds);
      }
    }
    if (opts.before) await opts.before(ctx);
  }
  return guarded(req, cfg, opts, handler);
}

async function guarded<T>(
  req: FastifyRequest,
  cfg: AppConfig,
  opts: AuthGuardOptions,
  handler: (ctx: AuthContext, db: PoolClient) => Promise<T>,
): Promise<T> {
  const rawToken = parseCookie(req.headers.cookie, cfg.session.cookieName);
  const result = await withAuth(rawToken, async (stored, db) => {
    if (stored.hasConfirmedMfa && stored.mfaVerifiedAt === null) {
      throw unauthenticated();
    }
    const enrollOnly = stored.scope === "enroll_only" || (stored.mfaRequired && !stored.hasConfirmedMfa);
    const ctx: AuthContext = { ...stored, scope: enrollOnly ? "enroll_only" : "full" };

    if (opts.csrf) {
      requireAllowedOrigin(req, cfg);
      if (!verifyCsrfToken(cfg.keys.csrfSecret, ctx.sessionId, req.headers["x-csrf-token"])) {
        throw csrfFailed("Invalid or missing CSRF token.");
      }
    }
    if (ctx.scope !== "full" && !opts.allowEnrollOnly) {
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

/**
 * The FIRST statement of every handler that changes the caller's own sign-in state (password,
 * second factor, recovery codes, sessions). Contract 2.12.
 *
 * It takes the caller's user row lock, so changes to one account happen one at a time and every
 * transaction locks in the same order (tenant-db.ts rule 6). Then it looks at the session again:
 * the request may have waited for that lock while another request (a password reset, an
 * administrator, the confirmation of a new second factor) ended the session. A session that has
 * been ended does nothing more. What the handler decides after this (is there a confirmed
 * second factor? is the pending secret still there?) it must read after this, not take from `ctx`.
 */
export async function lockOwnAccount(db: PoolClient, ctx: AuthContext): Promise<void> {
  const user = await db.query(
    "SELECT 1 FROM users WHERE id = $1 AND tenant_id = $2 AND status = 'active' FOR NO KEY UPDATE",
    [ctx.userId, ctx.tenantId],
  );
  const session = await db.query(
    "SELECT 1 FROM sessions WHERE id = $1 AND tenant_id = $2 AND user_id = $3 AND revoked_at IS NULL",
    [ctx.sessionId, ctx.tenantId, ctx.userId],
  );
  if (user.rowCount !== 1 || session.rowCount !== 1) throw unauthenticated();
}

// ---------- failures that must be recorded after the transaction has ended ----------

/**
 * Thrown from inside (or around) a request transaction to say: answer with `httpError`, and once
 * the transaction has ended write `event` to the audit log. With `countFor`, the failure also
 * counts toward that user's account lockout. settleFailures() does the writing.
 */
export class AuditedFailure extends Error {
  readonly httpError: HttpError;
  readonly tenantId: string;
  readonly event: AuditEvent;
  readonly countFor: string | null;

  constructor(httpError: HttpError, tenantId: string, event: AuditEvent, countFor: string | null = null) {
    super(httpError.message);
    this.name = "AuditedFailure";
    this.httpError = httpError;
    this.tenantId = tenantId;
    this.event = event;
    this.countFor = countFor;
  }
}

/**
 * Run `fn`. If it throws an AuditedFailure, the request transaction is already over: count the
 * failure toward the lockout if asked, write the failure event (and `auth.lockout` when a lock is
 * applied), each in its own committed transaction, then answer with the HTTP error.
 */
export async function settleFailures<T>(
  req: FastifyRequest, deps: { config: AppConfig; clock: Clock }, fn: () => Promise<T>,
): Promise<T> {
  try {
    return await fn();
  } catch (err) {
    if (!(err instanceof AuditedFailure)) throw err;
    const ip = clientIp(req);
    const userAgent = clientUserAgent(req);
    const write = (event: AuditEvent) =>
      recordAudit(err.tenantId, { ip, userAgent, ...event }).catch((werr: unknown) => {
        // Never let a logging problem hide the original answer, but do not lose it silently.
        req.log.error({ event: "audit.write_failed", action: event.action, err: { name: (werr as Error)?.name } }, "audit write failed");
      });
    let lockedSeconds: number | null = null;
    if (err.countFor) {
      ({ lockedSeconds } = await recordAuthFailure(err.tenantId, err.countFor, deps.config.rateLimits, deps.clock()));
    }
    await write(err.event);
    if (err.countFor && lockedSeconds !== null) {
      await write({
        actorUserId: err.countFor, action: "auth.lockout", resourceType: "user", resourceId: err.countFor,
        outcome: "failure", metadata: { lock_seconds: lockedSeconds },
      });
    }
    throw err.httpError;
  }
}

// ---------- step-up ----------

/** A second-factor check counts as fresh for STEP_UP_SECONDS (contract 2.6). */
export function isStepUpFresh(mfaVerifiedAt: Date | null, now: Date, windowSeconds: number): boolean {
  if (!mfaVerifiedAt) return false;
  const ageMs = now.getTime() - mfaVerifiedAt.getTime();
  // A timestamp from the future is not "fresh"; a minute of clock difference between servers is tolerated.
  return ageMs >= -60_000 && ageMs <= windowSeconds * 1000;
}

/** Refuse a sensitive action unless this session's second factor was checked recently. */
export function requireFreshStepUp(ctx: AuthContext, cfg: AppConfig, now: Date, action: string): void {
  if (isStepUpFresh(ctx.mfaVerifiedAt, now, cfg.session.stepUpSeconds)) return;
  throw new AuditedFailure(stepUpRequired(), ctx.tenantId, {
    actorUserId: ctx.userId, action: "auth.step_up.required", resourceType: "session", resourceId: ctx.sessionId,
    outcome: "failure", metadata: { action },
  });
}

/** The per-account bucket shared by every second-factor attempt (verify, step-up, confirm). */
export const mfaAccountRateLimit = (cfg: AppConfig, tenantId: string, userId: string): RateLimitSpec => ({
  key: `mfa:acct:${tenantId}:${userId}`,
  windowSeconds: cfg.rateLimits.loginWindowSeconds,
  max: cfg.rateLimits.mfaPerAccount,
});
