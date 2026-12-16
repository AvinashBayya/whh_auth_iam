import { createHash } from "node:crypto";
import type { FastifyRequest } from "fastify";
import type { PoolClient } from "pg";
import type { AppConfig } from "../../../../packages/core/src/config.ts";
import { can, UNAUTHENTICATED, withAuth, type AuthContext } from "../db/auth-context.ts";
import { auditInTx, rateLimitHit, recordAudit, withTenant, type AuditEvent } from "../db/tenant-db.ts";
import { notify, type SecurityMailer } from "../email/mailer.ts";
import type { Clock } from "../security/clock.ts";
import {
  clearAuthFailuresInTx, recordAuthFailure, releaseAuthAttemptInTx, reserveAuthAttempt, SECOND_FACTOR_MAX_FAILURES,
  type Factor, type FailureResult, type RefusalReason,
} from "../security/lockout.ts";
import { verifyPassword } from "../security/passwords.ts";
import { parseCookie, verifyCsrfToken } from "./cookies.ts";
import {
  csrfFailed, forbidden, HttpError, invalidCredentials, mfaEnrollmentRequired, passwordRequired, rateLimited,
  stepUpRequired, unauthenticated,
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

/**
 * An audit event could not be written. The request is answered as it would have been, but the
 * loss must not be silent (stage 1 audit, L-7): it is logged as an error. The line says which
 * action was lost and what kind of error it was, and nothing else: no message text, no request
 * data, nothing secret.
 */
export function auditWriteFailed(log: FastifyRequest["log"], action: string, err: unknown): void {
  const e = err as { name?: unknown; code?: unknown } | null;
  log.error({
    event: "audit.write_failed",
    action,
    err: {
      name: typeof e?.name === "string" ? e.name : "Error",
      // The database's five-character error class, when there is one. Never the message.
      ...(typeof e?.code === "string" && /^[0-9A-Z]{5}$/.test(e.code) ? { code: e.code } : {}),
    },
  }, "audit write failed");
}

/**
 * Write a FAILURE audit event in its own committed transaction, after the request's transaction
 * has ended. It never throws: if the write fails, that is logged (see auditWriteFailed) and the
 * request goes on to give its answer.
 */
export async function recordFailure(req: FastifyRequest, tenantId: string, event: AuditEvent): Promise<void> {
  try {
    await recordAudit(tenantId, { ip: clientIp(req), userAgent: clientUserAgent(req), ...event });
  } catch (err) {
    auditWriteFailed(req.log, event.action, err);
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
 * A failed request that counts toward the account lockout (security/lockout.ts): a password or a
 * code was compared and did not pass.
 *  - Without `counted`, settleFailures() counts it after the request's transaction has ended.
 *  - With `counted`, it has been counted already, by attemptSecondFactor(), in the same
 *    transaction that compared the code. `counted` is what that did, so that the lockout event
 *    and the notice to the user are still written.
 */
export type CountedAttempt = { userId: string; factor: Factor; counted?: FailureResult };

/**
 * Thrown from inside (or around) a request transaction to say: answer with `httpError`, and once
 * the transaction has ended write `event` to the audit log. With `attempt`, the failure also
 * counts toward that user's account lockout. settleFailures() does the writing.
 */
export class AuditedFailure extends Error {
  readonly httpError: HttpError;
  readonly tenantId: string;
  readonly event: AuditEvent;
  readonly attempt: CountedAttempt | null;

  constructor(httpError: HttpError, tenantId: string, event: AuditEvent, attempt: CountedAttempt | null = null) {
    super(httpError.message);
    this.name = "AuditedFailure";
    this.httpError = httpError;
    this.tenantId = tenantId;
    this.event = event;
    this.attempt = attempt;
  }
}

export type SettleDeps = { config: AppConfig; clock: Clock; mailer: Pick<SecurityMailer, "sendPasswordResetRequired" | "sendPasswordKnown"> };

/**
 * An account has just had its tenth second-factor failure in a row (security/lockout.ts), so its
 * password is now treated as compromised. Record that and tell the account holder by email.
 * Called once per account, by the request that made it so, with no transaction open.
 * Neither the event nor the email contains anything secret.
 */
export async function announcePasswordResetRequired(
  req: FastifyRequest, deps: Pick<SettleDeps, "mailer">, tenantId: string, userId: string,
): Promise<void> {
  await recordFailure(req, tenantId, {
    actorUserId: userId, action: "auth.password.reset_required", resourceType: "user", resourceId: userId,
    outcome: "failure", metadata: { reason: "second_factor_failures", failures: SECOND_FACTOR_MAX_FAILURES },
  });
  try {
    const who = await withTenant(tenantId, async (db) => (await db.query<{ email: string; slug: string }>(
      "SELECT u.email, t.slug FROM users u JOIN tenants t ON t.id = u.tenant_id WHERE u.id = $1 AND u.tenant_id = $2",
      [userId, tenantId],
    )).rows[0]);
    if (who) notify(req.log, "password_reset_required", () => deps.mailer.sendPasswordResetRequired(who.email, who.slug));
  } catch (err) {
    req.log.error({ event: "mail.send_failed", mail: "password_reset_required", err: { name: (err as Error)?.name } }, "email could not be sent");
  }
}

/**
 * A wrong second-factor code has just followed a correct password, and the account has not been
 * told in the last 24 hours (security/lockout.ts decides that, once per account). Record it and
 * tell the account holder by email. Neither the event nor the email contains anything secret.
 */
export async function announcePasswordKnown(
  req: FastifyRequest, deps: Pick<SettleDeps, "mailer">, tenantId: string, userId: string,
): Promise<void> {
  await recordFailure(req, tenantId, {
    actorUserId: userId, action: "auth.password.exposed", resourceType: "user", resourceId: userId,
    outcome: "failure", metadata: { reason: "wrong_code_after_password" },
  });
  try {
    const who = await withTenant(tenantId, async (db) => (await db.query<{ email: string; slug: string }>(
      "SELECT u.email, t.slug FROM users u JOIN tenants t ON t.id = u.tenant_id WHERE u.id = $1 AND u.tenant_id = $2",
      [userId, tenantId],
    )).rows[0]);
    if (who) notify(req.log, "password_known", () => deps.mailer.sendPasswordKnown(who.email, who.slug));
  } catch (err) {
    req.log.error({ event: "mail.send_failed", mail: "password_known", err: { name: (err as Error)?.name } }, "email could not be sent");
  }
}

/**
 * Run `fn`. If it throws an AuditedFailure, the request transaction is already over: count the
 * failure toward the lockout if asked (and not counted yet), write the failure event (and
 * `auth.lockout` when a lock is applied, and the notice to the user when the password has just
 * become compromised), each in its own committed transaction, then answer with the HTTP error.
 */
export async function settleFailures<T>(
  req: FastifyRequest, deps: SettleDeps, fn: () => Promise<T>,
): Promise<T> {
  try {
    return await fn();
  } catch (err) {
    if (!(err instanceof AuditedFailure)) throw err;
    // Never lets a logging problem hide the original answer, and does not lose it silently.
    const write = (event: AuditEvent) => recordFailure(req, err.tenantId, event);
    const attempt = err.attempt;
    const counted: FailureResult | null = attempt
      ? attempt.counted ?? await recordAuthFailure(err.tenantId, attempt.userId, deps.config.rateLimits, deps.clock(), attempt.factor)
      : null;
    await write(err.event);
    if (attempt && counted && counted.lockedSeconds !== null) {
      await write({
        actorUserId: attempt.userId, action: "auth.lockout", resourceType: "user", resourceId: attempt.userId,
        outcome: "failure", metadata: { lock_seconds: counted.lockedSeconds },
      });
    }
    if (attempt && counted?.passwordKnownNoticeDue) await announcePasswordKnown(req, deps, err.tenantId, attempt.userId);
    if (attempt && counted?.passwordResetNowRequired) await announcePasswordResetRequired(req, deps, err.tenantId, attempt.userId);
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

// ---------- a recent password check, for an account that has no second factor to step up with ----------

/** How long a password check on a session counts as fresh (stage 2 review, finding 4). */
export const PASSWORD_FRESH_SECONDS = 600;

export function isPasswordFresh(passwordVerifiedAt: Date | null, now: Date): boolean {
  if (!passwordVerifiedAt) return false;
  const ageMs = now.getTime() - passwordVerifiedAt.getTime();
  // As for step-up: a timestamp from the future is not "fresh"; a minute of clock difference is tolerated.
  return ageMs >= -60_000 && ageMs <= PASSWORD_FRESH_SECONDS * 1000;
}

/**
 * Refuse unless the account's password was verified ON THIS SESSION within the last 10 minutes.
 * Read from the session row inside the caller's transaction, after lockOwnAccount().
 */
export async function requireFreshPassword(db: PoolClient, ctx: AuthContext, now: Date, action: string): Promise<void> {
  const s = (await db.query<{ password_verified_at: Date | null }>(
    "SELECT password_verified_at FROM sessions WHERE id = $1 AND tenant_id = $2",
    [ctx.sessionId, ctx.tenantId],
  )).rows[0];
  if (isPasswordFresh(s?.password_verified_at ?? null, now)) return;
  throw new AuditedFailure(passwordRequired(), ctx.tenantId, {
    actorUserId: ctx.userId, action: "auth.password.required", resourceType: "session", resourceId: ctx.sessionId,
    outcome: "failure", metadata: { action },
  });
}

export type PasswordCheckDeps = SettleDeps & { dummyHash: string };

/**
 * The account's password, sent again with a request because the service asked for it
 * (403 password_required). It is a sign-in factor and is treated like one: the attempt is
 * reserved before anything is compared, Argon2id runs with no transaction open, and a wrong
 * password counts toward the account lockout. A right one puts the time on THIS session.
 *
 * Three short transactions, one after the other. None is open while another runs, and all are
 * over before the route's own transaction begins. Call it inside settleFailures(), before the
 * route's runWithAuth().
 *
 * `guard` is who may call the route at all (the route's own guard options). `action` is the
 * audit action the password is being given for.
 */
export async function confirmCurrentPassword(
  req: FastifyRequest, deps: PasswordCheckDeps,
  guard: Pick<AuthGuardOptions, "allowEnrollOnly" | "permission">, password: string, action: string,
): Promise<void> {
  const { config: cfg, clock, dummyHash } = deps;
  const opts: AuthGuardOptions = { csrf: true, ...guard };

  // 1. Who is asking, and which hash is the account's.
  const pre = await runWithAuth(req, cfg, opts, async (ctx, db) => {
    const u = (await db.query<{ password_hash: string | null }>(
      "SELECT password_hash FROM users WHERE id = $1 AND tenant_id = $2",
      [ctx.userId, ctx.tenantId],
    )).rows[0];
    return { tenantId: ctx.tenantId, userId: ctx.userId, sessionId: ctx.sessionId, hash: u?.password_hash ?? null };
  });
  const refused = (reason: "bad_password" | RefusalReason, count: boolean) =>
    new AuditedFailure(invalidCredentials(), pre.tenantId, {
      actorUserId: pre.userId, action: "auth.password.confirm", resourceType: "session", resourceId: pre.sessionId,
      outcome: "failure", metadata: { action, reason },
    }, count ? { userId: pre.userId, factor: "password" } : null);

  // 2. Reserve, then compare. No transaction is open.
  const reservation = pre.hash ? await reserveAuthAttempt(pre.tenantId, pre.userId, cfg.rateLimits, clock()) : null;
  if (!pre.hash || !reservation?.reserved) {
    await verifyPassword(dummyHash, password); // the same work whatever the reason
    throw refused(reservation && !reservation.reserved ? reservation.reason : "locked", false);
  }
  if (!(await verifyPassword(pre.hash, password))) throw refused("bad_password", true);

  // 3. Record it, under the account's row lock (tenant-db.ts rule 6).
  await runWithAuth(req, cfg, opts, async (ctx, db) => {
    await lockOwnAccount(db, ctx);
    // The password was compared with a hash read a moment ago, with no lock held. Is that
    // still the account's password?
    const cur = (await db.query<{ password_hash: string | null; has_factor: boolean }>(
      `SELECT u.password_hash,
              EXISTS (SELECT 1 FROM mfa_enrollments e
                       WHERE e.tenant_id = u.tenant_id AND e.user_id = u.id AND e.confirmed_at IS NOT NULL) AS has_factor
         FROM users u WHERE u.id = $1 AND u.tenant_id = $2`,
      [ctx.userId, ctx.tenantId],
    )).rows[0];
    if (ctx.userId !== pre.userId || ctx.sessionId !== pre.sessionId || cur?.password_hash !== pre.hash) {
      throw refused("bad_password", true);
    }
    await db.query(
      "UPDATE sessions SET password_verified_at = $3 WHERE id = $1 AND tenant_id = $2",
      [ctx.sessionId, ctx.tenantId, clock()],
    );
    // For an account with no second factor, a correct password on a live session is as much as
    // a completed login: the failure counts are cleared, as login does. An account that has a
    // second factor only gets its own reservation back; a correct password never clears its
    // counts (security/lockout.ts).
    if (cur.has_factor) await releaseAuthAttemptInTx(db, ctx.tenantId, ctx.userId);
    else await clearAuthFailuresInTx(db, ctx.tenantId, ctx.userId);
    await auditInTx(db, ctx.tenantId, {
      actorUserId: ctx.userId, action: "auth.password.confirm", resourceType: "session", resourceId: ctx.sessionId,
      outcome: "success", ip: clientIp(req), userAgent: clientUserAgent(req), metadata: { action },
    });
  });
}

/**
 * The check before a sensitive action that an account WITHOUT a second factor may also perform
 * (contract 2.6): fresh step-up if the account has a second factor, otherwise a fresh password
 * check on this session. An account with a second factor can never choose the password instead.
 */
export async function requireFreshCheck(db: PoolClient, ctx: AuthContext, cfg: AppConfig, now: Date, action: string): Promise<void> {
  if (ctx.hasConfirmedMfa) requireFreshStepUp(ctx, cfg, now, action);
  else await requireFreshPassword(db, ctx, now, action);
}

/** The roles whose holders can invite people and reset other people's second factors. */
export const PRIVILEGED_ROLES: ReadonlySet<string> = new Set(["owner", "admin"]);

/** The per-account bucket shared by every second-factor attempt (verify, step-up, confirm). */
export const mfaAccountRateLimit = (cfg: AppConfig, tenantId: string, userId: string): RateLimitSpec => ({
  key: `mfa:acct:${tenantId}:${userId}`,
  windowSeconds: cfg.rateLimits.loginWindowSeconds,
  max: cfg.rateLimits.mfaPerAccount,
});
