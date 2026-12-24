import { createHash } from "node:crypto";
import type { FastifyRequest } from "fastify";
import type { PoolClient } from "pg";
import type { AppConfig } from "../../../../packages/core/src/config.ts";
import { can, mayResetMfa, UNAUTHENTICATED, withAuth, type AuthContext, type Role } from "../db/auth-context.ts";
import type { NewSession } from "../db/sessions.ts";
import { auditInTx, rateLimitHit, recordAudit, withTenant, type AuditEvent } from "../db/tenant-db.ts";
import { notify, type SecurityMailer } from "../email/mailer.ts";
import type { Clock } from "../security/clock.ts";
import {
  BLOCKS_BEFORE_UNLOCK_REQUIRED, claimPasswordKnownNotice, clearAuthFailuresInTx, recordAuthFailure, releaseAuthAttemptInTx,
  reserveAuthAttempt, SECOND_FACTOR_MAX_FAILURES, settlePasswordKnownNotice,
  type Factor, type FailureResult, type RefusalReason,
} from "../security/lockout.ts";
import type { DisabledPasskey } from "../security/passkeys.ts";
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

/**
 * The bucket of a client address in a per-address limit, hashed (Stage 4a, F2): an IPv4 address on
 * its own, also when it comes as an IPv4-mapped IPv6 address; an IPv6 address by its /64, which a
 * single subscriber is usually given whole, however it is written. Anything else counts as written,
 * and no address as "unknown", as before. (node:net and the URL parser are not used: the
 * no-outside-calls check refuses network modules and absolute URLs in the service's code.)
 */
export function addressBucket(ip: string | null | undefined): string {
  return sha256Hex(addressGroup(ip || "unknown"));
}

const IPV4 = /^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$/;

function addressGroup(ip: string): string {
  if (IPV4.test(ip)) return ip;
  const groups = ipv6Groups(ip.split("%", 1)[0] ?? ""); // a zone index names an interface, not a host
  if (!groups) return ip;
  const [, , , , , mapped = 0, hi = 0, lo = 0] = groups;
  if (groups.slice(0, 5).every((g) => g === 0) && mapped === 0xffff) return [hi >> 8, hi & 255, lo >> 8, lo & 255].join(".");
  return `${groups.slice(0, 4).map((g) => g.toString(16)).join(":")}::/64`;
}

/** The eight 16-bit groups of an IPv6 address in text (RFC 4291 section 2.2), or undefined. */
function ipv6Groups(text: string): number[] | undefined {
  // A dotted quad at the end stands for the last two groups.
  const quad = /:([\d.]+)$/.exec(text)?.[1];
  let hex = text.toLowerCase();
  if (quad?.includes(".")) {
    if (!IPV4.test(quad)) return undefined;
    const [a = 0, b = 0, c = 0, d = 0] = quad.split(".").map(Number);
    hex = `${hex.slice(0, -quad.length)}${((a << 8) | b).toString(16)}:${((c << 8) | d).toString(16)}`;
  }
  const halves = hex.split("::");
  if (halves.length > 2) return undefined;
  const [left = [], right = []] = halves.map((h) => (h ? h.split(":") : []));
  const missing = 8 - left.length - right.length;
  if (halves.length === 2 ? missing < 1 : missing !== 0) return undefined;
  const all = [...left, ...Array<string>(missing).fill("0"), ...right];
  return all.every((g) => /^[0-9a-f]{1,4}$/.test(g)) ? all.map((g) => parseInt(g, 16)) : undefined;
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

/**
 * The CSRF token of a page: a hidden form field, computed for `interaction:{uid}` on the sign-in pages
 * (stage 3, decision A-6), and for `account:{session id}` on the account pages (stage 4a), instead
 * of the session id. The same check as the header token, on another binding; there is no option that
 * skips it.
 */
export type FormCsrf = { bindTo: "account" | `interaction:${string}`; submitted: unknown };

export type AuthGuardOptions = {
  /** `true`: the X-CSRF-Token header, bound to the session. A FormCsrf: a page's form field. */
  csrf?: true | FormCsrf;
  /** The session that this request has just made in place of the one in its cookie. */
  session?: NewSession;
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
    const ctx = await guarded(req, cfg, opts, (c) => Promise.resolve(c));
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

/**
 * A session as every guard sees it (contract 2.5), decided from the database on each request:
 * null when it is not signed in (it has no second-factor check but its user now has a confirmed
 * second factor); `enroll_only` if it was created as one, or if a second factor is now required
 * and the user has none. Shared by the routes' guards and product sign-in (stage 3).
 */
export function effectiveSession(stored: AuthContext): AuthContext | null {
  if (stored.hasConfirmedMfa && stored.mfaVerifiedAt === null) return null;
  const enrollOnly = stored.scope === "enroll_only" || (stored.mfaRequired && !stored.hasConfirmedMfa);
  return { ...stored, scope: enrollOnly ? "enroll_only" : "full" };
}

async function guarded<T>(
  req: FastifyRequest,
  cfg: AppConfig,
  opts: AuthGuardOptions,
  handler: (ctx: AuthContext, db: PoolClient) => Promise<T>,
): Promise<T> {
  const rawToken = opts.session?.rawToken ?? parseCookie(req.headers.cookie, cfg.session.cookieName);
  const result = await withAuth(rawToken, async (stored, db) => {
    const ctx = effectiveSession(stored);
    if (!ctx) throw unauthenticated();

    if (opts.csrf) {
      requireAllowedOrigin(req, cfg);
      const { bindTo, submitted } = opts.csrf === true ? { bindTo: ctx.sessionId, submitted: req.headers["x-csrf-token"] } : opts.csrf;
      if (!verifyCsrfToken(cfg.keys.csrfSecret, bindTo === "account" ? `account:${ctx.sessionId}` : bindTo, submitted)) {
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
 * counts toward that user's account lockout. With `disabled`, a passkey was disabled by the check
 * that failed: that has its own event, and an email. settleFailures() does the writing.
 */
export class AuditedFailure extends Error {
  readonly httpError: HttpError;
  readonly tenantId: string;
  readonly event: AuditEvent;
  readonly attempt: CountedAttempt | null;
  readonly disabled: DisabledPasskey | null;

  constructor(
    httpError: HttpError, tenantId: string, event: AuditEvent, attempt: CountedAttempt | null = null, disabled: DisabledPasskey | null = null,
  ) {
    super(httpError.message);
    this.name = "AuditedFailure";
    this.httpError = httpError;
    this.tenantId = tenantId;
    this.event = event;
    this.attempt = attempt;
    this.disabled = disabled;
  }
}

/** A timer that can be cancelled. The service's is setTimeout; tests bring their own. */
export type Timeout = (ms: number) => { promise: Promise<void>; cancel(): void };

/** Work to do once the response has been sent. It must catch its own errors. */
export type AfterResponseTask = (ctx: { timeout: Timeout }) => Promise<void>;

/**
 * Work for after the request has ended: the response was sent, or the client went away first.
 * push() after that moment starts the work at once.
 */
type AfterResponseQueue = { push(task: AfterResponseTask): void; end(): void };

declare module "fastify" {
  interface FastifyRequest {
    /** Run by app.ts when the request has ended, sent or closed. Never awaited by the request. */
    afterResponse: AfterResponseQueue | null;
  }
  interface FastifyInstance {
    /** Resolves when no after-response work is running. For shutdown and for tests. */
    backgroundIdle(): Promise<void>;
    /** Whether product sign-in is served: an active signing key was loaded at start (stage 3). */
    oidcReady: boolean;
  }
}

export type SettleDeps = {
  config: AppConfig; clock: Clock;
  mailer: Pick<SecurityMailer, "sendPasswordResetRequired" | "sendPasswordKnown" | "sendAccountBlocked" | "sendOperatorUnlockRequired" | "sendPasskeyDisabled">;
};

const mailFailed = (req: FastifyRequest, mail: string, err: unknown): void => {
  req.log.error({ event: "mail.send_failed", mail, err: { name: (err as { name?: unknown } | null | undefined)?.name } }, "email could not be sent");
};

/** Where to write to an account holder. */
const accountOf = (tenantId: string, userId: string): Promise<{ email: string; slug: string } | undefined> =>
  withTenant(tenantId, async (db) => (await db.query<{ email: string; slug: string }>(
    "SELECT u.email, t.slug FROM users u JOIN tenants t ON t.id = u.tenant_id WHERE u.id = $1 AND u.tenant_id = $2", [userId, tenantId])).rows.at(0));

/**
 * An account has just had its tenth second-factor failure in a row (security/lockout.ts), so its
 * password is now treated as compromised. Record that, tell the account holder by email, and
 * tell the active people who may unlock that account (third review, R3-2; fourth review,
 * R4-2): at every block, because from the third one on it is one of them who has to lift it.
 * If nobody in the organisation may, that third email tells the account holder that the
 * operator must.
 * Called once per block, by the request that caused it, with no transaction open.
 * Neither the event nor any of the emails contains anything secret.
 */
async function announcePasswordResetRequired(
  req: FastifyRequest, deps: Pick<SettleDeps, "mailer">, tenantId: string, userId: string, blockNumber: number,
): Promise<void> {
  const unlockRequired = blockNumber >= BLOCKS_BEFORE_UNLOCK_REQUIRED;
  await recordFailure(req, tenantId, {
    actorUserId: userId, action: "auth.password.reset_required", resourceType: "user", resourceId: userId,
    outcome: "failure",
    metadata: { reason: "second_factor_failures", failures: SECOND_FACTOR_MAX_FAILURES, block: blockNumber, unlock_required: unlockRequired },
  });
  try {
    const found = await withTenant(tenantId, async (db) => {
      const who = (await db.query<{ email: string; slug: string; role: Role }>(
        "SELECT u.email, u.role, t.slug FROM users u JOIN tenants t ON t.id = u.tenant_id WHERE u.id = $1 AND u.tenant_id = $2",
        [userId, tenantId],
      )).rows.at(0);
      const others = (await db.query<{ email: string; role: Role }>(
        `SELECT email, role FROM users
          WHERE tenant_id = $1 AND id <> $2 AND status = 'active' AND role IN ('owner', 'admin')
          ORDER BY email`,
        [tenantId, userId],
      )).rows;
      return { who, others };
    });
    if (!found.who) return;
    const { who } = found;
    // Only the people who may unlock this account are told (fourth review of stage 2, R4-2):
    // the same rule as POST /users/{id}/unlock, and never the account holder.
    const canUnlock = found.others.filter((o) => mayResetMfa(o.role, who.role));
    if (unlockRequired && canUnlock.length === 0) {
      // For example an organisation's only owner. The operator has to do it (decision 67).
      notify(req.log, "operator_unlock_required", () => deps.mailer.sendOperatorUnlockRequired(who.email, who.slug));
    } else {
      notify(req.log, "password_reset_required", () => deps.mailer.sendPasswordResetRequired(who.email, who.slug, unlockRequired));
    }
    for (const o of canUnlock) {
      notify(req.log, "account_blocked", () => deps.mailer.sendAccountBlocked(o.email, who.slug, who.email, unlockRequired));
    }
  } catch (err) {
    mailFailed(req, "password_reset_required", err);
  }
}

/** How long the "someone has your password" email may take before the attempt is given up. */
const NOTICE_SEND_TIMEOUT_MS = 10_000;

/**
 * A wrong second-factor code has just followed a correct password, and the account has not been
 * told in the last 24 hours. Tell the account holder by email, and record it.
 *
 * At most one email per account per 24 hours, and the 24 hours start only when an email has
 * actually been sent (third review, R3-3). The answer to the request never waits for the mail
 * server:
 *
 *  - now, with the request's transaction over: claim the right to send (one of any number of
 *    requests gets it) and write the audit event;
 *  - when the request has ended, whether the response went out or the client closed the
 *    connection first (afterResponse, app.ts): send, with a timeout; then, on a
 *    connection taken only at that point, mark the slot if the send succeeded or give the claim
 *    back if it did not, so that the next wrong code tries again.
 *
 * Neither the event nor the email contains anything secret.
 */
async function announcePasswordKnown(
  req: FastifyRequest, deps: Pick<SettleDeps, "mailer" | "clock">, tenantId: string, userId: string,
): Promise<void> {
  const failed = (err: unknown) => { mailFailed(req, "password_known", err); };
  const settle = async (claimedAt: Date, sent: boolean) => {
    try {
      await settlePasswordKnownNotice(tenantId, userId, claimedAt, sent);
    } catch (err) {
      // The claim runs out by itself after a few minutes.
      req.log.error({ event: "notice.settle_failed", mail: "password_known", err: { name: (err as { name?: unknown } | null | undefined)?.name } }, "notice state could not be written");
    }
  };

  const claimedAt = deps.clock();
  try {
    if (!(await claimPasswordKnownNotice(tenantId, userId, claimedAt))) return;
  } catch (err) { failed(err); return; }
  let who: { email: string; slug: string } | undefined;
  try {
    await recordFailure(req, tenantId, {
      actorUserId: userId, action: "auth.password.exposed", resourceType: "user", resourceId: userId,
      outcome: "failure", metadata: { reason: "wrong_code_after_password" },
    });
    who = await accountOf(tenantId, userId);
  } catch (err) {
    failed(err);
  }
  if (!who) return settle(claimedAt, false);
  const to = who;

  const queue = req.afterResponse;
  if (!queue) return settle(claimedAt, false); // no queue, no send: give the claim back
  queue.push(async ({ timeout }) => {
    let sent = false;
    const limit = timeout(NOTICE_SEND_TIMEOUT_MS);
    try {
      const sending = deps.mailer.sendPasswordKnown(to.email, to.slug);
      // If the timeout wins, whatever the send does later is not an unhandled rejection.
      sending.catch(() => {});
      sent = await Promise.race([
        sending.then(() => true),
        limit.promise.then(() => { throw Object.assign(new Error("the mail server did not answer in time"), { name: "TimeoutError" }); }),
      ]);
    } catch (err) {
      failed(err);
    } finally {
      limit.cancel();
    }
    await settle(claimedAt, sent);
  });
}

/** A passkey's sign count went back, so it was disabled (security/passkeys.ts). Record that and tell its owner. */
async function announcePasskeyDisabled(req: FastifyRequest, deps: Pick<SettleDeps, "mailer">, tenantId: string, p: DisabledPasskey): Promise<void> {
  await recordFailure(req, tenantId, {
    actorUserId: p.userId, action: "mfa.passkey.disable", resourceType: "passkey", resourceId: p.passkeyId, outcome: "failure",
    metadata: { reason: "sign_count", stored_count: p.storedCount, received_count: p.receivedCount, via: p.via, sessions_ended: p.sessionsEnded },
  });
  try {
    const who = await accountOf(tenantId, p.userId);
    if (who) notify(req.log, "passkey_disabled", () => deps.mailer.sendPasskeyDisabled(who.email, who.slug));
  } catch (err) {
    mailFailed(req, "passkey_disabled", err);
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
    if (err.disabled) await announcePasskeyDisabled(req, deps, err.tenantId, err.disabled);
    if (attempt && counted && counted.lockedSeconds !== null) {
      await write({
        actorUserId: attempt.userId, action: "auth.lockout", resourceType: "user", resourceId: attempt.userId,
        outcome: "failure", metadata: { lock_seconds: counted.lockedSeconds },
      });
    }
    if (attempt && counted?.passwordKnownNoticeDue) await announcePasswordKnown(req, deps, err.tenantId, attempt.userId);
    if (attempt && counted?.passwordResetNowRequired) {
      await announcePasswordResetRequired(req, deps, err.tenantId, attempt.userId, counted.blockNumber ?? 1);
    }
    throw err.httpError;
  }
}

// ---------- step-up ----------

/** A second-factor check counts as fresh for STEP_UP_SECONDS (contract 2.6). */
function isStepUpFresh(mfaVerifiedAt: Date | null, now: Date, windowSeconds: number): boolean {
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

/**
 * requireFreshStepUp() for the two actions that can end the block on a password: removing it, and
 * adding a second factor, which could then confirm the removal. While the password is blocked only
 * step-up with a passkey counts: a session alone may be stolen, however fresh its sign-in or its
 * last code is (stage 4a, decision 136). Under the account's row lock. Says whether the password is blocked.
 */
export async function requireStepUpAgainstBlock(db: PoolClient, ctx: AuthContext, cfg: AppConfig, now: Date, action: string): Promise<boolean> {
  const { blocked, passkey_step_up_at: byPasskey } = (await db.query<{ blocked: boolean; passkey_step_up_at: Date | null }>(
    `SELECT u.password_reset_required_at IS NOT NULL AS blocked, s.passkey_step_up_at
       FROM users u JOIN sessions s ON s.tenant_id = u.tenant_id AND s.user_id = u.id
      WHERE s.tenant_id = $1 AND s.id = $2`, [ctx.tenantId, ctx.sessionId])).rows[0];
  requireFreshStepUp(blocked ? { ...ctx, mfaVerifiedAt: byPasskey } : ctx, cfg, now, action);
  return blocked;
}

// ---------- a recent password check, for an account that has no second factor to step up with ----------

/** How long a password check on a session counts as fresh (stage 2 review, finding 4). */
const PASSWORD_FRESH_SECONDS = 600;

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
  )).rows.at(0);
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
  guard: Pick<AuthGuardOptions, "allowEnrollOnly" | "permission" | "csrf">, password: string, action: string,
): Promise<void> {
  const { config: cfg, clock, dummyHash } = deps;
  const opts: AuthGuardOptions = { ...guard, csrf: guard.csrf ?? true };

  // 1. Who is asking, and which hash is the account's.
  const pre = await runWithAuth(req, cfg, opts, async (ctx, db) => {
    const u = (await db.query<{ password_hash: string | null }>(
      "SELECT password_hash FROM users WHERE id = $1 AND tenant_id = $2",
      [ctx.userId, ctx.tenantId],
    )).rows.at(0);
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
      `SELECT u.password_hash, user_has_second_factor(u.tenant_id, u.id) AS has_factor
         FROM users u WHERE u.id = $1 AND u.tenant_id = $2`,
      [ctx.userId, ctx.tenantId],
    )).rows.at(0);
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

/**
 * The per-account bucket shared by the second-factor attempts that follow a password: the code
 * at login (verify) and the code that confirms an enrollment. Step-up is not in it (R3-4).
 */
export const mfaAccountRateLimit = (cfg: AppConfig, tenantId: string, userId: string): RateLimitSpec => ({
  key: `mfa:acct:${tenantId}:${userId}`,
  windowSeconds: cfg.rateLimits.loginWindowSeconds,
  max: cfg.rateLimits.mfaPerAccount,
});
