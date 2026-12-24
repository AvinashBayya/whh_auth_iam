// Enrolling a second factor (an authenticator app), shared by POST /me/mfa/totp/start and
// /confirm (routes/mfa.ts) and the enrollment page POST /interaction/{uid}/enroll/start and
// /confirm (routes/signin.ts): stage 3 rule 19. Moved here from routes/mfa.ts unchanged, except
// that the CSRF token is the caller's: the X-CSRF-Token header for the JSON routes, the page's
// form field for the pages (guards.ts, FormCsrf). It is checked here, in runWithAuth(), for both.
// The two rules that hold for a factor of any kind, startAddingFactor() and sessionWithFactor(),
// are here too, for flows/passkeys.ts.
import type { FastifyRequest } from "fastify";
import type { PoolClient } from "pg";
import type { AppConfig } from "../../../../packages/core/src/config.ts";
import type { AuthContext } from "../db/auth-context.ts";
import { revokeUserSessions, rotateSession, type NewSession } from "../db/sessions.ts";
import { auditInTx } from "../db/tenant-db.ts";
import { notify, type FullMailer } from "../email/mailer.ts";
import { enrollmentNotPending, mfaVerificationFailed, unauthenticated } from "../http/errors.ts";
import {
  AuditedFailure, clientIp, clientUserAgent, confirmCurrentPassword, lockOwnAccount, mfaAccountRateLimit,
  requireFreshPassword, requireStepUpAgainstBlock, runWithAuth, settleFailures, type FormCsrf,
} from "../http/guards.ts";
import type { Clock } from "../security/clock.ts";
import {
  generateTotpSecret, hasSecondFactor, loadConfirmedEnrollment, matchTotpStep, openTotpSecret, otpauthUri,
  PENDING_ENROLLMENT_TTL_SECONDS, PURPOSE_CONFIRMED, PURPOSE_PENDING, replaceRecoveryCodes, sealTotpSecret,
  secretToBase32, TOTP, type SealedRow, type SecondFactor,
} from "../security/mfa.ts";

export type EnrollDeps = { config: AppConfig; mailer: FullMailer; dummyHash: string; clock: Clock };

/**
 * What it takes to start adding a second factor (stage 4a contract section 2.3), then `start`, in
 * the same transaction. A user's first one needs a fresh password check on this session
 * (`currentPassword` gives one); a user who has one, of any kind, needs a fresh step-up.
 */
export async function startAddingFactor<T>(
  req: FastifyRequest, deps: EnrollDeps, input: { currentPassword?: string; csrf: true | FormCsrf },
  action: "mfa.totp.start" | "mfa.passkey.start", start: (ctx: AuthContext, db: PoolClient, now: Date, first: boolean) => Promise<T>,
): Promise<T> {
  const { config: cfg, clock } = deps;
  const { currentPassword, csrf } = input;
  return settleFailures(req, deps, async () => {
    // A password sent with the request is verified first, like a login password, in its own
    // transactions. When it is right, this session's password check is fresh.
    if (currentPassword !== undefined) await confirmCurrentPassword(req, deps, { allowEnrollOnly: true, csrf }, currentPassword, action);

    return runWithAuth(req, cfg, { csrf, allowEnrollOnly: true }, async (ctx, db) => {
      const now = clock();
      // The account's row lock first. A start and a confirmation for the same account now
      // take turns, so "is there a second factor?" is read here, under the lock, and stays true
      // until this transaction ends.
      await lockOwnAccount(db, ctx);
      const first = !(await hasSecondFactor(db, ctx));
      // Changing how an account with a second factor signs in is a sensitive action: fresh
      // step-up. A first one has nothing to check against: a fresh password check on this session.
      if (first) await requireFreshPassword(db, ctx, now, action);
      else await requireStepUpAgainstBlock(db, ctx, cfg, now, action);
      return start(ctx, db, now, first);
    });
  });
}

/**
 * The full session of a user who has just confirmed `used` on this one (stage 2 section 3): the
 * other sessions, opened before this account had (this) second factor, must not outlive it, and
 * this one is replaced.
 */
export async function sessionWithFactor(
  req: FastifyRequest, db: PoolClient, cfg: AppConfig, ctx: AuthContext, used: SecondFactor, now: Date,
): Promise<NewSession> {
  // An owner recovery asked this account to enroll. It has.
  await db.query(
    `UPDATE users SET mfa_enrollment_required_at = NULL
      WHERE id = $1 AND tenant_id = $2 AND mfa_enrollment_required_at IS NOT NULL`,
    [ctx.userId, ctx.tenantId],
  );
  await revokeUserSessions(db, ctx.tenantId, ctx.userId, "mfa_enrolled", ctx.sessionId);
  const session = await rotateSession(db, ctx, cfg, {
    scope: "full", used, mfaVerifiedAt: now, ip: clientIp(req), userAgent: clientUserAgent(req),
  });
  // This session was ended while the request was running: undo everything.
  if (!session) throw unauthenticated();
  return session;
}

/** Creates a pending secret (contract stage 2 section 3). */
export async function startTotpEnrollment(
  req: FastifyRequest, deps: EnrollDeps, input: { currentPassword?: string; csrf: true | FormCsrf },
): Promise<{ secret: string; otpauth_uri: string; expires_at: string }> {
  const { config: cfg } = deps;
  return startAddingFactor(req, deps, input, "mfa.totp.start", async (ctx, db, now) => {
    const replacement = (await loadConfirmedEnrollment(db, ctx)) !== null;
    const who = (await db.query<{ email: string; org: string }>(
      `SELECT u.email, t.name AS org FROM users u JOIN tenants t ON t.id = u.tenant_id
        WHERE u.id = $1 AND u.tenant_id = $2`,
      [ctx.userId, ctx.tenantId],
    )).rows[0];

    const secret = generateTotpSecret();
    const sealed = sealTotpSecret(cfg.keys, ctx, PURPOSE_PENDING, secret);
    const expiresAt = new Date(now.getTime() + PENDING_ENROLLMENT_TTL_SECONDS * 1000);
    await db.query(
      `INSERT INTO mfa_pending_enrollments (tenant_id, user_id, type, secret_ciphertext, secret_nonce, key_version, expires_at)
       VALUES ($1, $2, 'totp', $3, $4, $5, $6)
       ON CONFLICT (tenant_id, user_id, type) DO UPDATE
         SET secret_ciphertext = EXCLUDED.secret_ciphertext, secret_nonce = EXCLUDED.secret_nonce,
             key_version = EXCLUDED.key_version, expires_at = EXCLUDED.expires_at, created_at = now()`,
      [ctx.tenantId, ctx.userId, sealed.secret_ciphertext, sealed.secret_nonce, sealed.key_version, expiresAt],
    );
    await auditInTx(db, ctx.tenantId, {
      actorUserId: ctx.userId, action: "mfa.totp.start", resourceType: "user", resourceId: ctx.userId,
      outcome: "success", ip: clientIp(req), userAgent: clientUserAgent(req), metadata: { replacement },
    });

    // Shown once. Not stored readable, not logged, not in the audit event above.
    const base32 = secretToBase32(secret);
    return { secret: base32, otpauth_uri: otpauthUri(who.org, who.email, base32), expires_at: expiresAt.toISOString() };
  });
}

/**
 * Confirms the pending secret with a code: the enrollment, every other session of the user ended, and
 * this session replaced by a full one. Recovery codes (shown once) only for a user's first second
 * factor; otherwise null, and the ones they have are kept (stage 4a contract section 2.8).
 */
export async function confirmTotpEnrollment(req: FastifyRequest, deps: EnrollDeps, input: { code: string; csrf: true | FormCsrf }) {
  const { config: cfg, mailer, clock } = deps;
  const ip = clientIp(req);
  const ua = clientUserAgent(req);

  const done = await settleFailures(req, deps, () =>
    runWithAuth(
      req,
      cfg,
      { csrf: input.csrf, allowEnrollOnly: true, rateLimit: (ctx) => mfaAccountRateLimit(cfg, ctx.tenantId, ctx.userId) },
      async (ctx, db) => {
        const now = clock();
        const failure = (reason: "bad_code" | "not_pending") =>
          new AuditedFailure(reason === "bad_code" ? mfaVerificationFailed() : enrollmentNotPending(), ctx.tenantId, {
            actorUserId: ctx.userId, action: "mfa.totp.confirm", resourceType: "user", resourceId: ctx.userId,
            outcome: "failure", metadata: { reason },
          });

        // The account's row lock first, then the pending secret's. Two confirmations of the
        // same pending secret take turns; the second one finds the row gone.
        await lockOwnAccount(db, ctx);
        const replacement = (await loadConfirmedEnrollment(db, ctx)) !== null;
        const first = !(await hasSecondFactor(db, ctx));
        const pending = (await db.query<SealedRow & { id: string; expires_at: Date }>(
          `SELECT id, secret_ciphertext, secret_nonce, key_version, expires_at
             FROM mfa_pending_enrollments
            WHERE tenant_id = $1 AND user_id = $2 AND type = 'totp'
            FOR UPDATE`,
          [ctx.tenantId, ctx.userId],
        )).rows.at(0);
        if (!pending || pending.expires_at.getTime() <= now.getTime()) throw failure("not_pending");

        const secret = openTotpSecret(cfg.keys, ctx, PURPOSE_PENDING, pending);
        const step = matchTotpStep(secret, input.code, now);
        if (step === null) throw failure("bad_code");

        // Swap: the pending secret becomes THE enrollment (sealed again under the confirmed
        // purpose and the active key), replacing any previous one, and the matched step is
        // recorded as used so the same code cannot log in afterwards.
        const sealed = sealTotpSecret(cfg.keys, ctx, PURPOSE_CONFIRMED, secret);
        await db.query(
          `INSERT INTO mfa_enrollments (tenant_id, user_id, type, secret_ciphertext, secret_nonce, key_version,
                                        algorithm, digits, period, confirmed_at, last_used_step)
           VALUES ($1, $2, 'totp', $3, $4, $5, $6, $7, $8, $9, $10)
           ON CONFLICT (tenant_id, user_id, type) DO UPDATE
             SET secret_ciphertext = EXCLUDED.secret_ciphertext, secret_nonce = EXCLUDED.secret_nonce,
                 key_version = EXCLUDED.key_version, algorithm = EXCLUDED.algorithm, digits = EXCLUDED.digits,
                 period = EXCLUDED.period, confirmed_at = EXCLUDED.confirmed_at,
                 last_used_step = EXCLUDED.last_used_step, created_at = now()`,
          [ctx.tenantId, ctx.userId, sealed.secret_ciphertext, sealed.secret_nonce, sealed.key_version,
            TOTP.algorithm, TOTP.digits, TOTP.period, now, step],
        );
        await db.query("DELETE FROM mfa_pending_enrollments WHERE id = $1 AND tenant_id = $2", [pending.id, ctx.tenantId]);

        const recoveryCodes = first ? await replaceRecoveryCodes(db, ctx, cfg.keys) : null;
        const session = await sessionWithFactor(req, db, cfg, ctx, "app", now);

        const who = (await db.query<{ email: string; slug: string }>(
          `SELECT u.email, t.slug FROM users u JOIN tenants t ON t.id = u.tenant_id WHERE u.id = $1 AND u.tenant_id = $2`,
          [ctx.userId, ctx.tenantId],
        )).rows[0];

        await auditInTx(db, ctx.tenantId, {
          actorUserId: ctx.userId, action: "mfa.totp.confirm", resourceType: "user", resourceId: ctx.userId,
          outcome: "success", ip, userAgent: ua,
          metadata: { replacement, key_version: sealed.key_version },
        });
        return { recoveryCodes, session, who };
      },
    ));

  notify(req.log, "mfa_enrolled", () => mailer.sendMfaEnrolled(done.who.email, done.who.slug));

  return done;
}
