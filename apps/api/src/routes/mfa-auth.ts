// Second factor at login (POST /t/{slug}/auth/mfa/verify) and step-up (POST /auth/step-up).
// Contract: docs/api/stage-2-contract.md sections 4 and 5.
import type { FastifyPluginAsyncZod } from "fastify-type-provider-zod";
import type { AppConfig } from "../../../../packages/core/src/config.ts";
import { findChallenge } from "../db/auth-context.ts";
import { consumeChallenge, countChallengeAttempt, createSession, loadPolicy } from "../db/sessions.ts";
import { auditInTx, findTenantBySlug, rateLimitHit, withTenant, type AuditEvent } from "../db/tenant-db.ts";
import { notify, type FullMailer } from "../email/mailer.ts";
import { clearMfaCookieHeader, parseCookie, sessionCookieHeader } from "../http/cookies.ts";
import { mfaNotEnrolled, mfaVerificationFailed, rateLimited, unauthenticated } from "../http/errors.ts";
import {
  AuditedFailure, clientIp, clientUserAgent, lockOwnAccount, mfaAccountRateLimit, requireAllowedOrigin, runWithAuth,
  settleFailures, sha256Hex,
} from "../http/guards.ts";
import { codeBodySchema, mfaVerifyBodySchema, pathSlugParamsSchema } from "../http/schemas.ts";
import type { Clock } from "../security/clock.ts";
import {
  attemptSecondFactor, attemptStepUp, clearAuthFailuresInTx, secondFactorSignInCompletedInTx, type FailureResult,
} from "../security/lockout.ts";
import {
  compareSecondFactor, consumeRecoveryCode, consumeTotpStep, countRecoveryCodes, loadConfirmedEnrollment,
  matchTotpStep, openTotpSecret, PURPOSE_CONFIRMED,
} from "../security/mfa.ts";

export type MfaAuthDeps = { config: AppConfig; mailer: FullMailer; clock: Clock };

type VerifyFailureReason =
  | "bad_code" | "replayed_code" | "bad_recovery_code" | "challenge_dead" | "locked" | "not_active" | "wrong_tenant"
  | "password_reset_required";

/**
 * Whether a failure counts toward the account lockout (guards.ts, CountedAttempt): `count` to
 * have it counted after the transaction has ended, a FailureResult when attemptSecondFactor()
 * has counted it already, null when it does not count.
 */
type Counts = "count" | FailureResult | null;
const countedAttempt = (userId: string, counts: Counts) =>
  counts === null ? null
    // "count": the code passed the comparison and failed afterwards (replayed, overtaken). That
    // is counted toward the window lock only, never toward the ten (security/lockout.ts).
    : counts === "count" ? { userId, factor: "overtaken" as const }
    : { userId, factor: "second_factor" as const, counted: counts };

/**
 * Wrong step-up codes after which a session is revoked (second review, R2-3). Not configurable.
 * It is the only limit on step-up codes: they count nowhere on the account (third review, R3-4).
 */
export const STEP_UP_MAX_FAILURES = 5;

export function mfaAuthRoutes(deps: MfaAuthDeps): FastifyPluginAsyncZod {
  const { config: cfg, mailer, clock } = deps;

  return async (app) => {
    app.post(
      "/t/:slug/auth/mfa/verify",
      { schema: { params: pathSlugParamsSchema, body: mfaVerifyBodySchema } },
      async (req, reply) => {
        requireAllowedOrigin(req, cfg);

        const ip = clientIp(req);
        const ua = clientUserAgent(req);
        if (!(await rateLimitHit(`mfa:ip:${sha256Hex(ip ?? "unknown")}`, 60, cfg.rateLimits.mfaPerIpPerMin))) {
          throw rateLimited(60);
        }

        // Every failure below is the same answer: same status, same body, same headers. The
        // challenge cookie is never touched on failure.
        const ch = await findChallenge(parseCookie(req.headers.cookie, cfg.session.mfaCookieName));
        if (!ch || ch.purpose !== "login") {
          // No organisation to attribute this to: application log only.
          req.log.info({ event: "auth.mfa.verify", reason: "no_challenge" }, "second factor rejected");
          throw mfaVerificationFailed();
        }

        const owner = { tenantId: ch.tenantId, userId: ch.userId };
        const failure = (reason: VerifyFailureReason, counts: Counts) =>
          new AuditedFailure(mfaVerificationFailed(), ch.tenantId, {
            actorUserId: ch.userId, action: "auth.mfa.verify", resourceType: "mfa_challenge", resourceId: ch.id,
            outcome: "failure", metadata: { reason },
          } satisfies AuditEvent, countedAttempt(ch.userId, counts));

        const done = await settleFailures(req, deps, async () => {
          // The organisation comes from the challenge row. The path must name that same
          // organisation: a challenge issued by A cannot be completed at B's address.
          const tenant = await findTenantBySlug(req.params.slug);
          if (!tenant || tenant.id !== ch.tenantId) throw failure("wrong_tenant", null);
          if (tenant.status !== "active") throw failure("not_active", null);

          const acct = mfaAccountRateLimit(cfg, ch.tenantId, ch.userId);
          if (!(await rateLimitHit(acct.key, acct.windowSeconds, acct.max))) throw rateLimited(acct.windowSeconds);

          const now = clock();

          // Count the attempt on the challenge, committed, BEFORE verifying anything. At most
          // max_attempts requests ever get past this line for one challenge, however many arrive
          // at once.
          const counted = await withTenant(ch.tenantId, (db) => countChallengeAttempt(db, ch.tenantId, ch.id, now));
          if (!counted) throw failure("challenge_dead", null);

          // The attempt on the account, in one committed transaction under the user's row lock:
          // reserve it (which checks the lock), compare what was submitted, and count it if it
          // is wrong. Ten wrong answers in a row, on any number of challenges, and nothing is
          // compared for this account any more, right code or wrong (security/lockout.ts).
          const wrongReason = req.body.code !== undefined ? "bad_code" : "bad_recovery_code";
          const attempt = await attemptSecondFactor(ch.tenantId, ch.userId, cfg.rateLimits, now,
            (db) => compareSecondFactor(db, cfg.keys, owner, req.body, now));
          if (attempt.outcome === "refused") throw failure(attempt.reason, null);
          // Nothing to verify against: the second factor was reset or removed after the challenge was issued.
          if (attempt.outcome === "void") throw failure("challenge_dead", null);
          if (attempt.outcome === "wrong") throw failure(wrongReason, attempt.result);

          // The code was right when compared. Now use it: this transaction matches it again,
          // because only here are the challenge, the time step or the recovery code consumed.

          return withTenant(ch.tenantId, async (db) => {
            // The user's row lock first, as in every transaction that changes a user's sign-in
            // state: this one takes turns with a password reset or an administrator's reset.
            const user = (await db.query<{ email: string; status: string }>(
              "SELECT email, status FROM users WHERE id = $1 AND tenant_id = $2 FOR NO KEY UPDATE",
              [ch.userId, ch.tenantId],
            )).rows[0];
            if (!user || user.status !== "active") throw failure("not_active", null);

            // Only a CONFIRMED enrollment is ever read here. Without one there is nothing to
            // verify against (it was reset or removed after the challenge was issued).
            const enrollment = await loadConfirmedEnrollment(db, owner);
            if (!enrollment) throw failure("challenge_dead", null);

            let method: "otp" | "recovery";
            let remaining: number | null = null;
            if (req.body.code !== undefined) {
              const secret = openTotpSecret(cfg.keys, owner, PURPOSE_CONFIRMED, enrollment);
              const step = matchTotpStep(secret, req.body.code, now);
              if (step === null) throw failure("bad_code", "count");
              // A challenge works once. If a concurrent request already used it, stop here.
              if (!(await consumeChallenge(db, ch.tenantId, ch.id, now))) throw failure("challenge_dead", null);
              // Replay guard. If it refuses, nothing further is compared.
              if (!(await consumeTotpStep(db, owner, enrollment, step))) throw failure("replayed_code", "count");
              method = "otp";
            } else {
              if (!(await consumeChallenge(db, ch.tenantId, ch.id, now))) throw failure("challenge_dead", null);
              if (!(await consumeRecoveryCode(db, owner, cfg.keys, req.body.recovery_code ?? "", now))) {
                throw failure("bad_recovery_code", "count");
              }
              remaining = await countRecoveryCodes(db, owner);
              method = "recovery";
            }

            const policy = await loadPolicy(db, ch.tenantId, cfg);
            const session = await createSession(db, {
              tenantId: ch.tenantId, userId: ch.userId, scope: "full", authMethods: ["pwd", method],
              // The password was checked when the challenge was issued, not now, and that moment
              // is not kept. Not known is never fresh: if this account ever has no second factor
              // again, a new enrollment on this session asks for the password.
              mfaVerifiedAt: now, passwordVerifiedAt: null, ip, userAgent: ua, policy,
            });
            // The one place where the count of wrong second factors starts again.
            await secondFactorSignInCompletedInTx(db, ch.tenantId, ch.userId);
            await db.query("UPDATE users SET last_login_at = now() WHERE id = $1 AND tenant_id = $2", [ch.userId, ch.tenantId]);

            if (method === "recovery") {
              await auditInTx(db, ch.tenantId, {
                actorUserId: ch.userId, action: "mfa.recovery_code.used", resourceType: "user", resourceId: ch.userId,
                outcome: "success", ip, userAgent: ua, metadata: { remaining },
              });
            }
            await auditInTx(db, ch.tenantId, {
              actorUserId: ch.userId, action: "auth.login.success", resourceType: "session", resourceId: session.id,
              outcome: "success", ip, userAgent: ua, metadata: { scope: "full", method },
            });
            return { session, remaining, email: user.email, slug: tenant.slug };
          });
        });

        if (done.remaining !== null) {
          const remaining = done.remaining;
          notify(req.log, "recovery_code_used", () => mailer.sendRecoveryCodeUsed(done.email, done.slug, remaining));
        }

        reply.header("Set-Cookie", [
          sessionCookieHeader(cfg.session.cookieName, done.session.rawToken),
          clearMfaCookieHeader(cfg.session.mfaCookieName),
        ]);
        return reply.status(200).send({
          status: "authenticated",
          session: {
            scope: done.session.scope,
            idle_expires_at: done.session.idleExpiresAt.toISOString(),
            absolute_expires_at: done.session.absoluteExpiresAt.toISOString(),
          },
          ...(done.remaining !== null ? { recovery_codes_remaining: done.remaining } : {}),
        });
      },
    );

    // Step-up: prove the second factor again on an existing session. One-time codes only; the
    // body has no field for a recovery code.
    app.post("/auth/step-up", { schema: { body: codeBodySchema } }, async (req, reply) => {
      const ip = clientIp(req);
      const ua = clientUserAgent(req);

      const verifiedAt = await settleFailures(req, deps, () =>
        runWithAuth(
          req,
          cfg,
          {
            csrf: true,
            // No rate limit of the account's: step-up is not in the bucket that login codes and
            // enrollment share, so a session cannot use it up for the account holder. The five
            // wrong codes a session gets are the only limit (third review, R3-4).
            before: async (ctx) => {
              if (!ctx.hasConfirmedMfa) throw mfaNotEnrolled();
              // Compared and counted in one committed transaction under the user's row lock,
              // like a login code (see verify above). The difference: a wrong code here says
              // nothing about the password (a session cookie is enough to try one), and must not
              // be a way to lock the account holder out. So it counts nowhere on the account. It
              // counts on the SESSION, and the fifth wrong code revokes the session. That count
              // is never set back.
              const now = clock();
              let revoked = false;
              const attempt = await attemptStepUp(ctx.tenantId, ctx.userId, now,
                async (db) => {
                  revoked = false;
                  // Requests on one session take turns here. One that waited while an earlier
                  // one ended the session compares nothing.
                  const live = await db.query(
                    "SELECT 1 FROM sessions WHERE id = $1 AND tenant_id = $2 AND user_id = $3 AND revoked_at IS NULL FOR UPDATE",
                    [ctx.sessionId, ctx.tenantId, ctx.userId],
                  );
                  if (live.rowCount !== 1) throw unauthenticated();
                  const compared = await compareSecondFactor(db, cfg.keys, ctx, { code: req.body.code }, now);
                  if (compared !== "wrong") return compared;
                  const counted = await db.query<{ step_up_failures: number }>(
                    `UPDATE sessions SET step_up_failures = step_up_failures + 1
                      WHERE id = $1 AND tenant_id = $2 RETURNING step_up_failures`,
                    [ctx.sessionId, ctx.tenantId],
                  );
                  if ((counted.rows[0]?.step_up_failures ?? 0) >= STEP_UP_MAX_FAILURES) {
                    await db.query(
                      "UPDATE sessions SET revoked_at = now(), revoked_reason = 'step_up_failures' WHERE id = $1 AND tenant_id = $2",
                      [ctx.sessionId, ctx.tenantId],
                    );
                    revoked = true;
                  }
                  return compared;
                },
                async (db) => {
                  if (!revoked) return;
                  await auditInTx(db, ctx.tenantId, {
                    actorUserId: ctx.userId, action: "session.revoked", resourceType: "session", resourceId: ctx.sessionId,
                    outcome: "success", ip, userAgent: ua, metadata: { reason: "step_up_failures", failures: STEP_UP_MAX_FAILURES },
                  });
                });
              if (attempt.outcome === "refused") throw stepUpFailure(ctx, attempt.reason);
              if (attempt.outcome === "void") throw mfaNotEnrolled();
              if (attempt.outcome === "wrong") throw stepUpFailure(ctx, "bad_code");
            },
          },
          async (ctx, db) => {
            const owner = { tenantId: ctx.tenantId, userId: ctx.userId };
            // The user's row lock first (see verify above).
            await lockOwnAccount(db, ctx);
            const enrollment = await loadConfirmedEnrollment(db, owner);
            if (!enrollment) throw mfaNotEnrolled();
            const now = clock();
            const step = matchTotpStep(openTotpSecret(cfg.keys, owner, PURPOSE_CONFIRMED, enrollment), req.body.code, now);
            if (step === null) throw stepUpFailure(ctx, "bad_code");
            if (!(await consumeTotpStep(db, owner, enrollment, step))) throw stepUpFailure(ctx, "replayed_code");

            await db.query(
              `UPDATE sessions
                  SET mfa_verified_at = $3,
                      auth_methods = CASE WHEN 'otp' = ANY(auth_methods) THEN auth_methods ELSE array_append(auth_methods, 'otp') END
                WHERE id = $1 AND tenant_id = $2`,
              [ctx.sessionId, ctx.tenantId, now],
            );
            await clearAuthFailuresInTx(db, ctx.tenantId, ctx.userId);
            await auditInTx(db, ctx.tenantId, {
              actorUserId: ctx.userId, action: "auth.step_up", resourceType: "session", resourceId: ctx.sessionId,
              outcome: "success", ip, userAgent: ua,
            });
            return now;
          },
        ));

      return reply.status(200).send({ status: "verified", mfa_verified_at: verifiedAt.toISOString() });
    });
  };
}

function stepUpFailure(
  ctx: { tenantId: string; userId: string; sessionId: string },
  reason: "bad_code" | "replayed_code" | "locked" | "password_reset_required",
): AuditedFailure {
  // No CountedAttempt: a failed step-up is recorded and counted on the session, never on the account.
  return new AuditedFailure(mfaVerificationFailed(), ctx.tenantId, {
    actorUserId: ctx.userId, action: "auth.step_up", resourceType: "session", resourceId: ctx.sessionId,
    outcome: "failure", metadata: { reason },
  });
}
