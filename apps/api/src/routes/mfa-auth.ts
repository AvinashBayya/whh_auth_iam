// Second factor at login (POST /t/{slug}/auth/mfa/verify) and step-up (POST /auth/step-up).
// Contract: docs/api/stage-2-contract.md sections 4 and 5.
import type { FastifyPluginAsyncZod } from "fastify-type-provider-zod";
import type { AppConfig } from "../../../../packages/core/src/config.ts";
import { auditInTx } from "../db/tenant-db.ts";
import type { FullMailer } from "../email/mailer.ts";
import { secondFactorLogin } from "../flows/mfa-login.ts";
import { clearCookieHeader, sessionCookieHeader } from "../http/cookies.ts";
import { mfaNotEnrolled, mfaVerificationFailed, unauthenticated } from "../http/errors.ts";
import { AuditedFailure, clientIp, clientUserAgent, lockOwnAccount, requireAllowedOrigin, runWithAuth, settleFailures } from "../http/guards.ts";
import { codeBodySchema, mfaVerifyBodySchema, pathSlugParamsSchema } from "../http/schemas.ts";
import type { Clock } from "../security/clock.ts";
import { attemptStepUp, clearAuthFailuresInTx } from "../security/lockout.ts";
import { compareSecondFactor, consumeTotpStep, loadConfirmedEnrollment, matchTotpStep, openTotpSecret, PURPOSE_CONFIRMED } from "../security/mfa.ts";

export type MfaAuthDeps = { config: AppConfig; mailer: FullMailer; clock: Clock };

/**
 * Wrong step-up codes after which a session is revoked (second review, R2-3). Not configurable.
 * It is the only limit on step-up codes: they count nowhere on the account (third review, R3-4).
 */
const STEP_UP_MAX_FAILURES = 5;

export function mfaAuthRoutes(deps: MfaAuthDeps): FastifyPluginAsyncZod {
  const { config: cfg, clock } = deps;

  // eslint-disable-next-line @typescript-eslint/require-await -- Fastify's async plugin form; it only registers routes
  return async (app) => {
    app.post(
      "/t/:slug/auth/mfa/verify",
      { schema: { params: pathSlugParamsSchema, body: mfaVerifyBodySchema } },
      async (req, reply) => {
        requireAllowedOrigin(req, cfg);
        const done = await secondFactorLogin(req, deps, { slug: req.params.slug, ...req.body });
        reply.header("Set-Cookie", [
          sessionCookieHeader(cfg.session.cookieName, done.session.rawToken),
          clearCookieHeader(cfg.session.mfaCookieName),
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
                  if ((counted.rows.at(0)?.step_up_failures ?? 0) >= STEP_UP_MAX_FAILURES) {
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
