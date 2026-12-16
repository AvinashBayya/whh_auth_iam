// Second factor at login (POST /t/{slug}/auth/mfa/verify) and step-up (POST /auth/step-up).
// Contract: docs/api/stage-2-contract.md sections 4 and 5.
import type { FastifyPluginAsyncZod } from "fastify-type-provider-zod";
import type { AppConfig } from "../../../../packages/core/src/config.ts";
import { findChallenge } from "../db/auth-context.ts";
import { consumeChallenge, countChallengeAttempt, createSession, loadPolicy } from "../db/sessions.ts";
import { auditInTx, findTenantBySlug, rateLimitHit, withTenant, type AuditEvent } from "../db/tenant-db.ts";
import { notify, type FullMailer } from "../email/mailer.ts";
import { clearMfaCookieHeader, parseCookie, sessionCookieHeader } from "../http/cookies.ts";
import { mfaNotEnrolled, mfaVerificationFailed, rateLimited } from "../http/errors.ts";
import {
  AuditedFailure, clientIp, clientUserAgent, mfaAccountRateLimit, requireAllowedOrigin, runWithAuth,
  settleFailures, sha256Hex,
} from "../http/guards.ts";
import { codeBodySchema, mfaVerifyBodySchema, pathSlugParamsSchema } from "../http/schemas.ts";
import type { Clock } from "../security/clock.ts";
import { clearAuthFailuresInTx, reserveAuthAttempt } from "../security/lockout.ts";
import {
  consumeRecoveryCode, consumeTotpStep, countRecoveryCodes, loadConfirmedEnrollment, matchTotpStep,
  openTotpSecret, PURPOSE_CONFIRMED,
} from "../security/mfa.ts";

export type MfaAuthDeps = { config: AppConfig; mailer: FullMailer; clock: Clock };

type VerifyFailureReason =
  | "bad_code" | "replayed_code" | "bad_recovery_code" | "challenge_dead" | "locked" | "not_active" | "wrong_tenant";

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
        const failure = (reason: VerifyFailureReason, count: boolean) =>
          new AuditedFailure(mfaVerificationFailed(), ch.tenantId, {
            actorUserId: ch.userId, action: "auth.mfa.verify", resourceType: "mfa_challenge", resourceId: ch.id,
            outcome: "failure", metadata: { reason },
          } satisfies AuditEvent, count ? ch.userId : null);

        const done = await settleFailures(req, deps, async () => {
          // The organisation comes from the challenge row. The path must name that same
          // organisation: a challenge issued by A cannot be completed at B's address.
          const tenant = await findTenantBySlug(req.params.slug);
          if (!tenant || tenant.id !== ch.tenantId) throw failure("wrong_tenant", false);
          if (tenant.status !== "active") throw failure("not_active", false);

          const acct = mfaAccountRateLimit(cfg, ch.tenantId, ch.userId);
          if (!(await rateLimitHit(acct.key, acct.windowSeconds, acct.max))) throw rateLimited(acct.windowSeconds);

          const now = clock();

          // Count the attempt on the challenge, committed, BEFORE verifying anything. At most
          // max_attempts requests ever get past this line for one challenge, however many arrive
          // at once.
          const counted = await withTenant(ch.tenantId, (db) => countChallengeAttempt(db, ch.tenantId, ch.id, now));
          if (!counted) throw failure("challenge_dead", false);

          // Reserve a sign-in attempt on the account: checks the lock and counts, in one statement.
          if (!(await reserveAuthAttempt(ch.tenantId, ch.userId, cfg.rateLimits, now))) throw failure("locked", false);

          return withTenant(ch.tenantId, async (db) => {
            // The user's row lock first, as in every transaction that changes a user's sign-in
            // state: this one takes turns with a password reset or an administrator's reset.
            const user = (await db.query<{ email: string; status: string }>(
              "SELECT email, status FROM users WHERE id = $1 AND tenant_id = $2 FOR NO KEY UPDATE",
              [ch.userId, ch.tenantId],
            )).rows[0];
            if (!user || user.status !== "active") throw failure("not_active", false);

            // Only a CONFIRMED enrollment is ever read here. Without one there is nothing to
            // verify against (it was reset or removed after the challenge was issued).
            const enrollment = await loadConfirmedEnrollment(db, owner);
            if (!enrollment) throw failure("challenge_dead", false);

            let method: "otp" | "recovery";
            let remaining: number | null = null;
            if (req.body.code !== undefined) {
              const secret = openTotpSecret(cfg.keys, owner, PURPOSE_CONFIRMED, enrollment);
              const step = matchTotpStep(secret, req.body.code, now);
              if (step === null) throw failure("bad_code", true);
              // A challenge works once. If a concurrent request already used it, stop here.
              if (!(await consumeChallenge(db, ch.tenantId, ch.id, now))) throw failure("challenge_dead", false);
              // Replay guard. If it refuses, nothing further is compared.
              if (!(await consumeTotpStep(db, owner, enrollment, step))) throw failure("replayed_code", true);
              method = "otp";
            } else {
              if (!(await consumeChallenge(db, ch.tenantId, ch.id, now))) throw failure("challenge_dead", false);
              if (!(await consumeRecoveryCode(db, owner, cfg.keys, req.body.recovery_code ?? "", now))) {
                throw failure("bad_recovery_code", true);
              }
              remaining = await countRecoveryCodes(db, owner);
              method = "recovery";
            }

            const policy = await loadPolicy(db, ch.tenantId, cfg);
            const session = await createSession(db, {
              tenantId: ch.tenantId, userId: ch.userId, scope: "full", authMethods: ["pwd", method],
              mfaVerifiedAt: now, ip, userAgent: ua, policy,
            });
            await clearAuthFailuresInTx(db, ch.tenantId, ch.userId);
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
            rateLimit: (ctx) => mfaAccountRateLimit(cfg, ctx.tenantId, ctx.userId),
            before: async (ctx) => {
              if (!ctx.hasConfirmedMfa) throw mfaNotEnrolled();
              if (!(await reserveAuthAttempt(ctx.tenantId, ctx.userId, cfg.rateLimits, clock()))) {
                throw stepUpFailure(ctx, "locked", false);
              }
            },
          },
          async (ctx, db) => {
            const owner = { tenantId: ctx.tenantId, userId: ctx.userId };
            // The user's row lock first (see verify above).
            await db.query("SELECT 1 FROM users WHERE id = $1 AND tenant_id = $2 FOR NO KEY UPDATE", [ctx.userId, ctx.tenantId]);
            const enrollment = await loadConfirmedEnrollment(db, owner);
            if (!enrollment) throw mfaNotEnrolled();
            const now = clock();
            const step = matchTotpStep(openTotpSecret(cfg.keys, owner, PURPOSE_CONFIRMED, enrollment), req.body.code, now);
            if (step === null) throw stepUpFailure(ctx, "bad_code", true);
            if (!(await consumeTotpStep(db, owner, enrollment, step))) throw stepUpFailure(ctx, "replayed_code", true);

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
  ctx: { tenantId: string; userId: string; sessionId: string }, reason: "bad_code" | "replayed_code" | "locked", count: boolean,
): AuditedFailure {
  return new AuditedFailure(mfaVerificationFailed(), ctx.tenantId, {
    actorUserId: ctx.userId, action: "auth.step_up", resourceType: "session", resourceId: ctx.sessionId,
    outcome: "failure", metadata: { reason },
  }, count ? ctx.userId : null);
}
