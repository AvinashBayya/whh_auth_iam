// A user's own second factor: status, enrollment, replacement, removal, recovery codes.
// Contract: docs/api/stage-2-contract.md sections 3 and 5.
import type { FastifyPluginAsyncZod } from "fastify-type-provider-zod";
import type { AppConfig } from "../../../../packages/core/src/config.ts";
import { loadPolicy, revokeUserSessions, rotateSession } from "../db/sessions.ts";
import { auditInTx } from "../db/tenant-db.ts";
import { notify, type FullMailer } from "../email/mailer.ts";
import { sessionCookieHeader } from "../http/cookies.ts";
import {
  enrollmentNotPending, invalidCredentials, mfaNotEnrolled, mfaRequiredByPolicy, mfaVerificationFailed, unauthenticated,
} from "../http/errors.ts";
import {
  AuditedFailure, clientIp, clientUserAgent, lockOwnAccount, mfaAccountRateLimit, requireFreshPassword,
  requireFreshStepUp, runWithAuth, settleFailures,
} from "../http/guards.ts";
import { codeBodySchema, startTotpBodySchema } from "../http/schemas.ts";
import type { Clock } from "../security/clock.ts";
import { clearAuthFailuresInTx, releaseAuthAttemptInTx, reserveAuthAttempt } from "../security/lockout.ts";
import { verifyPassword } from "../security/passwords.ts";
import {
  deleteSecondFactor, generateTotpSecret, loadConfirmedEnrollment, matchTotpStep, openTotpSecret, otpauthUri,
  PENDING_ENROLLMENT_TTL_SECONDS, PURPOSE_CONFIRMED, PURPOSE_PENDING, replaceRecoveryCodes, sealTotpSecret,
  secretToBase32, TOTP, type SealedRow,
} from "../security/mfa.ts";

export type MfaDeps = { config: AppConfig; mailer: FullMailer; dummyHash: string; clock: Clock };

export function mfaRoutes(deps: MfaDeps): FastifyPluginAsyncZod {
  const { config: cfg, mailer, dummyHash, clock } = deps;

  return async (app) => {
    // Status only. The secret is never returned by any GET.
    app.get("/me/mfa", async (req, reply) => {
      const payload = await runWithAuth(req, cfg, { allowEnrollOnly: true }, async (ctx, db) => {
        const r = (await db.query<{ confirmed_at: Date | null; pending: boolean; remaining: number }>(
          `SELECT (SELECT confirmed_at FROM mfa_enrollments
                    WHERE tenant_id = $1 AND user_id = $2 AND confirmed_at IS NOT NULL) AS confirmed_at,
                  EXISTS (SELECT 1 FROM mfa_pending_enrollments
                           WHERE tenant_id = $1 AND user_id = $2 AND expires_at > $3) AS pending,
                  (SELECT count(*)::int FROM recovery_codes
                    WHERE tenant_id = $1 AND user_id = $2 AND used_at IS NULL) AS remaining`,
          [ctx.tenantId, ctx.userId, clock()],
        )).rows[0];
        return {
          mfa_required: ctx.mfaRequired,
          totp: {
            enrolled: r.confirmed_at !== null,
            confirmed_at: r.confirmed_at ? r.confirmed_at.toISOString() : null,
            pending: r.pending,
          },
          recovery_codes_remaining: r.remaining,
        };
      });
      return reply.status(200).send(payload);
    });

    // Create a PENDING secret. It lives in its own table and nothing but /confirm ever reads it.
    //
    // Who may start one:
    //  - an account that HAS a confirmed second factor (a replacement): fresh step-up;
    //  - an account that has none (a first enrollment): there is no second factor to check, so
    //    the password stands in for it. It must have been verified on THIS session within the
    //    last 10 minutes. If not the answer is 403 password_required, and the request is sent
    //    again with `current_password`. A session cookie on its own is not enough to give an
    //    account a second factor.
    app.post("/me/mfa/totp/start", { schema: { body: startTotpBodySchema } }, async (req, reply) => {
      const ip = clientIp(req);
      const ua = clientUserAgent(req);
      const currentPassword = req.body?.current_password;

      const payload = await settleFailures(req, deps, async () => {
        // 1. A password sent with the request is a sign-in factor: reserve, then verify with no
        //    transaction open, like a login. This comes before anything else is decided.
        let verified: { hash: string } | null = null;
        if (currentPassword !== undefined) {
          const pre = await runWithAuth(req, cfg, { csrf: true, allowEnrollOnly: true }, async (ctx, db) => {
            const u = (await db.query<{ password_hash: string | null }>(
              "SELECT password_hash FROM users WHERE id = $1 AND tenant_id = $2",
              [ctx.userId, ctx.tenantId],
            )).rows[0];
            return { ctx, hash: u?.password_hash ?? null };
          });
          const refused = (reason: "bad_password" | "locked" | "password_reset_required", count: boolean) =>
            new AuditedFailure(invalidCredentials(), pre.ctx.tenantId, {
              actorUserId: pre.ctx.userId, action: "mfa.totp.start", resourceType: "user", resourceId: pre.ctx.userId,
              outcome: "failure", metadata: { reason },
            }, count ? { userId: pre.ctx.userId, factor: "password" } : null);
          const reservation = pre.hash
            ? await reserveAuthAttempt(pre.ctx.tenantId, pre.ctx.userId, cfg.rateLimits, clock())
            : null;
          if (!pre.hash || !reservation?.reserved) {
            await verifyPassword(dummyHash, currentPassword);
            throw refused(reservation && !reservation.reserved ? reservation.reason : "locked", false);
          }
          if (!(await verifyPassword(pre.hash, currentPassword))) throw refused("bad_password", true);
          verified = { hash: pre.hash };
        }

        // 2. The enrollment itself.
        return runWithAuth(req, cfg, { csrf: true, allowEnrollOnly: true }, async (ctx, db) => {
          const now = clock();
          // The account's row lock first. A start and a confirmation for the same account now
          // take turns, so "is there a confirmed second factor?" is read here, under the lock,
          // and stays true until this transaction ends.
          await lockOwnAccount(db, ctx);
          const replacement = (await loadConfirmedEnrollment(db, ctx)) !== null;

          if (verified) {
            // The password was checked against a hash read a moment ago, with no lock held.
            // Under the lock: is that still the account's password?
            const cur = (await db.query<{ password_hash: string | null }>(
              "SELECT password_hash FROM users WHERE id = $1 AND tenant_id = $2",
              [ctx.userId, ctx.tenantId],
            )).rows[0];
            if (cur?.password_hash !== verified.hash) {
              throw new AuditedFailure(invalidCredentials(), ctx.tenantId, {
                actorUserId: ctx.userId, action: "mfa.totp.start", resourceType: "user", resourceId: ctx.userId,
                outcome: "failure", metadata: { reason: "bad_password" },
              }, { userId: ctx.userId, factor: "password" });
            }
            await db.query(
              "UPDATE sessions SET password_verified_at = $3 WHERE id = $1 AND tenant_id = $2",
              [ctx.sessionId, ctx.tenantId, now],
            );
            // For an account with no second factor a correct password on a live session is as
            // much as a completed login: the failure counts are cleared, as login does. An
            // account that has a second factor only gets its own reservation back; a correct
            // password never clears its counts.
            if (replacement) await releaseAuthAttemptInTx(db, ctx.tenantId, ctx.userId);
            else await clearAuthFailuresInTx(db, ctx.tenantId, ctx.userId);
          }

          // Replacing an existing second factor is a sensitive action: fresh step-up. A first
          // enrollment has no second factor to check: a fresh password check on this session.
          if (replacement) requireFreshStepUp(ctx, cfg, now, "mfa.totp.start");
          else await requireFreshPassword(db, ctx, now, "mfa.totp.start");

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
            outcome: "success", ip, userAgent: ua, metadata: { replacement },
          });

          // Shown once. Not stored readable, not logged, not in the audit event above.
          const base32 = secretToBase32(secret);
          return { secret: base32, otpauth_uri: otpauthUri(who.org, who.email, base32), expires_at: expiresAt.toISOString() };
        });
      });

      return reply.status(200).send(payload);
    });

    app.post("/me/mfa/totp/confirm", { schema: { body: codeBodySchema } }, async (req, reply) => {
      const ip = clientIp(req);
      const ua = clientUserAgent(req);

      const done = await settleFailures(req, deps, () =>
        runWithAuth(
          req,
          cfg,
          { csrf: true, allowEnrollOnly: true, rateLimit: (ctx) => mfaAccountRateLimit(cfg, ctx.tenantId, ctx.userId) },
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
            const pending = (await db.query<SealedRow & { id: string; expires_at: Date }>(
              `SELECT id, secret_ciphertext, secret_nonce, key_version, expires_at
                 FROM mfa_pending_enrollments
                WHERE tenant_id = $1 AND user_id = $2 AND type = 'totp'
                FOR UPDATE`,
              [ctx.tenantId, ctx.userId],
            )).rows[0];
            if (!pending || pending.expires_at.getTime() <= now.getTime()) throw failure("not_pending");

            const secret = openTotpSecret(cfg.keys, ctx, PURPOSE_PENDING, pending);
            const step = matchTotpStep(secret, req.body.code, now);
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

            const recoveryCodes = await replaceRecoveryCodes(db, ctx, cfg.keys);

            // Sessions opened before this account had (this) second factor must not outlive it.
            await revokeUserSessions(db, ctx.tenantId, ctx.userId, "mfa_enrolled", ctx.sessionId);
            const session = await rotateSession(db, ctx, cfg, {
              scope: "full", authMethods: ["pwd", "otp"], mfaVerifiedAt: now, ip, userAgent: ua,
            });
            // This session was ended while the request was running: undo everything above.
            if (!session) throw unauthenticated();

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

      reply.header("Set-Cookie", sessionCookieHeader(cfg.session.cookieName, done.session.rawToken));
      return reply.status(200).send({
        status: "enrolled",
        recovery_codes: done.recoveryCodes,
        session: {
          scope: done.session.scope,
          idle_expires_at: done.session.idleExpiresAt.toISOString(),
          absolute_expires_at: done.session.absoluteExpiresAt.toISOString(),
        },
      });
    });

    // Remove your own second factor. Never possible while the organisation requires one.
    app.delete("/me/mfa", async (req, reply) => {
      const ip = clientIp(req);
      const ua = clientUserAgent(req);

      const who = await settleFailures(req, deps, () =>
        runWithAuth(req, cfg, { csrf: true }, async (ctx, db) => {
          // The account's row lock first; what is decided below is read under it.
          await lockOwnAccount(db, ctx);
          if ((await loadConfirmedEnrollment(db, ctx)) === null) throw mfaNotEnrolled();
          if ((await loadPolicy(db, ctx.tenantId, cfg)).mfa_required) {
            throw new AuditedFailure(mfaRequiredByPolicy(), ctx.tenantId, {
              actorUserId: ctx.userId, action: "mfa.totp.remove", resourceType: "user", resourceId: ctx.userId,
              outcome: "failure", metadata: { reason: "policy" },
            });
          }
          requireFreshStepUp(ctx, cfg, clock(), "mfa.totp.remove");

          await deleteSecondFactor(db, ctx);
          await revokeUserSessions(db, ctx.tenantId, ctx.userId, "mfa_removed", ctx.sessionId);
          await db.query(
            "UPDATE sessions SET mfa_verified_at = NULL, auth_methods = ARRAY['pwd']::text[] WHERE id = $1 AND tenant_id = $2",
            [ctx.sessionId, ctx.tenantId],
          );
          const w = (await db.query<{ email: string; slug: string }>(
            `SELECT u.email, t.slug FROM users u JOIN tenants t ON t.id = u.tenant_id WHERE u.id = $1 AND u.tenant_id = $2`,
            [ctx.userId, ctx.tenantId],
          )).rows[0];
          await auditInTx(db, ctx.tenantId, {
            actorUserId: ctx.userId, action: "mfa.totp.remove", resourceType: "user", resourceId: ctx.userId,
            outcome: "success", ip, userAgent: ua,
          });
          return w;
        }));

      notify(req.log, "mfa_removed", () => mailer.sendMfaRemoved(who.email, who.slug));
      return reply.status(204).send();
    });

    app.post("/me/mfa/recovery-codes/regenerate", async (req, reply) => {
      const ip = clientIp(req);
      const ua = clientUserAgent(req);

      const recoveryCodes = await settleFailures(req, deps, () =>
        runWithAuth(req, cfg, { csrf: true }, async (ctx, db) => {
          await lockOwnAccount(db, ctx);
          if ((await loadConfirmedEnrollment(db, ctx)) === null) throw mfaNotEnrolled();
          requireFreshStepUp(ctx, cfg, clock(), "mfa.recovery_codes.regenerate");

          // Deletes the whole previous batch, used or not, then creates a new one.
          const codes = await replaceRecoveryCodes(db, ctx, cfg.keys);
          await auditInTx(db, ctx.tenantId, {
            actorUserId: ctx.userId, action: "mfa.recovery_codes.regenerate", resourceType: "user", resourceId: ctx.userId,
            outcome: "success", ip, userAgent: ua,
          });
          return codes;
        }));

      return reply.status(200).send({ recovery_codes: recoveryCodes });
    });
  };
}
