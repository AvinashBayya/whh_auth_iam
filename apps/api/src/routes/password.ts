// Forgotten password, password reset, password change.
// Contract: docs/api/stage-2-contract.md section 6.
//
// Nothing in this file touches mfa_enrollments, mfa_pending_enrollments, recovery_codes or
// tenant_policies. A password reset can never remove, weaken or bypass the second factor.
import { randomBytes } from "node:crypto";
import type { FastifyPluginAsyncZod } from "fastify-type-provider-zod";
import type { AppConfig } from "../../../../packages/core/src/config.ts";
import { hashToken } from "../db/auth-context.ts";
import { consumeUserChallenges, revokeUserSessions, rotateSession } from "../db/sessions.ts";
import { auditInTx, findTenantBySlug, rateLimitHit, withTenant } from "../db/tenant-db.ts";
import { notify, type FullMailer } from "../email/mailer.ts";
import { sessionCookieHeader } from "../http/cookies.ts";
import { invalidCredentials, invalidToken, rateLimited, unauthenticated, weakPassword } from "../http/errors.ts";
import {
  AuditedFailure, auditWriteFailed, clientIp, clientUserAgent, lockOwnAccount, recordFailure, requireAllowedOrigin,
  requireFreshStepUp, runWithAuth, settleFailures, sha256Hex,
} from "../http/guards.ts";
import {
  changePasswordBodySchema, forgotPasswordBodySchema, pathSlugParamsSchema, verifyBodySchema,
} from "../http/schemas.ts";
import type { Clock } from "../security/clock.ts";
import {
  clearAuthFailuresInTx, passwordResetCompletedInTx, reserveAuthAttempt, resetLinkMayBeUsedInTx, unlockRequiredInTx,
  type ResetLinkIssuer,
} from "../security/lockout.ts";
import { hashPassword, validatePasswordPolicy, verifyPassword } from "../security/passwords.ts";

const PASSWORD_RESET_TTL_SECONDS = 1800;

export type PasswordDeps = {
  config: AppConfig;
  mailer: FullMailer;
  blocklist: ReadonlySet<string>;
  dummyHash: string;
  clock: Clock;
};

type ResetTokenFailureReason = "used" | "expired" | "not_active" | "unlock_required";

class ResetTokenFailure extends Error {
  userId: string;
  tokenId: string;
  reason: ResetTokenFailureReason;

  constructor(userId: string, tokenId: string, reason: ResetTokenFailureReason) {
    super("invalid_token");
    this.userId = userId;
    this.tokenId = tokenId;
    this.reason = reason;
  }
}

export function passwordRoutes(deps: PasswordDeps): FastifyPluginAsyncZod {
  const { config: cfg, mailer, blocklist, dummyHash, clock } = deps;

  // eslint-disable-next-line @typescript-eslint/require-await -- Fastify's async plugin form; it only registers routes
  return async (app) => {
    app.post(
      "/t/:slug/auth/password/forgot",
      { schema: { params: pathSlugParamsSchema, body: forgotPasswordBodySchema } },
      async (req, reply) => {
        requireAllowedOrigin(req, cfg);

        const ip = clientIp(req);
        const ua = clientUserAgent(req);
        if (!(await rateLimitHit(`reset:ip:${sha256Hex(ip ?? "unknown")}`, 3600, cfg.rateLimits.resetPerIpPerHour))) {
          throw rateLimited(3600);
        }

        // One answer, whatever happens below.
        const accepted = () => reply.status(202).send({ status: "reset_requested" });

        const email = req.body.email.toLowerCase();
        const tenant = await findTenantBySlug(req.params.slug);
        if (!tenant || tenant.status !== "active") {
          req.log.info({ event: "auth.password.forgot", reason: "unknown_tenant" }, "password reset request ignored");
          return accepted();
        }

        // Counted by a hash of the address, so it is counted the same whether or not the
        // account exists. Over the limit is silent: same answer, no email.
        const underLimit = await rateLimitHit(
          `reset:acct:${tenant.id}:${sha256Hex(email)}`, 3600, cfg.rateLimits.resetPerEmailPerHour);

        const rawToken = randomBytes(32).toString("base64url");
        const now = clock();
        const outcome = await withTenant(tenant.id, async (db) => {
          // The row lock makes requests for the same account take turns. Without it, requests
          // at the same moment each delete "the previous link" before any of them has stored
          // its own, and several links stay valid.
          const user = (await db.query<{ id: string; email: string; status: string; in_recovery: boolean }>(
            `SELECT id, email, status, mfa_enrollment_required_at IS NOT NULL AS in_recovery
               FROM users WHERE tenant_id = $1 AND email = $2 FOR NO KEY UPDATE`,
            [tenant.id, email],
          )).rows.at(0);
          if (!user) return { sent: false as const, reason: "unknown_user", userId: null };
          if (user.status !== "active") return { sent: false as const, reason: "not_active", userId: user.id };
          // An account in owner recovery (from the recovery until its owner has a second factor
          // again) has no second factor to stop whoever reads its mailbox. So email opens
          // nothing: no link is sent, and the operator's link is neither deleted nor replaced.
          // Only `iam recover-owner`, or the hosted runbook, issues another (second review, R2-1).
          if (user.in_recovery) return { sent: false as const, reason: "owner_recovery", userId: user.id };
          // The password has been blocked for the third time (or more) with no completed
          // second-factor sign-in in between. Email no longer lifts that: no link is sent, and a
          // link issued by an owner, an admin or the operator is neither deleted nor replaced
          // (third review, R3-2).
          if (await unlockRequiredInTx(db, tenant.id, user.id)) return { sent: false as const, reason: "unlock_required", userId: user.id };
          if (!underLimit) return { sent: false as const, reason: "rate_limited", userId: user.id };

          // One live token per user: asking again replaces the previous link.
          await db.query(
            "DELETE FROM password_reset_tokens WHERE tenant_id = $1 AND user_id = $2 AND used_at IS NULL",
            [tenant.id, user.id],
          );
          await db.query(
            `INSERT INTO password_reset_tokens (tenant_id, user_id, token_hash, expires_at) VALUES ($1, $2, $3, $4)`,
            [tenant.id, user.id, hashToken(rawToken), new Date(now.getTime() + PASSWORD_RESET_TTL_SECONDS * 1000)],
          );
          await auditInTx(db, tenant.id, {
            actorUserId: user.id, action: "auth.password.forgot", resourceType: "user", resourceId: user.id,
            outcome: "success", ip, userAgent: ua,
          });
          return { sent: true as const, to: user.email };
        });

        if (outcome.sent) {
          // Not awaited: the answer must not wait for the mail server only when the account exists.
          notify(req.log, "password_reset", () => mailer.sendPasswordReset(outcome.to, tenant.slug, rawToken));
        } else {
          // The refusal is recorded after the transaction has ended. No email address is stored.
          await recordFailure(req, tenant.id, {
            actorUserId: outcome.userId, action: "auth.password.forgot", resourceType: "user", resourceId: outcome.userId,
            outcome: "failure", ip, userAgent: ua, metadata: { reason: outcome.reason },
          });
        }
        return accepted();
      },
    );

    app.post(
      "/t/:slug/auth/password/reset",
      { schema: { params: pathSlugParamsSchema, body: verifyBodySchema } },
      async (req, reply) => {
        requireAllowedOrigin(req, cfg);

        const ip = clientIp(req);
        const ua = clientUserAgent(req);
        if (!(await rateLimitHit(`redeem:ip:${sha256Hex(ip ?? "unknown")}`, 60, cfg.rateLimits.loginPerIpPerMin))) {
          throw rateLimited(60);
        }

        const tenant = await findTenantBySlug(req.params.slug);
        if (!tenant || tenant.status !== "active") throw invalidToken();

        const { token, password } = req.body;
        const now = clock();

        let notifyTo: string;
        try {
          notifyTo = await withTenant(
            tenant.id,
            async (db) => {
              // Whose token is it? Then the user's row lock BEFORE the token's, the same order as
              // every other change to a user's sign-in state, so that two redemptions, or a
              // redemption and a new request for a link, take turns instead of blocking each other.
              const tokenHash = hashToken(token);
              const found = (await db.query<{ user_id: string }>(
                "SELECT user_id FROM password_reset_tokens WHERE tenant_id = $1 AND token_hash = $2",
                [tenant.id, tokenHash],
              )).rows.at(0);
              if (!found) throw invalidToken();
              const user = (await db.query<{ email: string; status: string }>(
                "SELECT email, status FROM users WHERE id = $1 AND tenant_id = $2 FOR NO KEY UPDATE",
                [found.user_id, tenant.id],
              )).rows.at(0);
              // Read again under the lock: the token may have been used or deleted while this
              // request waited its turn.
              const tok = (await db.query<{ id: string; expires_at: Date; used_at: Date | null; issued_by: ResetLinkIssuer }>(
                `SELECT id, expires_at, used_at, issued_by FROM password_reset_tokens
                  WHERE tenant_id = $1 AND token_hash = $2 AND user_id = $3
                  FOR UPDATE`,
                [tenant.id, tokenHash, found.user_id],
              )).rows.at(0);
              if (!user || !tok) throw invalidToken();
              const row = { ...tok, user_id: found.user_id, email: user.email, status: user.status };
              if (row.used_at !== null) throw new ResetTokenFailure(row.user_id, row.id, "used");
              if (row.expires_at.getTime() <= now.getTime()) throw new ResetTokenFailure(row.user_id, row.id, "expired");
              if (row.status !== "active") throw new ResetTokenFailure(row.user_id, row.id, "not_active");
              // After a third block, a link the user asked for by email opens nothing: the
              // answer is the one for any link that does not work, and the link is not used up.
              if (!(await resetLinkMayBeUsedInTx(db, tenant.id, row.user_id, row.issued_by))) {
                throw new ResetTokenFailure(row.user_id, row.id, "unlock_required");
              }

              // A weak password is refused without using up the token.
              const policyFailure = validatePasswordPolicy(
                password, { email: row.email, slug: tenant.slug, orgName: tenant.name }, blocklist);
              if (policyFailure) throw weakPassword(policyFailure);

              const pwHash = await hashPassword(password, cfg.argon2);

              const used = await db.query(
                "UPDATE password_reset_tokens SET used_at = $3 WHERE id = $1 AND tenant_id = $2 AND used_at IS NULL",
                [row.id, tenant.id, now],
              );
              if (used.rowCount !== 1) throw new ResetTokenFailure(row.user_id, row.id, "used");
              // Using one link ends every other link of this user.
              await db.query(
                "DELETE FROM password_reset_tokens WHERE tenant_id = $1 AND user_id = $2 AND used_at IS NULL",
                [tenant.id, row.user_id],
              );

              await db.query(
                "UPDATE users SET password_hash = $1, updated_at = now() WHERE id = $2 AND tenant_id = $3",
                [pwHash, row.user_id, tenant.id],
              );
              // The one place that lifts "this password is compromised": the password is new.
              await passwordResetCompletedInTx(db, tenant.id, row.user_id);
              // Every session, everywhere. No new session is created: the person logs in next,
              // and that login still asks for the second factor.
              const revoked = await revokeUserSessions(db, tenant.id, row.user_id, "password_reset");
              // A challenge issued under the old password must not be completable.
              await consumeUserChallenges(db, tenant.id, row.user_id, now);

              await auditInTx(db, tenant.id, {
                actorUserId: row.user_id, action: "auth.password.reset", resourceType: "user", resourceId: row.user_id,
                outcome: "success", ip, userAgent: ua, metadata: { sessions_revoked: revoked },
              });
              return row.email;
            },
            {
              auditOnFailure: (err) => err instanceof ResetTokenFailure
                ? {
                    actorUserId: err.userId, action: "auth.password.reset", resourceType: "password_reset_token",
                    resourceId: err.tokenId, outcome: "failure", ip, userAgent: ua, metadata: { reason: err.reason },
                  }
                : null,
              onAuditError: (event, err) => { auditWriteFailed(req.log, event.action, err); },
            },
          );
        } catch (err) {
          if (err instanceof ResetTokenFailure) throw invalidToken();
          throw err;
        }

        notify(req.log, "password_reset_done", () => mailer.sendPasswordResetDone(notifyTo, tenant.slug));
        return reply.status(200).send({ status: "password_reset" });
      },
    );

    app.post("/me/password", { schema: { body: changePasswordBodySchema } }, async (req, reply) => {
      const ip = clientIp(req);
      const ua = clientUserAgent(req);
      const { current_password: currentPassword, new_password: newPassword } = req.body;

      const done = await settleFailures(req, deps, async () => {
        // 1. Guards, step-up, and what is needed to check the passwords. This transaction ends
        //    before any password is hashed.
        const pre = await runWithAuth(req, cfg, { csrf: true }, async (ctx, db) => {
          if (ctx.hasConfirmedMfa) requireFreshStepUp(ctx, cfg, clock(), "auth.password.change");
          const u = (await db.query<{ email: string; password_hash: string | null; slug: string; org: string }>(
            `SELECT u.email, u.password_hash, t.slug, t.name AS org
               FROM users u JOIN tenants t ON t.id = u.tenant_id
              WHERE u.id = $1 AND u.tenant_id = $2`,
            [ctx.userId, ctx.tenantId],
          )).rows[0];
          return { ctx, ...u };
        });
        const { ctx } = pre;
        const failure = (reason: "bad_password" | "locked" | "password_reset_required", count: boolean) =>
          new AuditedFailure(invalidCredentials(), ctx.tenantId, {
            actorUserId: ctx.userId, action: "auth.password.change", resourceType: "user", resourceId: ctx.userId,
            outcome: "failure", metadata: { reason },
          }, count ? { userId: ctx.userId, factor: "password" } : null);

        const policyFailure = validatePasswordPolicy(
          newPassword, { email: pre.email, slug: pre.slug, orgName: pre.org }, blocklist);
        if (policyFailure) throw weakPassword(policyFailure);

        // 2. The current password is a sign-in factor: reserve, then verify, like a login. A
        //    password that is being treated as compromised is not accepted here either.
        const reservation = pre.password_hash
          ? await reserveAuthAttempt(ctx.tenantId, ctx.userId, cfg.rateLimits, clock())
          : null;
        if (!pre.password_hash || !reservation?.reserved) {
          await verifyPassword(dummyHash, currentPassword);
          throw failure(reservation && !reservation.reserved ? reservation.reason : "locked", false);
        }
        const oldHash = pre.password_hash;
        if (!(await verifyPassword(oldHash, currentPassword))) throw failure("bad_password", true);

        const newHash = await hashPassword(newPassword, cfg.argon2);

        // 3. The change itself.
        return runWithAuth(req, cfg, { csrf: true }, async (ctx2, db) => {
          const now = clock();
          // The account's row lock first, like every change to a user's sign-in state.
          await lockOwnAccount(db, ctx2);
          if (ctx2.hasConfirmedMfa) requireFreshStepUp(ctx2, cfg, now, "auth.password.change");

          // Only if the stored hash is still the one that was verified a moment ago.
          const upd = await db.query(
            "UPDATE users SET password_hash = $1, updated_at = now() WHERE id = $2 AND tenant_id = $3 AND password_hash = $4",
            [newHash, ctx2.userId, ctx2.tenantId, oldHash],
          );
          if (upd.rowCount !== 1) throw invalidCredentials();
          await clearAuthFailuresInTx(db, ctx2.tenantId, ctx2.userId);

          await db.query(
            "DELETE FROM password_reset_tokens WHERE tenant_id = $1 AND user_id = $2 AND used_at IS NULL",
            [ctx2.tenantId, ctx2.userId],
          );
          await consumeUserChallenges(db, ctx2.tenantId, ctx2.userId, now);

          const cur = (await db.query<{ auth_methods: string[] }>(
            "SELECT auth_methods FROM sessions WHERE id = $1 AND tenant_id = $2",
            [ctx2.sessionId, ctx2.tenantId],
          )).rows.at(0);
          const revoked = await revokeUserSessions(db, ctx2.tenantId, ctx2.userId, "password_changed", ctx2.sessionId);
          // Same person, same second-factor state, new token.
          const session = await rotateSession(db, ctx2, cfg, {
            scope: ctx2.scope, authMethods: cur?.auth_methods ?? ["pwd"], mfaVerifiedAt: ctx2.mfaVerifiedAt,
            // The current password was verified by this request.
            passwordVerifiedAt: now, ip, userAgent: ua,
          });
          // This session was ended while the request was running: the password stays as it was.
          if (!session) throw unauthenticated();

          await auditInTx(db, ctx2.tenantId, {
            actorUserId: ctx2.userId, action: "auth.password.change", resourceType: "user", resourceId: ctx2.userId,
            outcome: "success", ip, userAgent: ua, metadata: { sessions_revoked: revoked },
          });
          return { session, email: pre.email, slug: pre.slug };
        });
      });

      notify(req.log, "password_changed", () => mailer.sendPasswordChanged(done.email, done.slug));

      reply.header("Set-Cookie", sessionCookieHeader(cfg.session.cookieName, done.session.rawToken));
      return reply.status(200).send({
        status: "password_changed",
        session: {
          scope: done.session.scope,
          idle_expires_at: done.session.idleExpiresAt.toISOString(),
          absolute_expires_at: done.session.absoluteExpiresAt.toISOString(),
        },
      });
    });
  };
}
