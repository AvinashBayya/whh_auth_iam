import type { FastifyPluginAsyncZod } from "fastify-type-provider-zod";
import type { PoolClient } from "pg";
import type { AppConfig } from "../../../../packages/core/src/config.ts";
import { auditInTx, findTenantBySlug, rateLimitHit, recordAudit, withTenant } from "../db/tenant-db.ts";
import { createLoginChallenge, createSession } from "../db/sessions.ts";
import { clearSessionCookieHeader, mfaCookieHeader, sessionCookieHeader } from "../http/cookies.ts";
import { invalidCredentials, rateLimited } from "../http/errors.ts";
import { clientIp, clientUserAgent, requireAllowedOrigin, runWithAuth, sha256Hex } from "../http/guards.ts";
import { loginBodySchema, pathSlugParamsSchema } from "../http/schemas.ts";
import type { Clock } from "../security/clock.ts";
import { clearAuthFailuresInTx, recordAuthFailure, releaseAuthAttemptInTx, reserveAuthAttempt } from "../security/lockout.ts";
import { hashPassword, needsRehash, verifyPassword } from "../security/passwords.ts";

export type AuthDeps = {
  config: AppConfig;
  dummyHash: string;
  clock: Clock;
};

type LoginFailureReason = "unknown_user" | "bad_password" | "locked" | "not_active" | "password_reset_required";

/**
 * Thrown inside the last transaction of a login when the account changed while the password was
 * being checked: the password was reset or changed, or the account was disabled.
 */
class LoginOvertaken extends Error {
  readonly reason: "bad_password" | "not_active";
  constructor(reason: "bad_password" | "not_active") {
    super(`login overtaken: ${reason}`);
    this.name = "LoginOvertaken";
    this.reason = reason;
  }
}

export function authRoutes(deps: AuthDeps): FastifyPluginAsyncZod {
  const { config: cfg, dummyHash, clock } = deps;

  return async (app) => {
    app.post(
      "/t/:slug/auth/login",
      { schema: { params: pathSlugParamsSchema, body: loginBodySchema } },
      async (req, reply) => {
        requireAllowedOrigin(req, cfg);

        const ip = clientIp(req);
        const ua = clientUserAgent(req);
        const ipKey = `login:ip:${sha256Hex(ip ?? "unknown")}`;
        if (!(await rateLimitHit(ipKey, 60, cfg.rateLimits.loginPerIpPerMin))) {
          throw rateLimited(60);
        }

        const { email, password } = req.body;
        const normalizedEmail = email.toLowerCase();
        const tenant = await findTenantBySlug(req.params.slug);

        if (!tenant) {
          await verifyPassword(dummyHash, password);
          req.log.info({ event: "auth.login.failure", reason: "unknown_tenant" }, "login rejected");
          throw invalidCredentials();
        }

        if (tenant.status !== "active") {
          await verifyPassword(dummyHash, password);
          await recordAudit(tenant.id, {
            action: "auth.login.failure",
            resourceType: "tenant",
            resourceId: tenant.id,
            outcome: "failure",
            ip,
            userAgent: ua,
            metadata: { reason: "not_active" satisfies LoginFailureReason },
          }).catch(() => {});
          throw invalidCredentials();
        }

        // Read the user and the policy first; the password is verified with no connection held.
        const lookup = await withTenant(tenant.id, async (db) => {
          const uRes = await db.query<{
            id: string;
            password_hash: string | null;
            status: string;
            must_enroll: boolean;
          }>(
            `SELECT id, password_hash, status, mfa_enrollment_required_at IS NOT NULL AS must_enroll
               FROM users
              WHERE tenant_id = $1 AND email = $2`,
            [tenant.id, normalizedEmail],
          );
          const pRes = await db.query<{
            mfa_required: boolean;
            session_idle_seconds: number;
            session_absolute_seconds: number;
          }>(
            `SELECT mfa_required, session_idle_seconds, session_absolute_seconds
               FROM tenant_policies
              WHERE tenant_id = $1`,
            [tenant.id],
          );
          const user = uRes.rows[0] ?? null;
          const policy = pRes.rows[0] ?? {
            mfa_required: true,
            session_idle_seconds: cfg.session.idleSeconds,
            session_absolute_seconds: cfg.session.absoluteSeconds,
          };
          let hasConfirmedMfa = false;
          if (user) {
            const mRes = await db.query<{ exists: boolean }>(
              `SELECT EXISTS (
                 SELECT 1 FROM mfa_enrollments
                  WHERE tenant_id = $1 AND user_id = $2 AND confirmed_at IS NOT NULL
               ) AS exists`,
              [tenant.id, user.id],
            );
            hasConfirmedMfa = mRes.rows[0]?.exists === true;
          }
          return { user, policy, hasConfirmedMfa };
        });

        const { user, policy, hasConfirmedMfa } = lookup;

        if (!user) {
          await verifyPassword(dummyHash, password);
          await recordAudit(tenant.id, {
            action: "auth.login.failure",
            resourceType: "user",
            outcome: "failure",
            ip,
            userAgent: ua,
            metadata: { reason: "unknown_user" satisfies LoginFailureReason },
          }).catch(() => {});
          throw invalidCredentials();
        }

        if (user.status !== "active" || !user.password_hash) {
          await verifyPassword(dummyHash, password);
          await recordAudit(tenant.id, {
            actorUserId: user.id,
            action: "auth.login.failure",
            resourceType: "user",
            resourceId: user.id,
            outcome: "failure",
            ip,
            userAgent: ua,
            metadata: { reason: "not_active" satisfies LoginFailureReason },
          }).catch(() => {});
          throw invalidCredentials();
        }

        // Reserve the attempt BEFORE verifying. This one statement both checks the lock and
        // counts the attempt, so concurrent guesses cannot all slip past the limit. It also
        // refuses a password that is being treated as compromised (ten wrong second-factor
        // attempts in a row): that password opens nothing until it is reset by email.
        const reservation = await reserveAuthAttempt(tenant.id, user.id, cfg.rateLimits, clock());
        if (!reservation.reserved) {
          await verifyPassword(dummyHash, password);
          await recordAudit(tenant.id, {
            actorUserId: user.id,
            action: "auth.login.failure",
            resourceType: "user",
            resourceId: user.id,
            outcome: "failure",
            ip,
            userAgent: ua,
            metadata: { reason: reservation.reason satisfies LoginFailureReason },
          }).catch(() => {});
          throw invalidCredentials();
        }

        // The hash this request verifies against. It was read with no lock held.
        const verifiedHash: string = user.password_hash;

        // A wrong password: count it, lock if due, record it, give the one answer.
        const rejectBadPassword = async (): Promise<never> => {
          const lockInfo = await recordAuthFailure(tenant.id, user.id, cfg.rateLimits, clock(), "password");

          await recordAudit(tenant.id, {
            actorUserId: user.id,
            action: "auth.login.failure",
            resourceType: "user",
            resourceId: user.id,
            outcome: "failure",
            ip,
            userAgent: ua,
            metadata: { reason: "bad_password" satisfies LoginFailureReason },
          }).catch(() => {});

          if (lockInfo.lockedSeconds !== null) {
            await recordAudit(tenant.id, {
              actorUserId: user.id,
              action: "auth.lockout",
              resourceType: "user",
              resourceId: user.id,
              outcome: "failure",
              ip,
              userAgent: ua,
              metadata: { lock_seconds: lockInfo.lockedSeconds },
            }).catch(() => {});
          }

          throw invalidCredentials();
        };

        const ok = await verifyPassword(verifiedHash, password);
        if (!ok) await rejectBadPassword();

        const updatedHash = needsRehash(verifiedHash, cfg.argon2)
          ? await hashPassword(password, cfg.argon2)
          : null;

        // First statement of the transaction that completes the password step. The password was
        // checked against a hash read a moment ago; a reset or a change may have finished since.
        // Take the user's row lock (so nothing can change the password from here to the commit)
        // and go on only if that same hash is still the account's password and the account is
        // still active. Without this, a login that overlaps a password reset gets a session the
        // reset could not revoke, and a pending rehash puts the old password back.
        const stillTheSameAccount = async (db: PoolClient): Promise<void> => {
          const cur = (await db.query<{ status: string; password_hash: string | null }>(
            "SELECT status, password_hash FROM users WHERE id = $1 AND tenant_id = $2 FOR NO KEY UPDATE",
            [user.id, tenant.id],
          )).rows[0];
          if (!cur || cur.status !== "active") throw new LoginOvertaken("not_active");
          if (cur.password_hash !== verifiedHash) throw new LoginOvertaken("bad_password");
        };
        // The transaction has rolled back; the refusal is recorded after it, like any other.
        const overtaken = async (err: unknown): Promise<never> => {
          if (!(err instanceof LoginOvertaken)) throw err;
          if (err.reason === "bad_password") return rejectBadPassword();
          await recordAudit(tenant.id, {
            actorUserId: user.id,
            action: "auth.login.failure",
            resourceType: "user",
            resourceId: user.id,
            outcome: "failure",
            ip,
            userAgent: ua,
            metadata: { reason: "not_active" satisfies LoginFailureReason },
          }).catch(() => {});
          throw invalidCredentials();
        };

        if (hasConfirmedMfa) {
          // The password is right, but this account has a second factor: NO session yet.
          // Neither failure count is cleared here, only when the second factor succeeds;
          // otherwise knowing the password would reset the count between code guesses.
          // Only this request's own reservation is given back.
          const now = clock();
          const challenge = await withTenant(tenant.id, async (db) => {
            await stillTheSameAccount(db);
            if (updatedHash) {
              await db.query(
                "UPDATE users SET password_hash = $1, updated_at = now() WHERE id = $2 AND tenant_id = $3",
                [updatedHash, user.id, tenant.id],
              );
            }
            await releaseAuthAttemptInTx(db, tenant.id, user.id);
            const c = await createLoginChallenge(db, {
              tenantId: tenant.id,
              userId: user.id,
              ip,
              expiresAt: new Date(now.getTime() + cfg.session.mfaChallengeTtlSeconds * 1000),
              maxAttempts: cfg.session.mfaChallengeMaxAttempts,
            });
            await auditInTx(db, tenant.id, {
              actorUserId: user.id,
              action: "auth.mfa.challenge",
              resourceType: "mfa_challenge",
              resourceId: c.id,
              outcome: "success",
              ip,
              userAgent: ua,
            });
            return c;
          }).catch(overtaken);

          reply.header(
            "Set-Cookie",
            mfaCookieHeader(cfg.session.mfaCookieName, challenge.rawToken, cfg.session.mfaChallengeTtlSeconds),
          );
          return reply.status(200).send({ status: "mfa_required" });
        }

        // No second factor. Where one is required, by the organisation's policy or of this
        // account after an owner recovery, the session can only enroll.
        const scope = policy.mfa_required || user.must_enroll ? "enroll_only" : "full";

        const created = await withTenant(tenant.id, async (db) => {
          await stillTheSameAccount(db);
          await clearAuthFailuresInTx(db, tenant.id, user.id);
          await db.query(
            `UPDATE users
                SET last_login_at = now(),
                    password_hash = COALESCE($1, password_hash),
                    updated_at = now()
              WHERE id = $2 AND tenant_id = $3`,
            [updatedHash, user.id, tenant.id],
          );

          const session = await createSession(db, {
            tenantId: tenant.id,
            userId: user.id,
            scope,
            authMethods: ["pwd"],
            mfaVerifiedAt: null,
            passwordVerifiedAt: clock(),
            ip,
            userAgent: ua,
            policy,
          });

          await auditInTx(db, tenant.id, {
            actorUserId: user.id,
            action: "auth.login.success",
            resourceType: "session",
            resourceId: session.id,
            outcome: "success",
            ip,
            userAgent: ua,
            metadata: { scope },
          });

          return session;
        }).catch(overtaken);

        reply.header("Set-Cookie", sessionCookieHeader(cfg.session.cookieName, created.rawToken));
        return reply.status(200).send({
          status: "authenticated",
          session: {
            scope,
            idle_expires_at: created.idleExpiresAt.toISOString(),
            absolute_expires_at: created.absoluteExpiresAt.toISOString(),
          },
        });
      },
    );

    app.post("/auth/logout", async (req, reply) => {
      const ip = clientIp(req);
      const ua = clientUserAgent(req);

      await runWithAuth(req, cfg, { csrf: true, allowEnrollOnly: true }, async (ctx, db) => {
        await db.query(
          `UPDATE sessions
              SET revoked_at = now(), revoked_reason = 'logout'
            WHERE id = $1 AND tenant_id = $2`,
          [ctx.sessionId, ctx.tenantId],
        );
        await auditInTx(db, ctx.tenantId, {
          actorUserId: ctx.userId,
          action: "auth.logout",
          resourceType: "session",
          resourceId: ctx.sessionId,
          outcome: "success",
          ip,
          userAgent: ua,
        });
      });

      reply.header("Set-Cookie", clearSessionCookieHeader(cfg.session.cookieName));
      return reply.status(204).send();
    });
  };
}
