import { randomBytes, randomUUID } from "node:crypto";
import type { FastifyPluginAsyncZod } from "fastify-type-provider-zod";
import type { AppConfig } from "../../../../packages/core/src/config.ts";
import { hashToken } from "../db/auth-context.ts";
import { auditInTx, findTenantBySlug, rateLimitHit, recordAudit, withTenant } from "../db/tenant-db.ts";
import { clearSessionCookieHeader, sessionCookieHeader } from "../http/cookies.ts";
import { invalidCredentials, rateLimited } from "../http/errors.ts";
import { clientIp, clientUserAgent, requireAllowedOrigin, runWithAuth, sha256Hex } from "../http/guards.ts";
import { loginBodySchema, pathSlugParamsSchema } from "../http/schemas.ts";
import { hashPassword, needsRehash, verifyPassword } from "../security/passwords.ts";

export type AuthDeps = {
  config: AppConfig;
  dummyHash: string;
};

type LoginFailureReason = "unknown_user" | "bad_password" | "locked" | "not_active";

export function authRoutes(deps: AuthDeps): FastifyPluginAsyncZod {
  const { config: cfg, dummyHash } = deps;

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

        // Phase 1: read user & policy in a tenant transaction, verify password (never holding a DB connection open across Argon2id? Wait: verify runs fast, or read-first then write).
        const lookup = await withTenant(tenant.id, async (db) => {
          const uRes = await db.query<{
            id: string;
            password_hash: string | null;
            status: string;
            failed_login_count: number;
            locked_until: Date | null;
          }>(
            `SELECT id, password_hash, status, failed_login_count, locked_until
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

        if (user.locked_until && user.locked_until.getTime() > Date.now()) {
          await verifyPassword(dummyHash, password);
          await recordAudit(tenant.id, {
            actorUserId: user.id,
            action: "auth.login.failure",
            resourceType: "user",
            resourceId: user.id,
            outcome: "failure",
            ip,
            userAgent: ua,
            metadata: { reason: "locked" satisfies LoginFailureReason },
          }).catch(() => {});
          throw invalidCredentials();
        }

        const ok = await verifyPassword(user.password_hash, password);
        if (!ok) {
          const acctKey = `login:acct:${tenant.id}:${sha256Hex(normalizedEmail)}`;
          const withinLimit = await rateLimitHit(
            acctKey,
            cfg.rateLimits.loginWindowSeconds,
            cfg.rateLimits.loginFailsPerAccount - 1,
          );
          const shouldLock = !withinLimit;
          const lockInfo = await withTenant(tenant.id, async (db) => {
            const upd = await db.query<{ failed_login_count: number }>(
              `UPDATE users
                  SET failed_login_count = failed_login_count + 1, updated_at = now()
                WHERE id = $1 AND tenant_id = $2
               RETURNING failed_login_count`,
              [user.id, tenant.id],
            );
            const fails = upd.rows[0]?.failed_login_count ?? 1;
            let lockedSeconds: number | null = null;
            if (shouldLock) {
              const lockOrdinal = Math.max(0, Math.floor((fails - 1) / cfg.rateLimits.loginFailsPerAccount));
              lockedSeconds = Math.min(900 * 2 ** lockOrdinal, 86400);
              await db.query(
                `UPDATE users
                    SET locked_until = now() + make_interval(secs => $1), updated_at = now()
                  WHERE id = $2 AND tenant_id = $3`,
                [lockedSeconds, user.id, tenant.id],
              );
            }
            return { lockedSeconds };
          });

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
        }

        const updatedHash = needsRehash(user.password_hash, cfg.argon2)
          ? await hashPassword(password, cfg.argon2)
          : null;

        const rawSessionToken = randomBytes(32).toString("base64url");
        const sessionTokenHash = hashToken(rawSessionToken);
        const sessionId = randomUUID();
        const scope = policy.mfa_required && !hasConfirmedMfa ? "enroll_only" : "full";

        const created = await withTenant(tenant.id, async (db) => {
          await db.query(
            `UPDATE users
                SET failed_login_count = 0,
                    locked_until = NULL,
                    last_login_at = now(),
                    password_hash = COALESCE($1, password_hash),
                    updated_at = now()
              WHERE id = $2 AND tenant_id = $3`,
            [updatedHash, user.id, tenant.id],
          );

          const ins = await db.query<{ idle_expires_at: Date; absolute_expires_at: Date }>(
            `INSERT INTO sessions (
               id, tenant_id, user_id, token_hash, scope,
               idle_expires_at, absolute_expires_at, auth_methods, ip, user_agent
             )
             VALUES (
               $1, $2, $3, $4, $5,
               now() + make_interval(secs => $6),
               now() + make_interval(secs => $7),
               ARRAY['pwd']::text[], $8, $9
             )
             RETURNING idle_expires_at, absolute_expires_at`,
            [
              sessionId,
              tenant.id,
              user.id,
              sessionTokenHash,
              scope,
              policy.session_idle_seconds,
              policy.session_absolute_seconds,
              ip,
              ua,
            ],
          );

          await auditInTx(db, tenant.id, {
            actorUserId: user.id,
            action: "auth.login.success",
            resourceType: "session",
            resourceId: sessionId,
            outcome: "success",
            ip,
            userAgent: ua,
            metadata: { scope },
          });

          return ins.rows[0];
        });

        reply.header("Set-Cookie", sessionCookieHeader(cfg.session.cookieName, rawSessionToken));
        return reply.status(200).send({
          status: "authenticated",
          session: {
            scope,
            idle_expires_at: created.idle_expires_at.toISOString(),
            absolute_expires_at: created.absolute_expires_at.toISOString(),
          },
        });
      },
    );

    app.post("/auth/logout", async (req, reply) => {
      const ip = clientIp(req);
      const ua = clientUserAgent(req);

      await runWithAuth(req, cfg, { csrf: true }, async (ctx, db) => {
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
