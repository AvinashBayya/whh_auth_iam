import { randomBytes, randomUUID } from "node:crypto";
import type { FastifyPluginAsyncZod } from "fastify-type-provider-zod";
import type { AppConfig } from "../../../../packages/core/src/config.ts";
import { hashToken } from "../db/auth-context.ts";
import { auditInTx, findTenantBySlug, rateLimitHit, withTenant } from "../db/tenant-db.ts";
import type { Mailer } from "../email/mailer.ts";
import { invalidToken, notFound, rateLimited, slugTaken, weakPassword } from "../http/errors.ts";
import { clientIp, clientUserAgent, requireAllowedOrigin, sha256Hex } from "../http/guards.ts";
import { pathSlugParamsSchema, signupBodySchema, verifyBodySchema } from "../http/schemas.ts";
import { hashPassword, validatePasswordPolicy } from "../security/passwords.ts";

export type SignupDeps = {
  config: AppConfig;
  mailer: Mailer;
  blocklist: ReadonlySet<string>;
};

class TokenAuditError extends Error {
  userId: string;
  tokenId: string;
  reason: "used" | "expired";

  constructor(userId: string, tokenId: string, reason: "used" | "expired") {
    super("invalid_token");
    this.userId = userId;
    this.tokenId = tokenId;
    this.reason = reason;
  }
}

export function signupRoutes(deps: SignupDeps): FastifyPluginAsyncZod {
  const { config: cfg, mailer, blocklist } = deps;

  return async (app) => {
    app.post(
      "/signup",
      { schema: { body: signupBodySchema } },
      async (req, reply) => {
        if (cfg.deploymentMode !== "hosted") throw notFound();
        requireAllowedOrigin(req, cfg);

        const ip = clientIp(req);
        const ua = clientUserAgent(req);
        const ipKey = `signup:ip:${sha256Hex(ip ?? "unknown")}`;
        if (!(await rateLimitHit(ipKey, 3600, cfg.rateLimits.signupPerIpPerHour))) {
          throw rateLimited(3600);
        }

        const { org_name: orgName, slug, email } = req.body;
        const normalizedEmail = email.toLowerCase();
        const tenantId = randomUUID();
        const ownerId = randomUUID();
        const rawToken = randomBytes(32).toString("base64url");
        const tokenHash = hashToken(rawToken);

        try {
          await withTenant(tenantId, async (db) => {
            await db.query(
              "INSERT INTO tenants (id, slug, name, status) VALUES ($1, $2, $3, 'pending')",
              [tenantId, slug, orgName],
            );
            await db.query("INSERT INTO tenant_policies (tenant_id) VALUES ($1)", [tenantId]);
            await db.query(
              "INSERT INTO users (id, tenant_id, email, role, status) VALUES ($1, $2, $3, 'owner', 'invited')",
              [ownerId, tenantId, normalizedEmail],
            );
            await db.query(
              `INSERT INTO email_verification_tokens (tenant_id, user_id, token_hash, expires_at)
               VALUES ($1, $2, $3, now() + interval '24 hours')`,
              [tenantId, ownerId, tokenHash],
            );
            await auditInTx(db, tenantId, {
              actorUserId: ownerId,
              action: "tenant.created",
              resourceType: "tenant",
              resourceId: tenantId,
              outcome: "success",
              ip,
              userAgent: ua,
              metadata: { slug },
            });
          });
        } catch (err) {
          const pgErr = err as { code?: string };
          if (pgErr.code === "23505") {
            throw slugTaken();
          }
          throw err;
        }

        await mailer.sendVerification(normalizedEmail, slug, rawToken);
        return reply.status(202).send({ status: "verification_sent" });
      },
    );

    const verifyHandler = (mode: "hosted" | "local"): FastifyPluginAsyncZod => async (app) => {
      const path = mode === "hosted" ? "/t/:slug/signup/verify" : "/t/:slug/setup/verify";
      app.post(
        path,
        { schema: { params: pathSlugParamsSchema, body: verifyBodySchema } },
        async (req, reply) => {
          if (cfg.deploymentMode !== mode) throw notFound();
          requireAllowedOrigin(req, cfg);

          const ip = clientIp(req);
          const ua = clientUserAgent(req);
          const ipKey = `redeem:ip:${sha256Hex(ip ?? "unknown")}`;
          if (!(await rateLimitHit(ipKey, 60, cfg.rateLimits.loginPerIpPerMin))) {
            throw rateLimited(60);
          }

          const tenant = await findTenantBySlug(req.params.slug);
          if (!tenant || tenant.status === "suspended" || tenant.status === "deleted") {
            throw invalidToken();
          }

          const { token, password } = req.body;
          const tokenHash = hashToken(token);

          try {
            await withTenant(
              tenant.id,
              async (db) => {
                const tokRes = await db.query<{
                  id: string;
                  user_id: string;
                  expires_at: Date;
                  used_at: Date | null;
                  email: string;
                }>(
                  `SELECT evt.id, evt.user_id, evt.expires_at, evt.used_at, u.email
                     FROM email_verification_tokens evt
                     JOIN users u ON u.tenant_id = evt.tenant_id AND u.id = evt.user_id
                    WHERE evt.tenant_id = $1 AND evt.token_hash = $2
                    FOR UPDATE OF evt`,
                  [tenant.id, tokenHash],
                );
                const row = tokRes.rows[0];
                if (!row) {
                  throw invalidToken();
                }
                if (row.used_at !== null) {
                  throw new TokenAuditError(row.user_id, row.id, "used");
                }
                if (row.expires_at.getTime() <= Date.now()) {
                  throw new TokenAuditError(row.user_id, row.id, "expired");
                }

                const policyFailure = validatePasswordPolicy(
                  password,
                  { email: row.email, slug: tenant.slug, orgName: tenant.name },
                  blocklist,
                );
                if (policyFailure) {
                  throw weakPassword(policyFailure);
                }

                const pwHash = await hashPassword(password, cfg.argon2);

                const updated = await db.query(
                  `UPDATE email_verification_tokens
                      SET used_at = now()
                    WHERE id = $1 AND tenant_id = $2 AND used_at IS NULL`,
                  [row.id, tenant.id],
                );
                if (updated.rowCount !== 1) {
                  throw new TokenAuditError(row.user_id, row.id, "used");
                }

                await db.query(
                  `UPDATE users
                      SET password_hash = $1, email_verified_at = now(), status = 'active', updated_at = now()
                    WHERE id = $2 AND tenant_id = $3`,
                  [pwHash, row.user_id, tenant.id],
                );
                await db.query("UPDATE tenants SET status = 'active' WHERE id = $1", [tenant.id]);

                await auditInTx(db, tenant.id, {
                  actorUserId: row.user_id,
                  action: "user.activated",
                  resourceType: "user",
                  resourceId: row.user_id,
                  outcome: "success",
                  ip,
                  userAgent: ua,
                });
              },
              {
                auditOnFailure: (err) => {
                  if (err instanceof TokenAuditError) {
                    return {
                      actorUserId: err.userId,
                      action: "signup.verify",
                      resourceType: "email_verification_token",
                      resourceId: err.tokenId,
                      outcome: "failure",
                      ip,
                      userAgent: ua,
                      metadata: { reason: err.reason },
                    };
                  }
                  return null;
                },
              },
            );
          } catch (err) {
            if (err instanceof TokenAuditError) {
              throw invalidToken();
            }
            throw err;
          }

          return reply.status(200).send({ status: "verified" });
        },
      );
    };

    await app.register(verifyHandler("hosted"));
    await app.register(verifyHandler("local"));
  };
}
