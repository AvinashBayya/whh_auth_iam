import { randomBytes, randomUUID } from "node:crypto";
import type { FastifyPluginAsyncZod } from "fastify-type-provider-zod";
import type { AppConfig } from "../../../../packages/core/src/config.ts";
import { hashToken } from "../db/auth-context.ts";
import { auditInTx, findTenantBySlug, rateLimitHit, withTenant } from "../db/tenant-db.ts";
import type { FullMailer } from "../email/mailer.ts";
import { alreadyMember, invalidToken, notFound, quotaExceeded, rateLimited, weakPassword } from "../http/errors.ts";
import {
  clientIp, clientUserAgent, confirmCurrentPassword, PRIVILEGED_ROLES, requireAllowedOrigin, requireFreshCheck,
  runWithAuth, settleFailures, sha256Hex,
} from "../http/guards.ts";
import {
  createInvitationBodySchema,
  pathSlugParamsSchema,
  uuidParamsSchema,
  verifyBodySchema,
} from "../http/schemas.ts";
import type { Clock } from "../security/clock.ts";
import { hashPassword, validatePasswordPolicy } from "../security/passwords.ts";

export type InvitationDeps = {
  config: AppConfig;
  mailer: FullMailer;
  blocklist: ReadonlySet<string>;
  dummyHash: string;
  clock: Clock;
};

export function invitationRoutes(deps: InvitationDeps): FastifyPluginAsyncZod {
  const { config: cfg, mailer, blocklist, clock } = deps;

  return async (app) => {
    app.post(
      "/invitations",
      { schema: { body: createInvitationBodySchema } },
      async (req, reply) => {
        const ip = clientIp(req);
        const ua = clientUserAgent(req);
        const normalizedEmail = req.body.email.toLowerCase();
        const role = req.body.role;
        const rawToken = randomBytes(32).toString("base64url");
        const tokenHash = hashToken(rawToken);
        const currentPassword = req.body.current_password;

        const created = await settleFailures(req, deps, async () => {
          // A password sent with the request is verified first, like a login password, in its
          // own transactions. When it is right, this session's password check is fresh.
          if (currentPassword !== undefined) {
            await confirmCurrentPassword(req, deps, { permission: "user:invite" }, currentPassword, "user.invited");
          }

          return runWithAuth(
            req,
            cfg,
            {
              csrf: true,
              permission: "user:invite",
              rateLimit: (ctx) => ({
                key: `invites:tenant:${ctx.tenantId}`,
                windowSeconds: 3600,
                max: cfg.rateLimits.invitesPerTenantPerHour,
              }),
            },
            async (ctx, db) => {
              // An administrator can invite people and reset other people's second factors, so
              // creating one is a sensitive action (contract 2.6): fresh step-up, or, for an
              // inviter who has no second factor to check, a fresh password check on this session.
              // Before anything is read or written.
              if (PRIVILEGED_ROLES.has(role)) await requireFreshCheck(db, ctx, cfg, clock(), "user.invited");

              // Serialize quota checks per tenant.
              await db.query("SELECT tenant_id FROM tenant_policies WHERE tenant_id = $1 FOR UPDATE", [ctx.tenantId]);

              const existingUser = await db.query(
                "SELECT id FROM users WHERE tenant_id = $1 AND email = $2",
                [ctx.tenantId, normalizedEmail],
              );
              if (existingUser.rowCount && existingUser.rowCount > 0) {
                throw alreadyMember();
              }

              // Replace any prior unaccepted invitation for the same email.
              await db.query(
                "DELETE FROM invitations WHERE tenant_id = $1 AND email = $2 AND accepted_at IS NULL",
                [ctx.tenantId, normalizedEmail],
              );

              const activeUsersRes = await db.query<{ n: string }>(
                "SELECT count(*) AS n FROM users WHERE tenant_id = $1 AND status = 'active'",
                [ctx.tenantId],
              );
              const pendingInvitesRes = await db.query<{ n: string }>(
                "SELECT count(*) AS n FROM invitations WHERE tenant_id = $1 AND accepted_at IS NULL AND expires_at > now()",
                [ctx.tenantId],
              );
              const totalSlots = Number(activeUsersRes.rows[0].n) + Number(pendingInvitesRes.rows[0].n);
              if (totalSlots >= cfg.quotas.users) {
                throw quotaExceeded();
              }

              const invRes = await db.query<{ id: string; email: string; role: string; expires_at: Date }>(
                `INSERT INTO invitations (tenant_id, email, role, token_hash, invited_by, expires_at)
                 VALUES ($1, $2, $3, $4, $5, now() + interval '7 days')
                 RETURNING id, email, role, expires_at`,
                [ctx.tenantId, normalizedEmail, role, tokenHash, ctx.userId],
              );
              const inv = invRes.rows[0];

              const tRes = await db.query<{ slug: string; name: string }>(
                "SELECT slug, name FROM tenants WHERE id = $1",
                [ctx.tenantId],
              );
              const tenant = tRes.rows[0];

              await auditInTx(db, ctx.tenantId, {
                actorUserId: ctx.userId,
                action: "user.invited",
                resourceType: "invitation",
                resourceId: inv.id,
                outcome: "success",
                ip,
                userAgent: ua,
                metadata: { role },
              });

              return { inv, tenant };
            },
          );
        });

        await mailer.sendInvitation(
          created.inv.email,
          created.tenant.slug,
          created.tenant.name,
          created.inv.role,
          rawToken,
        );

        return reply.status(201).send({
          invitation: {
            id: created.inv.id,
            email: created.inv.email,
            role: created.inv.role,
            expires_at: created.inv.expires_at.toISOString(),
          },
        });
      },
    );

    app.get("/invitations", async (req, reply) => {
      const invitations = await runWithAuth(
        req,
        cfg,
        { permission: "user:invite" },
        async (ctx, db) => {
          const res = await db.query<{
            id: string;
            email: string;
            role: string;
            expires_at: Date;
            created_at: Date;
          }>(
            `SELECT id, email, role, expires_at, created_at
               FROM invitations
              WHERE tenant_id = $1 AND accepted_at IS NULL AND expires_at > now()
              ORDER BY created_at DESC, id DESC`,
            [ctx.tenantId],
          );
          return res.rows.map((r) => ({
            id: r.id,
            email: r.email,
            role: r.role,
            expires_at: r.expires_at.toISOString(),
            created_at: r.created_at.toISOString(),
          }));
        },
      );
      return reply.status(200).send({ invitations });
    });

    app.delete(
      "/invitations/:id",
      { schema: { params: uuidParamsSchema } },
      async (req, reply) => {
        const ip = clientIp(req);
        const ua = clientUserAgent(req);

        await runWithAuth(
          req,
          cfg,
          { csrf: true, permission: "user:invite" },
          async (ctx, db) => {
            const del = await db.query(
              `DELETE FROM invitations
                WHERE id = $1 AND tenant_id = $2 AND accepted_at IS NULL
               RETURNING id`,
              [req.params.id, ctx.tenantId],
            );
            if (del.rowCount !== 1) {
              throw notFound();
            }
            await auditInTx(db, ctx.tenantId, {
              actorUserId: ctx.userId,
              action: "user.invitation.cancelled",
              resourceType: "invitation",
              resourceId: req.params.id,
              outcome: "success",
              ip,
              userAgent: ua,
            });
          },
        );

        return reply.status(204).send();
      },
    );

    app.post(
      "/t/:slug/invitations/accept",
      { schema: { params: pathSlugParamsSchema, body: verifyBodySchema } },
      async (req, reply) => {
        requireAllowedOrigin(req, cfg);

        const ip = clientIp(req);
        const ua = clientUserAgent(req);
        const ipKey = `redeem:ip:${sha256Hex(ip ?? "unknown")}`;
        if (!(await rateLimitHit(ipKey, 60, cfg.rateLimits.loginPerIpPerMin))) {
          throw rateLimited(60);
        }

        const tenant = await findTenantBySlug(req.params.slug);
        if (!tenant || tenant.status !== "active") {
          throw invalidToken();
        }

        const { token, password } = req.body;
        const tokenHash = hashToken(token);

        await withTenant(tenant.id, async (db) => {
          const invRes = await db.query<{
            id: string;
            email: string;
            role: string;
            expires_at: Date;
            accepted_at: Date | null;
          }>(
            `SELECT id, email, role, expires_at, accepted_at
               FROM invitations
              WHERE tenant_id = $1 AND token_hash = $2
              FOR UPDATE`,
            [tenant.id, tokenHash],
          );
          const inv = invRes.rows[0];
          if (!inv || inv.accepted_at !== null || inv.expires_at.getTime() <= Date.now()) {
            throw invalidToken();
          }

          const policyFailure = validatePasswordPolicy(
            password,
            { email: inv.email, slug: tenant.slug, orgName: tenant.name },
            blocklist,
          );
          if (policyFailure) {
            throw weakPassword(policyFailure);
          }

          const pwHash = await hashPassword(password, cfg.argon2);
          const userId = randomUUID();

          const upd = await db.query(
            `UPDATE invitations
                SET accepted_at = now()
              WHERE id = $1 AND tenant_id = $2 AND accepted_at IS NULL`,
            [inv.id, tenant.id],
          );
          if (upd.rowCount !== 1) {
            throw invalidToken();
          }

          await db.query(
            `INSERT INTO users (id, tenant_id, email, email_verified_at, password_hash, role, status)
             VALUES ($1, $2, $3, now(), $4, $5, 'active')`,
            [userId, tenant.id, inv.email.toLowerCase(), pwHash, inv.role],
          );

          await auditInTx(db, tenant.id, {
            actorUserId: userId,
            action: "user.activated",
            resourceType: "user",
            resourceId: userId,
            outcome: "success",
            ip,
            userAgent: ua,
          });
        });

        return reply.status(200).send({ status: "accepted" });
      },
    );
  };
}
