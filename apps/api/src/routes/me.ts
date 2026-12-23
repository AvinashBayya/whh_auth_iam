import type { FastifyPluginAsyncZod } from "fastify-type-provider-zod";
import type { AppConfig } from "../../../../packages/core/src/config.ts";
import { auditInTx } from "../db/tenant-db.ts";
import { computeCsrfToken } from "../http/cookies.ts";
import { notFound } from "../http/errors.ts";
import { clientIp, clientUserAgent, runWithAuth } from "../http/guards.ts";
import { uuidParamsSchema } from "../http/schemas.ts";

export function meRoutes(cfg: AppConfig): FastifyPluginAsyncZod {
  // eslint-disable-next-line @typescript-eslint/require-await -- Fastify's async plugin form; it only registers routes
  return async (app) => {
    app.get("/me", async (req, reply) => {
      const payload = await runWithAuth(req, cfg, { allowEnrollOnly: true }, async (ctx, db) => {
        const uRes = await db.query<{ email: string; role: string; status: string }>(
          "SELECT email, role, status FROM users WHERE id = $1 AND tenant_id = $2",
          [ctx.userId, ctx.tenantId],
        );
        const tRes = await db.query<{ id: string; slug: string; name: string }>(
          "SELECT id, slug, name FROM tenants WHERE id = $1",
          [ctx.tenantId],
        );
        const user = uRes.rows[0];
        const tenant = tRes.rows[0];
        return {
          user: { id: ctx.userId, email: user.email, role: user.role, status: user.status },
          tenant: { id: tenant.id, slug: tenant.slug, name: tenant.name },
          session: {
            id: ctx.sessionId,
            scope: ctx.scope,
            auth_time: ctx.authTime.toISOString(),
            idle_expires_at: ctx.idleExpiresAt.toISOString(),
            absolute_expires_at: ctx.absoluteExpiresAt.toISOString(),
            mfa_verified_at: ctx.mfaVerifiedAt ? ctx.mfaVerifiedAt.toISOString() : null,
          },
          csrf_token: computeCsrfToken(cfg.keys.csrfSecret, ctx.sessionId),
        };
      });
      return reply.status(200).send(payload);
    });

    app.get("/me/sessions", async (req, reply) => {
      const sessions = await runWithAuth(req, cfg, {}, async (ctx, db) => {
        const res = await db.query<{
          id: string;
          created_at: Date;
          last_seen_at: Date;
          ip: string | null;
          user_agent: string | null;
        }>(
          `SELECT id, created_at, last_seen_at, host(ip) AS ip, user_agent
             FROM sessions
            WHERE tenant_id = $1
              AND user_id = $2
              AND revoked_at IS NULL
              AND idle_expires_at > now()
              AND absolute_expires_at > now()
            ORDER BY created_at DESC, id DESC`,
          [ctx.tenantId, ctx.userId],
        );
        return res.rows.map((r) => ({
          id: r.id,
          current: r.id === ctx.sessionId,
          created_at: r.created_at.toISOString(),
          last_seen_at: r.last_seen_at.toISOString(),
          ip: r.ip,
          user_agent: r.user_agent,
        }));
      });
      return reply.status(200).send({ sessions });
    });

    app.delete(
      "/me/sessions/:id",
      { schema: { params: uuidParamsSchema } },
      async (req, reply) => {
        const ip = clientIp(req);
        const ua = clientUserAgent(req);

        await runWithAuth(req, cfg, { csrf: true }, async (ctx, db) => {
          const upd = await db.query(
            `UPDATE sessions
                SET revoked_at = now(), revoked_reason = 'user_revoked'
              WHERE id = $1 AND tenant_id = $2 AND user_id = $3 AND revoked_at IS NULL
             RETURNING id`,
            [req.params.id, ctx.tenantId, ctx.userId],
          );
          if (upd.rowCount !== 1) {
            throw notFound();
          }
          await auditInTx(db, ctx.tenantId, {
            actorUserId: ctx.userId,
            action: "session.revoked",
            resourceType: "session",
            resourceId: req.params.id,
            outcome: "success",
            ip,
            userAgent: ua,
          });
        });

        return reply.status(204).send();
      },
    );
  };
}
