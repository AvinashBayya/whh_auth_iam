import type { FastifyPluginAsyncZod } from "fastify-type-provider-zod";
import type { AppConfig } from "../../../../packages/core/src/config.ts";
import { passwordLogin } from "../flows/login.ts";
import { clearCookieHeader, mfaCookieHeader, sessionCookieHeader } from "../http/cookies.ts";
import { auditInTx } from "../db/tenant-db.ts";
import { clientIp, clientUserAgent, requireAllowedOrigin, runWithAuth } from "../http/guards.ts";
import { loginBodySchema, pathSlugParamsSchema } from "../http/schemas.ts";
import type { Clock } from "../security/clock.ts";

export type AuthDeps = {
  config: AppConfig;
  dummyHash: string;
  clock: Clock;
};

export function authRoutes(deps: AuthDeps): FastifyPluginAsyncZod {
  const { config: cfg } = deps;

  // eslint-disable-next-line @typescript-eslint/require-await -- Fastify's async plugin form; it only registers routes
  return async (app) => {
    app.post(
      "/t/:slug/auth/login",
      { schema: { params: pathSlugParamsSchema, body: loginBodySchema } },
      async (req, reply) => {
        requireAllowedOrigin(req, cfg);
        const outcome = await passwordLogin(req, deps, { slug: req.params.slug, email: req.body.email, password: req.body.password });
        if (outcome.kind === "mfa_required") {
          reply.header(
            "Set-Cookie",
            mfaCookieHeader(cfg.session.mfaCookieName, outcome.challengeToken, cfg.session.mfaChallengeTtlSeconds),
          );
          return reply.status(200).send({ status: "mfa_required" });
        }
        const { session: created, scope } = outcome;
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

      reply.header("Set-Cookie", clearCookieHeader(cfg.session.cookieName));
      return reply.status(204).send();
    });
  };
}
