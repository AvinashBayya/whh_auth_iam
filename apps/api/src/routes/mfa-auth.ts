// Second factor at login (POST /t/{slug}/auth/mfa/verify) and step-up (POST /auth/step-up), each with
// a route that says what the account can use. Contract: docs/api/stage-2-contract.md sections 4 and
// 5, docs/api/stage-4a-contract.md section 4.
import type { FastifyPluginAsyncZod } from "fastify-type-provider-zod";
import type { AppConfig } from "../../../../packages/core/src/config.ts";
import type { FullMailer } from "../email/mailer.ts";
import { limitSecondFactorByAddress, secondFactorLogin, secondFactorOptions } from "../flows/mfa-login.ts";
import { stepUp, stepUpOptions } from "../flows/step-up.ts";
import { clearCookieHeader, parseCookie, sessionCookieHeader } from "../http/cookies.ts";
import { requireAllowedOrigin } from "../http/guards.ts";
import { mfaVerifyBodySchema, pathSlugParamsSchema, stepUpBodySchema } from "../http/schemas.ts";
import type { Clock } from "../security/clock.ts";

export type MfaAuthDeps = { config: AppConfig; mailer: FullMailer; clock: Clock };

export function mfaAuthRoutes(deps: MfaAuthDeps): FastifyPluginAsyncZod {
  const { config: cfg } = deps;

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

    app.post("/t/:slug/auth/mfa/options", { schema: { params: pathSlugParamsSchema } }, async (req, reply) => {
      requireAllowedOrigin(req, cfg);
      await limitSecondFactorByAddress(req, cfg);
      return reply.status(200).send(await secondFactorOptions(req, deps, {
        slug: req.params.slug, challengeToken: parseCookie(req.headers.cookie, cfg.session.mfaCookieName),
      }));
    });

    app.post("/auth/step-up/options", async (req, reply) => reply.status(200).send(await stepUpOptions(req, deps, true)));

    app.post("/auth/step-up", { schema: { body: stepUpBodySchema } }, async (req, reply) => {
      const verifiedAt = await stepUp(req, deps, { ...req.body, csrf: true });
      return reply.status(200).send({ status: "verified", mfa_verified_at: verifiedAt.toISOString() });
    });
  };
}
