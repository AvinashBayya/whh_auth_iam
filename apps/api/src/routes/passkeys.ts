// A user's own passkeys on the JSON API. Contract: docs/api/stage-4a-contract.md section 3.
import type { FastifyPluginAsyncZod } from "fastify-type-provider-zod";
import type { EnrollDeps } from "../flows/enroll.ts";
import { finishPasskeyRegistration, startPasskeyRegistration } from "../flows/passkeys.ts";
import { sessionCookieHeader } from "../http/cookies.ts";
import { runWithAuth } from "../http/guards.ts";
import { registerPasskeyBodySchema, startEnrollmentBodySchema } from "../http/schemas.ts";
import { listPasskeys, type Passkey } from "../security/passkeys.ts";

const shown = (p: Passkey) => ({
  ...p,
  created_at: p.created_at.toISOString(),
  last_used_at: p.last_used_at?.toISOString() ?? null,
  disabled_at: p.disabled_at?.toISOString() ?? null,
});

export function passkeyRoutes(deps: EnrollDeps): FastifyPluginAsyncZod {
  const { config: cfg } = deps;

  // eslint-disable-next-line @typescript-eslint/require-await -- Fastify's async plugin form; it only registers routes
  return async (app) => {
    app.get("/me/mfa/passkeys", async (req, reply) => {
      const payload = await runWithAuth(req, cfg, { allowEnrollOnly: true }, async (ctx, db) => {
        const user = (await db.query<{ password_set: boolean }>(
          "SELECT password_hash IS NOT NULL AS password_set FROM users WHERE tenant_id = $1 AND id = $2", [ctx.tenantId, ctx.userId])).rows[0];
        return { passkeys: (await listPasskeys(db, ctx)).map(shown), password_set: user.password_set };
      });
      return reply.status(200).send(payload);
    });

    app.post("/me/mfa/passkeys/options", { schema: { body: startEnrollmentBodySchema } }, async (req, reply) => {
      const made = await startPasskeyRegistration(req, deps, { currentPassword: req.body?.current_password, csrf: true });
      return reply.status(200).send({ passkey_options: made.options, expires_at: made.expiresAt.toISOString() });
    });

    app.post("/me/mfa/passkeys", { schema: { body: registerPasskeyBodySchema } }, async (req, reply) => {
      const done = await finishPasskeyRegistration(req, deps, { name: req.body.name, passkey: req.body.passkey, csrf: true });
      if (done.session) reply.header("Set-Cookie", sessionCookieHeader(cfg.session.cookieName, done.session.rawToken));
      return reply.status(201).send({
        passkey: shown(done.passkey),
        ...(done.recoveryCodes ? { recovery_codes: done.recoveryCodes } : {}),
        ...(done.session ? { session: {
          scope: done.session.scope,
          idle_expires_at: done.session.idleExpiresAt.toISOString(),
          absolute_expires_at: done.session.absoluteExpiresAt.toISOString(),
        } } : {}),
      });
    });
  };
}
