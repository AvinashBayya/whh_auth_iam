// A user's own passkeys on the JSON API. Contract: docs/api/stage-4a-contract.md section 3.
import type { FastifyPluginAsyncZod } from "fastify-type-provider-zod";
import { shownSession } from "../db/sessions.ts";
import type { EnrollDeps } from "../flows/enroll.ts";
import { finishPasskeyRegistration, listOwnPasskeys, nameOwnPasskey, startPasskeyRegistration } from "../flows/passkeys.ts";
import { removeSecondFactor } from "../flows/remove-factor.ts";
import { sessionCookieHeader } from "../http/cookies.ts";
import { registerPasskeyBodySchema, renamePasskeyBodySchema, startEnrollmentBodySchema, uuidParamsSchema } from "../http/schemas.ts";
import type { Passkey } from "../security/passkeys.ts";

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
      const own = await listOwnPasskeys(req, deps, { allowEnrollOnly: true });
      return reply.status(200).send({ passkeys: own.passkeys.map(shown), password_set: own.passwordSet });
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
        ...(done.session ? { session: shownSession(done.session) } : {}),
      });
    });

    app.patch("/me/mfa/passkeys/:id", { schema: { params: uuidParamsSchema, body: renamePasskeyBodySchema } }, async (req, reply) =>
      reply.status(200).send(shown(await nameOwnPasskey(req, deps, { id: req.params.id, name: req.body.name, csrf: true }))));

    app.delete("/me/mfa/passkeys/:id", { schema: { params: uuidParamsSchema } }, async (req, reply) => {
      await removeSecondFactor(req, deps, { passkeyId: req.params.id }, true);
      return reply.status(204).send();
    });
  };
}
