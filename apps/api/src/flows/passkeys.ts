// Adding a passkey, shared by the JSON routes (routes/passkeys.ts) and the pages (routes/signin.ts):
// docs/api/stage-4a-contract.md section 3.
import type { FastifyRequest } from "fastify";
import type { RegistrationResponseJSON } from "@simplewebauthn/server";
import type { NewSession } from "../db/sessions.ts";
import { auditInTx, withTenant } from "../db/tenant-db.ts";
import { notify } from "../email/mailer.ts";
import { mfaVerificationFailed, passkeyLimit } from "../http/errors.ts";
import {
  AuditedFailure, clientIp, clientUserAgent, lockOwnAccount, mfaAccountRateLimit, runWithAuth, settleFailures, type FormCsrf,
} from "../http/guards.ts";
import { hasSecondFactor, replaceRecoveryCodes } from "../security/mfa.ts";
import {
  countPasskeys, MAX_PASSKEYS, registrationOptions, storePasskey, useUpChallenge, verifyRegistration, type Passkey, type VerifiedPasskey,
} from "../security/passkeys.ts";
import { sessionWithFactor, startAddingFactor, type EnrollDeps } from "./enroll.ts";

/** The options of a new passkey, for the browser. */
export async function startPasskeyRegistration(req: FastifyRequest, deps: EnrollDeps, input: { currentPassword?: string; csrf: true | FormCsrf }) {
  return startAddingFactor(req, deps, input, "mfa.passkey.start", async (ctx, db, now, first) => {
    const event = { actorUserId: ctx.userId, action: "mfa.passkey.start", resourceType: "user", resourceId: ctx.userId } as const;
    if (await countPasskeys(db, ctx) >= MAX_PASSKEYS) {
      throw new AuditedFailure(passkeyLimit(), ctx.tenantId, { ...event, outcome: "failure", metadata: { reason: "limit" } });
    }
    const made = await registrationOptions(db, deps.config, ctx, now);
    await auditInTx(db, ctx.tenantId, { ...event, outcome: "success", ip: clientIp(req), userAgent: clientUserAgent(req), metadata: { first } });
    return made;
  });
}

/**
 * Verifies what the browser made and stores the passkey. For the user's first second factor also:
 * their recovery codes, and a full session in place of this one; otherwise both are null and no
 * session is touched.
 */
export async function finishPasskeyRegistration(
  req: FastifyRequest, deps: EnrollDeps, input: { name: string; passkey: RegistrationResponseJSON; csrf: true | FormCsrf },
): Promise<{ passkey: Passkey; recoveryCodes: string[] | null; session: NewSession | null }> {
  const { config: cfg, mailer, clock } = deps;
  const now = clock();
  const failure = (ctx: { tenantId: string; userId: string }, reason: "not_pending" | "attestation" | "bad_passkey" | "duplicate" | "limit") =>
    new AuditedFailure(reason === "limit" ? passkeyLimit() : mfaVerificationFailed(), ctx.tenantId, {
      actorUserId: ctx.userId, action: "mfa.passkey.register", resourceType: "user", resourceId: ctx.userId, outcome: "failure", metadata: { reason },
    });

  let verified: VerifiedPasskey;
  const done = await settleFailures(req, deps, () =>
    runWithAuth(req, cfg, {
      csrf: input.csrf, allowEnrollOnly: true, rateLimit: (ctx) => mfaAccountRateLimit(cfg, ctx.tenantId, ctx.userId),
      // With no transaction open: use up the challenge, committed, and then verify the response.
      before: async (ctx) => {
        const challenge = await withTenant(ctx.tenantId, (db) => useUpChallenge(db, ctx.tenantId, "register", ctx.sessionId, now));
        const result = challenge ? await verifyRegistration(cfg, input.passkey, challenge) : "not_pending";
        if (typeof result === "string") throw failure(ctx, result);
        verified = result;
      },
    }, async (ctx, db) => {
      await lockOwnAccount(db, ctx);
      const first = !(await hasSecondFactor(db, ctx));
      if (await countPasskeys(db, ctx) >= MAX_PASSKEYS) throw failure(ctx, "limit");
      const passkey = await storePasskey(db, ctx, input.name, verified);
      if (!passkey) throw failure(ctx, "duplicate");
      const recoveryCodes = first ? await replaceRecoveryCodes(db, ctx, cfg.keys) : null;
      const session = first ? await sessionWithFactor(req, db, cfg, ctx, { passkeyId: passkey.id }, now) : null;
      const who = (await db.query<{ email: string; slug: string }>(
        "SELECT u.email, t.slug FROM users u JOIN tenants t ON t.id = u.tenant_id WHERE u.id = $1 AND u.tenant_id = $2",
        [ctx.userId, ctx.tenantId],
      )).rows[0];
      await auditInTx(db, ctx.tenantId, {
        actorUserId: ctx.userId, action: "mfa.passkey.register", resourceType: "passkey", resourceId: passkey.id,
        outcome: "success", ip: clientIp(req), userAgent: clientUserAgent(req), metadata: { first, via: "account" },
      });
      return { passkey, recoveryCodes, session, who };
    }));

  notify(req.log, "passkey_added", () => mailer.sendPasskeyAdded(done.who.email, done.who.slug));
  return done;
}
