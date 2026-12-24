// Signing in with a passkey alone, on the sign-in pages (docs/api/stage-4a-contract.md section 6.2):
// POST /interaction/{uid}/passkey/start and POST /interaction/{uid}/passkey (routes/signin.ts).
import type { FastifyRequest } from "fastify";
import type { AuthenticationResponseJSON } from "@simplewebauthn/server";
import { hashToken } from "../db/auth-context.ts";
import { auditInTx, findTenantBySlug, rateLimitHit, withTenant } from "../db/tenant-db.ts";
import { invalidCredentials, rateLimited } from "../http/errors.ts";
import { AuditedFailure, clientIp, clientUserAgent, mfaAccountRateLimit, settleFailures, type CountedAttempt } from "../http/guards.ts";
import { attemptSecondFactor, type RefusalReason } from "../security/lockout.ts";
import {
  checkAssertion, findPasskeyOwner, passwordlessOptions, recordPasskeyUse, useUpChallenge, type CheckedAssertion, type DisabledPasskey, type WrongAssertion,
} from "../security/passkeys.ts";
import { limitSignInByAddress } from "./login.ts";
import { completeSecondFactorSignIn, type SecondFactorDeps, type SignedIn } from "./mfa-login.ts";

/** What the challenge is tied to: the sign-in of this browser, which its interaction cookie names. */
const interactionHash = (uid: string): Buffer => hashToken(`interaction:${uid}`);

/**
 * The browser's options for the passkey sign-in page. For an organisation that nobody can sign in
 * to, the same options with a challenge that is not stored, so the page does not show which exist.
 */
export async function startPasskeySignIn(req: FastifyRequest, deps: Pick<SecondFactorDeps, "config" | "clock">, input: { uid: string; slug: string }) {
  const { config: cfg, clock } = deps;
  await limitSignInByAddress(req, cfg);
  const tenant = await findTenantBySlug(input.slug);
  if (tenant?.status !== "active") return passwordlessOptions(cfg, null, clock());
  return withTenant(tenant.id, (db) => passwordlessOptions(cfg, { db, tenantId: tenant.id, interactionHash: interactionHash(input.uid) }, clock()));
}

/**
 * Signs in with the passkey that the browser used, in the organisation `slug`. Every failure throws
 * the one answer (invalidCredentials) or, over a limit, rateLimited. `replaces`: the session the
 * browser holds; the new session ends it.
 */
export async function passkeySignIn(
  req: FastifyRequest, deps: SecondFactorDeps, input: { uid: string; slug: string; passkey: AuthenticationResponseJSON; replaces: string | undefined },
): Promise<SignedIn> {
  const { config: cfg, clock } = deps;
  await limitSignInByAddress(req, cfg);
  const now = clock();
  const tenant = await findTenantBySlug(input.slug);
  if (!tenant) {
    // No organisation to attribute this to: application log only.
    req.log.info({ event: "auth.passkey.login", reason: "unknown_tenant" }, "passkey sign-in rejected");
    throw invalidCredentials();
  }

  let userId: string | null = null; // known once the passkey's owner is
  const failure = (
    reason: "challenge_dead" | "not_active" | "overtaken" | RefusalReason | WrongAssertion["reason"],
    counts: CountedAttempt | null = null, disabled: DisabledPasskey | null = null,
  ) => new AuditedFailure(invalidCredentials(), tenant.id, {
    ...(userId === null ? { resourceType: "tenant", resourceId: tenant.id } : { actorUserId: userId, resourceType: "user", resourceId: userId }),
    action: "auth.passkey.login", outcome: "failure", metadata: { reason },
  }, counts, disabled);

  return settleFailures(req, deps, async () => {
    if (tenant.status !== "active") throw failure("not_active");
    // The challenge is used up, committed, before anything is verified.
    const { asked, user } = await withTenant(tenant.id, async (db) => {
      const challenge = await useUpChallenge(db, tenant.id, "passwordless", interactionHash(input.uid), now);
      return { asked: challenge, user: challenge && await findPasskeyOwner(db, tenant.id, input.passkey) };
    });
    if (!asked) throw failure("challenge_dead");
    if (!user) throw failure("unknown_passkey");
    userId = user.id;
    if (user.status !== "active") throw failure("not_active");
    const owner = { tenantId: tenant.id, userId: user.id };

    const acct = mfaAccountRateLimit(cfg, owner.tenantId, owner.userId);
    if (!(await rateLimitHit(acct.key, acct.windowSeconds, acct.max))) throw rateLimited(acct.windowSeconds);

    // As the second factor after a password, except for what a refusal counts toward: no password
    // was given, so it says nothing about the password (section 2.7).
    let checked!: CheckedAssertion;
    const attempt = await attemptSecondFactor(owner.tenantId, owner.userId, cfg.rateLimits, now, async (db) => {
      checked = await checkAssertion(db, cfg, owner, input.passkey, asked, "passwordless", now);
      return checked.outcome;
    }, "passwordless");
    if (attempt.outcome === "refused") throw failure(attempt.reason); // nothing was compared
    if (checked.outcome === "wrong") {
      throw failure(checked.reason, { userId: owner.userId, factor: "passwordless", ...("result" in attempt ? { counted: attempt.result } : {}) }, checked.disabled);
    }
    const { use } = checked;

    return withTenant(owner.tenantId, async (db) => {
      // The user's row lock first, as in every transaction that changes a user's sign-in state.
      const cur = (await db.query<{ status: string }>(
        "SELECT status FROM users WHERE id = $1 AND tenant_id = $2 FOR NO KEY UPDATE", [owner.userId, owner.tenantId])).rows.at(0);
      if (cur?.status !== "active") throw failure("not_active");
      if (!(await recordPasskeyUse(db, owner, use, now))) throw failure("overtaken", { userId: owner.userId, factor: "overtaken" });
      const done = await completeSecondFactorSignIn(req, db, cfg, owner, { authMethods: ["passkey"], passkeyIds: [use.passkeyId] }, input.replaces, now);
      await auditInTx(db, owner.tenantId, {
        actorUserId: owner.userId, action: "auth.passkey.login", resourceType: "session", resourceId: done.session.id,
        outcome: "success", ip: clientIp(req), userAgent: clientUserAgent(req), metadata: { passkey: use.passkeyId },
      });
      return done;
    });
  });
}
