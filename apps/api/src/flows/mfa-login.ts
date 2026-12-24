// The second-factor step of sign-in, shared by POST /t/{slug}/auth/mfa/verify
// (routes/mfa-auth.ts) and the sign-in page POST /interaction/{uid}/mfa (routes/signin.ts):
// stage 3 rule 19. Moved here from routes/mfa-auth.ts unchanged. The Origin check and the input
// schema (mfaVerifyBodySchema) stay with each route.
import type { FastifyRequest } from "fastify";
import type { PoolClient } from "pg";
import type { AuthenticationResponseJSON } from "@simplewebauthn/server";
import type { AppConfig } from "../../../../packages/core/src/config.ts";
import { findChallenge } from "../db/auth-context.ts";
import { consumeChallenge, countChallengeAttempt, createSession, endReplacedSession, loadPolicy } from "../db/sessions.ts";
import { auditInTx, findTenantBySlug, rateLimitHit, withTenant, type AuditEvent } from "../db/tenant-db.ts";
import { notify, type FullMailer } from "../email/mailer.ts";
import { parseCookie } from "../http/cookies.ts";
import { mfaVerificationFailed, rateLimited } from "../http/errors.ts";
import { addressBucket, AuditedFailure, clientIp, clientUserAgent, mfaAccountRateLimit, settleFailures } from "../http/guards.ts";
import type { Clock } from "../security/clock.ts";
import { attemptSecondFactor, secondFactorSignInCompletedInTx, type FailureResult } from "../security/lockout.ts";
import {
  compareSecondFactor, consumeRecoveryCode, consumeTotpStep, countRecoveryCodes, hasSecondFactor,
  loadConfirmedEnrollment, matchTotpStep, openTotpSecret, PURPOSE_CONFIRMED,
} from "../security/mfa.ts";
import { assertionOptions, checkAssertion, recordPasskeyUse, useUpChallenge, type CheckedAssertion, type DisabledPasskey, type WrongAssertion } from "../security/passkeys.ts";

export type SecondFactorDeps = { config: AppConfig; mailer: FullMailer; clock: Clock };

type VerifyFailureReason =
  | "bad_code" | "replayed_code" | "bad_recovery_code" | "challenge_dead" | "locked" | "not_active" | "wrong_tenant"
  | "password_reset_required" | WrongAssertion["reason"] | "overtaken";

/**
 * Whether a failure counts toward the account lockout (guards.ts, CountedAttempt): `count` to
 * have it counted after the transaction has ended, a FailureResult when attemptSecondFactor()
 * has counted it already, null when it does not count.
 */
type Counts = "count" | FailureResult | null;
const countedAttempt = (userId: string, counts: Counts) =>
  counts === null ? null
    // "count": it passed the comparison and failed afterwards (replayed, overtaken). That
    // is counted toward the window lock only, never toward the ten (security/lockout.ts).
    : counts === "count" ? { userId, factor: "overtaken" as const }
    : { userId, factor: "second_factor" as const, counted: counts };

export type SignedIn = {
  session: Awaited<ReturnType<typeof createSession>>;
  /** Whose session the browser held, when the new session ended it (endReplacedSession()). */
  replaced: "same_person" | "other_person" | null;
};
export type SecondFactorOutcome = SignedIn & {
  /** Recovery codes left, when one was used. */
  remaining: number | null;
  email: string;
  slug: string;
};

/** The per-address limit of the second factor's routes. */
export async function limitSecondFactorByAddress(req: FastifyRequest, cfg: AppConfig): Promise<void> {
  if (!(await rateLimitHit(`mfa:ip:${addressBucket(clientIp(req))}`, 60, cfg.rateLimits.mfaPerIpPerMin))) throw rateLimited(60);
}

/**
 * What the user can confirm with now, and the options of their passkeys with a new challenge (stage
 * 4a contract sections 4.1 and 4.3). Recovery codes are for signing in only.
 */
export async function usableFactors(
  db: PoolClient, cfg: AppConfig, owner: { tenantId: string; userId: string }, purpose: "second_factor" | "step_up", tiedTo: string, now: Date,
) {
  const app = await loadConfirmedEnrollment(db, owner);
  const options = await assertionOptions(db, cfg, owner, purpose, tiedTo, now);
  const codes = purpose === "second_factor" && await countRecoveryCodes(db, owner) > 0;
  return {
    methods: [...(app ? ["totp"] : []), ...(options ? ["passkey"] : []), ...(codes ? ["recovery_code"] : [])],
    ...(options ? { passkey_options: options } : {}),
  };
}

/**
 * The same for the sign-in whose challenge this is, issued by the organisation `slug`. It verifies
 * nothing, so nothing is counted, and a refusal goes to the application log only.
 */
export async function secondFactorOptions(
  req: FastifyRequest, deps: Pick<SecondFactorDeps, "config" | "clock">, input: { slug: string; challengeToken: string | undefined },
) {
  const refused = (reason: VerifyFailureReason | "no_challenge") => {
    req.log.info({ event: "auth.mfa.verify", reason }, "second factor options refused");
    return mfaVerificationFailed();
  };
  const ch = await findChallenge(input.challengeToken);
  if (!ch || ch.purpose !== "login") throw refused("no_challenge");
  const tenant = await findTenantBySlug(input.slug);
  if (tenant?.id !== ch.tenantId) throw refused("wrong_tenant");
  if (tenant.status !== "active") throw refused("not_active");
  return withTenant(ch.tenantId, (db) => usableFactors(db, deps.config, ch, "second_factor", ch.id, deps.clock()));
}

/**
 * What every completed sign-in with a second factor does, a passkey alone included, in the
 * caller's transaction and under the user's row lock: the full session, the end of the one the
 * browser held, and both failure counts start again.
 */
export async function completeSecondFactorSignIn(
  req: FastifyRequest, db: PoolClient, cfg: AppConfig, owner: { tenantId: string; userId: string },
  how: { authMethods: string[]; passkeyIds: string[] }, replaces: string | undefined, now: Date,
): Promise<SignedIn> {
  const at = { ip: clientIp(req), userAgent: clientUserAgent(req) };
  const session = await createSession(db, {
    // When the password was checked, if it was, is not kept. Not known is never fresh: if this
    // account ever has no second factor again, a new enrollment on this session asks for the password.
    ...owner, ...how, ...at, scope: "full", mfaVerifiedAt: now, passwordVerifiedAt: null, policy: await loadPolicy(db, owner.tenantId, cfg),
  });
  const replaced = await endReplacedSession(db, { id: session.id, ...owner }, replaces, at);
  // The one place where the count of wrong second factors starts again.
  await secondFactorSignInCompletedInTx(db, owner.tenantId, owner.userId);
  await db.query("UPDATE users SET last_login_at = now() WHERE id = $1 AND tenant_id = $2", [owner.userId, owner.tenantId]);
  return { session, replaced };
}

/**
 * Completes a sign-in with the second factor: the challenge named by the challenge cookie, which
 * must have been issued by the organisation `slug`. Every failure throws the one answer
 * (mfaVerificationFailed) or rateLimited. On success: the new full session. `replaces`: the session
 * the browser holds, given by the sign-in pages; the new session ends it.
 */
export async function secondFactorLogin(
  req: FastifyRequest, deps: SecondFactorDeps, input: { slug: string; code?: string; recovery_code?: string; passkey?: AuthenticationResponseJSON; replaces?: string },
): Promise<SecondFactorOutcome> {
  const { config: cfg, mailer, clock } = deps;
  const ip = clientIp(req);
  const ua = clientUserAgent(req);
  await limitSecondFactorByAddress(req, cfg);

  // Every failure below is the same answer: same status, same body, same headers. The
  // challenge cookie is never touched on failure.
  const ch = await findChallenge(parseCookie(req.headers.cookie, cfg.session.mfaCookieName));
  if (!ch || ch.purpose !== "login") {
    // No organisation to attribute this to: application log only.
    req.log.info({ event: "auth.mfa.verify", reason: "no_challenge" }, "second factor rejected");
    throw mfaVerificationFailed();
  }

  const owner = { tenantId: ch.tenantId, userId: ch.userId };
  const failure = (reason: VerifyFailureReason, counts: Counts, disabled: DisabledPasskey | null = null) =>
    new AuditedFailure(mfaVerificationFailed(), ch.tenantId, {
      actorUserId: ch.userId, action: "auth.mfa.verify", resourceType: "mfa_challenge", resourceId: ch.id,
      outcome: "failure", metadata: { reason },
    } satisfies AuditEvent, countedAttempt(ch.userId, counts), disabled);

  const done = await settleFailures(req, deps, async () => {
    // The organisation comes from the challenge row. The path must name that same
    // organisation: a challenge issued by A cannot be completed at B's address.
    const tenant = await findTenantBySlug(input.slug);
    if (!tenant || tenant.id !== ch.tenantId) throw failure("wrong_tenant", null);
    if (tenant.status !== "active") throw failure("not_active", null);

    const acct = mfaAccountRateLimit(cfg, ch.tenantId, ch.userId);
    if (!(await rateLimitHit(acct.key, acct.windowSeconds, acct.max))) throw rateLimited(acct.windowSeconds);

    const now = clock();

    // Count the attempt on the challenge, committed, BEFORE verifying anything. At most
    // max_attempts requests ever get past this line for one challenge, however many arrive
    // at once. A passkey also uses up the WebAuthn challenge made for this sign-in.
    const { counted, asked } = await withTenant(ch.tenantId, async (db) => ({
      counted: await countChallengeAttempt(db, ch.tenantId, ch.id, now),
      asked: input.passkey ? await useUpChallenge(db, ch.tenantId, "second_factor", ch.id, now) : null,
    }));
    if (!counted || (input.passkey && !asked)) throw failure("challenge_dead", null);

    // The attempt on the account, in one committed transaction under the user's row lock:
    // reserve it (which checks the lock), compare what was submitted, and count it if it
    // is wrong. Ten wrong answers in a row, on any number of challenges, and nothing is
    // compared for this account any more, right code or wrong (security/lockout.ts).
    let checked = null as CheckedAssertion | null;
    const attempt = await attemptSecondFactor(ch.tenantId, ch.userId, cfg.rateLimits, now, async (db) => {
      if (!input.passkey || !asked) return compareSecondFactor(db, cfg.keys, owner, input, now);
      if (!(await hasSecondFactor(db, owner))) return "void";
      checked = await checkAssertion(db, cfg, owner, input.passkey, asked, "second_factor", now);
      return checked.outcome;
    });
    if (attempt.outcome === "refused") throw failure(attempt.reason, null);
    // Nothing to verify against: the second factor was reset or removed after the challenge was issued.
    if (attempt.outcome === "void") throw failure("challenge_dead", null);
    if (attempt.outcome === "wrong") {
      if (checked?.outcome === "wrong") throw failure(checked.reason, attempt.result, checked.disabled);
      throw failure(input.code !== undefined ? "bad_code" : "bad_recovery_code", attempt.result);
    }
    const use = checked?.outcome === "right" ? checked.use : null;

    // It was right when compared. Now use it: this transaction matches a code again, because
    // only here are the challenge, the time step or the recovery code consumed. A passkey was
    // verified once and for all; what may have changed since is the passkey itself.

    return withTenant(ch.tenantId, async (db) => {
      // The user's row lock first, as in every transaction that changes a user's sign-in
      // state: this one takes turns with a password reset or an administrator's reset.
      const user = (await db.query<{ email: string; status: string }>(
        "SELECT email, status FROM users WHERE id = $1 AND tenant_id = $2 FOR NO KEY UPDATE",
        [ch.userId, ch.tenantId],
      )).rows.at(0);
      if (!user || user.status !== "active") throw failure("not_active", null);

      // The second factor was reset or removed since the comparison: nothing to verify against.
      if (!(await hasSecondFactor(db, owner))) throw failure("challenge_dead", null);

      let method: "otp" | "recovery" | "passkey";
      let remaining: number | null = null;
      if (use) {
        if (!(await consumeChallenge(db, ch.tenantId, ch.id, now))) throw failure("challenge_dead", null);
        if (!(await recordPasskeyUse(db, owner, use, now))) throw failure("overtaken", "count");
        method = "passkey";
      } else if (input.code !== undefined) {
        // Only a CONFIRMED enrollment is ever read here.
        const enrollment = await loadConfirmedEnrollment(db, owner);
        if (!enrollment) throw failure("challenge_dead", null);
        const step = matchTotpStep(openTotpSecret(cfg.keys, owner, PURPOSE_CONFIRMED, enrollment), input.code, now);
        if (step === null) throw failure("bad_code", "count");
        // A challenge works once. If a concurrent request already used it, stop here.
        if (!(await consumeChallenge(db, ch.tenantId, ch.id, now))) throw failure("challenge_dead", null);
        // Replay guard. If it refuses, nothing further is compared.
        if (!(await consumeTotpStep(db, owner, enrollment, step))) throw failure("replayed_code", "count");
        method = "otp";
      } else {
        if (!(await consumeChallenge(db, ch.tenantId, ch.id, now))) throw failure("challenge_dead", null);
        if (!(await consumeRecoveryCode(db, owner, cfg.keys, input.recovery_code ?? "", now))) {
          throw failure("bad_recovery_code", "count");
        }
        remaining = await countRecoveryCodes(db, owner);
        method = "recovery";
      }

      const { session, replaced } = await completeSecondFactorSignIn(
        req, db, cfg, owner, { authMethods: ["pwd", method], passkeyIds: use ? [use.passkeyId] : [] }, input.replaces, now);

      if (method === "recovery") {
        await auditInTx(db, ch.tenantId, {
          actorUserId: ch.userId, action: "mfa.recovery_code.used", resourceType: "user", resourceId: ch.userId,
          outcome: "success", ip, userAgent: ua, metadata: { remaining },
        });
      }
      await auditInTx(db, ch.tenantId, {
        actorUserId: ch.userId, action: "auth.login.success", resourceType: "session", resourceId: session.id,
        outcome: "success", ip, userAgent: ua, metadata: { scope: "full", method },
      });
      return { session, remaining, replaced, email: user.email, slug: tenant.slug };
    });
  });

  if (done.remaining !== null) {
    const remaining = done.remaining;
    notify(req.log, "recovery_code_used", () => mailer.sendRecoveryCodeUsed(done.email, done.slug, remaining));
  }

  return done;
}
