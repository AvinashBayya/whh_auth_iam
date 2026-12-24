// The password step of sign-in, shared by POST /t/{slug}/auth/login (routes/auth.ts) and the
// sign-in page POST /interaction/{uid}/login (routes/signin.ts): stage 3 rule 19, one
// implementation of the password check, the lockout, the challenge and the session. Moved here
// from routes/auth.ts unchanged. The Origin check stays with each route.
import type { FastifyRequest } from "fastify";
import type { PoolClient } from "pg";
import type { AppConfig } from "../../../../packages/core/src/config.ts";
import { auditInTx, findTenantBySlug, rateLimitHit, withTenant } from "../db/tenant-db.ts";
import { createLoginChallenge, createSession, endReplacedSession } from "../db/sessions.ts";
import { invalidCredentials, rateLimited } from "../http/errors.ts";
import { addressBucket, clientIp, clientUserAgent, recordFailure } from "../http/guards.ts";
import type { Clock } from "../security/clock.ts";
import { clearAuthFailuresInTx, recordAuthFailure, releaseAuthAttemptInTx, reserveAuthAttempt } from "../security/lockout.ts";
import { hasSecondFactor } from "../security/mfa.ts";
import { hashPassword, needsRehash, verifyPassword } from "../security/passwords.ts";

export type LoginDeps = {
  config: AppConfig;
  dummyHash: string;
  clock: Clock;
};

type LoginFailureReason = "unknown_user" | "bad_password" | "locked" | "not_active" | "password_reset_required";

/**
 * Thrown inside the last transaction of a login when the account changed while the password was
 * being checked: the password was reset or changed, or the account was disabled.
 */
class LoginOvertaken extends Error {
  readonly reason: "bad_password" | "not_active";
  constructor(reason: "bad_password" | "not_active") {
    super(`login overtaken: ${reason}`);
    this.name = "LoginOvertaken";
    this.reason = reason;
  }
}

type CreatedSession = Awaited<ReturnType<typeof createSession>>;
export type LoginOutcome =
  | { kind: "mfa_required"; challengeToken: string }
  | { kind: "authenticated"; session: CreatedSession; scope: "full" | "enroll_only"; replaced: "same_person" | "other_person" | null };

/** The per-address limit of signing in, with a password or with a passkey alone. */
export async function limitSignInByAddress(req: FastifyRequest, cfg: AppConfig): Promise<void> {
  if (!(await rateLimitHit(`login:ip:${addressBucket(clientIp(req))}`, 60, cfg.rateLimits.loginPerIpPerMin))) throw rateLimited(60);
}

/**
 * Checks the password of `email` in the organisation `slug`. Every failure throws the one
 * generic answer (invalidCredentials) or, over the address limit, rateLimited. On success: a
 * second-factor challenge to set as the challenge cookie, or a new session to set as the session
 * cookie. `replaces`: the session the browser holds, given by the sign-in pages; the new session
 * ends it (endReplacedSession()).
 */
export async function passwordLogin(
  req: FastifyRequest, deps: LoginDeps, input: { slug: string; email: string; password: string; replaces?: string },
): Promise<LoginOutcome> {
  const { config: cfg, dummyHash, clock } = deps;
  const ip = clientIp(req);
  const ua = clientUserAgent(req);
  await limitSignInByAddress(req, cfg);

  const { email, password } = input;
  const normalizedEmail = email.toLowerCase();
  const tenant = await findTenantBySlug(input.slug);

  if (!tenant) {
    await verifyPassword(dummyHash, password);
    req.log.info({ event: "auth.login.failure", reason: "unknown_tenant" }, "login rejected");
    throw invalidCredentials();
  }

  if (tenant.status !== "active") {
    await verifyPassword(dummyHash, password);
    await recordFailure(req, tenant.id, {
      action: "auth.login.failure",
      resourceType: "tenant",
      resourceId: tenant.id,
      outcome: "failure",
      ip,
      userAgent: ua,
      metadata: { reason: "not_active" satisfies LoginFailureReason },
    });
    throw invalidCredentials();
  }

  // Read the user and the policy first; the password is verified with no connection held.
  const lookup = await withTenant(tenant.id, async (db) => {
    const uRes = await db.query<{
      id: string;
      password_hash: string | null;
      status: string;
      must_enroll: boolean;
    }>(
      `SELECT id, password_hash, status, mfa_enrollment_required_at IS NOT NULL AS must_enroll
         FROM users
        WHERE tenant_id = $1 AND email = $2`,
      [tenant.id, normalizedEmail],
    );
    const pRes = await db.query<{
      mfa_required: boolean;
      session_idle_seconds: number;
      session_absolute_seconds: number;
    }>(
      `SELECT mfa_required, session_idle_seconds, session_absolute_seconds
         FROM tenant_policies
        WHERE tenant_id = $1`,
      [tenant.id],
    );
    const user = uRes.rows.at(0) ?? null;
    const policy = pRes.rows.at(0) ?? {
      mfa_required: true,
      session_idle_seconds: cfg.session.idleSeconds,
      session_absolute_seconds: cfg.session.absoluteSeconds,
    };
    let hasConfirmedMfa = false;
    if (user) {
      hasConfirmedMfa = await hasSecondFactor(db, { tenantId: tenant.id, userId: user.id });
    }
    return { user, policy, hasConfirmedMfa };
  });

  const { user, policy, hasConfirmedMfa } = lookup;

  if (!user) {
    await verifyPassword(dummyHash, password);
    await recordFailure(req, tenant.id, {
      action: "auth.login.failure",
      resourceType: "user",
      outcome: "failure",
      ip,
      userAgent: ua,
      metadata: { reason: "unknown_user" satisfies LoginFailureReason },
    });
    throw invalidCredentials();
  }

  if (user.status !== "active" || !user.password_hash) {
    await verifyPassword(dummyHash, password);
    await recordFailure(req, tenant.id, {
      actorUserId: user.id,
      action: "auth.login.failure",
      resourceType: "user",
      resourceId: user.id,
      outcome: "failure",
      ip,
      userAgent: ua,
      metadata: { reason: "not_active" satisfies LoginFailureReason },
    });
    throw invalidCredentials();
  }

  // Reserve the attempt BEFORE verifying. This one statement both checks the lock and
  // counts the attempt, so concurrent guesses cannot all slip past the limit. It also
  // refuses a password that is being treated as compromised (ten wrong second-factor
  // attempts in a row): that password opens nothing until it is reset by email.
  const reservation = await reserveAuthAttempt(tenant.id, user.id, cfg.rateLimits, clock());
  if (!reservation.reserved) {
    await verifyPassword(dummyHash, password);
    await recordFailure(req, tenant.id, {
      actorUserId: user.id,
      action: "auth.login.failure",
      resourceType: "user",
      resourceId: user.id,
      outcome: "failure",
      ip,
      userAgent: ua,
      metadata: { reason: reservation.reason satisfies LoginFailureReason },
    });
    throw invalidCredentials();
  }

  // The hash this request verifies against. It was read with no lock held.
  const verifiedHash: string = user.password_hash;

  // A wrong password: count it, lock if due, record it, give the one answer.
  const rejectBadPassword = async (): Promise<never> => {
    const lockInfo = await recordAuthFailure(tenant.id, user.id, cfg.rateLimits, clock(), "password");

    await recordFailure(req, tenant.id, {
      actorUserId: user.id,
      action: "auth.login.failure",
      resourceType: "user",
      resourceId: user.id,
      outcome: "failure",
      ip,
      userAgent: ua,
      metadata: { reason: "bad_password" satisfies LoginFailureReason },
    });

    if (lockInfo.lockedSeconds !== null) {
      await recordFailure(req, tenant.id, {
        actorUserId: user.id,
        action: "auth.lockout",
        resourceType: "user",
        resourceId: user.id,
        outcome: "failure",
        ip,
        userAgent: ua,
        metadata: { lock_seconds: lockInfo.lockedSeconds },
      });
    }

    throw invalidCredentials();
  };

  const ok = await verifyPassword(verifiedHash, password);
  if (!ok) await rejectBadPassword();

  const updatedHash = needsRehash(verifiedHash, cfg.argon2)
    ? await hashPassword(password, cfg.argon2)
    : null;

  // First statement of the transaction that completes the password step. The password was
  // checked against a hash read a moment ago; a reset or a change may have finished since.
  // Take the user's row lock (so nothing can change the password from here to the commit)
  // and go on only if that same hash is still the account's password and the account is
  // still active. Without this, a login that overlaps a password reset gets a session the
  // reset could not revoke, and a pending rehash puts the old password back.
  const stillTheSameAccount = async (db: PoolClient): Promise<void> => {
    const cur = (await db.query<{ status: string; password_hash: string | null }>(
      "SELECT status, password_hash FROM users WHERE id = $1 AND tenant_id = $2 FOR NO KEY UPDATE",
      [user.id, tenant.id],
    )).rows.at(0);
    if (!cur || cur.status !== "active") throw new LoginOvertaken("not_active");
    if (cur.password_hash !== verifiedHash) throw new LoginOvertaken("bad_password");
  };
  // The transaction has rolled back; the refusal is recorded after it, like any other.
  const overtaken = async (err: unknown): Promise<never> => {
    if (!(err instanceof LoginOvertaken)) throw err;
    if (err.reason === "bad_password") return rejectBadPassword();
    await recordFailure(req, tenant.id, {
      actorUserId: user.id,
      action: "auth.login.failure",
      resourceType: "user",
      resourceId: user.id,
      outcome: "failure",
      ip,
      userAgent: ua,
      metadata: { reason: "not_active" satisfies LoginFailureReason },
    });
    throw invalidCredentials();
  };

  if (hasConfirmedMfa) {
    // The password is right, but this account has a second factor: NO session yet.
    // Neither failure count is cleared here, only when the second factor succeeds;
    // otherwise knowing the password would reset the count between code guesses.
    // Only this request's own reservation is given back.
    const now = clock();
    const challenge = await withTenant(tenant.id, async (db) => {
      await stillTheSameAccount(db);
      if (updatedHash) {
        await db.query(
          "UPDATE users SET password_hash = $1, updated_at = now() WHERE id = $2 AND tenant_id = $3",
          [updatedHash, user.id, tenant.id],
        );
      }
      await releaseAuthAttemptInTx(db, tenant.id, user.id);
      const c = await createLoginChallenge(db, {
        tenantId: tenant.id,
        userId: user.id,
        ip,
        expiresAt: new Date(now.getTime() + cfg.session.mfaChallengeTtlSeconds * 1000),
        maxAttempts: cfg.session.mfaChallengeMaxAttempts,
      });
      await auditInTx(db, tenant.id, {
        actorUserId: user.id,
        action: "auth.mfa.challenge",
        resourceType: "mfa_challenge",
        resourceId: c.id,
        outcome: "success",
        ip,
        userAgent: ua,
      });
      return c;
    }).catch(overtaken);

    return { kind: "mfa_required", challengeToken: challenge.rawToken };
  }

  // No second factor. Where one is required, by the organisation's policy or of this
  // account after an owner recovery, the session can only enroll.
  const scope = policy.mfa_required || user.must_enroll ? "enroll_only" : "full";

  const created = await withTenant(tenant.id, async (db) => {
    await stillTheSameAccount(db);
    await clearAuthFailuresInTx(db, tenant.id, user.id);
    await db.query(
      `UPDATE users
          SET last_login_at = now(),
              password_hash = COALESCE($1, password_hash),
              updated_at = now()
        WHERE id = $2 AND tenant_id = $3`,
      [updatedHash, user.id, tenant.id],
    );

    const session = await createSession(db, {
      tenantId: tenant.id,
      userId: user.id,
      scope,
      authMethods: ["pwd"],
      mfaVerifiedAt: null,
      passwordVerifiedAt: clock(),
      ip,
      userAgent: ua,
      policy,
    });
    const replaced = await endReplacedSession(db, { id: session.id, tenantId: tenant.id, userId: user.id }, input.replaces, { ip, userAgent: ua });

    await auditInTx(db, tenant.id, {
      actorUserId: user.id,
      action: "auth.login.success",
      resourceType: "session",
      resourceId: session.id,
      outcome: "success",
      ip,
      userAgent: ua,
      metadata: { scope },
    });

    return { session, replaced };
  }).catch(overtaken);

  return { kind: "authenticated", session: created.session, scope, replaced: created.replaced };
}
