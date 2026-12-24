// Session and MFA-challenge rows. Every function takes the open tenant transaction: none of
// them opens a connection of its own.
import { randomBytes, randomUUID } from "node:crypto";
import type { PoolClient } from "pg";
import type { AppConfig } from "../../../../packages/core/src/config.ts";
import type { SecondFactor } from "../security/mfa.ts";
import { hashToken, type SessionScope } from "./auth-context.ts";
import { auditInTx } from "./tenant-db.ts";

export type SessionPolicy = { mfa_required: boolean; session_idle_seconds: number; session_absolute_seconds: number };

export async function loadPolicy(db: PoolClient, tenantId: string, cfg: AppConfig): Promise<SessionPolicy> {
  const r = await db.query<SessionPolicy>(
    "SELECT mfa_required, session_idle_seconds, session_absolute_seconds FROM tenant_policies WHERE tenant_id = $1",
    [tenantId],
  );
  // No policy row: fall back to the strictest reading.
  return r.rows.at(0) ?? {
    mfa_required: true,
    session_idle_seconds: cfg.session.idleSeconds,
    session_absolute_seconds: cfg.session.absoluteSeconds,
  };
}

export type NewSession = { id: string; rawToken: string; scope: SessionScope; idleExpiresAt: Date; absoluteExpiresAt: Date };
/** A new session as an answer shows it. */
export const shownSession = (s: NewSession) => ({
  scope: s.scope, idle_expires_at: s.idleExpiresAt.toISOString(), absolute_expires_at: s.absoluteExpiresAt.toISOString(),
});

export type CreateSessionInput = {
  tenantId: string;
  userId: string;
  scope: SessionScope;
  /** Every method used on the session, and the passkeys among them (stage 4a contract section 2.4). */
  authMethods: string[];
  passkeyIds?: string[];
  mfaVerifiedAt: Date | null;
  /**
   * When the account's password was verified on this session (application clock), or null when
   * that is not known. A login completed with a second factor passes null.
   */
  passwordVerifiedAt: Date | null;
  ip: string | null;
  userAgent: string | null;
  policy: SessionPolicy;
  /**
   * Set when this session replaces another (rotation). The new session keeps the old one's
   * login time and absolute expiry: rotating never extends how long a login lasts.
   */
  rotatedFrom?: { id: string; authTime: Date; absoluteExpiresAt: Date };
};

/** Insert a session with a brand-new random token. Only the token's SHA-256 is stored. */
export async function createSession(db: PoolClient, s: CreateSessionInput): Promise<NewSession> {
  const rawToken = randomBytes(32).toString("base64url");
  const id = randomUUID();
  const r = await db.query<{ idle_expires_at: Date; absolute_expires_at: Date }>(
    `INSERT INTO sessions (id, tenant_id, user_id, token_hash, scope, auth_methods, mfa_verified_at, ip, user_agent,
                           auth_time, absolute_expires_at, idle_expires_at, parent_session_id, password_verified_at, passkey_ids)
     SELECT $1::uuid, $2::uuid, $3::uuid, $4::bytea, $5::text, $6::text[], $7::timestamptz, $8::inet, $9::text,
            a.auth_time, a.absolute_expires_at,
            LEAST(now() + make_interval(secs => $10::int), a.absolute_expires_at), $13::uuid, $15::timestamptz, $16::uuid[]
       FROM (SELECT COALESCE($11::timestamptz, now()) AS auth_time,
                    COALESCE($12::timestamptz, now() + make_interval(secs => $14::int)) AS absolute_expires_at) a
     RETURNING idle_expires_at, absolute_expires_at`,
    [
      id, s.tenantId, s.userId, hashToken(rawToken), s.scope, s.authMethods, s.mfaVerifiedAt, s.ip, s.userAgent,
      s.policy.session_idle_seconds, s.rotatedFrom?.authTime ?? null, s.rotatedFrom?.absoluteExpiresAt ?? null,
      s.rotatedFrom?.id ?? null, s.policy.session_absolute_seconds, s.passwordVerifiedAt, s.passkeyIds ?? [],
    ],
  );
  return { id, rawToken, scope: s.scope, idleExpiresAt: r.rows[0].idle_expires_at, absoluteExpiresAt: r.rows[0].absolute_expires_at };
}

/** Revoke one session. FALSE means it was not live any more: something else had already ended it. */
export async function revokeSession(db: PoolClient, tenantId: string, sessionId: string, reason: string): Promise<boolean> {
  const r = await db.query(
    "UPDATE sessions SET revoked_at = now(), revoked_reason = $3 WHERE id = $1 AND tenant_id = $2 AND revoked_at IS NULL",
    [sessionId, tenantId, reason],
  );
  return r.rowCount === 1;
}

/**
 * Section 2.4 (Stage 4a, F1): the sign-in pages made the session `next` in a browser that held the
 * session `heldToken`. The held one is ended in this transaction, with revoked_reason `replaced`
 * and `session.revoked` in its organisation's chain, and every library record of it ends with it.
 * When it was the same person's, the library's sessions move to `next` first (migration 016), so
 * the sign-in in progress finishes; another person's end, and the caller makes the authorization
 * request again. The held session's organisation comes from that session; the transaction's own is
 * set again before this returns. Null when the browser held no live session.
 */
export async function endReplacedSession(
  db: PoolClient, next: { id: string; tenantId: string; userId: string }, heldToken: string | undefined,
  details: { ip: string | null; userAgent: string | null },
): Promise<"same_person" | "other_person" | null> {
  if (heldToken === undefined) return null;
  const held = (await db.query<{ id: string; tenant_id: string; user_id: string }>(
    "SELECT id, tenant_id, user_id FROM auth_session_lookup($1)", [hashToken(heldToken)])).rows.at(0);
  if (!held) return null;
  const same = held.tenant_id === next.tenantId && held.user_id === next.userId;
  if (same) await db.query("SELECT oidc_sessions_move($1, $2)", [held.id, next.id]);
  else await db.query("SELECT set_config('app.tenant_id', $1, true)", [held.tenant_id]);
  if (await revokeSession(db, held.tenant_id, held.id, "replaced")) {
    await auditInTx(db, held.tenant_id, {
      actorUserId: held.user_id, action: "session.revoked", resourceType: "session", resourceId: held.id,
      outcome: "success", ip: details.ip, userAgent: details.userAgent, metadata: { reason: "replaced" },
    });
  }
  if (!same) await db.query("SELECT set_config('app.tenant_id', $1, true)", [next.tenantId]);
  return same ? "same_person" : "other_person";
}

/** Revoke every live session of a user, optionally sparing one. Returns how many were revoked. */
export async function revokeUserSessions(
  db: PoolClient, tenantId: string, userId: string, reason: string, exceptSessionId: string | null = null,
): Promise<number> {
  const r = await db.query(
    `UPDATE sessions SET revoked_at = now(), revoked_reason = $3
      WHERE tenant_id = $1 AND user_id = $2 AND revoked_at IS NULL
        AND ($4::uuid IS NULL OR id <> $4::uuid)`,
    [tenantId, userId, reason, exceptSessionId],
  );
  return r.rowCount ?? 0;
}

/**
 * End every live session of the user that used `factor`, the current one included, and no other
 * (stage 4a contract section 2.4): the factor was removed while the user has another, or it is a
 * passkey that was disabled. Their product grants end with them. Returns how many were ended.
 */
export async function endSessionsThatUsed(
  db: PoolClient, tenantId: string, userId: string, factor: SecondFactor, reason: "mfa_removed" | "passkey_disabled",
): Promise<number> {
  const r = await db.query(
    `UPDATE sessions SET revoked_at = now(), revoked_reason = $3
      WHERE tenant_id = $1 AND user_id = $2 AND revoked_at IS NULL
        AND CASE WHEN $4::uuid IS NULL THEN 'otp' = ANY(auth_methods) ELSE $4::uuid = ANY(passkey_ids) END`,
    [tenantId, userId, reason, factor === "app" ? null : factor.passkeyId],
  );
  return r.rowCount ?? 0;
}

/**
 * The user's last second factor was removed from the session `current`: every other session ends,
 * and this one keeps only what its password gives, or ends too when no password was used on it.
 * Returns how many were ended.
 */
export async function endSecondFactorOfSessions(db: PoolClient, tenantId: string, userId: string, current: string): Promise<number> {
  const others = await revokeUserSessions(db, tenantId, userId, "mfa_removed", current);
  const kept = await db.query(
    `UPDATE sessions SET mfa_verified_at = NULL, auth_methods = '{pwd}', passkey_ids = '{}', passkey_step_up_at = NULL
      WHERE id = $1 AND tenant_id = $2 AND 'pwd' = ANY(auth_methods)`,
    [current, tenantId],
  );
  if (kept.rowCount === 1) return others;
  return others + (await revokeSession(db, tenantId, current, "mfa_removed") ? 1 : 0);
}

export type RotatableSession = {
  sessionId: string; tenantId: string; userId: string; authTime: Date; absoluteExpiresAt: Date;
};

/**
 * Replace the current session with a new one (new token); the old token stops working at commit.
 *
 * Returns NULL, and creates nothing, when the current session is no longer live: another request
 * (a logout, a password reset, an administrator) ended it while this one was running. The caller
 * must then refuse the request. A session that has been ended never comes back as a new one.
 *
 * The new session keeps the old one's password-check time, unless `passwordVerifiedAt` says the
 * password has just been verified again, or, with null, that there is none any more. It keeps what the old one recorded about how it was signed
 * in, and adds `used`, a second factor that this request has just checked.
 */
export async function rotateSession(
  db: PoolClient, current: RotatableSession, cfg: AppConfig,
  next: {
    scope: SessionScope; mfaVerifiedAt: Date | null; ip: string | null; userAgent: string | null;
    passwordVerifiedAt?: Date | null; used?: SecondFactor;
  },
): Promise<NewSession | null> {
  const policy = await loadPolicy(db, current.tenantId, cfg);
  // The UPDATE waits for a concurrent revocation of the same row and then sees its result.
  const old = await db.query<{ password_verified_at: Date | null; auth_methods: string[]; passkey_ids: string[] }>(
    `UPDATE sessions SET revoked_at = now(), revoked_reason = 'rotated'
      WHERE id = $1 AND tenant_id = $2 AND revoked_at IS NULL
     RETURNING password_verified_at, auth_methods, passkey_ids`,
    [current.sessionId, current.tenantId],
  );
  if (old.rowCount !== 1) return null;
  const { passwordVerifiedAt, used, ...rest } = next;
  const { auth_methods: methods, passkey_ids: passkeyIds } = old.rows[0];
  const method = used === undefined ? [] : [used === "app" ? "otp" : "passkey"];
  return createSession(db, {
    tenantId: current.tenantId, userId: current.userId, policy, ...rest,
    authMethods: [...new Set([...methods, ...method])],
    passkeyIds: typeof used === "object" ? [...passkeyIds, used.passkeyId] : passkeyIds,
    passwordVerifiedAt: passwordVerifiedAt === undefined ? old.rows[0].password_verified_at : passwordVerifiedAt,
    rotatedFrom: { id: current.sessionId, authTime: current.authTime, absoluteExpiresAt: current.absoluteExpiresAt },
  });
}

/** Create a login challenge and return its raw token (for the cookie). Only the SHA-256 is stored. */
export async function createLoginChallenge(
  db: PoolClient, c: { tenantId: string; userId: string; ip: string | null; expiresAt: Date; maxAttempts: number },
): Promise<{ id: string; rawToken: string }> {
  const rawToken = randomBytes(32).toString("base64url");
  const r = await db.query<{ id: string }>(
    `INSERT INTO mfa_challenges (tenant_id, user_id, token_hash, purpose, expires_at, max_attempts, ip)
     VALUES ($1, $2, $3, 'login', $4, $5, $6) RETURNING id`,
    [c.tenantId, c.userId, hashToken(rawToken), c.expiresAt, c.maxAttempts, c.ip],
  );
  return { id: r.rows[0].id, rawToken };
}

/**
 * Count one attempt against a challenge. Run it in its OWN committed transaction, before
 * verifying anything. FALSE means the challenge is used, expired or out of attempts.
 */
export async function countChallengeAttempt(db: PoolClient, tenantId: string, challengeId: string, now: Date): Promise<boolean> {
  const r = await db.query(
    `UPDATE mfa_challenges SET attempts = attempts + 1
      WHERE id = $1 AND tenant_id = $2 AND purpose = 'login'
        AND consumed_at IS NULL AND expires_at > $3 AND attempts < max_attempts
     RETURNING id`,
    [challengeId, tenantId, now],
  );
  return r.rowCount === 1;
}

/** Mark a challenge used. FALSE means it was already used or has expired: a challenge works once. */
export async function consumeChallenge(db: PoolClient, tenantId: string, challengeId: string, now: Date): Promise<boolean> {
  const r = await db.query(
    `UPDATE mfa_challenges SET consumed_at = $3
      WHERE id = $1 AND tenant_id = $2 AND consumed_at IS NULL AND expires_at > $3
     RETURNING id`,
    [challengeId, tenantId, now],
  );
  return r.rowCount === 1;
}

/** Kill every open challenge of a user (password changed or reset, second factor reset). */
export async function consumeUserChallenges(db: PoolClient, tenantId: string, userId: string, now: Date): Promise<void> {
  await db.query(
    "UPDATE mfa_challenges SET consumed_at = $3 WHERE tenant_id = $1 AND user_id = $2 AND consumed_at IS NULL",
    [tenantId, userId, now],
  );
}
