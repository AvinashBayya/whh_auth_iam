// Request authentication. TESTED by apps/api/tests/db.integration.test.ts.
// Pipeline: cookie token -> auth_session_lookup() (the only way to find a session before the tenant
// is known) -> tenant from that row -> tenant must be active -> slide the idle expiry (its own
// short transaction) -> load the user INSIDE withTenant() -> run the handler INSIDE the same
// tenant transaction.
import { createHash } from "node:crypto";
import type { PoolClient } from "pg";
import { pool, withTenant } from "./tenant-db.ts";

export type Role = "owner" | "admin" | "member" | "auditor";
export type SessionScope = "full" | "enroll_only";
export type AuthContext = {
  tenantId: string; userId: string; sessionId: string; role: Role; scope: SessionScope;
  mfaVerifiedAt: Date | null; authTime: Date; idleExpiresAt: Date; absoluteExpiresAt: Date;
  /** The user has a CONFIRMED second factor right now (read in this request's transaction). */
  hasConfirmedMfa: boolean;
  /**
   * A second factor is required of this user right now: by the organisation's policy, or of this
   * account alone after an owner recovery (users.mfa_enrollment_required_at).
   */
  mfaRequired: boolean;
};

/** Marks "not signed in" so it can never be confused with a handler's own return value. */
export const UNAUTHENTICATED = Symbol("unauthenticated");

export const hashToken = (rawToken: string): Buffer => createHash("sha256").update(rawToken).digest();

/**
 * Slide a session's idle expiry forward, at most once per minute per session, for an active user
 * only (stage 1 section 2.4): to least(now + idle, absolute expiry). One short transaction of its
 * own. Returns the new idle expiry, or undefined when nothing moved. Used by withAuth() for every
 * request with the session cookie, and for a successful refresh of a product's tokens (stage 3
 * section 2.4).
 */
export async function slideIdleExpiry(tenantId: string, sessionId: string): Promise<Date | undefined> {
  return withTenant(tenantId, async (db) => (await db.query<{ idle_expires_at: Date }>(
    `UPDATE sessions s
        SET last_seen_at = now(),
            idle_expires_at = LEAST(now() + make_interval(secs => p.session_idle_seconds), s.absolute_expires_at)
       FROM tenant_policies p
      WHERE s.id = $1 AND s.tenant_id = $2 AND p.tenant_id = $2
        AND s.revoked_at IS NULL
        AND s.last_seen_at <= now() - interval '60 seconds'
        AND EXISTS (SELECT 1 FROM users u WHERE u.id = s.user_id AND u.tenant_id = s.tenant_id AND u.status = 'active')
     RETURNING s.idle_expires_at`,
    [sessionId, tenantId],
  )).rows.at(0)?.idle_expires_at);
}

/** A row of auth_session_lookup() (migration 001). */
type SessionLookupRow = {
  id: string; tenant_id: string; user_id: string; scope: SessionScope; auth_time: Date;
  mfa_verified_at: Date | null; idle_expires_at: Date; absolute_expires_at: Date;
};

export async function withAuth<T>(
  rawToken: string | undefined,
  handler: (ctx: AuthContext, db: PoolClient) => Promise<T>,
): Promise<T | typeof UNAUTHENTICATED> {
  if (!rawToken) return UNAUTHENTICATED;
  const s = (await pool.query<SessionLookupRow>("SELECT * FROM auth_session_lookup($1)", [hashToken(rawToken)])).rows.at(0);
  if (!s) return UNAUTHENTICATED;
  const t = (await pool.query<{ status: string }>("SELECT status FROM tenants WHERE id = $1", [s.tenant_id])).rows.at(0);
  if (!t || t.status !== "active") return UNAUTHENTICATED;
  // This is its OWN short transaction and it has ended before the handler's begins. A handler's
  // transaction must not start out holding its session row: it may need a user row next, and
  // the lock order is user row first, session rows after (tenant-db.ts rule 6).
  const refreshed = await slideIdleExpiry(s.tenant_id, s.id);
  return withTenant(s.tenant_id, async (db) => {
    const u = (await db.query<{ role: Role; status: string; has_mfa: boolean; mfa_required: boolean | null }>(
      `SELECT u.role, u.status,
              EXISTS (SELECT 1 FROM mfa_enrollments m
                       WHERE m.tenant_id = u.tenant_id AND m.user_id = u.id AND m.confirmed_at IS NOT NULL) AS has_mfa,
              (COALESCE((SELECT p.mfa_required FROM tenant_policies p WHERE p.tenant_id = u.tenant_id), TRUE)
               OR u.mfa_enrollment_required_at IS NOT NULL) AS mfa_required
         FROM users u WHERE u.id = $1 AND u.tenant_id = $2`,
      [s.user_id, s.tenant_id])).rows.at(0);
    if (!u || u.status !== "active") return UNAUTHENTICATED;
    return handler({
      tenantId: s.tenant_id,
      userId: s.user_id,
      sessionId: s.id,
      role: u.role,
      scope: s.scope,
      mfaVerifiedAt: s.mfa_verified_at,
      authTime: s.auth_time,
      idleExpiresAt: refreshed ?? s.idle_expires_at,
      absoluteExpiresAt: s.absolute_expires_at,
      hasConfirmedMfa: u.has_mfa,
      mfaRequired: u.mfa_required !== false,
    }, db);
  });
}

export type LoginChallenge = {
  id: string; tenantId: string; userId: string; purpose: string; attempts: number; maxAttempts: number;
};

/**
 * The only way to find an MFA challenge: by the SHA-256 of the cookie token, through
 * auth_challenge_lookup(), which returns live rows only (not used, not expired, attempts left).
 */
export async function findChallenge(rawToken: string | undefined): Promise<LoginChallenge | null> {
  if (!rawToken) return null;
  const c = (await pool.query<{ id: string; tenant_id: string; user_id: string; purpose: string; attempts: number; max_attempts: number }>(
    "SELECT * FROM auth_challenge_lookup($1)", [hashToken(rawToken)])).rows.at(0);
  if (!c) return null;
  return { id: c.id, tenantId: c.tenant_id, userId: c.user_id, purpose: c.purpose, attempts: c.attempts, maxAttempts: c.max_attempts };
}

// Authorization = static role -> permission map (deny by default) + explicit object-ownership checks.
const PERMISSIONS: Record<Role, ReadonlySet<string>> = {
  owner:   new Set(["tenant:manage", "user:read", "user:invite", "user:update", "user:disable", "role:assign",
                    "user:unlock", "mfa:read:any", "mfa:reset:any", "audit:read", "oidc:manage", "policy:update"]),
  admin:   new Set(["user:read", "user:invite", "user:update", "user:disable", "user:unlock", "mfa:read:any", "mfa:reset:any",
                    "audit:read", "oidc:manage", "policy:update"]),
  member:  new Set([]), // own-account actions are checked by object ownership, not by role
  auditor: new Set(["user:read", "audit:read"]),
};
// Deny by default: a role missing from the map (the database allows none) has no permission.
export const can = (role: Role, perm: string): boolean => Object.hasOwn(PERMISSIONS, role) && PERMISSIONS[role].has(perm);

/**
 * Who may reset whose second factor, and who may unlock whose account (contract section 7). An admin may reset a member or an
 * auditor. Only an owner may reset an admin or another owner. Nobody may reset themselves; that
 * is checked separately, before this.
 */
export function mayResetMfa(actor: Role, target: Role): boolean {
  if (actor === "owner") return true;
  if (actor === "admin") return target === "member" || target === "auditor";
  return false;
}
