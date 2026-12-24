// The service session as product sign-in sees it (docs/api/stage-3-contract.md section 2.4). The
// service session (the stage 1 cookie) is the only sign-in; the library's session and grants
// follow it. Read through withAuth() and the guards' own rule (effectiveSession()), so a session
// means the same here as on every JSON route.
import type { PoolClient } from "pg";
import { UNAUTHENTICATED, withAuth } from "../db/auth-context.ts";
import { revokeSession } from "../db/sessions.ts";
import { auditInTx, withTenant } from "../db/tenant-db.ts";
import { effectiveSession, isPasswordFresh } from "../http/guards.ts";
import type { Clock } from "../security/clock.ts";

export type ProductSession = {
  sessionId: string;
  tenantId: string;
  userId: string;
  orgSlug: string;
  scope: "full" | "enroll_only";
  authTime: Date;
  authMethods: string[];
  /** Section 2.4, conditions 1 to 4: scope full, user active, password not blocked, organisation active. */
  usable: boolean;
  /** Condition 5: the user is locked now. */
  locked: boolean;
  /** This session was signed in with a second factor. */
  mfa: boolean;
  /** The password was checked on this session within the last 10 minutes (stage 2's own rule). */
  passwordFresh: boolean;
};

/** The service session named by `rawToken`, or null when there is none that is signed in. */
export async function productSession(rawToken: string | undefined, clock: Clock): Promise<ProductSession | null> {
  const found = await withAuth(rawToken, async (stored, db) => {
    // withAuth() has found a live session of an active organisation.
    const ctx = effectiveSession(stored);
    if (!ctx) return null;
    const row = (await db.query<{
      status: string; blocked: boolean; locked: boolean; auth_methods: string[]; slug: string; password_verified_at: Date | null;
    }>(
      `SELECT u.status, u.password_reset_required_at IS NOT NULL AS blocked,
              (u.locked_until IS NOT NULL AND u.locked_until > $3::timestamptz) AS locked, s.auth_methods, t.slug,
              s.password_verified_at
         FROM sessions s
         JOIN users u ON u.id = s.user_id AND u.tenant_id = s.tenant_id
         JOIN tenants t ON t.id = s.tenant_id
        WHERE s.id = $1 AND s.tenant_id = $2`,
      [ctx.sessionId, ctx.tenantId, clock()],
    )).rows.at(0);
    if (!row) return null;
    const session: ProductSession = {
      sessionId: ctx.sessionId,
      tenantId: ctx.tenantId,
      userId: ctx.userId,
      orgSlug: row.slug,
      scope: ctx.scope,
      authTime: ctx.authTime,
      authMethods: row.auth_methods,
      usable: ctx.scope === "full" && row.status === "active" && !row.blocked,
      locked: row.locked,
      mfa: ctx.mfaVerifiedAt !== null,
      passwordFresh: isPasswordFresh(row.password_verified_at, clock()),
    };
    return session;
  });
  return found === UNAUTHENTICATED ? null : found;
}

/** `amr` and `acr` from the session's methods (stage 4a contract section 2.5). */
export function methodsOf(session: Pick<ProductSession, "authMethods">): { amr: string[]; acr: "urn:whh:acr:pwd" | "urn:whh:acr:mfa" } {
  const m = new Set(session.authMethods);
  const passkey = m.has("passkey");
  const mfa = passkey || m.has("otp") || m.has("recovery");
  return {
    amr: [...(m.has("pwd") ? ["pwd"] : []), ...(m.has("otp") ? ["otp"] : []), ...(passkey ? ["hwk", "user"] : []), ...(mfa ? ["mfa"] : [])],
    acr: mfa ? "urn:whh:acr:mfa" : "urn:whh:acr:pwd",
  };
}

/**
 * A confirmed sign-out (contract section 4): end, whatever their scope, with revoked_reason
 * rp_logout, the service session named by `rawToken` and the one `behind` the library session
 * that was signed out (Stage 4a, F1), each only when it is a session of `userId` (the person the
 * library signed out). Every library record of each stops working with it (section 2.4). Each
 * audit event is written last, in its session's transaction. `cookie`: the browser's own session
 * was ended (its cookie is cleared); `any`: one of them was (otherwise the application log only).
 */
export async function endServiceSession(
  rawToken: string | undefined,
  userId: string,
  behind: { tenantId: string; userId: string; sessionId: string } | undefined,
  details: { application: string | null; ip: string | null; userAgent: string | null },
): Promise<{ cookie: boolean; any: boolean }> {
  const end = async (db: PoolClient, tenantId: string, sessionId: string): Promise<boolean> => {
    if (!(await revokeSession(db, tenantId, sessionId, "rp_logout"))) return false;
    await auditInTx(db, tenantId, {
      actorUserId: userId, action: "oidc.logout", resourceType: "session", resourceId: sessionId,
      outcome: "success", ip: details.ip, userAgent: details.userAgent, metadata: { application: details.application },
    });
    return true;
  };
  const own = await withAuth(rawToken, async (ctx, db) =>
    ctx.userId === userId && await end(db, ctx.tenantId, ctx.sessionId) ? ctx.sessionId : null);
  const cookie = typeof own === "string";
  const other = behind !== undefined && behind.userId === userId && behind.sessionId !== own
    && await withTenant(behind.tenantId, (db) => end(db, behind.tenantId, behind.sessionId));
  return { cookie, any: cookie || other };
}
