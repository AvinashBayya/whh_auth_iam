// The service session as product sign-in sees it (docs/api/stage-3-contract.md section 2.4). The
// service session (the stage 1 cookie) is the only sign-in; the library's session and grants
// follow it. Read through withAuth() and the guards' own rule (effectiveSession()), so a session
// means the same here as on every JSON route.
import { UNAUTHENTICATED, withAuth } from "../db/auth-context.ts";
import { auditInTx } from "../db/tenant-db.ts";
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

/** `amr` and `acr` from the session's methods (section 2.5). */
export function methodsOf(session: Pick<ProductSession, "authMethods">): { amr: string[]; acr: "urn:whh:acr:pwd" | "urn:whh:acr:mfa" } {
  const m = new Set(session.authMethods);
  if (m.has("otp")) return { amr: ["pwd", "otp", "mfa"], acr: "urn:whh:acr:mfa" };
  if (m.has("recovery")) return { amr: ["pwd", "mfa"], acr: "urn:whh:acr:mfa" };
  return { amr: ["pwd"], acr: "urn:whh:acr:pwd" };
}

/**
 * RP-initiated logout (contract section 4): end the service session named by `rawToken`, whatever
 * its scope, with revoked_reason rp_logout, when it is a session of `userId` (the person the
 * library signed out). Every library record of that session stops working with it (section 2.4).
 * The audit event is written last, in the same transaction. Returns false when there was no such
 * live session to end (application log only).
 */
export async function endServiceSession(
  rawToken: string | undefined,
  userId: string,
  details: { application: string | null; ip: string | null; userAgent: string | null },
): Promise<boolean> {
  const ended = await withAuth(rawToken, async (ctx, db) => {
    if (ctx.userId !== userId) return false;
    const r = await db.query(
      "UPDATE sessions SET revoked_at = now(), revoked_reason = 'rp_logout' WHERE id = $1 AND tenant_id = $2 AND revoked_at IS NULL",
      [ctx.sessionId, ctx.tenantId],
    );
    if (r.rowCount !== 1) return false;
    await auditInTx(db, ctx.tenantId, {
      actorUserId: ctx.userId, action: "oidc.logout", resourceType: "session", resourceId: ctx.sessionId,
      outcome: "success", ip: details.ip, userAgent: details.userAgent, metadata: { application: details.application },
    });
    return true;
  });
  return ended === true;
}
