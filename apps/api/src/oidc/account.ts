// Who is signed in, and what a product learns about them (docs/api/stage-3-contract.md sections
// 2.4 and 2.5). The library asks through findAccount():
//
//  - during an authorization: the account is the user of the session cookie, and no other. The
//    interaction policy refuses one who may not use the application (access_denied);
//  - at the token endpoint (code exchange, refresh) and at userinfo: the user of the grant the code
//    or token was issued from, and only while the organisation has the application and the user
//    holds one of its role keys (conditions 7 and 8). Finding the code or token live has already
//    checked conditions 1 to 4 (oidc_record_live()), and finding the client condition 6.
//
// Nothing here signs, reads or checks a token: the library does, and asks only who the account is.
import type { Account, FindAccount } from "oidc-provider";
import { oidcGrantOwner } from "../db/oidc-records.ts";
import { withTenant } from "../db/tenant-db.ts";
import { sha256 } from "./adapter.ts";
import { currentOidcContext } from "./request-context.ts";

export type AccessRefusal = "no_entitlement" | "no_role";
export type Access =
  | { ok: true; orgSlug: string; email: string; emailVerified: boolean; roles: string[] }
  | { ok: false; reason: AccessRefusal };

/**
 * Conditions 7 and 8 for one user and one application: the organisation has the application
 * enabled, and the user holds at least one of its role keys. With what the claims need.
 */
export async function applicationAccess(tenantId: string, userId: string, applicationKey: string): Promise<Access> {
  const row = await withTenant(tenantId, async (db) => (await db.query<{
    slug: string; email: string; email_verified: boolean; entitled: boolean; roles: string[];
  }>(
    `SELECT t.slug, u.email, u.email_verified_at IS NOT NULL AS email_verified,
            e.application_id IS NOT NULL AS entitled,
            ARRAY(SELECT r.role_key FROM user_application_roles r
                   WHERE r.tenant_id = t.id AND r.user_id = u.id AND r.application_id = a.id
                   ORDER BY r.role_key COLLATE "C") AS roles
       FROM tenants t
       JOIN users u ON u.tenant_id = t.id AND u.id = $2
       JOIN applications a ON a.key = $3
       LEFT JOIN application_entitlements e ON e.tenant_id = t.id AND e.application_id = a.id
      WHERE t.id = $1`,
    [tenantId, userId, applicationKey],
  )).rows[0]);
  if (!row?.entitled) return { ok: false, reason: "no_entitlement" };
  if (row.roles.length === 0) return { ok: false, reason: "no_role" };
  return { ok: true, orgSlug: row.slug, email: row.email, emailVerified: row.email_verified, roles: row.roles };
}

/**
 * The claims of section 2.5 that come from the service. The library adds `acr`, `amr` and
 * `auth_time` from the sign-in, and keeps only what the granted scopes allow. `sid` is the
 * service session's id, in the ID token only (decision 100). `name` is never sent: users have no
 * name.
 */
function accountOf(sub: string, tenantId: string, sessionId: string, access: Extract<Access, { ok: true }>): Account {
  return {
    accountId: sub,
    claims: (use) => ({
      sub,
      org_id: tenantId,
      org_slug: access.orgSlug,
      roles: access.roles,
      email: access.email,
      email_verified: access.emailVerified,
      ...(use === "id_token" ? { sid: sessionId } : {}),
    }),
  };
}

export const findAccount: FindAccount = async (ctx, sub, token) => {
  const applicationKey = ctx.oidc.client?.clientId;
  if (!applicationKey) return undefined;

  if (token) {
    const grantId = (token as { grantId?: unknown }).grantId;
    if (typeof grantId !== "string") return undefined;
    const owner = await oidcGrantOwner(sha256(grantId));
    if (!owner || owner.userId !== sub) return undefined;
    const access = await applicationAccess(owner.tenantId, sub, applicationKey);
    return access.ok ? accountOf(sub, owner.tenantId, owner.sessionId, access) : undefined;
  }

  const session = currentOidcContext()?.productSession;
  if (!session || session.userId !== sub) return undefined;
  return {
    accountId: sub,
    claims: async (use, scope, claims, rejected) => {
      const access = await applicationAccess(session.tenantId, sub, applicationKey);
      return access.ok ? accountOf(sub, session.tenantId, session.sessionId, access).claims(use, scope, claims, rejected) : { sub };
    },
  };
};
