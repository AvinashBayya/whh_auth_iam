// Database access for the OpenID Connect library (stage 3). README rule 1: these run before an
// organisation is known: a code, token or cookie arrives, and the record it names says whose it
// is. Each is ONE statement on the pool, with no transaction held across calls
// (docs/api/stage-3-contract.md section 2.8).
//
//   oidc_records   only through the SECURITY DEFINER functions of 011_oidc_records.sql. The
//                  runtime role has no privilege on the table itself. Identifiers arrive here
//                  already hashed (oidc/adapter.ts).
//   applications,  platform-wide tables, not an organisation's data. Read only: the runtime role
//   signing_keys   may not change them (section 3.4).
import { pool } from "./tenant-db.ts";

export type StoredRecord = { payload: Record<string, unknown>; consumed: boolean };

export async function oidcRecordUpsert(args: {
  kind: string; idHash: Buffer; payload: Record<string, unknown>; expiresIn: number;
  uidHash: Buffer | null; grantHash: Buffer | null; serviceSessionId: string | null;
}): Promise<void> {
  await pool.query("SELECT oidc_record_upsert($1, $2, $3, $4, $5, $6, $7)", [
    args.kind, args.idHash, JSON.stringify(args.payload), args.expiresIn, args.uidHash, args.grantHash, args.serviceSessionId,
  ]);
}

export async function oidcRecordFind(kind: string, idHash: Buffer): Promise<StoredRecord | undefined> {
  const r = await pool.query<StoredRecord>("SELECT payload, consumed FROM oidc_record_find($1, $2)", [kind, idHash]);
  return r.rows[0];
}

export async function oidcRecordFindByUid(uidHash: Buffer): Promise<StoredRecord | undefined> {
  const r = await pool.query<StoredRecord>("SELECT payload, consumed FROM oidc_record_find_by_uid($1)", [uidHash]);
  return r.rows[0];
}

/** True for the one caller that consumed the record; false for every other. */
export async function oidcRecordConsume(kind: string, idHash: Buffer): Promise<boolean> {
  const r = await pool.query<{ ok: boolean }>("SELECT oidc_record_consume($1, $2) AS ok", [kind, idHash]);
  return r.rows.at(0)?.ok === true;
}

export async function oidcRecordDestroy(kind: string, idHash: Buffer): Promise<void> {
  await pool.query("SELECT oidc_record_destroy($1, $2)", [kind, idHash]);
}

/** A grant and everything issued from it. */
export async function oidcRecordRevokeGrant(grantHash: Buffer): Promise<void> {
  await pool.query("SELECT oidc_record_revoke_grant($1)", [grantHash]);
}

/**
 * Whose grant this is: the organisation, the user and the service session it was made from. A
 * code or token that names the grant has been found live already (oidcRecordFind()).
 */
export async function oidcGrantOwner(grantHash: Buffer): Promise<{ tenantId: string; userId: string; sessionId: string } | undefined> {
  const r = await pool.query<{ tenant_id: string; user_id: string; session_id: string }>(
    "SELECT tenant_id, user_id, session_id FROM oidc_grant_owner($1)", [grantHash]);
  const row = r.rows.at(0);
  return row?.tenant_id && row.user_id && row.session_id
    ? { tenantId: row.tenant_id, userId: row.user_id, sessionId: row.session_id }
    : undefined;
}

/**
 * The service session behind a signed-in library session (migration 016), read before a sign-out
 * ends it (contract section 4). Undefined for one that is anonymous or gone.
 */
export async function oidcSessionOwner(idHash: Buffer): Promise<{ tenantId: string; userId: string; sessionId: string } | undefined> {
  const r = await pool.query<{ tenant_id: string | null; user_id: string | null; session_id: string | null }>(
    "SELECT tenant_id, user_id, session_id FROM oidc_session_owner($1)", [idHash]);
  const row = r.rows.at(0);
  return row?.tenant_id && row.user_id && row.session_id
    ? { tenantId: row.tenant_id, userId: row.user_id, sessionId: row.session_id }
    : undefined;
}

export type SourceOwner = {
  tenantId: string; userId: string; sessionId: string | null; clientId: string | null;
  /** Its own lifetime has passed. */
  expired: boolean;
  /** It would still be found (oidc_record_live): unexpired, its grant and service session usable. */
  live: boolean;
};

/**
 * Whose code, access token or refresh token this is, whether or not it still works, for the audit
 * of a refused request (decision 104). Undefined for one that was never issued or is gone.
 */
export async function oidcSourceOwner(kind: "AuthorizationCode" | "AccessToken" | "RefreshToken", idHash: Buffer): Promise<SourceOwner | undefined> {
  const r = await pool.query<{ tenant_id: string | null; user_id: string | null; session_id: string | null; client_id: string | null; expired: boolean; live: boolean }>(
    "SELECT tenant_id, user_id, session_id, client_id, expired, live FROM oidc_source_owner($1, $2)", [kind, idHash]);
  const row = r.rows.at(0);
  return row?.tenant_id && row.user_id
    ? { tenantId: row.tenant_id, userId: row.user_id, sessionId: row.session_id, clientId: row.client_id, expired: row.expired, live: row.live }
    : undefined;
}

export type ApplicationRecord = {
  id: string; key: string; name: string; type: "web" | "public"; require_mfa: boolean; status: "active" | "disabled";
  redirect_uris: string[]; post_logout_redirect_uris: string[];
  secret_ciphertext: Buffer | null; secret_nonce: Buffer | null; key_version: number | null;
};

/** One application by its key (the OAuth client_id), with its addresses and sealed secret. */
export async function findApplicationByKey(key: string): Promise<ApplicationRecord | undefined> {
  const r = await pool.query<ApplicationRecord>(
    `SELECT a.id, a.key, a.name, a.type, a.require_mfa, a.status,
            coalesce(array_agg(u.uri ORDER BY u.uri) FILTER (WHERE u.kind = 'login'), '{}') AS redirect_uris,
            coalesce(array_agg(u.uri ORDER BY u.uri) FILTER (WHERE u.kind = 'post_logout'), '{}') AS post_logout_redirect_uris,
            s.secret_ciphertext, s.secret_nonce, s.key_version
       FROM applications a
       LEFT JOIN application_redirect_uris u ON u.application_id = a.id
       LEFT JOIN application_secrets s ON s.application_id = a.id
      WHERE a.key = $1
      GROUP BY a.id, s.application_id`,
    [key]);
  return r.rows[0];
}

export type SigningKeyRecord = {
  id: string; kid: string; state: "next" | "active" | "retired"; public_jwk: Record<string, string>;
  private_ciphertext: Buffer; private_nonce: Buffer; key_version: number;
};

/** The keys to publish: active, next, and retired ones still within their 24 hours (section 2.7). */
export async function loadSigningKeys(): Promise<SigningKeyRecord[]> {
  const r = await pool.query<SigningKeyRecord>(
    `SELECT id, kid, state, public_jwk, private_ciphertext, private_nonce, key_version FROM signing_keys
      WHERE state IN ('active', 'next') OR published_until > now()
      ORDER BY CASE state WHEN 'active' THEN 0 WHEN 'next' THEN 1 ELSE 2 END, created_at DESC`);
  return r.rows;
}
