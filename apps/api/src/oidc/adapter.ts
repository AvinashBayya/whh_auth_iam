// The storage adapter of the OpenID Connect library (oidc-provider), written to its documented
// adapter interface: upsert, find, findByUid, findByUserCode, consume, destroy, revokeByGrantId.
// docs/api/stage-3-contract.md section 2.8.
//
// - Six kinds of record are stored: Session, Interaction, Grant, AuthorizationCode, AccessToken,
//   RefreshToken. Every other kind belongs to a feature that is off; storing one is refused.
// - Each record's own identifier (the code, the token, the cookie value, the interaction id) is
//   stored only as its SHA-256 and is taken out of the stored payload; find() puts it back from
//   the identifier it was asked for. An interaction's return address contains its id: stored
//   with a placeholder instead. The library session's cookie value that the library copies into
//   an interaction (session.cookie) is not stored at all: the library never reads it back.
// - A library session's uid stays in its payload (the library needs it back on every lookup; it
//   cannot be presented in place of a cookie) and is also stored hashed, for findByUid().
// - A library session or a grant is linked to the service session the current request was made
//   with (request-context.ts); codes and tokens take their owner from their grant, in the
//   database. A record lives only while that service session is usable for products.
// - consume() is one guarded statement. When it changes no row the record was already used (or is
//   being used at this moment by another request): that counts as a second use, so the grant is
//   revoked and the library is answered invalid_grant.
//
// "Client" is the exception: it is read, never written, from the application tables. A disabled
// or unknown application is not found. A web application's secret is opened in memory (the
// library compares it itself, decision A-5) and never stored or logged by the library.
import { createHash } from "node:crypto";
import type { AppConfig } from "../../../../packages/core/src/config.ts";
import { openFor } from "../../../../packages/core/src/secret-box.ts";
import {
  findApplicationByKey, oidcRecordConsume, oidcRecordDestroy, oidcRecordFind, oidcRecordFindByUid,
  oidcRecordRevokeGrant, oidcRecordUpsert, type StoredRecord,
} from "../db/oidc-records.ts";

const STORED_KINDS = ["Session", "Interaction", "Grant", "AuthorizationCode", "AccessToken", "RefreshToken"] as const;
type StoredKind = (typeof STORED_KINDS)[number];
const isStoredKind = (k: string): k is StoredKind => (STORED_KINDS as readonly string[]).includes(k);

const ID_PLACEHOLDER = "{jti}";

export const sha256 = (value: string): Buffer => createHash("sha256").update(value, "utf8").digest();

export type AdapterDeps = {
  keys: AppConfig["keys"];
  /** The service session (sessions.id) the current request was made with, if any. */
  serviceSessionId: () => string | undefined;
  /** The library's own invalid_grant error. */
  invalidGrant: (description: string) => Error;
};

/** What the library may know about one application (its client metadata). */
function clientMetadata(app: NonNullable<Awaited<ReturnType<typeof findApplicationByKey>>>, keys: AppConfig["keys"]): Record<string, unknown> {
  const meta: Record<string, unknown> = {
    client_id: app.key,
    client_name: app.name,
    application_type: "web",
    redirect_uris: app.redirect_uris,
    post_logout_redirect_uris: app.post_logout_redirect_uris,
    response_types: ["code"],
    grant_types: ["authorization_code", "refresh_token"],
    response_modes: ["query"],
    token_endpoint_auth_method: app.type === "web" ? "client_secret_basic" : "none",
    id_token_signed_response_alg: "RS256",
  };
  if (app.type === "web") {
    if (!app.secret_ciphertext || !app.secret_nonce || app.key_version === null) return { ...meta, unusable: true };
    meta.client_secret = openFor({
      masterKeys: keys.byVersion, keyVersion: app.key_version, ciphertext: app.secret_ciphertext, nonce: app.secret_nonce,
      purpose: "application-secret", id: app.id,
    }).toString("utf8");
  }
  return meta;
}

/** The adapter class the library is given (`adapter` setting): `new Adapter(name)` per model. */
/** The records issued from a grant. */
const GRANT_ISSUED: ReadonlySet<string> = new Set(["AuthorizationCode", "AccessToken", "RefreshToken"]);

export function makeAdapter(deps: AdapterDeps) {
  return class PgAdapter {
    readonly name: string;

    constructor(name: string) {
      this.name = name;
    }

    // ---------- the library's interface ----------

    async upsert(id: string, payload: Record<string, unknown>, expiresIn: number): Promise<void> {
      const kind = this.storedKind();
      if (!Number.isInteger(expiresIn) || expiresIn <= 0) throw new Error(`oidc adapter: ${kind} saved without a lifetime`);
      const stored: Record<string, unknown> = { ...payload };
      delete stored.jti;
      if (kind === "Interaction") {
        if (typeof stored.returnTo === "string") stored.returnTo = stored.returnTo.split(id).join(ID_PLACEHOLDER);
        if (stored.session && typeof stored.session === "object") {
          const session = { ...(stored.session as Record<string, unknown>) };
          delete session.cookie;
          stored.session = session;
        }
      }
      const uid = kind === "Session" && typeof payload.uid === "string" ? payload.uid : null;
      const grantId = typeof payload.grantId === "string" ? payload.grantId : null;
      const linksToSession = kind === "Session" || kind === "Grant";
      await oidcRecordUpsert({
        kind, idHash: sha256(id), payload: stored, expiresIn,
        uidHash: uid ? sha256(uid) : null,
        // Only codes and tokens are a grant's: revoking it ends them (revokeByGrantId). An
        // interaction also names a grant, the one it may add to, and must outlive its revocation
        // (decision 103).
        grantHash: GRANT_ISSUED.has(kind) && grantId ? sha256(grantId) : null,
        serviceSessionId: linksToSession ? deps.serviceSessionId() ?? null : null,
      });
    }

    async find(id: string): Promise<Record<string, unknown> | undefined> {
      if (typeof id !== "string" || id.length === 0) return undefined;
      if (this.name === "Client") return this.findClient(id);
      if (!isStoredKind(this.name)) return undefined;
      return this.restore(this.name, id, await oidcRecordFind(this.name, sha256(id)));
    }

    async findByUid(uid: string): Promise<Record<string, unknown> | undefined> {
      if (this.name !== "Session" || typeof uid !== "string" || uid.length === 0) return undefined;
      const rec = await oidcRecordFindByUid(sha256(uid));
      if (!rec) return undefined;
      // The library uses a session found by uid only for its account and grants, never its cookie
      // value, which is not stored. jti is required by the model, so a value that is no cookie.
      return { ...rec.payload, jti: `uid:${sha256(uid).toString("base64url")}` };
    }

    findByUserCode(): Promise<undefined> {
      return Promise.resolve(undefined); // the device flow is off
    }

    async consume(id: string): Promise<void> {
      const kind = this.storedKind();
      if (await oidcRecordConsume(kind, sha256(id))) return;
      // Used already, or by another request at this very moment: a second use. Whatever the first
      // use produced is revoked with the grant (section 2.8).
      const rec = await oidcRecordFind(kind, sha256(id));
      const grantId = rec?.payload.grantId;
      if (typeof grantId === "string") await oidcRecordRevokeGrant(sha256(grantId));
      throw deps.invalidGrant(`${kind === "RefreshToken" ? "refresh token" : "authorization code"} already used`);
    }

    async destroy(id: string): Promise<void> {
      await oidcRecordDestroy(this.storedKind(), sha256(id));
    }

    async revokeByGrantId(grantId: string): Promise<void> {
      await oidcRecordRevokeGrant(sha256(grantId));
    }

    // ---------- ours ----------

    private storedKind(): StoredKind {
      if (!isStoredKind(this.name)) throw new Error(`oidc adapter: ${this.name} records are not stored (the feature is off)`);
      return this.name;
    }

    private restore(kind: StoredKind, id: string, rec: StoredRecord | undefined): Record<string, unknown> | undefined {
      if (!rec) return undefined;
      const payload: Record<string, unknown> = { ...rec.payload, jti: id };
      if (kind === "Interaction" && typeof payload.returnTo === "string") payload.returnTo = payload.returnTo.split(ID_PLACEHOLDER).join(id);
      if (rec.consumed) payload.consumed = true;
      return payload;
    }

    private async findClient(key: string): Promise<Record<string, unknown> | undefined> {
      const app = await findApplicationByKey(key);
      if (!app || app.status !== "active") return undefined;
      const meta = clientMetadata(app, deps.keys);
      return meta.unusable ? undefined : meta;
    }
  };
}
