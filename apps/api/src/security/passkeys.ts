// Passkeys (WebAuthn): the only file that calls the WebAuthn library, @simplewebauthn/server, which
// makes the options and verifies every response (docs/api/stage-4a-contract.md section 2.2). This
// file decides the parameters and keeps the challenges and the passkeys in the database.
import { randomBytes } from "node:crypto";
import type { PoolClient } from "pg";
import {
  generateRegistrationOptions, verifyRegistrationResponse, type PublicKeyCredentialCreationOptionsJSON, type RegistrationResponseJSON,
} from "@simplewebauthn/server";
import { decodeAttestationObject, isoBase64URL } from "@simplewebauthn/server/helpers";
import type { AppConfig } from "../../../../packages/core/src/config.ts";

export const MAX_PASSKEYS = 10;
const CHALLENGE_TTL_SECONDS = 300;
const TIMEOUT_MS = CHALLENGE_TTL_SECONDS * 1000;
/** ES256 and RS256, as COSE numbers them. */
const ALGORITHMS = [-7, -257];

type Owner = { tenantId: string; userId: string };

/** Section 2.1: the issuer's host is the relying party, its origin the only one accepted. */
const relyingParty = (cfg: AppConfig): { id: string; origin: string } => ({ id: new URL(cfg.origins.app).hostname, origin: cfg.origins.app });

// ---------- challenges (section 2.6) ----------

/** The column that ties a challenge of each purpose to what the browser already proves. */
const TIED_BY = { register: "session_id" } as const;
type Purpose = keyof typeof TIED_BY;

/**
 * Use up the live challenge of this purpose, whatever comes of the response: a challenge is good
 * for one verification. Run it in a transaction of its own that commits before the response is
 * verified. Null when there is none: used, expired or never made.
 */
export async function useUpChallenge(db: PoolClient, tenantId: string, purpose: Purpose, tiedTo: string, now: Date): Promise<Buffer | null> {
  const r = await db.query<{ challenge: Buffer }>(
    `UPDATE webauthn_challenges SET used_at = $4
      WHERE tenant_id = $1 AND purpose = $2 AND ${TIED_BY[purpose]} = $3 AND used_at IS NULL AND expires_at > $4
     RETURNING challenge`,
    [tenantId, purpose, tiedTo, now],
  );
  return r.rows.at(0)?.challenge ?? null;
}

/** A new challenge. It replaces an earlier one of the same purpose for the same session. */
async function newChallenge(db: PoolClient, owner: Owner, purpose: Purpose, tiedTo: string, now: Date): Promise<{ challenge: Buffer; expiresAt: Date }> {
  await useUpChallenge(db, owner.tenantId, purpose, tiedTo, now);
  const challenge = randomBytes(32);
  const expiresAt = new Date(now.getTime() + CHALLENGE_TTL_SECONDS * 1000);
  await db.query(
    `INSERT INTO webauthn_challenges (tenant_id, purpose, challenge, user_id, ${TIED_BY[purpose]}, expires_at) VALUES ($1, $2, $3, $4, $5, $6)`,
    [owner.tenantId, purpose, challenge, owner.userId, tiedTo, expiresAt],
  );
  return { challenge, expiresAt };
}

// ---------- registration ----------

export async function countPasskeys(db: PoolClient, owner: Owner): Promise<number> {
  const r = await db.query<{ n: number }>(
    "SELECT count(*)::int AS n FROM webauthn_credentials WHERE tenant_id = $1 AND user_id = $2", [owner.tenantId, owner.userId]);
  return r.rows[0].n;
}

/** The browser's creation options, with a new `register` challenge for this session. */
export async function registrationOptions(
  db: PoolClient, cfg: AppConfig, owner: Owner & { sessionId: string }, now: Date,
): Promise<{ options: PublicKeyCredentialCreationOptionsJSON; expiresAt: Date }> {
  const p = [owner.tenantId, owner.userId];
  const who = (await db.query<{ email: string; org: string }>(
    "SELECT u.email, t.name AS org FROM users u JOIN tenants t ON t.id = u.tenant_id WHERE u.tenant_id = $1 AND u.id = $2", p)).rows[0];
  // Every passkey the user has, a disabled one included: none is made twice on one authenticator.
  const has = (await db.query<{ credential_id: Buffer; transports: string[] | null }>(
    "SELECT credential_id, transports FROM webauthn_credentials WHERE tenant_id = $1 AND user_id = $2 ORDER BY created_at, id", p)).rows;
  const { challenge, expiresAt } = await newChallenge(db, owner, "register", owner.sessionId, now);
  const options = await generateRegistrationOptions({
    rpName: who.org, rpID: relyingParty(cfg).id,
    userID: new Uint8Array(Buffer.from(owner.userId.replaceAll("-", ""), "hex")), userName: who.email, userDisplayName: `${who.email} (${who.org})`,
    challenge: new Uint8Array(challenge), timeout: TIMEOUT_MS, attestationType: "none", supportedAlgorithmIDs: ALGORITHMS,
    authenticatorSelection: { residentKey: "required", userVerification: "required" },
    excludeCredentials: has.map((c) => ({ id: c.credential_id.toString("base64url"), ...(c.transports ? { transports: c.transports } : {}) })),
  });
  return { options, expiresAt };
}

/** What a verified registration says, as it is stored. */
export type VerifiedPasskey = {
  credentialId: Buffer; publicKey: Buffer; signCount: number; transports: string[] | null; aaguid: string;
  backupEligible: boolean; backupState: boolean; userVerified: boolean;
};

/**
 * The library verifies the browser's response against the challenge, the origin and the relying
 * party, with user verification required. A response with an attestation is refused before that
 * (audit B-7): to verify a certificate chain the library fetches revocation lists from the
 * addresses written in the certificates. The library throws for a response it refuses.
 */
export async function verifyRegistration(
  cfg: AppConfig, response: RegistrationResponseJSON, challenge: Buffer,
): Promise<VerifiedPasskey | "attestation" | "bad_passkey"> {
  const rp = relyingParty(cfg);
  try {
    if (decodeAttestationObject(isoBase64URL.toBuffer(response.response.attestationObject)).get("fmt") !== "none") return "attestation";
    const result = await verifyRegistrationResponse({
      response, expectedChallenge: challenge.toString("base64url"), expectedOrigin: rp.origin, expectedRPID: rp.id,
      requireUserVerification: true, supportedAlgorithmIDs: ALGORITHMS,
    });
    if (!result.verified) return "bad_passkey";
    const { credential, aaguid, credentialDeviceType, credentialBackedUp, userVerified } = result.registrationInfo;
    return {
      credentialId: Buffer.from(credential.id, "base64url"), publicKey: Buffer.from(credential.publicKey), signCount: credential.counter,
      transports: credential.transports ?? null, aaguid,
      backupEligible: credentialDeviceType === "multiDevice", backupState: credentialBackedUp, userVerified,
    };
  } catch {
    return "bad_passkey";
  }
}

/** A passkey as its owner sees it: never the credential id, the key, the count, the transports or the AAGUID. */
export type Passkey = {
  id: string; name: string; created_at: Date; last_used_at: Date | null; backup_eligible: boolean; backup_state: boolean; disabled_at: Date | null;
};
const SHOWN = "id, name, created_at, last_used_at, backup_eligible, backup_state, disabled_at";

/** Null when the organisation already has a passkey with this credential id. An AAGUID of zeros is no AAGUID. */
export async function storePasskey(db: PoolClient, owner: Owner, name: string, p: VerifiedPasskey): Promise<Passkey | null> {
  const r = await db.query<Passkey>(
    `INSERT INTO webauthn_credentials (tenant_id, user_id, name, credential_id, public_key, sign_count, transports, aaguid,
                                       backup_eligible, backup_state, user_verified)
     VALUES ($1, $2, $3, $4, $5, $6, $7, NULLIF($8::uuid, '00000000-0000-0000-0000-000000000000'), $9, $10, $11)
     ON CONFLICT (tenant_id, credential_id) DO NOTHING
     RETURNING ${SHOWN}`,
    [owner.tenantId, owner.userId, name, p.credentialId, p.publicKey, p.signCount, p.transports, p.aaguid,
      p.backupEligible, p.backupState, p.userVerified],
  );
  return r.rows.at(0) ?? null;
}

/** The user's passkeys, oldest first. */
export async function listPasskeys(db: PoolClient, owner: Owner): Promise<Passkey[]> {
  return (await db.query<Passkey>(
    `SELECT ${SHOWN} FROM webauthn_credentials WHERE tenant_id = $1 AND user_id = $2 ORDER BY created_at, id`, [owner.tenantId, owner.userId])).rows;
}
