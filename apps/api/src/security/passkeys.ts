// Passkeys (WebAuthn): the only file that calls the WebAuthn library, @simplewebauthn/server, which
// makes the options and verifies every response (docs/api/stage-4a-contract.md section 2.2). This
// file decides the parameters and keeps the challenges and the passkeys in the database.
import { randomBytes, randomUUID } from "node:crypto";
import type { PoolClient } from "pg";
import {
  generateAuthenticationOptions, generateRegistrationOptions, verifyAuthenticationResponse, verifyRegistrationResponse,
  type AuthenticationResponseJSON, type PublicKeyCredentialCreationOptionsJSON, type PublicKeyCredentialRequestOptionsJSON,
  type RegistrationResponseJSON,
} from "@simplewebauthn/server";
import { decodeAttestationObject, isoBase64URL } from "@simplewebauthn/server/helpers";
import type { AppConfig } from "../../../../packages/core/src/config.ts";
import { endSessionsThatUsed } from "../db/sessions.ts";

export const MAX_PASSKEYS = 10;
const CHALLENGE_TTL_SECONDS = 300;
const TIMEOUT_MS = CHALLENGE_TTL_SECONDS * 1000;
/** ES256 and RS256, as COSE numbers them. */
const ALGORITHMS = [-7, -257];

type Owner = { tenantId: string; userId: string };

/** Section 2.1: the issuer's host is the relying party, its origin the only one accepted. */
const relyingParty = (cfg: AppConfig): { id: string; origin: string } => ({ id: new URL(cfg.origins.app).hostname, origin: cfg.origins.app });

/** A stored passkey, as the options name it to the browser. */
type Named = { credential_id: Buffer; transports: string[] | null };
const named = (c: Named) => ({ id: c.credential_id.toString("base64url"), ...(c.transports ? { transports: c.transports } : {}) });

// ---------- challenges (section 2.6) ----------

/** The column that ties a challenge of each purpose to what the browser already proves. */
const TIED_BY = { register: "session_id", step_up: "session_id", second_factor: "login_challenge_id", passwordless: "interaction_hash", invitation: "invitation_id" } as const;
type Purpose = keyof typeof TIED_BY;

async function useUp(db: PoolClient, tenantId: string, purpose: Purpose, tiedTo: string | Buffer, now: Date) {
  return (await db.query<{ challenge: Buffer; new_user_id: string | null }>(
    `UPDATE webauthn_challenges SET used_at = $4
      WHERE tenant_id = $1 AND purpose = $2 AND ${TIED_BY[purpose]} = $3 AND used_at IS NULL AND expires_at > $4
     RETURNING challenge, new_user_id`,
    [tenantId, purpose, tiedTo, now],
  )).rows.at(0);
}

/**
 * Use up the live challenge of this purpose, whatever comes of the response: a challenge is good
 * for one verification. Run it in a transaction of its own that commits before the response is
 * verified. Null when there is none: used, expired or never made.
 */
export async function useUpChallenge(
  db: PoolClient, tenantId: string, purpose: Exclude<Purpose, "invitation">, tiedTo: string | Buffer, now: Date,
): Promise<Buffer | null> {
  return (await useUp(db, tenantId, purpose, tiedTo, now))?.challenge ?? null;
}

/** The same for an invitation, with the id that the new account's passkey was made for. */
export async function useUpInvitationChallenge(
  db: PoolClient, tenantId: string, invitationId: string, now: Date,
): Promise<{ challenge: Buffer; newUserId: string } | null> {
  const used = await useUp(db, tenantId, "invitation", invitationId, now);
  return used?.new_user_id ? { challenge: used.challenge, newUserId: used.new_user_id } : null;
}

/**
 * A new challenge. It replaces an earlier one of the same purpose that is tied to the same thing.
 * No user while nobody knows who is signing in, or the account does not exist yet.
 */
async function newChallenge(
  db: PoolClient, owner: { tenantId: string; userId: string | null; newUserId?: string }, purpose: Purpose, tiedTo: string | Buffer, now: Date,
): Promise<{ challenge: Buffer; expiresAt: Date }> {
  await useUp(db, owner.tenantId, purpose, tiedTo, now);
  const challenge = randomBytes(32);
  const expiresAt = new Date(now.getTime() + CHALLENGE_TTL_SECONDS * 1000);
  await db.query(
    `INSERT INTO webauthn_challenges (tenant_id, purpose, challenge, user_id, new_user_id, ${TIED_BY[purpose]}, expires_at) VALUES ($1, $2, $3, $4, $5, $6, $7)`,
    [owner.tenantId, purpose, challenge, owner.userId, owner.newUserId ?? null, tiedTo, expiresAt],
  );
  return { challenge, expiresAt };
}

// ---------- registration ----------

export async function countPasskeys(db: PoolClient, owner: Owner): Promise<number> {
  const r = await db.query<{ n: number }>(
    "SELECT count(*)::int AS n FROM webauthn_credentials WHERE tenant_id = $1 AND user_id = $2", [owner.tenantId, owner.userId]);
  return r.rows[0].n;
}

/** The browser's creation options for a new passkey of `user`, who has the passkeys `has`. */
const creationOptions = (
  cfg: AppConfig, challenge: Buffer, user: { id: string; email: string; org: string }, has: Named[],
): Promise<PublicKeyCredentialCreationOptionsJSON> =>
  generateRegistrationOptions({
    rpName: user.org, rpID: relyingParty(cfg).id,
    userID: new Uint8Array(Buffer.from(user.id.replaceAll("-", ""), "hex")), userName: user.email, userDisplayName: `${user.email} (${user.org})`,
    challenge: new Uint8Array(challenge), timeout: TIMEOUT_MS, attestationType: "none", supportedAlgorithmIDs: ALGORITHMS,
    authenticatorSelection: { residentKey: "required", userVerification: "required" },
    excludeCredentials: has.map(named),
  });

/** The browser's creation options, with a new `register` challenge for this session. */
export async function registrationOptions(
  db: PoolClient, cfg: AppConfig, owner: Owner & { sessionId: string }, now: Date,
): Promise<{ options: PublicKeyCredentialCreationOptionsJSON; expiresAt: Date }> {
  const p = [owner.tenantId, owner.userId];
  const who = (await db.query<{ email: string; org: string }>(
    "SELECT u.email, t.name AS org FROM users u JOIN tenants t ON t.id = u.tenant_id WHERE u.tenant_id = $1 AND u.id = $2", p)).rows[0];
  // Every passkey the user has, a disabled one included: none is made twice on one authenticator.
  const has = (await db.query<Named>(
    "SELECT credential_id, transports FROM webauthn_credentials WHERE tenant_id = $1 AND user_id = $2 ORDER BY created_at, id", p)).rows;
  const { challenge, expiresAt } = await newChallenge(db, owner, "register", owner.sessionId, now);
  return { options: await creationOptions(cfg, challenge, { id: owner.userId, ...who }, has), expiresAt };
}

/** The same for the account that an invitation will make: its id is chosen here, and kept with the challenge. */
export async function invitationOptions(
  db: PoolClient, cfg: AppConfig, inv: { tenantId: string; id: string; email: string; org: string }, now: Date,
): Promise<PublicKeyCredentialCreationOptionsJSON> {
  const newUserId = randomUUID();
  const { challenge } = await newChallenge(db, { tenantId: inv.tenantId, userId: null, newUserId }, "invitation", inv.id, now);
  return creationOptions(cfg, challenge, { id: newUserId, email: inv.email, org: inv.org }, []);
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

// ---------- signing in and step-up ----------

/** The browser's request options. With no `allowed`, the person picks any passkey they have for this service. */
const requestOptions = (cfg: AppConfig, challenge: Buffer, allowed?: Named[]): Promise<PublicKeyCredentialRequestOptionsJSON> =>
  generateAuthenticationOptions({
    rpID: relyingParty(cfg).id, challenge: new Uint8Array(challenge), timeout: TIMEOUT_MS, userVerification: "required",
    ...(allowed ? { allowCredentials: allowed.map(named) } : {}),
  });

/** The browser's request options for the user's passkeys, with a new challenge. Null when none can be used. */
export async function assertionOptions(
  db: PoolClient, cfg: AppConfig, owner: Owner, purpose: "second_factor" | "step_up", tiedTo: string, now: Date,
): Promise<PublicKeyCredentialRequestOptionsJSON | null> {
  const usable = (await db.query<Named>(
    `SELECT credential_id, transports FROM webauthn_credentials
      WHERE tenant_id = $1 AND user_id = $2 AND disabled_at IS NULL ORDER BY created_at, id`, [owner.tenantId, owner.userId])).rows;
  if (usable.length === 0) return null;
  return requestOptions(cfg, (await newChallenge(db, owner, purpose, tiedTo, now)).challenge, usable);
}

/** The same for a sign-in with a passkey alone (section 6.2). `at` null: with a challenge that nobody can use. */
export async function passwordlessOptions(
  cfg: AppConfig, at: { db: PoolClient; tenantId: string; interactionHash: Buffer } | null, now: Date,
): Promise<PublicKeyCredentialRequestOptionsJSON> {
  if (!at) return requestOptions(cfg, randomBytes(32));
  return requestOptions(cfg, (await newChallenge(at.db, { tenantId: at.tenantId, userId: null }, "passwordless", at.interactionHash, now)).challenge);
}

/** Whose passkey, in this organisation, does a response name? */
export async function findPasskeyOwner(db: PoolClient, tenantId: string, response: AuthenticationResponseJSON): Promise<{ id: string; status: string } | null> {
  return (await db.query<{ id: string; status: string }>(
    `SELECT u.id, u.status FROM webauthn_credentials c JOIN users u ON u.tenant_id = c.tenant_id AND u.id = c.user_id
      WHERE c.tenant_id = $1 AND c.credential_id = $2`, [tenantId, Buffer.from(response.rawId, "base64url")])).rows.at(0) ?? null;
}

/** What a verified response says about the passkey, for recordPasskeyUse(). */
export type PasskeyUse = { passkeyId: string; storedCount: number; newCount: number; backupState: boolean };
/** A passkey that a check has just disabled: for the event and the email (http/guards.ts). */
export type DisabledPasskey = {
  passkeyId: string; userId: string; storedCount: number; receivedCount: number; via: "second_factor" | "passwordless" | "step_up"; sessionsEnded: number;
};
/** `disabled` with `sign_count`. */
export type WrongAssertion = { outcome: "wrong"; reason: "bad_passkey" | "unknown_passkey" | "disabled_passkey" | "sign_count"; disabled?: DisabledPasskey };
export type CheckedAssertion = { outcome: "right"; use: PasskeyUse } | WrongAssertion;

/**
 * Is this the response of one of the user's passkeys to this challenge? Run it under the user's
 * row lock. The library verifies the signature, the challenge, the origin, the relying party and
 * user verification. It is given a stored count of 0, because it compares counts before it checks
 * the signature, and anyone can write a count into an unsigned response. The count is judged here,
 * once the signature is good (section 2.7): one that has not gone up means that the passkey may have
 * been copied, so it is disabled and every session that used it ends, in this transaction.
 */
export async function checkAssertion(
  db: PoolClient, cfg: AppConfig, owner: Owner, response: AuthenticationResponseJSON, challenge: Buffer, via: DisabledPasskey["via"], now: Date,
): Promise<CheckedAssertion> {
  const passkey = (await db.query<{ id: string; public_key: Buffer; sign_count: string; disabled: boolean }>(
    `SELECT id, public_key, sign_count, disabled_at IS NOT NULL AS disabled FROM webauthn_credentials
      WHERE tenant_id = $1 AND user_id = $2 AND credential_id = $3`,
    [owner.tenantId, owner.userId, Buffer.from(response.rawId, "base64url")],
  )).rows.at(0);
  if (!passkey) return { outcome: "wrong", reason: "unknown_passkey" };
  if (passkey.disabled) return { outcome: "wrong", reason: "disabled_passkey" };

  const rp = relyingParty(cfg);
  let result;
  try {
    result = await verifyAuthenticationResponse({
      response, expectedChallenge: challenge.toString("base64url"), expectedOrigin: rp.origin, expectedRPID: rp.id, requireUserVerification: true,
      credential: { id: response.id, publicKey: new Uint8Array(passkey.public_key), counter: 0 },
    });
  } catch {
    return { outcome: "wrong", reason: "bad_passkey" };
  }
  if (!result.verified) return { outcome: "wrong", reason: "bad_passkey" };

  const { newCounter: newCount, credentialBackedUp: backupState } = result.authenticationInfo;
  const storedCount = Number(passkey.sign_count);
  if (storedCount > 0 && newCount <= storedCount) {
    await db.query("UPDATE webauthn_credentials SET disabled_at = $3 WHERE tenant_id = $1 AND id = $2", [owner.tenantId, passkey.id, now]);
    const sessionsEnded = await endSessionsThatUsed(db, owner.tenantId, owner.userId, { passkeyId: passkey.id }, "passkey_disabled");
    return {
      outcome: "wrong", reason: "sign_count",
      disabled: { passkeyId: passkey.id, userId: owner.userId, storedCount, receivedCount: newCount, via, sessionsEnded },
    };
  }
  return { outcome: "right", use: { passkeyId: passkey.id, storedCount, newCount, backupState } };
}

/**
 * Record a use that checkAssertion() found right, in the transaction that acts on it. FALSE when the
 * passkey was removed, disabled or used again since then.
 */
export async function recordPasskeyUse(db: PoolClient, owner: Owner, use: PasskeyUse, now: Date): Promise<boolean> {
  const r = await db.query(
    `UPDATE webauthn_credentials SET sign_count = $5, backup_state = $6, last_used_at = $7
      WHERE tenant_id = $1 AND user_id = $2 AND id = $3 AND disabled_at IS NULL AND sign_count = $4`,
    [owner.tenantId, owner.userId, use.passkeyId, use.storedCount, use.newCount, use.backupState, now],
  );
  return r.rowCount === 1;
}

/** Can this user sign in with a passkey: do they have one that is not disabled? */
export async function hasUsablePasskey(db: PoolClient, owner: Owner): Promise<boolean> {
  return (await db.query(
    "SELECT 1 FROM webauthn_credentials WHERE tenant_id = $1 AND user_id = $2 AND disabled_at IS NULL LIMIT 1", [owner.tenantId, owner.userId])).rowCount === 1;
}

// ---------- the list ----------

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

/** Null when it is not the user's. */
export async function renamePasskey(db: PoolClient, owner: Owner, id: string, name: string): Promise<Passkey | null> {
  return (await db.query<Passkey>(
    `UPDATE webauthn_credentials SET name = $4 WHERE tenant_id = $1 AND user_id = $2 AND id = $3 RETURNING ${SHOWN}`,
    [owner.tenantId, owner.userId, id, name])).rows.at(0) ?? null;
}

/** The user's passkeys, oldest first. */
export async function listPasskeys(db: PoolClient, owner: Owner): Promise<Passkey[]> {
  return (await db.query<Passkey>(
    `SELECT ${SHOWN} FROM webauthn_credentials WHERE tenant_id = $1 AND user_id = $2 ORDER BY created_at, id`, [owner.tenantId, owner.userId])).rows;
}
