// Second-factor building blocks. All cryptography comes from packages/core and node:crypto:
// this file only decides parameters, purposes and the SQL that stores the results.
import { randomBytes, randomUUID } from "node:crypto";
import type { PoolClient } from "pg";
import { base32Encode } from "../../../../packages/core/src/base32.ts";
import type { AppConfig } from "../../../../packages/core/src/config.ts";
import { generateRecoveryCodes, hashCode } from "../../../../packages/core/src/recovery-codes.ts";
import { open, seal } from "../../../../packages/core/src/secret-box.ts";
import { findMatchingStep } from "../../../../packages/core/src/totp.ts";

// Fixed by the stage 2 design. Any standard authenticator app works with these.
export const TOTP = { algorithm: "SHA1", digits: 6, period: 30, window: 1, secretBytes: 20 } as const;
const RECOVERY_CODE_COUNT = 10;
export const PENDING_ENROLLMENT_TTL_SECONDS = 900;

// The purpose is part of the authenticated data of every sealed secret (with the tenant id and
// the user id). A pending secret copied into the confirmed table therefore does not decrypt.
export const PURPOSE_CONFIRMED = "mfa-totp";
export const PURPOSE_PENDING = "mfa-totp-pending";
export type SecretPurpose = typeof PURPOSE_CONFIRMED | typeof PURPOSE_PENDING;

type Keys = AppConfig["keys"];
type Owner = { tenantId: string; userId: string };
export type SealedRow = { secret_ciphertext: Buffer; secret_nonce: Buffer; key_version: number };

export const generateTotpSecret = (): Buffer => randomBytes(TOTP.secretBytes);

/** Encrypt with the ACTIVE key version. */
export function sealTotpSecret(keys: Keys, owner: Owner, purpose: SecretPurpose, secret: Uint8Array): SealedRow {
  const s = seal({
    masterKey: keys.byVersion[keys.activeVersion], keyVersion: keys.activeVersion,
    tenantId: owner.tenantId, userId: owner.userId, enrollmentId: purpose, plaintext: secret,
  });
  return { secret_ciphertext: s.ciphertext, secret_nonce: s.nonce, key_version: s.keyVersion };
}

/** Decrypt with the key version stored on the ROW. Throws if the key is unknown or the row was moved. */
export function openTotpSecret(keys: Keys, owner: Owner, purpose: SecretPurpose, row: SealedRow): Buffer {
  return open({
    masterKeys: keys.byVersion, keyVersion: row.key_version,
    tenantId: owner.tenantId, userId: owner.userId, enrollmentId: purpose,
    ciphertext: row.secret_ciphertext, nonce: row.secret_nonce,
  });
}

/** The time step a submitted code matches, one step either side of `now`, or null. */
export function matchTotpStep(secret: Uint8Array, code: string, now: Date): number | null {
  return findMatchingStep(secret, code, Math.floor(now.getTime() / 1000), TOTP);
}

export function otpauthUri(issuer: string, account: string, secretBase32: string): string {
  const label = `${encodeURIComponent(issuer)}:${encodeURIComponent(account)}`;
  const q = new URLSearchParams({
    secret: secretBase32, issuer, algorithm: TOTP.algorithm, digits: String(TOTP.digits), period: String(TOTP.period),
  });
  return `otpauth://totp/${label}?${q.toString().replace(/\+/g, "%20")}`;
}

export const secretToBase32 = (secret: Uint8Array): string => base32Encode(secret);

/** One of a user's second factors: the authenticator app, or the passkey with this row id. */
export type SecondFactor = "app" | { passkeyId: string };

/**
 * "Does this user have a second factor?" Migration 017's user_has_second_factor() is the one
 * answer, for every kind (stage 4a contract section 2.3); nothing asks it another way.
 */
export async function hasSecondFactor(db: PoolClient, owner: Owner): Promise<boolean> {
  const r = await db.query<{ has: boolean }>("SELECT user_has_second_factor($1, $2) AS has", [owner.tenantId, owner.userId]);
  return r.rows[0].has;
}

export type ConfirmedEnrollment = SealedRow & { id: string; confirmed_at: Date };

/** The user's CONFIRMED enrollment, or null. A pending secret is never returned from here. */
export async function loadConfirmedEnrollment(db: PoolClient, owner: Owner): Promise<ConfirmedEnrollment | null> {
  const r = await db.query<ConfirmedEnrollment>(
    `SELECT id, secret_ciphertext, secret_nonce, key_version, confirmed_at
       FROM mfa_enrollments
      WHERE tenant_id = $1 AND user_id = $2 AND type = 'totp' AND confirmed_at IS NOT NULL`,
    [owner.tenantId, owner.userId],
  );
  return r.rows.at(0) ?? null;
}

/**
 * Does what was submitted match the user's confirmed second factor right now? Reads only; it
 * consumes nothing. This is the `compare` step of attemptSecondFactor() (security/lockout.ts):
 * a wrong answer is counted there, a right one goes on to the request's own transaction, which
 * matches again and records the code as used. `void` means there is nothing to compare against:
 * the user has no second factor of any kind. A code from someone who has one, but no app, is wrong.
 */
export async function compareSecondFactor(
  db: PoolClient, keys: Keys, owner: Owner, submitted: { code?: string; recovery_code?: string }, now: Date,
): Promise<"right" | "wrong" | "void"> {
  if (!(await hasSecondFactor(db, owner))) return "void";
  if (submitted.code !== undefined) {
    const enrollment = await loadConfirmedEnrollment(db, owner);
    if (!enrollment) return "wrong";
    const secret = openTotpSecret(keys, owner, PURPOSE_CONFIRMED, enrollment);
    return matchTotpStep(secret, submitted.code, now) === null ? "wrong" : "right";
  }
  const r = await db.query(
    "SELECT 1 FROM recovery_codes WHERE tenant_id = $1 AND user_id = $2 AND code_hmac = $3 AND used_at IS NULL",
    [owner.tenantId, owner.userId, hashCode(keys.recoveryPepper, submitted.recovery_code ?? "")],
  );
  return r.rowCount === 1 ? "right" : "wrong";
}

/**
 * Replay guard (packages/core/src/totp.ts): a time step is accepted at most once per enrollment.
 * FALSE means this step, or a later one, was already used, or that the enrollment is no longer
 * the one the code was matched against. The caller rejects and compares nothing further.
 *
 * `enrollment` is the row the caller read and matched the code against. A replacement keeps the
 * row (and its id) and changes the secret, so the statement also requires the secret's nonce to
 * be unchanged: a code matched against a secret that has since been replaced consumes nothing.
 */
export async function consumeTotpStep(
  db: PoolClient, owner: Owner, enrollment: Pick<ConfirmedEnrollment, "id" | "secret_nonce">, step: number,
): Promise<boolean> {
  const r = await db.query(
    `UPDATE mfa_enrollments SET last_used_step = $4
      WHERE id = $3 AND tenant_id = $1 AND user_id = $2 AND confirmed_at IS NOT NULL
        AND secret_nonce = $5
        AND (last_used_step IS NULL OR last_used_step < $4)
     RETURNING id`,
    [owner.tenantId, owner.userId, enrollment.id, step, enrollment.secret_nonce],
  );
  return r.rowCount === 1;
}

/** Delete every recovery code of the user and create a new batch. Returns the codes, to show once. */
export async function replaceRecoveryCodes(db: PoolClient, owner: Owner, keys: Keys): Promise<string[]> {
  const codes = generateRecoveryCodes(RECOVERY_CODE_COUNT);
  await db.query("DELETE FROM recovery_codes WHERE tenant_id = $1 AND user_id = $2", [owner.tenantId, owner.userId]);
  await db.query(
    `INSERT INTO recovery_codes (tenant_id, user_id, batch_id, code_hmac)
     SELECT $1::uuid, $2::uuid, $3::uuid, h FROM unnest($4::bytea[]) AS h`,
    [owner.tenantId, owner.userId, randomUUID(), codes.map((c) => hashCode(keys.recoveryPepper, c))],
  );
  return codes;
}

/** Use a recovery code. One atomic statement: of any number of concurrent callers, one gets TRUE. */
export async function consumeRecoveryCode(db: PoolClient, owner: Owner, keys: Keys, submitted: string, now: Date): Promise<boolean> {
  const r = await db.query(
    `UPDATE recovery_codes SET used_at = $4
      WHERE tenant_id = $1 AND user_id = $2 AND code_hmac = $3 AND used_at IS NULL
     RETURNING id`,
    [owner.tenantId, owner.userId, hashCode(keys.recoveryPepper, submitted), now],
  );
  return r.rowCount === 1;
}

export async function countRecoveryCodes(db: PoolClient, owner: Owner): Promise<number> {
  const r = await db.query<{ n: number }>(
    "SELECT count(*)::int AS n FROM recovery_codes WHERE tenant_id = $1 AND user_id = $2 AND used_at IS NULL",
    [owner.tenantId, owner.userId],
  );
  return r.rows[0].n;
}

/** Remove every second factor of a user, and all that goes with them. For the admin reset and the owner recovery. */
export async function deleteEverySecondFactor(db: PoolClient, owner: Owner): Promise<void> {
  const p = [owner.tenantId, owner.userId];
  await db.query("DELETE FROM mfa_enrollments WHERE tenant_id = $1 AND user_id = $2", p);
  await db.query("DELETE FROM mfa_pending_enrollments WHERE tenant_id = $1 AND user_id = $2", p);
  await db.query("DELETE FROM webauthn_credentials WHERE tenant_id = $1 AND user_id = $2", p);
  await db.query("DELETE FROM webauthn_challenges WHERE tenant_id = $1 AND user_id = $2", p);
  await db.query("DELETE FROM recovery_codes WHERE tenant_id = $1 AND user_id = $2", p);
}

/**
 * Remove one of the user's factors: the app, with any pending secret, or a passkey, with the open
 * challenges that it could answer. `none` when they do not have it. `last` when it was their last second
 * factor: the recovery codes go only then (section 2.8), with whatever else belonged to having one.
 */
export async function deleteSecondFactor(db: PoolClient, owner: Owner, factor: SecondFactor): Promise<"none" | "one" | "last"> {
  const p = [owner.tenantId, owner.userId];
  const gone = factor === "app"
    ? await db.query("DELETE FROM mfa_enrollments WHERE tenant_id = $1 AND user_id = $2 AND confirmed_at IS NOT NULL", p)
    : await db.query("DELETE FROM webauthn_credentials WHERE tenant_id = $1 AND user_id = $2 AND id = $3", [...p, factor.passkeyId]);
  if (gone.rowCount !== 1) return "none";
  if (factor === "app") await db.query("DELETE FROM mfa_pending_enrollments WHERE tenant_id = $1 AND user_id = $2", p);
  else await db.query("DELETE FROM webauthn_challenges WHERE tenant_id = $1 AND user_id = $2 AND purpose IN ('second_factor', 'step_up')", p);
  if (await hasSecondFactor(db, owner)) return "one";
  await deleteEverySecondFactor(db, owner);
  return "last";
}
