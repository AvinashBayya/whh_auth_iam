// Envelope-style encryption of TOTP seeds at rest.
// masterKey: 32 random bytes from env/secret manager (never in the DB, never in logs).
// Per-tenant data key = HKDF-SHA256(masterKey, info = "iam-mfa-secret|v<keyVersion>|<tenantId>").
// AAD binds ciphertext to tenant+user+enrollment, so rows cannot be swapped between tenants/users.
import { createCipheriv, createDecipheriv, hkdfSync, randomBytes } from "node:crypto";

function dataKey(masterKey: Buffer, tenantId: string, keyVersion: number): Buffer {
  if (!Buffer.isBuffer(masterKey) || masterKey.length !== 32) throw new Error("masterKey must be 32 bytes");
  return Buffer.from(hkdfSync("sha256", masterKey, Buffer.alloc(0), `iam-mfa-secret|v${String(keyVersion)}|${tenantId}`, 32));
}

const aad = (t: string, u: string, e: string): Buffer => Buffer.from(`${t}|${u}|${e}`);

export type SealInput = {
  masterKey: Buffer;
  keyVersion: number;
  tenantId: string;
  userId: string;
  enrollmentId: string;
  plaintext: Uint8Array;
};

export type SealedSecret = {
  ciphertext: Buffer;
  nonce: Buffer;
  keyVersion: number;
};

export type OpenInput = {
  /** By version. A stored version may have no key here (one taken out of the configuration). */
  masterKeys: Partial<Record<number, Buffer>>;
  keyVersion: number;
  tenantId: string;
  userId: string;
  enrollmentId: string;
  ciphertext: Buffer;
  nonce: Buffer;
};

export function seal({ masterKey, keyVersion, tenantId, userId, enrollmentId, plaintext }: SealInput): SealedSecret {
  const nonce = randomBytes(12); // unique per encryption, stored with ciphertext
  const c = createCipheriv("aes-256-gcm", dataKey(masterKey, tenantId, keyVersion), nonce);
  c.setAAD(aad(tenantId, userId, enrollmentId));
  const ct = Buffer.concat([c.update(plaintext), c.final()]);
  return { ciphertext: Buffer.concat([ct, c.getAuthTag()]), nonce, keyVersion };
}

export function open({ masterKeys, keyVersion, tenantId, userId, enrollmentId, ciphertext, nonce }: OpenInput): Buffer {
  const masterKey = masterKeys[keyVersion];
  if (!masterKey) throw new Error("Unknown key version");
  // The tag is 16 bytes; Node would accept a shorter one (decision 124).
  const d = createDecipheriv("aes-256-gcm", dataKey(masterKey, tenantId, keyVersion), nonce, { authTagLength: 16 });
  d.setAAD(aad(tenantId, userId, enrollmentId));
  d.setAuthTag(ciphertext.subarray(ciphertext.length - 16));
  return Buffer.concat([d.update(ciphertext.subarray(0, ciphertext.length - 16)), d.final()]);
}

// ---------------------------------------------------------------------------------------------
// Stage 3 (decision A-2): sealing for values that belong to no user. Same algorithm (AES-256-GCM,
// 12-byte nonce, 16-byte tag appended), same master keys and key versions as seal/open above. The
// data key is derived with its own label, and the authenticated data binds the value to its
// purpose and its owner's id: "whh-seal|v1|{purpose}|{id}". A value sealed for one purpose or id
// does not open for another, and nothing sealed here opens with open(), nor the reverse.
// seal/open above are unchanged.

type SealPurpose = "application-secret" | "signing-key";
const SEAL_PURPOSES: readonly SealPurpose[] = ["application-secret", "signing-key"];

function purposeKey(masterKey: Buffer, purpose: SealPurpose, keyVersion: number): Buffer {
  if (!Buffer.isBuffer(masterKey) || masterKey.length !== 32) throw new Error("masterKey must be 32 bytes");
  return Buffer.from(hkdfSync("sha256", masterKey, Buffer.alloc(0), `whh-seal|v${String(keyVersion)}|${purpose}`, 32));
}

function purposeAad(purpose: SealPurpose, id: string): Buffer {
  if (!SEAL_PURPOSES.includes(purpose)) throw new Error("Unknown seal purpose");
  if (typeof id !== "string" || id.length === 0 || id.length > 200 || id.includes("|")) throw new Error("Bad seal id");
  return Buffer.from(`whh-seal|v1|${purpose}|${id}`);
}

export type SealForInput = { masterKey: Buffer; keyVersion: number; purpose: SealPurpose; id: string; plaintext: Uint8Array };
export type OpenForInput = {
  masterKeys: Partial<Record<number, Buffer>>; keyVersion: number; purpose: SealPurpose; id: string; ciphertext: Buffer; nonce: Buffer;
};

export function sealFor({ masterKey, keyVersion, purpose, id, plaintext }: SealForInput): SealedSecret {
  const ad = purposeAad(purpose, id);
  const nonce = randomBytes(12);
  const c = createCipheriv("aes-256-gcm", purposeKey(masterKey, purpose, keyVersion), nonce);
  c.setAAD(ad);
  const ct = Buffer.concat([c.update(plaintext), c.final()]);
  return { ciphertext: Buffer.concat([ct, c.getAuthTag()]), nonce, keyVersion };
}

export function openFor({ masterKeys, keyVersion, purpose, id, ciphertext, nonce }: OpenForInput): Buffer {
  const ad = purposeAad(purpose, id);
  const masterKey = masterKeys[keyVersion];
  if (!masterKey) throw new Error("Unknown key version");
  if (ciphertext.length < 16) throw new Error("Sealed value too short");
  const d = createDecipheriv("aes-256-gcm", purposeKey(masterKey, purpose, keyVersion), nonce, { authTagLength: 16 });
  d.setAAD(ad);
  d.setAuthTag(ciphertext.subarray(ciphertext.length - 16));
  return Buffer.concat([d.update(ciphertext.subarray(0, ciphertext.length - 16)), d.final()]);
}

/** A 32-byte key for one named use, derived from a master key (HKDF-SHA256). */
export function deriveKey(masterKey: Buffer, label: string): Buffer {
  if (!Buffer.isBuffer(masterKey) || masterKey.length !== 32) throw new Error("masterKey must be 32 bytes");
  if (!/^[a-z0-9-]+\|v\d+$/.test(label) || label.startsWith("iam-mfa-secret") || label.startsWith("whh-seal")) {
    throw new Error("Bad key label");
  }
  return Buffer.from(hkdfSync("sha256", masterKey, Buffer.alloc(0), `whh-derive|${label}`, 32));
}
