// Envelope-style encryption of TOTP seeds at rest.
// masterKey: 32 random bytes from env/secret manager (never in the DB, never in logs).
// Per-tenant data key = HKDF-SHA256(masterKey, info = "iam-mfa-secret|v<keyVersion>|<tenantId>").
// AAD binds ciphertext to tenant+user+enrollment, so rows cannot be swapped between tenants/users.
import { createCipheriv, createDecipheriv, hkdfSync, randomBytes } from "node:crypto";

function dataKey(masterKey: Buffer, tenantId: string, keyVersion: number): Buffer {
  if (!Buffer.isBuffer(masterKey) || masterKey.length !== 32) throw new Error("masterKey must be 32 bytes");
  return Buffer.from(hkdfSync("sha256", masterKey, Buffer.alloc(0), `iam-mfa-secret|v${keyVersion}|${tenantId}`, 32));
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
  masterKeys: Record<number, Buffer>;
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
  const d = createDecipheriv("aes-256-gcm", dataKey(masterKey, tenantId, keyVersion), nonce);
  d.setAAD(aad(tenantId, userId, enrollmentId));
  d.setAuthTag(ciphertext.subarray(ciphertext.length - 16));
  return Buffer.concat([d.update(ciphertext.subarray(0, ciphertext.length - 16)), d.final()]);
}
