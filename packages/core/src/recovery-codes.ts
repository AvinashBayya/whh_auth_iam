// 10 single-use recovery codes, 80 bits each (16 Base32 chars shown as XXXX-XXXX-XXXX-XXXX).
// Stored as HMAC-SHA256(pepper, normalizedCode). Pepper lives in env/secret manager, not the DB.
import { randomBytes, createHmac, timingSafeEqual } from "node:crypto";
import { base32Encode } from "./base32.ts";

export function generateRecoveryCodes(count = 10): string[] {
  return Array.from({ length: count }, () => {
    const raw = base32Encode(randomBytes(10)); // 80 bits -> 16 chars
    return [0, 4, 8, 12].map((i) => raw.slice(i, i + 4)).join("-");
  });
}

const normalize = (code: string): string => code.replace(/[\s-]/g, "").toUpperCase();

export const hashCode = (pepper: Buffer | Uint8Array | string, code: string): Buffer =>
  createHmac("sha256", pepper).update(normalize(code)).digest();

export function verifyCode(pepper: Buffer | Uint8Array | string, submitted: string, storedHash: Buffer): boolean {
  const h = hashCode(pepper, submitted);
  return h.length === storedHash.length && timingSafeEqual(h, storedHash);
}
