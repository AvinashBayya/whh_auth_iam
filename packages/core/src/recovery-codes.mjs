// 10 single-use recovery codes, 80 bits each (16 Base32 chars shown as XXXX-XXXX-XXXX-XXXX).
// Stored as HMAC-SHA256(pepper, normalizedCode). Pepper lives in env/secret manager, not the DB.
import { randomBytes, createHmac, timingSafeEqual } from "node:crypto";
import { base32Encode } from "./base32.mjs";

export function generateRecoveryCodes(count = 10) {
  return Array.from({ length: count }, () => {
    const raw = base32Encode(randomBytes(10)); // 80 bits -> 16 chars
    return raw.match(/.{4}/g).join("-");
  });
}
export const normalize = (code) => String(code).replace(/[\s-]/g, "").toUpperCase();
export const hashCode = (pepper, code) => createHmac("sha256", pepper).update(normalize(code)).digest();
export function verifyCode(pepper, submitted, storedHash) {
  const h = hashCode(pepper, submitted);
  return h.length === storedHash.length && timingSafeEqual(h, storedHash);
}
