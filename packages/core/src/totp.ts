// Server-side TOTP (RFC 6238 / RFC 4226) using node:crypto. Synchronous, no deps.
import { createHmac, timingSafeEqual } from "node:crypto";

export type TotpAlgorithm = "SHA1" | "SHA256" | "SHA512";

const ALG: Record<TotpAlgorithm, string> = { SHA1: "sha1", SHA256: "sha256", SHA512: "sha512" };

export type TotpOptions = {
  period?: number;
  digits?: number;
  algorithm?: TotpAlgorithm;
  t0?: number;
};

export type FindStepOptions = {
  window?: number;
  period?: number;
  digits?: number;
  algorithm?: TotpAlgorithm;
};

export function hotp(
  secret: Uint8Array,
  counter: number,
  digits = 6,
  algorithm: TotpAlgorithm = "SHA1",
): string {
  if (!ALG[algorithm]) throw new Error("Unsupported algorithm");
  if (![6, 7, 8].includes(digits)) throw new Error("Unsupported digits");
  if (!Number.isSafeInteger(counter) || counter < 0) throw new Error("Bad counter");
  if (!secret || secret.length === 0) throw new Error("Secret is required");
  const msg = Buffer.alloc(8);
  msg.writeBigUInt64BE(BigInt(counter));
  const h = createHmac(ALG[algorithm], secret).update(msg).digest();
  const o = h[h.length - 1] & 0x0f;
  const bin = ((h[o] & 0x7f) << 24) | (h[o + 1] << 16) | (h[o + 2] << 8) | h[o + 3];
  return String(bin % 10 ** digits).padStart(digits, "0");
}

export function totpAt(
  secret: Uint8Array,
  unixSeconds: number,
  { period = 30, digits = 6, algorithm = "SHA1", t0 = 0 }: TotpOptions = {},
): string {
  return hotp(secret, Math.floor((unixSeconds - t0) / period), digits, algorithm);
}

export function currentStep(unixSeconds: number, period = 30, t0 = 0): number {
  return Math.floor((unixSeconds - t0) / period);
}

// Returns the matching time step (number) or null. Checks every step in the window
// (no early exit) so timing does not reveal which step matched.
export function findMatchingStep(
  secret: Uint8Array,
  submitted: unknown,
  unixSeconds: number,
  { window = 1, period = 30, digits = 6, algorithm = "SHA1" }: FindStepOptions = {},
): number | null {
  if (typeof submitted !== "string" || !/^\d+$/.test(submitted) || submitted.length !== digits) return null;
  const base = currentStep(unixSeconds, period);
  const given = Buffer.from(submitted);
  let match: number | null = null;
  for (let d = -window; d <= window; d++) {
    const step = base + d;
    if (step < 0) continue;
    const expected = Buffer.from(hotp(secret, step, digits, algorithm));
    if (expected.length === given.length && timingSafeEqual(expected, given) && match === null) match = step;
  }
  return match;
}

// Replay rule: accept only if matchedStep > lastUsedStep. Persist atomically in SQL:
//   UPDATE mfa_enrollments SET last_used_step = $step
//   WHERE id=$1 AND tenant_id=$2 AND confirmed_at IS NOT NULL
//     AND (last_used_step IS NULL OR last_used_step < $step) RETURNING id;
// rowCount === 1  => accepted.  rowCount === 0 => replay or race loser: reject.
export function isReplay(matchedStep: number, lastUsedStep: number | null | undefined): boolean {
  return lastUsedStep !== null && lastUsedStep !== undefined && matchedStep <= lastUsedStep;
}
