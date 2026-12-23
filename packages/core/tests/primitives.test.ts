import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { base32Decode, base32Encode } from "../src/base32.ts";
import { hotp, totpAt, findMatchingStep, isReplay } from "../src/totp.ts";
import { seal, open } from "../src/secret-box.ts";
import { generateRecoveryCodes, hashCode, verifyCode } from "../src/recovery-codes.ts";

const k1 = Buffer.from("12345678901234567890");
const k256 = Buffer.from("12345678901234567890123456789012");
const k512 = Buffer.from("1234567890123456789012345678901234567890123456789012345678901234");

// RFC 4226 Appendix D
["755224", "287082", "359152", "969429", "338314", "254676", "287922", "162583", "399871", "520489"]
  .forEach((e, i) => { assert.equal(hotp(k1, i), e); });

// RFC 6238 Appendix B (all 3 algorithms, 8 digits)
const v: Array<[number, string, string, string]> = [
  [59, "94287082", "46119246", "90693936"],
  [1111111109, "07081804", "68084774", "25091201"],
  [1111111111, "14050471", "67062674", "99943326"],
  [1234567890, "89005924", "91819424", "93441116"],
  [2000000000, "69279037", "90698825", "38618901"],
  [20000000000, "65353130", "77737706", "47863826"],
];
for (const [t, a, b, c] of v) {
  assert.equal(totpAt(k1, t, { digits: 8, algorithm: "SHA1" }), a);
  assert.equal(totpAt(k256, t, { digits: 8, algorithm: "SHA256" }), b);
  assert.equal(totpAt(k512, t, { digits: 8, algorithm: "SHA512" }), c);
}

// Base32 round trip + strictness
for (let n = 1; n < 40; n++) {
  const r = randomBytes(n);
  assert.deepEqual(Buffer.from(base32Decode(base32Encode(r))), r);
}
assert.equal(base32Encode(k1), "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
assert.throws(() => base32Decode("AB1"));
assert.throws(() => base32Decode(""));
// impossible lengths are rejected (a 1-character secret used to decode to an empty key)
for (const s of ["A", "AAA", "AAAAAA", "AAAAAAAAA"]) assert.throws(() => base32Decode(s), /length/);
for (const s of ["AA", "AAAA", "AAAAA", "AAAAAAA", "AAAAAAAA", "JBSWY3DPEHPK3PXP"]) base32Decode(s);
assert.throws(() => hotp(Buffer.alloc(0), 1), /Secret is required/);
assert.deepEqual(Buffer.from(base32Decode("gezd-gnbv gy3t qojq=")), Buffer.from("1234567890"));

// Drift window and replay
const now = 1_700_000_000;
const step = Math.floor(now / 30);
const code = (d: number) => totpAt(k1, (step + d) * 30);
assert.equal(findMatchingStep(k1, code(0), now), step);
assert.equal(findMatchingStep(k1, code(-1), now), step - 1);
assert.equal(findMatchingStep(k1, code(1), now), step + 1);
assert.equal(findMatchingStep(k1, code(2), now), null);
assert.equal(findMatchingStep(k1, code(-2), now), null);
assert.equal(findMatchingStep(k1, "12345", now), null);
assert.equal(findMatchingStep(k1, "abcdef", now), null);
assert.equal(isReplay(step, step), true);
assert.equal(isReplay(step, step - 1), false);
assert.equal(isReplay(step - 1, step), true);
assert.equal(isReplay(step, null), false);

// secret-box: round trip, tamper, wrong tenant/user/enrollment, wrong key version, nonce uniqueness
const mk = randomBytes(32);
const masterKeys: Record<number, Buffer> = { 1: mk };
const ctx = { tenantId: "t-a", userId: "u-1", enrollmentId: "e-1" };
const sealed = seal({ masterKey: mk, keyVersion: 1, ...ctx, plaintext: k1 });
assert.deepEqual(open({ masterKeys, ...ctx, ...sealed }), k1);
assert.throws(() => open({ masterKeys, ...ctx, tenantId: "t-b", keyVersion: sealed.keyVersion, ciphertext: sealed.ciphertext, nonce: sealed.nonce }));
assert.throws(() => open({ masterKeys, ...ctx, userId: "u-2", keyVersion: sealed.keyVersion, ciphertext: sealed.ciphertext, nonce: sealed.nonce }));
assert.throws(() => open({ masterKeys, ...ctx, enrollmentId: "e-2", keyVersion: sealed.keyVersion, ciphertext: sealed.ciphertext, nonce: sealed.nonce }));
const bad = Buffer.from(sealed.ciphertext);
bad[0] ^= 1;
assert.throws(() => open({ masterKeys, ...ctx, keyVersion: sealed.keyVersion, ciphertext: bad, nonce: sealed.nonce }));
assert.throws(() => open({ masterKeys: { 2: mk }, ...ctx, ...sealed }));
const s2 = seal({ masterKey: mk, keyVersion: 1, ...ctx, plaintext: k1 });
assert.notDeepEqual(s2.nonce, sealed.nonce);
// key rotation: v2 master decrypts v2 rows, v1 rows still open while v1 retained
const mk2 = randomBytes(32);
const both: Record<number, Buffer> = { 1: mk, 2: mk2 };
const s3 = seal({ masterKey: mk2, keyVersion: 2, ...ctx, plaintext: k1 });
assert.deepEqual(open({ masterKeys: both, ...ctx, ...s3 }), k1);
assert.deepEqual(open({ masterKeys: both, ...ctx, ...sealed }), k1);

// recovery codes
const pepper = randomBytes(32);
const codes = generateRecoveryCodes(10);
assert.equal(new Set(codes).size, 10);
assert.ok(codes.every((c) => /^[A-Z2-7]{4}(-[A-Z2-7]{4}){3}$/.test(c)));
const h = hashCode(pepper, codes[0]);
assert.equal(verifyCode(pepper, codes[0].toLowerCase().replaceAll("-", " "), h), true);
assert.equal(verifyCode(pepper, codes[1], h), false);
assert.equal(verifyCode(randomBytes(32), codes[0], h), false);

console.log("ALL TESTS PASS");
