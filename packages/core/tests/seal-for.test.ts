// sealFor / openFor (decision A-2, docs/api/stage-3-contract.md section 2.9) and deriveKey.
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { seal, open, sealFor, openFor, deriveKey } from "../src/secret-box.ts";

const mk = randomBytes(32);
const mk2 = randomBytes(32);
const masterKeys = { 1: mk };
const secret = randomBytes(32);
const app = { purpose: "application-secret" as const, id: "0b6f3c9e-1d2a-4c55-9a51-111111111111" };

// round trip
const s = sealFor({ masterKey: mk, keyVersion: 1, ...app, plaintext: secret });
assert.deepEqual(openFor({ masterKeys, ...app, ...s }), secret);
assert.equal(s.nonce.length, 12);
assert.equal(s.ciphertext.length, secret.length + 16);
assert.ok(!s.ciphertext.includes(secret), "the plaintext is not in the sealed value");

// bound to its purpose and its id: another application's identifiers do not open it (test 20)
assert.throws(() => openFor({ masterKeys, ...app, id: "0b6f3c9e-1d2a-4c55-9a51-222222222222", ...{ keyVersion: 1, ciphertext: s.ciphertext, nonce: s.nonce } }));
assert.throws(() => openFor({ masterKeys, purpose: "signing-key", id: app.id, keyVersion: 1, ciphertext: s.ciphertext, nonce: s.nonce }));

// does not open with the existing open(), for any reading of the id as tenant, user or enrollment
for (const ids of [
  { tenantId: app.id, userId: app.id, enrollmentId: app.id },
  { tenantId: "application-secret", userId: app.id, enrollmentId: "" },
  { tenantId: "whh-seal", userId: "v1", enrollmentId: `application-secret|${app.id}` },
]) {
  assert.throws(() => open({ masterKeys, keyVersion: 1, ...ids, ciphertext: s.ciphertext, nonce: s.nonce }));
}
// and the reverse: a value sealed by seal() does not open with openFor()
const old = seal({ masterKey: mk, keyVersion: 1, tenantId: app.id, userId: app.id, enrollmentId: app.id, plaintext: secret });
assert.throws(() => openFor({ masterKeys, ...app, ...old }));
assert.throws(() => openFor({ masterKeys, purpose: "signing-key", id: app.id, ...old }));

// tampering: any changed byte of the ciphertext, the tag or the nonce
for (const i of [0, secret.length - 1, secret.length, s.ciphertext.length - 1]) {
  const bad = Buffer.from(s.ciphertext); bad[i] ^= 1;
  assert.throws(() => openFor({ masterKeys, ...app, keyVersion: 1, ciphertext: bad, nonce: s.nonce }));
}
const badNonce = Buffer.from(s.nonce); badNonce[0] ^= 1;
assert.throws(() => openFor({ masterKeys, ...app, keyVersion: 1, ciphertext: s.ciphertext, nonce: badNonce }));
assert.throws(() => openFor({ masterKeys, ...app, keyVersion: 1, ciphertext: s.ciphertext.subarray(0, 10), nonce: s.nonce }));

// key versions: unknown version refused; a value sealed under version 2 opens with both keys loaded
assert.throws(() => openFor({ masterKeys: { 2: mk }, ...app, ...s }));
const s2 = sealFor({ masterKey: mk2, keyVersion: 2, ...app, plaintext: secret });
assert.deepEqual(openFor({ masterKeys: { 1: mk, 2: mk2 }, ...app, ...s2 }), secret);
assert.deepEqual(openFor({ masterKeys: { 1: mk, 2: mk2 }, ...app, ...s }), secret);
assert.throws(() => openFor({ masterKeys: { 1: mk2 }, ...app, ...s }), "the wrong master key does not open it");

// a fresh nonce each time
const again = sealFor({ masterKey: mk, keyVersion: 1, ...app, plaintext: secret });
assert.notDeepEqual(again.nonce, s.nonce);
assert.notDeepEqual(again.ciphertext, s.ciphertext);

// signing keys: a private key sealed for one key id does not open for another
const pk = randomBytes(1200);
const k = sealFor({ masterKey: mk, keyVersion: 1, purpose: "signing-key", id: "key-a", plaintext: pk });
assert.deepEqual(openFor({ masterKeys, purpose: "signing-key", id: "key-a", ...k }), pk);
assert.throws(() => openFor({ masterKeys, purpose: "signing-key", id: "key-b", ...k }));
assert.throws(() => openFor({ masterKeys, purpose: "application-secret", id: "key-a", ...k }));

// bad inputs are refused, not sealed
assert.throws(() => sealFor({ masterKey: mk, keyVersion: 1, purpose: "other" as never, id: "x", plaintext: secret }));
assert.throws(() => sealFor({ masterKey: mk, keyVersion: 1, ...app, id: "", plaintext: secret }));
assert.throws(() => sealFor({ masterKey: mk, keyVersion: 1, ...app, id: "a|b", plaintext: secret }));
assert.throws(() => sealFor({ masterKey: randomBytes(16), keyVersion: 1, ...app, plaintext: secret }));

// deriveKey: 32 bytes, stable, different per label and per master key, and refuses the labels
// the sealing functions use
const c1 = deriveKey(mk, "oidc-cookie|v1");
assert.equal(c1.length, 32);
assert.deepEqual(deriveKey(mk, "oidc-cookie|v1"), c1);
assert.notDeepEqual(deriveKey(mk, "oidc-cookie|v2"), c1);
assert.notDeepEqual(deriveKey(mk2, "oidc-cookie|v1"), c1);
assert.throws(() => deriveKey(mk, "whh-seal|v1"));
assert.throws(() => deriveKey(mk, "iam-mfa-secret|v1"));
assert.throws(() => deriveKey(mk, "no version"));
assert.throws(() => deriveKey(randomBytes(31), "oidc-cookie|v1"));

console.log("SEAL-FOR TESTS PASS");
