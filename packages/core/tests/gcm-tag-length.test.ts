// Semgrep's first run (Stage 4a, decision 124): a sealed value's AES-GCM tag is always 16 bytes.
// open() takes the last 16 bytes of a stored value as its tag. A stored value shorter than that
// gave it a shorter tag, and Node accepts tags of 4 to 16 bytes unless the expected length is
// set. A sealed empty value is its 16-byte tag alone, and its first 4 or 8 bytes are that tag
// truncated, which GCM verifies: such a cut value opened.
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { seal, open, sealFor, openFor } from "../src/secret-box.ts";

const mk = randomBytes(32);
const masterKeys = { 1: mk };
const ctx = { tenantId: "t-a", userId: "u-1", enrollmentId: "e-1" };
const empty = seal({ masterKey: mk, keyVersion: 1, ...ctx, plaintext: new Uint8Array(0) });
assert.equal(empty.ciphertext.length, 16, "a sealed empty value is its tag alone");
assert.deepEqual(open({ masterKeys, ...ctx, ...empty }), Buffer.alloc(0));
for (let n = 0; n < 16; n++) {
  const cut = empty.ciphertext.subarray(0, n);
  assert.throws(() => open({ masterKeys, ...ctx, keyVersion: 1, ciphertext: cut, nonce: empty.nonce }), `open(): cut to ${String(n)} bytes`);
}

const app = { purpose: "application-secret" as const, id: "0b6f3c9e-1d2a-4c55-9a51-111111111111" };
const emptyFor = sealFor({ masterKey: mk, keyVersion: 1, ...app, plaintext: new Uint8Array(0) });
assert.deepEqual(openFor({ masterKeys, ...app, ...emptyFor }), Buffer.alloc(0));
for (let n = 0; n < 16; n++) {
  const cut = emptyFor.ciphertext.subarray(0, n);
  assert.throws(() => openFor({ masterKeys, ...app, keyVersion: 1, ciphertext: cut, nonce: emptyFor.nonce }), `openFor(): cut to ${String(n)} bytes`);
}
console.log("gcm-tag-length: ok");
