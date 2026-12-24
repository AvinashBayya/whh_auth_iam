// Stage 2 acceptance tests: the 28 items of docs/api/stage-2-contract.md section 9.
// Real PostgreSQL, runtime role iam_app, no database mocks. Time is injected: nothing here sleeps.
import { after, before, test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash, randomBytes, randomUUID } from "node:crypto";
import { readFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import pg from "pg";
import { base32Decode, base32Encode } from "../../../packages/core/src/base32.ts";
import type { AppConfig } from "../../../packages/core/src/config.ts";
import { buildApp } from "../src/app.ts";
import { runRecoverOwner } from "../src/cli/recover-owner.ts";
import { pool } from "../src/db/tenant-db.ts";
import { openTotpSecret, PURPOSE_CONFIRMED, PURPOSE_PENDING } from "../src/security/mfa.ts";
import { createDummyHash, loadBlocklist } from "../src/security/passwords.ts";
import {
  addUser, must, cookieFrom, createOrg, json, login, loginSession, makeTestEnv, ORIGIN, rawSetCookie,
  setMfaRequired, testConfig, THIRD_PW, whoAmI, type ApiError, type App, type MeBody, type MfaStatus, type RecoveryCodes, type SentMail, type SessionAnswer, type Signed, type TotpStart,
} from "./helpers.ts";
import {
  advance, allSent, auditOf, capturedLogs, clock, closeApps, codeFor, colleague, countAudit, enroll, expectError,
  factorSnapshot, freshCode, hasAudit, isAlive, makeApp, mfaLogin, nowIso, nowMillis, orgWithEnrolledOwner,
  passwordStep, requestCount, rows, seen, sess, stepUp, userIdByEmail, userRow, verify, wrongCode, type Res, type Shared,
} from "./stage2.helpers.ts";

const ROOT = path.join(path.dirname(fileURLToPath(import.meta.url)), "..", "..", "..");
const NEW_PW = "fresh-lantern-velvet-harbour-31";
const NEW_PW_2 = "quiet-meadow-copper-window-58";
const RECOVERY_CODE_FORMAT = /^[A-Z2-7]{4}(-[A-Z2-7]{4}){3}$/;

let shared: Shared;
let A: App;
let cfgA: AppConfig;
let sentA: SentMail[];

before(async () => {
  shared = { blocklist: loadBlocklist(), dummyHash: await createDummyHash(testConfig().argon2) };
  ({ app: A, config: cfgA, sent: sentA } = await makeApp(shared));
});

after(async () => {
  await closeApps();
  await pool.end();
});

const getMfa = (app: App, s: { cookie: string }) => app.inject({ method: "GET", url: "/me/mfa", headers: { cookie: `sid=${s.cookie}` } });
const startTotp = (app: App, s: Signed) => app.inject({ method: "POST", url: "/me/mfa/totp/start", headers: sess(s, false) });
const confirmTotp = (app: App, s: Signed, code: string) =>
  app.inject({ method: "POST", url: "/me/mfa/totp/confirm", headers: sess(s), payload: { code } });
const regenerate = (app: App, s: Signed) =>
  app.inject({ method: "POST", url: "/me/mfa/recovery-codes/regenerate", headers: sess(s, false) });
const removeMfa = (app: App, s: Signed) => app.inject({ method: "DELETE", url: "/me/mfa", headers: sess(s, false) });
const changePassword = (app: App, s: Signed, current: string, next: string) =>
  app.inject({ method: "POST", url: "/me/password", headers: sess(s), payload: { current_password: current, new_password: next } });
const resetMfaOf = (app: App, s: Signed, userId: string) =>
  app.inject({ method: "POST", url: `/users/${userId}/mfa/reset`, headers: sess(s, false) });
const forgot = (app: App, slug: string, email: string, remoteAddress?: string) =>
  app.inject({
    method: "POST", url: `/t/${slug}/auth/password/forgot`, headers: json, payload: { email },
    ...(remoteAddress ? { remoteAddress } : {}),
  });
const resetPassword = (app: App, slug: string, token: string, password: string) =>
  app.inject({ method: "POST", url: `/t/${slug}/auth/password/reset`, headers: json, payload: { token, password } });
const lastResetToken = (sent: SentMail[], email: string): string => {
  const t = sent.findLast((m) => m.kind === "password_reset" && m.to === email)?.token;
  assert.ok(t, `a password reset email for ${email} was expected`);
  return t;
};
const mailsOf = (sent: SentMail[], kind: string, to: string) => sent.filter((m) => m.kind === kind && m.to === to);

// ------------------------------------------------------------------------------------------
// Enrollment
// ------------------------------------------------------------------------------------------

test("1. start then confirm enrolls, returns 10 recovery codes once, and rotates the session to full", async () => {
  const org = await createOrg(A, sentA, { slug: "enroll-org", orgName: "Enroll & Sons" });
  const first = await loginSession(A, org.slug, org.ownerEmail, org.ownerPassword);
  const otherDevice = await loginSession(A, org.slug, org.ownerEmail, org.ownerPassword);
  assert.equal(first.scope, "enroll_only");

  // An enroll_only session can reach the enrollment endpoints and nothing else.
  expectError(await stepUp(A, first, "123456"), 403, "mfa_enrollment_required");
  expectError(await regenerate(A, first), 403, "mfa_enrollment_required");
  expectError(await A.inject({ method: "GET", url: "/users", headers: { cookie: `sid=${first.cookie}` } }), 403, "mfa_enrollment_required");

  assert.deepEqual((await getMfa(A, first)).json(), {
    mfa_required: true, totp: { enrolled: false, confirmed_at: null, pending: false }, recovery_codes_remaining: 0,
  });

  const start = await startTotp(A, first);
  assert.equal(start.statusCode, 200, start.body);
  assert.equal(start.headers["cache-control"], "no-store");
  const started = start.json<TotpStart>();
  assert.match(started.secret, /^[A-Z2-7]{32}$/);
  assert.equal(base32Decode(started.secret).length, 20, "20 random bytes of secret");
  assert.equal(new Date(started.expires_at).getTime(), nowMillis() + 900_000, "15 minutes to confirm");
  const uri = new URL(started.otpauth_uri);
  assert.equal(uri.protocol, "otpauth:");
  assert.equal(uri.host, "totp");
  assert.equal(decodeURIComponent(uri.pathname.slice(1)), `Enroll & Sons:${org.ownerEmail}`);
  assert.deepEqual(Object.fromEntries(uri.searchParams), {
    secret: started.secret, issuer: "Enroll & Sons", algorithm: "SHA1", digits: "6", period: "30",
  });

  const pendingStatus = await getMfa(A, first);
  assert.deepEqual(pendingStatus.json<MfaStatus>().totp, { enrolled: false, confirmed_at: null, pending: true });
  assert.equal(pendingStatus.body.includes(started.secret), false, "a GET never returns the secret");

  const confirm = await confirmTotp(A, first, freshCode(started.secret));
  const confirmedAt = nowIso();
  assert.equal(confirm.statusCode, 200, confirm.body);
  assert.equal(confirm.headers["cache-control"], "no-store");
  const body = confirm.json<{ status: string; recovery_codes: string[]; session: { scope: string } }>();
  assert.equal(body.status, "enrolled");
  assert.equal(body.session.scope, "full");
  assert.equal(body.recovery_codes.length, 10);
  assert.equal(new Set(body.recovery_codes).size, 10);
  for (const c of body.recovery_codes) assert.match(c, RECOVERY_CODE_FORMAT);

  const newCookie = cookieFrom(confirm.headers["set-cookie"], "sid");
  assert.ok(newCookie);
  assert.notEqual(newCookie, first.cookie);
  assert.equal(await isAlive(A, first.cookie), false, "the old session token stops working");
  assert.equal(await isAlive(A, otherDevice.cookie), false, "sessions opened before the second factor existed are ended");

  const me = await A.inject({ method: "GET", url: "/me", headers: { cookie: `sid=${newCookie}` } });
  assert.equal(me.statusCode, 200);
  assert.equal(me.json<MeBody>().session.scope, "full");
  assert.equal(me.json<MeBody>().session.mfa_verified_at, confirmedAt);
  const now = await whoAmI(A, newCookie);

  const sessions = await rows<{
    id: string; scope: string; revoked_reason: string | null; auth_methods: string[]; parent_session_id: string | null;
    auth_time: Date; absolute_expires_at: Date;
  }>(org.tenantId, "SELECT id, scope, revoked_reason, auth_methods, parent_session_id, auth_time, absolute_expires_at FROM sessions WHERE tenant_id = $1", [org.tenantId]);
  const byId = new Map(sessions.map((s) => [s.id, s]));
  const oldRow = must(byId.get(first.sessionId));
  const newRow = must(byId.get(now.sessionId));
  assert.equal(oldRow.revoked_reason, "rotated");
  assert.equal(must(byId.get(otherDevice.sessionId)).revoked_reason, "mfa_enrolled");
  assert.deepEqual(newRow.auth_methods, ["pwd", "otp"]);
  assert.equal(newRow.parent_session_id, first.sessionId);
  assert.equal(newRow.auth_time.getTime(), oldRow.auth_time.getTime(), "rotation keeps the login time");
  assert.equal(newRow.absolute_expires_at.getTime(), oldRow.absolute_expires_at.getTime(), "rotation never extends a login");

  // Even if the pre-enrollment session's revocation were undone in the database, a session with
  // no second-factor check must not work for an account that now has a second factor, whatever its scope.
  for (const scope of ["enroll_only", "full"]) {
    await rows(org.tenantId, "UPDATE sessions SET revoked_at = NULL, revoked_reason = NULL, scope = $2 WHERE id = $1", [otherDevice.sessionId, scope]);
    assert.equal(await isAlive(A, otherDevice.cookie), false, `a ${scope} session with no second-factor check is refused once the user is enrolled`);
    expectError(await startTotp(A, otherDevice), 401, "unauthenticated");
  }
  await rows(org.tenantId, "UPDATE sessions SET revoked_at = now(), revoked_reason = 'mfa_enrolled', scope = 'enroll_only' WHERE id = $1", [otherDevice.sessionId]);

  // "Once": nothing returns the codes or the secret again.
  expectError(await confirmTotp(A, now, freshCode(started.secret)), 409, "enrollment_not_pending");
  const after = await getMfa(A, now);
  assert.deepEqual(after.json(), {
    mfa_required: true, totp: { enrolled: true, confirmed_at: confirmedAt, pending: false }, recovery_codes_remaining: 10,
  });

  const stored = await rows<{ code_hmac: Buffer; used_at: Date | null }>(
    org.tenantId, "SELECT code_hmac, used_at FROM recovery_codes WHERE tenant_id = $1", [org.tenantId]);
  assert.equal(stored.length, 10);
  for (const r of stored) {
    assert.equal(r.code_hmac.length, 32, "a keyed hash, not the code");
    assert.equal(r.used_at, null);
  }
  assert.equal((await rows(org.tenantId, "SELECT 1 FROM mfa_pending_enrollments WHERE tenant_id = $1", [org.tenantId])).length, 0);
  assert.equal((await rows(org.tenantId, "SELECT 1 FROM mfa_enrollments WHERE tenant_id = $1 AND confirmed_at IS NOT NULL", [org.tenantId])).length, 1);

  assert.equal(mailsOf(sentA, "mfa_enrolled", org.ownerEmail).length, 1, "the account holder is told");
  const audit = await auditOf(org.tenantId);
  assert.ok(hasAudit(audit, "mfa.totp.start", "success", { replacement: false }));
  assert.ok(hasAudit(audit, "mfa.totp.confirm", "success", { replacement: false }));
});

test("2. a wrong code does not confirm, and a pending secret cannot pass login verification", async () => {
  const org = await createOrg(A, sentA, { slug: "pending-org" });
  const first = await loginSession(A, org.slug, org.ownerEmail, org.ownerPassword);
  const s1 = (await startTotp(A, first)).json<TotpStart>().secret;

  const bad = await confirmTotp(A, first, wrongCode(s1));
  expectError(bad, 401, "mfa_verification_failed");
  assert.equal(bad.headers["set-cookie"], undefined);
  assert.deepEqual((await getMfa(A, first)).json<MfaStatus>().totp, { enrolled: false, confirmed_at: null, pending: true });
  assert.equal((await whoAmI(A, first.cookie)).scope, "enroll_only", "still not enrolled");

  // A pending secret is not a second factor: the password login still gives an enroll_only
  // session and no challenge, and a code from the pending secret verifies nothing.
  const pwOnly = await login(A, org.slug, org.ownerEmail, org.ownerPassword);
  assert.equal(pwOnly.json<SessionAnswer>().session.scope, "enroll_only");
  assert.equal(cookieFrom(pwOnly.headers["set-cookie"], "mfa"), undefined);
  expectError(await verify(A, org.slug, null, { code: freshCode(s1) }), 401, "mfa_verification_failed");

  // Now with a confirmed secret (s1) and a pending replacement (s2).
  const confirmed = await confirmTotp(A, first, freshCode(s1));
  assert.equal(confirmed.statusCode, 200, confirmed.body);
  const session = await whoAmI(A, must(cookieFrom(confirmed.headers["set-cookie"], "sid")));
  const replacement = await startTotp(A, session);
  assert.equal(replacement.statusCode, 200, replacement.body);
  const s2 = replacement.json<TotpStart>().secret;
  assert.notEqual(s2, s1);

  const ch = await passwordStep(A, org.slug, org.ownerEmail, org.ownerPassword);
  expectError(await verify(A, org.slug, ch, { code: freshCode(s2) }), 401, "mfa_verification_failed");
  expectError(await stepUp(A, session, freshCode(s2)), 401, "mfa_verification_failed");
  const ok = await verify(A, org.slug, ch, { code: freshCode(s1) });
  assert.equal(ok.statusCode, 200, ok.body);

  const enr = (await rows<{ secret_ciphertext: Buffer; secret_nonce: Buffer; key_version: number }>(
    org.tenantId, "SELECT secret_ciphertext, secret_nonce, key_version FROM mfa_enrollments WHERE tenant_id = $1", [org.tenantId]));
  assert.equal(enr.length, 1);
  const owner = { tenantId: org.tenantId, userId: session.userId };
  assert.equal(base32Encode(openTotpSecret(cfgA.keys, owner, PURPOSE_CONFIRMED, enr[0])), s1, "the confirmed secret is still the first one");

  const audit = await auditOf(org.tenantId);
  assert.ok(hasAudit(audit, "mfa.totp.confirm", "failure", { reason: "bad_code" }));
  assert.ok(hasAudit(audit, "auth.mfa.verify", "failure", { reason: "bad_code" }));
  assert.ok(hasAudit(audit, "auth.step_up", "failure", { reason: "bad_code" }));
});

test("3. replacing an enrollment needs fresh step-up; the old secret works until the new one is confirmed, then stops", async () => {
  const { org, owner } = await orgWithEnrolledOwner(A, sentA, "replace-org");
  const s1 = owner.secret;

  advance(301);
  expectError(await startTotp(A, owner.session), 403, "step_up_required");
  assert.equal((await stepUp(A, owner.session, freshCode(s1))).statusCode, 200);

  const start = await startTotp(A, owner.session);
  assert.equal(start.statusCode, 200, start.body);
  const s2 = start.json<TotpStart>().secret;

  // Before the replacement is confirmed: the old secret logs in, the new one does not.
  const elsewhere = await mfaLogin(A, org.slug, owner.email, owner.password, s1);
  const ch1 = await passwordStep(A, org.slug, owner.email, owner.password);
  expectError(await verify(A, org.slug, ch1, { code: freshCode(s2) }), 401, "mfa_verification_failed");

  const confirm = await confirmTotp(A, owner.session, freshCode(s2));
  assert.equal(confirm.statusCode, 200, confirm.body);
  // Changed by the owner's decision B-3 (Stage 4a, approval 18): recovery codes are kept when a factor
  // is replaced. These lines used to expect a new batch, and below, the old codes to be dead.
  assert.equal("recovery_codes" in confirm.json<object>(), false, "no new recovery codes: the old ones are kept");
  assert.equal(await isAlive(A, elsewhere.cookie), false, "other sessions end when the second factor changes");
  assert.equal(await isAlive(A, owner.session.cookie), false, "the confirming session is rotated");
  assert.equal(await isAlive(A, must(cookieFrom(confirm.headers["set-cookie"], "sid"))), true);

  // After: the old secret is dead, the new secret works, and an old recovery code works once.
  const ch2 = await passwordStep(A, org.slug, owner.email, owner.password);
  expectError(await verify(A, org.slug, ch2, { code: freshCode(s1) }), 401, "mfa_verification_failed");
  const ch3 = await passwordStep(A, org.slug, owner.email, owner.password);
  assert.equal((await verify(A, org.slug, ch3, { recovery_code: owner.recoveryCodes[0] })).statusCode, 200);
  expectError(await verify(A, org.slug, ch2, { recovery_code: owner.recoveryCodes[0] }), 401, "mfa_verification_failed");
  assert.equal((await verify(A, org.slug, ch2, { code: freshCode(s2) })).statusCode, 200);

  assert.equal((await rows(org.tenantId, "SELECT 1 FROM mfa_enrollments WHERE tenant_id = $1", [org.tenantId])).length, 1);
  const audit = await auditOf(org.tenantId);
  assert.ok(hasAudit(audit, "auth.step_up.required", "failure", { action: "mfa.totp.start" }));
  assert.ok(hasAudit(audit, "mfa.totp.start", "success", { replacement: true }));
  assert.ok(hasAudit(audit, "mfa.totp.confirm", "success", { replacement: true }));
  assert.equal(mailsOf(sentA, "mfa_enrolled", owner.email).length, 2);
});

test("4. the stored secret is not plaintext, and it does not decrypt under another user's or tenant's identifiers", async () => {
  const { org, owner } = await orgWithEnrolledOwner(A, sentA, "sealed-org");
  const mate = await colleague(A, sentA, owner.session, org, "mate@sealed.test", "member");
  const { org: orgB, owner: ownerB } = await orgWithEnrolledOwner(A, sentA, "sealed-other");

  type Sealed = { secret_ciphertext: Buffer; secret_nonce: Buffer; key_version: number };
  const rowOf = async (tenantId: string, userId: string) => (await rows<Sealed>(tenantId,
    "SELECT secret_ciphertext, secret_nonce, key_version FROM mfa_enrollments WHERE tenant_id = $1 AND user_id = $2", [tenantId, userId]))[0];
  const row = await rowOf(org.tenantId, owner.userId);
  const raw = Buffer.from(base32Decode(owner.secret));

  assert.equal(row.secret_ciphertext.length, 20 + 16, "20 bytes of ciphertext and a 16-byte tag");
  assert.equal(row.secret_ciphertext.includes(raw), false);
  assert.equal(row.secret_ciphertext.includes(Buffer.from(owner.secret)), false);
  const wholeRow = (await rows<{ j: string }>(org.tenantId,
    "SELECT row_to_json(m)::text AS j FROM mfa_enrollments m WHERE tenant_id = $1 AND user_id = $2", [org.tenantId, owner.userId]))[0].j;
  for (const form of [owner.secret, raw.toString("hex"), raw.toString("base64")]) assert.equal(wholeRow.includes(form), false);

  const me = { tenantId: org.tenantId, userId: owner.userId };
  assert.deepEqual(openTotpSecret(cfgA.keys, me, PURPOSE_CONFIRMED, row), raw);
  assert.throws(() => openTotpSecret(cfgA.keys, { tenantId: org.tenantId, userId: mate.userId }, PURPOSE_CONFIRMED, row), "another user");
  assert.throws(() => openTotpSecret(cfgA.keys, { tenantId: orgB.tenantId, userId: owner.userId }, PURPOSE_CONFIRMED, row), "another tenant");
  assert.throws(() => openTotpSecret(cfgA.keys, { tenantId: orgB.tenantId, userId: ownerB.userId }, PURPOSE_CONFIRMED, row), "another tenant's user");
  assert.throws(() => openTotpSecret(cfgA.keys, me, PURPOSE_PENDING, row), "another purpose");

  // A pending secret is sealed the same way, under its own purpose.
  const pendingSecret = (await startTotp(A, owner.session)).json<TotpStart>().secret;
  const pending = (await rows<Sealed>(org.tenantId,
    "SELECT secret_ciphertext, secret_nonce, key_version FROM mfa_pending_enrollments WHERE tenant_id = $1 AND user_id = $2", [org.tenantId, owner.userId]))[0];
  assert.equal(pending.secret_ciphertext.includes(Buffer.from(base32Decode(pendingSecret))), false);
  assert.equal(base32Encode(openTotpSecret(cfgA.keys, me, PURPOSE_PENDING, pending)), pendingSecret);
  assert.throws(() => openTotpSecret(cfgA.keys, me, PURPOSE_CONFIRMED, pending), "a pending secret cannot stand in for a confirmed one");

  // End to end: the owner's ciphertext copied onto a colleague's row, and onto a user of another
  // organisation, logs nobody in.
  const transplant = (tenantId: string, userId: string) => rows(tenantId,
    "UPDATE mfa_enrollments SET secret_ciphertext = $3, secret_nonce = $4, key_version = $5, last_used_step = NULL WHERE tenant_id = $1 AND user_id = $2",
    [tenantId, userId, row.secret_ciphertext, row.secret_nonce, row.key_version]);
  await transplant(org.tenantId, mate.userId);
  await transplant(orgB.tenantId, ownerB.userId);
  for (const [slug, who] of [[org.slug, mate], [orgB.slug, ownerB]] as const) {
    const ch = await passwordStep(A, slug, who.email, who.password);
    for (const code of [freshCode(owner.secret), freshCode(who.secret)]) {
      const res = await verify(A, slug, ch, { code });
      expectError(res, 500, "internal_error");
      assert.equal(res.headers["set-cookie"], undefined);
    }
  }
});

test("5. a row written under an older key version still decrypts after the active version changes", async () => {
  const { org, owner } = await orgWithEnrolledOwner(A, sentA, "rotate-org");
  const keyVersionOf = async (userId: string) => (await rows<{ key_version: number }>(org.tenantId,
    "SELECT key_version FROM mfa_enrollments WHERE tenant_id = $1 AND user_id = $2", [org.tenantId, userId]))[0].key_version;
  assert.equal(await keyVersionOf(owner.userId), 1);

  // The same service, restarted with a second master key that is now the active one.
  const { app: B, config: cfgB, sent: sentB } = await makeApp(shared, {
    MASTER_KEY_V2: randomBytes(32).toString("base64"), ACTIVE_KEY_VERSION: "2",
  });
  assert.equal(cfgB.keys.activeVersion, 2);

  const session = await mfaLogin(B, org.slug, owner.email, owner.password, owner.secret);
  assert.equal(session.scope, "full");
  assert.equal(await keyVersionOf(owner.userId), 1, "the old row is read with the key version it names");
  assert.equal((await stepUp(B, session, freshCode(owner.secret))).statusCode, 200);

  // New secrets are written under the new active version; both kinds of row keep working.
  const mate = await colleague(B, sentB, session, org, "mate@rotate.test", "member");
  assert.equal(await keyVersionOf(mate.userId), 2);
  await mfaLogin(B, org.slug, mate.email, mate.password, mate.secret);
  await mfaLogin(B, org.slug, owner.email, owner.password, owner.secret);

  // The key is chosen by the row, not by trying keys: without version 1 the old row is unreadable.
  const row = (await rows<{ secret_ciphertext: Buffer; secret_nonce: Buffer; key_version: number }>(org.tenantId,
    "SELECT secret_ciphertext, secret_nonce, key_version FROM mfa_enrollments WHERE tenant_id = $1 AND user_id = $2", [org.tenantId, owner.userId]))[0];
  const onlyV2 = { ...cfgB.keys, byVersion: { 2: cfgB.keys.byVersion[2] } };
  assert.throws(() => openTotpSecret(onlyV2, { tenantId: org.tenantId, userId: owner.userId }, PURPOSE_CONFIRMED, row), /Unknown key version/);

  // Replacing the enrollment re-seals under the active version.
  const again = await mfaLogin(B, org.slug, owner.email, owner.password, owner.secret);
  const s2 = (await startTotp(B, again)).json<TotpStart>().secret;
  assert.equal((await confirmTotp(B, again, freshCode(s2))).statusCode, 200);
  assert.equal(await keyVersionOf(owner.userId), 2);
  await mfaLogin(B, org.slug, owner.email, owner.password, s2);
});

// ------------------------------------------------------------------------------------------
// Login
// ------------------------------------------------------------------------------------------

test("6. password plus a valid code gives a full session; the password alone gives none", async () => {
  const { org, owner } = await orgWithEnrolledOwner(A, sentA, "login-org");
  const sessionCount = async () => (await rows(org.tenantId, "SELECT 1 FROM sessions WHERE tenant_id = $1", [org.tenantId])).length;
  const before = await sessionCount();
  const lastLogin = (await userRow(org.tenantId, owner.userId)).last_login_at;

  const pw = await login(A, org.slug, owner.email, owner.password);
  assert.equal(pw.statusCode, 200, pw.body);
  assert.deepEqual(pw.json(), { status: "mfa_required" });
  assert.equal(cookieFrom(pw.headers["set-cookie"], "sid"), undefined, "no session cookie");
  const rawMfa = must(rawSetCookie(pw.headers["set-cookie"], "mfa"));
  for (const attr of ["HttpOnly", "Secure", "SameSite=Lax", "Path=/", "Max-Age=300"]) {
    assert.ok(rawMfa.split("; ").includes(attr), `challenge cookie needs ${attr}: ${rawMfa.replace(/=[^;]+/, "=…")}`);
  }
  assert.equal(/domain=/i.test(rawMfa), false);
  assert.equal(await sessionCount(), before, "no session row is created by the password alone");
  assert.deepEqual((await userRow(org.tenantId, owner.userId)).last_login_at, lastLogin, "not a login yet");

  const ch = must(cookieFrom(pw.headers["set-cookie"], "mfa"));
  assert.match(ch, /^[A-Za-z0-9_-]{43}$/, "32 random bytes, base64url");
  assert.equal(await isAlive(A, ch), false, "the challenge token is not a session token");
  const stored = await rows<{ token_hash: Buffer }>(org.tenantId, "SELECT token_hash FROM mfa_challenges WHERE tenant_id = $1", [org.tenantId]);
  assert.equal(stored.some((r) => r.token_hash.includes(Buffer.from(ch))), false, "only a hash of the challenge token is stored");

  expectError(await verify(A, org.slug, null, { code: codeFor(owner.secret) }), 401, "mfa_verification_failed");
  expectError(await verify(A, org.slug, ch, { code: "12345" }), 400, "invalid_request");
  expectError(await verify(A, org.slug, ch, { code: codeFor(owner.secret), recovery_code: owner.recoveryCodes[0] }), 400, "invalid_request");
  expectError(await verify(A, org.slug, ch, {}), 400, "invalid_request");

  const ok = await verify(A, org.slug, ch, { code: freshCode(owner.secret) });
  const at = nowIso();
  assert.equal(ok.statusCode, 200, ok.body);
  assert.equal(ok.headers["cache-control"], "no-store");
  assert.deepEqual(Object.keys(ok.json()).sort(), ["session", "status"]);
  assert.equal(ok.json<SessionAnswer>().status, "authenticated");
  assert.equal(ok.json<SessionAnswer>().session.scope, "full");
  assert.match(must(rawSetCookie(ok.headers["set-cookie"], "mfa")), /^mfa=; .*Max-Age=0/, "the challenge cookie is cleared");
  const sid = must(cookieFrom(ok.headers["set-cookie"], "sid"));
  for (const attr of ["HttpOnly", "Secure", "SameSite=Lax", "Path=/"]) {
    assert.ok(must(rawSetCookie(ok.headers["set-cookie"], "sid")).split("; ").includes(attr));
  }

  const me = await A.inject({ method: "GET", url: "/me", headers: { cookie: `sid=${sid}` } });
  assert.equal(me.json<MeBody>().session.scope, "full");
  assert.equal(me.json<MeBody>().session.mfa_verified_at, at);
  assert.equal(await sessionCount(), before + 1);
  const row = (await rows<{ auth_methods: string[] }>(org.tenantId, "SELECT auth_methods FROM sessions WHERE id = $1", [me.json<MeBody>().session.id]))[0];
  assert.deepEqual(row.auth_methods, ["pwd", "otp"]);
  assert.notDeepEqual((await userRow(org.tenantId, owner.userId)).last_login_at, lastLogin);

  const audit = await auditOf(org.tenantId);
  assert.ok(hasAudit(audit, "auth.mfa.challenge", "success"));
  assert.ok(hasAudit(audit, "auth.login.success", "success", { method: "otp", scope: "full" }));
});

test("7. the same code is refused the second time, and of 16 concurrent submissions exactly one succeeds", async () => {
  const { org, owner } = await orgWithEnrolledOwner(A, sentA, "replay-org");

  // The code that confirmed the enrollment cannot then log in, and a code used to step up cannot either.
  const enrollChallenge = await passwordStep(A, org.slug, owner.email, owner.password);
  expectError(await verify(A, org.slug, enrollChallenge, { code: codeFor(owner.secret) }), 401, "mfa_verification_failed");
  const stepUpCode = freshCode(owner.secret);
  assert.equal((await stepUp(A, owner.session, stepUpCode)).statusCode, 200);
  expectError(await verify(A, org.slug, enrollChallenge, { code: stepUpCode }), 401, "mfa_verification_failed");
  // ... and the other way round: a code that logged in cannot step up.
  const loginCode = freshCode(owner.secret);
  assert.equal((await verify(A, org.slug, enrollChallenge, { code: loginCode })).statusCode, 200);
  expectError(await stepUp(A, owner.session, loginCode), 401, "mfa_verification_failed");

  const code = freshCode(owner.secret);
  const ch1 = await passwordStep(A, org.slug, owner.email, owner.password);
  assert.equal((await verify(A, org.slug, ch1, { code })).statusCode, 200);
  const ch2 = await passwordStep(A, org.slug, owner.email, owner.password);
  expectError(await verify(A, org.slug, ch2, { code }), 401, "mfa_verification_failed");

  // Sixteen separate logins, each with its own live challenge, all submit one code at once.
  const challenges: string[] = [];
  for (let i = 0; i < 16; i++) challenges.push(await passwordStep(A, org.slug, owner.email, owner.password));
  const before = (await rows(org.tenantId, "SELECT 1 FROM sessions WHERE tenant_id = $1", [org.tenantId])).length;
  const burst = freshCode(owner.secret);
  const results = await Promise.all(challenges.map((ch) => verify(A, org.slug, ch, { code: burst })));
  assert.equal(results.filter((r) => r.statusCode === 200).length, 1, results.map((r) => r.statusCode).join(","));
  assert.equal(results.filter((r) => r.statusCode === 401).length, 15);
  assert.equal((await rows(org.tenantId, "SELECT 1 FROM sessions WHERE tenant_id = $1", [org.tenantId])).length, before + 1, "exactly one session");

  const audit = await auditOf(org.tenantId);
  assert.equal(countAudit(audit, "auth.mfa.verify", "failure", "replayed_code"), 18);
  assert.equal(countAudit(audit, "auth.step_up", "failure", "replayed_code"), 1);
  assert.equal(countAudit(audit, "auth.login.success", "success"), 4, "the first password login, then exactly three completed second-factor logins");
});

test("8. codes from the previous and the next step are accepted once each; two steps away is refused", async () => {
  const { org, owner } = await orgWithEnrolledOwner(A, sentA, "window-org");
  advance(150);
  const attempt = async (code: string) => verify(A, org.slug, await passwordStep(A, org.slug, owner.email, owner.password), { code });
  const [twoBack, prev, cur, next, twoAhead] = [-2, -1, 0, 1, 2].map((o) => codeFor(owner.secret, o));

  expectError(await attempt(twoBack), 401, "mfa_verification_failed");
  expectError(await attempt(twoAhead), 401, "mfa_verification_failed");
  assert.equal((await attempt(prev)).statusCode, 200, "previous step");
  expectError(await attempt(prev), 401, "mfa_verification_failed");
  assert.equal((await attempt(next)).statusCode, 200, "next step");
  expectError(await attempt(next), 401, "mfa_verification_failed");
  // A step is refused once a later one has been used, even if it was never used itself.
  expectError(await attempt(cur), 401, "mfa_verification_failed");

  const audit = await auditOf(org.tenantId);
  assert.equal(countAudit(audit, "auth.mfa.verify", "failure", "bad_code"), 2);
  assert.equal(countAudit(audit, "auth.mfa.verify", "failure", "replayed_code"), 3);
});

test("9. five wrong attempts kill the challenge; a correct code afterwards is refused", async () => {
  const { org, owner } = await orgWithEnrolledOwner(A, sentA, "attempts-org");
  advance(30);
  const good = codeFor(owner.secret);
  const ch = await passwordStep(A, org.slug, owner.email, owner.password);
  for (let i = 0; i < 5; i++) expectError(await verify(A, org.slug, ch, { code: wrongCode(owner.secret) }), 401, "mfa_verification_failed");
  expectError(await verify(A, org.slug, ch, { code: good }), 401, "mfa_verification_failed");

  const row = (await rows<{ attempts: number; max_attempts: number; consumed_at: Date | null }>(org.tenantId,
    "SELECT attempts, max_attempts, consumed_at FROM mfa_challenges WHERE tenant_id = $1 ORDER BY created_at DESC LIMIT 1", [org.tenantId]))[0];
  assert.deepEqual([row.attempts, row.max_attempts, row.consumed_at], [5, 5, null]);
  assert.equal((await userRow(org.tenantId, owner.userId)).locked_until, null, "the account itself is not locked in this run (limit raised to 20)");

  // The code was right, and it was never compared: a new challenge accepts that same code.
  const fresh = await passwordStep(A, org.slug, owner.email, owner.password);
  assert.equal((await verify(A, org.slug, fresh, { code: good })).statusCode, 200);
  assert.equal(countAudit(await auditOf(org.tenantId), "auth.mfa.verify", "failure", "bad_code"), 5);
});

test("10. an expired challenge is refused, and a challenge works once only", async () => {
  const { org, owner } = await orgWithEnrolledOwner(A, sentA, "expiry-org");

  const late = await passwordStep(A, org.slug, owner.email, owner.password);
  advance(300);
  expectError(await verify(A, org.slug, late, { code: codeFor(owner.secret) }), 401, "mfa_verification_failed");
  assert.ok(hasAudit(await auditOf(org.tenantId), "auth.mfa.verify", "failure", { reason: "challenge_dead" }));

  const inTime = await passwordStep(A, org.slug, owner.email, owner.password);
  advance(299);
  assert.equal((await verify(A, org.slug, inTime, { code: codeFor(owner.secret) })).statusCode, 200, "one second before expiry");
  expectError(await verify(A, org.slug, inTime, { code: freshCode(owner.secret) }), 401, "mfa_verification_failed");

  // One challenge, three different valid codes (previous, current and next step) at once: one login.
  advance(150);
  const one = await passwordStep(A, org.slug, owner.email, owner.password);
  const before = (await rows(org.tenantId, "SELECT 1 FROM sessions WHERE tenant_id = $1", [org.tenantId])).length;
  const results = await Promise.all([-1, 0, 1].map((o) => verify(A, org.slug, one, { code: codeFor(owner.secret, o) })));
  assert.deepEqual(results.map((r) => r.statusCode).sort(), [200, 401, 401]);
  assert.equal((await rows(org.tenantId, "SELECT 1 FROM sessions WHERE tenant_id = $1", [org.tenantId])).length, before + 1);
});

test("11. wrong code, replayed code, expired challenge and exhausted challenge return an identical answer", async () => {
  const { org, owner } = await orgWithEnrolledOwner(A, sentA, "same-org");
  const step = () => passwordStep(A, org.slug, owner.email, owner.password);
  const answers: Record<string, Res> = {};

  answers.wrongCode = await verify(A, org.slug, await step(), { code: wrongCode(owner.secret) });

  const used = freshCode(owner.secret);
  const usedChallenge = await step();
  assert.equal((await verify(A, org.slug, usedChallenge, { code: used })).statusCode, 200);
  answers.replayedCode = await verify(A, org.slug, await step(), { code: used });
  answers.usedChallenge = await verify(A, org.slug, usedChallenge, { code: freshCode(owner.secret) });

  const expired = await step();
  advance(301);
  answers.expiredChallenge = await verify(A, org.slug, expired, { code: codeFor(owner.secret) });

  const exhausted = await step();
  for (let i = 0; i < 5; i++) await verify(A, org.slug, exhausted, { code: wrongCode(owner.secret) });
  answers.exhaustedChallenge = await verify(A, org.slug, exhausted, { code: freshCode(owner.secret) });

  answers.noCookie = await verify(A, org.slug, null, { code: freshCode(owner.secret) });
  answers.unknownCookie = await verify(A, org.slug, randomBytes(32).toString("base64url"), { code: freshCode(owner.secret) });
  answers.wrongRecoveryCode = await verify(A, org.slug, await step(), { recovery_code: "AAAA-BBBB-CCCC-DDDD" });
  assert.equal((await verify(A, org.slug, await step(), { recovery_code: owner.recoveryCodes[0] })).statusCode, 200);
  answers.usedRecoveryCode = await verify(A, org.slug, await step(), { recovery_code: owner.recoveryCodes[0] });

  const shape = (r: Res) => ({ status: r.statusCode, body: r.body, headers: { ...r.headers, date: undefined } });
  const reference = shape(answers.wrongCode);
  assert.equal(reference.status, 401);
  assert.equal((JSON.parse(reference.body) as ApiError).error.code, "mfa_verification_failed");
  assert.equal(reference.headers["set-cookie"], undefined, "the challenge cookie is not touched on failure");
  for (const [name, res] of Object.entries(answers)) assert.deepEqual(shape(res), reference, name);
});

test("12. a challenge from organisation A cannot be completed against organisation B's path", async () => {
  const { org: orgA, owner: alice } = await orgWithEnrolledOwner(A, sentA, "cross-a");
  const { org: orgB, owner: bob } = await orgWithEnrolledOwner(A, sentA, "cross-b");
  const sessions = async (tenantId: string) => (await rows(tenantId, "SELECT 1 FROM sessions WHERE tenant_id = $1", [tenantId])).length;
  const [beforeA, beforeB, auditB] = [await sessions(orgA.tenantId), await sessions(orgB.tenantId), (await auditOf(orgB.tenantId)).length];

  const ch = await passwordStep(A, orgA.slug, alice.email, alice.password);
  advance(30);
  const code = codeFor(alice.secret);
  const crossed = await verify(A, orgB.slug, ch, { code });
  expectError(crossed, 401, "mfa_verification_failed");
  assert.equal(crossed.headers["set-cookie"], undefined);
  // Nor with a code or a recovery code that is valid in B.
  expectError(await verify(A, orgB.slug, ch, { code: freshCode(bob.secret) }), 401, "mfa_verification_failed");
  expectError(await verify(A, orgB.slug, ch, { recovery_code: bob.recoveryCodes[0] }), 401, "mfa_verification_failed");
  expectError(await verify(A, "no-such-org", ch, { code }), 401, "mfa_verification_failed");

  assert.equal(await sessions(orgA.tenantId), beforeA);
  assert.equal(await sessions(orgB.tenantId), beforeB);
  assert.equal((await auditOf(orgB.tenantId)).length, auditB, "nothing is written to the other organisation's log");
  assert.equal(countAudit(await auditOf(orgA.tenantId), "auth.mfa.verify", "failure", "wrong_tenant"), 4);
  assert.equal((await factorSnapshot(orgB.tenantId, bob.userId)).codes.filter((c) => c.used_at !== null).length, 0, "B's recovery code was not used up");

  // The challenge itself was not harmed: at its own address it still works.
  assert.equal((await verify(A, orgA.slug, ch, { code: freshCode(alice.secret) })).statusCode, 200);
});

test("13. second-factor failures count toward the account lockout and hit the rate limits (429 with Retry-After)", async () => {
  // Default lockout: five failures, whatever the factor.
  const { app: S, sent: sentS } = await makeApp(shared, { RL_LOGIN_FAILS_PER_ACCOUNT: "5" });
  const { org, owner } = await orgWithEnrolledOwner(S, sentS, "lock-org");
  const early = await passwordStep(S, org.slug, owner.email, owner.password);

  for (let i = 0; i < 2; i++) expectError(await login(S, org.slug, owner.email, "not-the-right-passphrase"), 401, "invalid_credentials");
  let wrong: Res | undefined;
  for (let i = 0; i < 3; i++) {
    const ch = await passwordStep(S, org.slug, owner.email, owner.password);
    wrong = await verify(S, org.slug, ch, { code: wrongCode(owner.secret) });
    expectError(wrong, 401, "mfa_verification_failed");
  }
  const locked = await userRow(org.tenantId, owner.userId);
  assert.equal(locked.failed_login_count, 5);
  assert.equal(locked.locked_until?.getTime(), nowMillis() + 900_000, "locked for 15 minutes");
  assert.ok(hasAudit(await auditOf(org.tenantId), "auth.lockout", "failure", { lock_seconds: 900 }));

  // While locked: the right password gets the generic answer and no challenge, and a challenge
  // issued before the lock cannot be completed with the right code.
  const pw = await login(S, org.slug, owner.email, owner.password);
  expectError(pw, 401, "invalid_credentials");
  assert.equal(pw.headers["set-cookie"], undefined);
  const refused = await verify(S, org.slug, early, { code: freshCode(owner.secret) });
  assert.deepEqual([refused.statusCode, refused.body], [must(wrong).statusCode, must(wrong).body], "a locked account answers like a wrong code");
  assert.ok(hasAudit(await auditOf(org.tenantId), "auth.mfa.verify", "failure", { reason: "locked" }));
  expectError(await stepUp(S, owner.session, freshCode(owner.secret)), 401, "mfa_verification_failed");

  advance(900);
  const back = await mfaLogin(S, org.slug, owner.email, owner.password, owner.secret);
  assert.equal(back.scope, "full");
  const cleared = await userRow(org.tenantId, owner.userId);
  assert.deepEqual([cleared.failed_login_count, cleared.locked_until, cleared.auth_attempts], [0, null, 0]);

  // Knowing the password does not reset the count between code guesses.
  for (let i = 0; i < 4; i++) {
    const ch = await passwordStep(S, org.slug, owner.email, owner.password);
    expectError(await verify(S, org.slug, ch, { code: wrongCode(owner.secret) }), 401, "mfa_verification_failed");
  }
  assert.equal((await userRow(org.tenantId, owner.userId)).failed_login_count, 4);
  const fifth = await passwordStep(S, org.slug, owner.email, owner.password);
  expectError(await verify(S, org.slug, fifth, { code: wrongCode(owner.secret) }), 401, "mfa_verification_failed");
  assert.notEqual((await userRow(org.tenantId, owner.userId)).locked_until, null);

  // Per address.
  const { app: R } = await makeApp(shared, { RL_MFA_PER_IP_PER_MIN: "3" });
  for (let i = 0; i < 3; i++) expectError(await verify(R, org.slug, null, { code: "000000" }, "203.0.113.77"), 401, "mfa_verification_failed");
  const perIp = await verify(R, org.slug, null, { code: "000000" }, "203.0.113.77");
  expectError(perIp, 429, "rate_limited");
  assert.equal(perIp.headers["retry-after"], "60");
  expectError(await verify(R, org.slug, null, { code: "000000" }, "203.0.113.78"), 401, "mfa_verification_failed");

  // Per account: confirm and verify share one bucket (limit 3 here).
  // Changed by the owner's decision on the third review (R3-4): step-up is no longer in that
  // bucket. This part used to assert that a step-up was answered 429 once the bucket was full.
  // It now asserts that wrong step-up codes do not use the bucket up, and that a step-up is
  // still answered when the bucket is full.
  const { app: P, sent: sentP } = await makeApp(shared, { RL_MFA_PER_ACCOUNT: "3" });
  const { org: org2, owner: owner2 } = await orgWithEnrolledOwner(P, sentP, "bucket-org"); // the confirmation is hit 1
  // Three wrong step-up codes on the owner's session: as many as the whole bucket holds.
  for (let i = 0; i < 3; i++) expectError(await stepUp(P, owner2.session, wrongCode(owner2.secret)), 401, "mfa_verification_failed");
  const ch = await passwordStep(P, org2.slug, owner2.email, owner2.password);
  // The login codes still have their two places: the step-ups took none of them.
  expectError(await verify(P, org2.slug, ch, { code: wrongCode(owner2.secret) }), 401, "mfa_verification_failed"); // 2
  expectError(await verify(P, org2.slug, ch, { code: wrongCode(owner2.secret) }), 401, "mfa_verification_failed"); // 3
  const perAccount = await verify(P, org2.slug, ch, { code: freshCode(owner2.secret) });
  expectError(perAccount, 429, "rate_limited");
  assert.equal(perAccount.headers["retry-after"], "900");
  // A step-up is not turned away by the full bucket.
  assert.equal((await stepUp(P, owner2.session, freshCode(owner2.secret))).statusCode, 200);
  const attempts = (await rows<{ attempts: number }>(org2.tenantId, "SELECT attempts FROM mfa_challenges WHERE tenant_id = $1", [org2.tenantId]))[0].attempts;
  assert.equal(attempts, 2, "a rate-limited request is not compared and does not use up the challenge");
});

// ------------------------------------------------------------------------------------------
// Recovery codes
// ------------------------------------------------------------------------------------------

test("14. a recovery code logs in once; the second use fails, including under concurrency", async () => {
  const { org, owner } = await orgWithEnrolledOwner(A, sentA, "recovery-org");
  const step = () => passwordStep(A, org.slug, owner.email, owner.password);
  const [c0, c1, c2] = owner.recoveryCodes;

  const first = await verify(A, org.slug, await step(), { recovery_code: c0 });
  const at = nowIso();
  assert.equal(first.statusCode, 200, first.body);
  assert.equal(first.json<SessionAnswer>().recovery_codes_remaining, 9);
  assert.equal(first.json<SessionAnswer>().session.scope, "full");
  const me = (await A.inject({ method: "GET", url: "/me", headers: { cookie: `sid=${String(cookieFrom(first.headers["set-cookie"], "sid"))}` } })).json<MeBody>();
  assert.equal(me.session.mfa_verified_at, at, "a recovery-code login is a fresh second-factor check");
  assert.deepEqual((await rows<{ auth_methods: string[] }>(org.tenantId, "SELECT auth_methods FROM sessions WHERE id = $1", [me.session.id]))[0].auth_methods, ["pwd", "recovery"]);

  expectError(await verify(A, org.slug, await step(), { recovery_code: c0 }), 401, "mfa_verification_failed");

  // Typed the way people type: lower case, no dashes, stray spaces.
  const typed = await verify(A, org.slug, await step(), { recovery_code: ` ${c1.toLowerCase().replaceAll("-", " ")} ` });
  assert.equal(typed.statusCode, 200, typed.body);
  assert.equal(typed.json<SessionAnswer>().recovery_codes_remaining, 8);

  const challenges: string[] = [];
  for (let i = 0; i < 8; i++) challenges.push(await step());
  const results = await Promise.all(challenges.map((ch) => verify(A, org.slug, ch, { recovery_code: c2 })));
  assert.equal(results.filter((r) => r.statusCode === 200).length, 1, results.map((r) => r.statusCode).join(","));
  assert.equal(results.filter((r) => r.statusCode === 401).length, 7);
  assert.equal(must(results.find((r) => r.statusCode === 200)).json<SessionAnswer>().recovery_codes_remaining, 7);

  const codes = (await factorSnapshot(org.tenantId, owner.userId)).codes;
  assert.equal(codes.filter((c) => c.used_at !== null).length, 3);

  // Recovery codes are for logging in. Step-up has no field for one.
  const session = await mfaLogin(A, org.slug, owner.email, owner.password, owner.secret);
  expectError(await A.inject({ method: "POST", url: "/auth/step-up", headers: sess(session), payload: { recovery_code: owner.recoveryCodes[3] } }), 400, "invalid_request");
  assert.equal((await factorSnapshot(org.tenantId, owner.userId)).codes.filter((c) => c.used_at !== null).length, 3);

  const audit = await auditOf(org.tenantId);
  assert.ok(hasAudit(audit, "mfa.recovery_code.used", "success", { remaining: 9 }));
  assert.ok(hasAudit(audit, "auth.login.success", "success", { method: "recovery" }));
  assert.equal(countAudit(audit, "auth.mfa.verify", "failure", "bad_recovery_code"), 8);
});

test("15. regenerating invalidates every old code, and needs fresh step-up", async () => {
  const { org, owner } = await orgWithEnrolledOwner(A, sentA, "regen-org");
  const step = () => passwordStep(A, org.slug, owner.email, owner.password);
  assert.equal((await verify(A, org.slug, await step(), { recovery_code: owner.recoveryCodes[0] })).statusCode, 200, "one old code is used first");

  advance(301);
  expectError(await regenerate(A, owner.session), 403, "step_up_required");
  assert.equal((await factorSnapshot(org.tenantId, owner.userId)).codes.length, 10, "nothing changed");
  assert.equal((await stepUp(A, owner.session, freshCode(owner.secret))).statusCode, 200);

  const regen = await regenerate(A, owner.session);
  assert.equal(regen.statusCode, 200, regen.body);
  assert.equal(regen.headers["cache-control"], "no-store");
  const fresh = regen.json<RecoveryCodes>().recovery_codes;
  assert.equal(fresh.length, 10);
  assert.equal(new Set(fresh).size, 10);
  for (const c of fresh) assert.match(c, RECOVERY_CODE_FORMAT);
  assert.equal(fresh.filter((c) => owner.recoveryCodes.includes(c)).length, 0);

  const stored = (await factorSnapshot(org.tenantId, owner.userId)).codes;
  assert.equal(stored.length, 10, "used and unused old codes are all gone");
  assert.equal(stored.filter((c) => c.used_at !== null).length, 0);
  assert.equal((await getMfa(A, owner.session)).json<MfaStatus>().recovery_codes_remaining, 10);

  for (const old of owner.recoveryCodes.slice(0, 3)) {
    expectError(await verify(A, org.slug, await step(), { recovery_code: old }), 401, "mfa_verification_failed");
  }
  assert.equal((await verify(A, org.slug, await step(), { recovery_code: fresh[0] })).statusCode, 200);
  assert.ok(hasAudit(await auditOf(org.tenantId), "mfa.recovery_codes.regenerate", "success"));
});

test("16. using a recovery code sends the notification email", async () => {
  const { org, owner } = await orgWithEnrolledOwner(A, sentA, "notify-org");
  assert.equal(mailsOf(sentA, "recovery_code_used", owner.email).length, 0);

  // A code login sends nothing.
  await mfaLogin(A, org.slug, owner.email, owner.password, owner.secret);
  assert.equal(mailsOf(sentA, "recovery_code_used", owner.email).length, 0);
  // Nor does a recovery code that is refused.
  await verify(A, org.slug, await passwordStep(A, org.slug, owner.email, owner.password), { recovery_code: "AAAA-BBBB-CCCC-DDDD" });
  assert.equal(mailsOf(sentA, "recovery_code_used", owner.email).length, 0);

  const used = owner.recoveryCodes[4];
  const res = await verify(A, org.slug, await passwordStep(A, org.slug, owner.email, owner.password), { recovery_code: used });
  assert.equal(res.statusCode, 200, res.body);
  const mails = mailsOf(sentA, "recovery_code_used", owner.email);
  assert.equal(mails.length, 1);
  assert.deepEqual(mails[0], { kind: "recovery_code_used", to: owner.email, slug: org.slug, args: [9] }, "it says how many are left and nothing else");
  assert.equal(JSON.stringify(mails[0]).includes(used), false);
});

// ------------------------------------------------------------------------------------------
// Step-up
// ------------------------------------------------------------------------------------------

test("17. a sensitive action needs fresh step-up: refused without it, allowed after it, refused again when the window passes", async () => {
  // The policy does not require MFA here, so that removing MFA can be probed as well.
  const org = await createOrg(A, sentA, { slug: "stepup-org", mfaRequired: false });
  const plain = await loginSession(A, org.slug, org.ownerEmail, org.ownerPassword);
  assert.equal(plain.scope, "full");
  expectError(await stepUp(A, plain, "123456"), 409, "mfa_not_enrolled");
  await addUser(A, sentA, plain, org.slug, "mate@stepup.test", "member");
  const mateId = await userIdByEmail(org.tenantId, "mate@stepup.test");

  const { secret, session: enrolledSession } = await enroll(A, plain);
  let s = enrolledSession;
  assert.equal((await regenerate(A, s)).statusCode, 200, "enrolling counts as a fresh check");

  const sensitive: [string, () => Promise<Res>][] = [
    ["mfa.recovery_codes.regenerate", () => regenerate(A, s)],
    ["mfa.totp.start", () => startTotp(A, s)],
    ["mfa.totp.remove", () => removeMfa(A, s)],
    ["auth.password.change", () => changePassword(A, s, org.ownerPassword, NEW_PW)],
    ["mfa.reset", () => resetMfaOf(A, s, mateId)],
  ];

  advance(301);
  const untouched = await factorSnapshot(org.tenantId, s.userId);
  for (const [action, call] of sensitive) {
    expectError(await call(), 403, "step_up_required");
    assert.ok(hasAudit(await auditOf(org.tenantId), "auth.step_up.required", "failure", { action }), action);
  }
  assert.deepEqual(await factorSnapshot(org.tenantId, s.userId), untouched, "a refused action changes nothing");

  // A wrong code is not a step-up.
  expectError(await stepUp(A, s, wrongCode(secret)), 401, "mfa_verification_failed");
  expectError(await regenerate(A, s), 403, "step_up_required");

  const code = freshCode(secret);
  const up = await stepUp(A, s, code);
  assert.equal(up.statusCode, 200, up.body);
  assert.deepEqual(up.json(), { status: "verified", mfa_verified_at: nowIso() });
  assert.equal((await A.inject({ method: "GET", url: "/me", headers: { cookie: `sid=${s.cookie}` } })).json<MeBody>().session.mfa_verified_at, nowIso());
  expectError(await stepUp(A, s, code), 401, "mfa_verification_failed"); // the same code again

  assert.equal((await regenerate(A, s)).statusCode, 200);
  assert.equal((await startTotp(A, s)).statusCode, 200);
  assert.equal((await resetMfaOf(A, s, mateId)).statusCode, 204);

  advance(300);
  assert.equal((await regenerate(A, s)).statusCode, 200, "still fresh at exactly five minutes");
  advance(1);
  for (const [, call] of sensitive) expectError(await call(), 403, "step_up_required");

  // Step up once more for the two actions not yet shown to work.
  assert.equal((await stepUp(A, s, freshCode(secret))).statusCode, 200);
  const changed = await changePassword(A, s, org.ownerPassword, NEW_PW);
  assert.equal(changed.statusCode, 200, changed.body);
  s = await whoAmI(A, must(cookieFrom(changed.headers["set-cookie"], "sid")));
  assert.equal((await removeMfa(A, s)).statusCode, 204, "the rotated session keeps its second-factor time");
  assert.deepEqual((await getMfa(A, s)).json(), {
    mfa_required: false, totp: { enrolled: false, confirmed_at: null, pending: false }, recovery_codes_remaining: 0,
  });
  expectError(await stepUp(A, s, freshCode(secret)), 409, "mfa_not_enrolled");
  assert.equal(mailsOf(sentA, "mfa_removed", org.ownerEmail).length, 1);

  // While the organisation requires MFA, a user cannot remove their own.
  const { org: strict, owner } = await orgWithEnrolledOwner(A, sentA, "stepup-strict");
  expectError(await removeMfa(A, owner.session), 403, "mfa_required_by_policy");
  assert.equal((await factorSnapshot(strict.tenantId, owner.userId)).enr.length, 1);
});

// ------------------------------------------------------------------------------------------
// Passwords
// ------------------------------------------------------------------------------------------

test("18. forgot-password gives the same answer for existing and unknown emails", async () => {
  const org = await createOrg(A, sentA, { slug: "forgot-org", mfaRequired: false });
  const owner = await loginSession(A, org.slug, org.ownerEmail, org.ownerPassword);
  const invite = await A.inject({ method: "POST", url: "/invitations", headers: sess(owner), payload: { email: "invited@forgot.test", role: "member" } });
  assert.equal(invite.statusCode, 201, invite.body);
  await addUser(A, sentA, owner, org.slug, "disabled@forgot.test", "member");
  await rows(org.tenantId, "UPDATE users SET status = 'disabled' WHERE tenant_id = $1 AND email = $2", [org.tenantId, "disabled@forgot.test"]);

  const mailsBefore = sentA.length;
  const answers: Record<string, Res> = {
    existing: await forgot(A, org.slug, org.ownerEmail),
    unknownEmail: await forgot(A, org.slug, "nobody@forgot.test"),
    invitedOnly: await forgot(A, org.slug, "invited@forgot.test"),
    disabledAccount: await forgot(A, org.slug, "disabled@forgot.test"),
    unknownOrganisation: await forgot(A, "no-such-org", org.ownerEmail),
    upperCase: await forgot(A, org.slug, org.ownerEmail.toUpperCase()),
  };
  const shape = (r: Res) => ({ status: r.statusCode, body: r.body, headers: { ...r.headers, date: undefined } });
  const reference = shape(answers.existing);
  assert.equal(reference.status, 202);
  assert.deepEqual(JSON.parse(reference.body), { status: "reset_requested" });
  for (const [name, res] of Object.entries(answers)) assert.deepEqual(shape(res), reference, name);

  const mails = sentA.slice(mailsBefore);
  assert.deepEqual(mails.map((m) => [m.kind, m.to]), [["password_reset", org.ownerEmail], ["password_reset", org.ownerEmail]], "only the real account gets mail");
  assert.match(must(mails[0].token), /^[A-Za-z0-9_-]{43}$/);

  const audit = await auditOf(org.tenantId);
  assert.equal(countAudit(audit, "auth.password.forgot", "success"), 2);
  assert.equal(countAudit(audit, "auth.password.forgot", "failure", "unknown_user"), 2, "no account, and invited but never joined");
  assert.equal(countAudit(audit, "auth.password.forgot", "failure", "not_active"), 1);
  assert.equal(JSON.stringify(audit).includes("nobody@forgot.test"), false, "an address that was only guessed is not stored");

  // Over the per-account limit (3 an hour by default) the answer stays the same and no mail goes out.
  const { app: L, sent: sentL } = await makeApp(shared, { RL_RESET_PER_EMAIL_PER_HOUR: "3" });
  const quiet = await createOrg(L, sentL, { slug: "forgot-limit" });
  const sentBefore = sentL.length;
  for (let i = 0; i < 5; i++) assert.deepEqual(shape(await forgot(L, quiet.slug, quiet.ownerEmail)), reference, `request ${String(i + 1)}`);
  assert.equal(sentL.length - sentBefore, 3);
  assert.equal(countAudit(await auditOf(quiet.tenantId), "auth.password.forgot", "failure", "rate_limited"), 2);
  // The same number of requests for an address with no account is counted the same way.
  for (let i = 0; i < 5; i++) assert.deepEqual(shape(await forgot(L, quiet.slug, "ghost@forgot.test")), reference);

  // Per address: this one is a plain 429.
  const { app: I } = await makeApp(shared, { RL_RESET_PER_IP_PER_HOUR: "2" });
  for (let i = 0; i < 2; i++) assert.equal((await forgot(I, org.slug, "nobody@forgot.test", "203.0.113.90")).statusCode, 202);
  const limited = await forgot(I, org.slug, "nobody@forgot.test", "203.0.113.90");
  expectError(limited, 429, "rate_limited");
  assert.equal(limited.headers["retry-after"], "3600");

  expectError(await A.inject({ method: "POST", url: `/t/${org.slug}/auth/password/forgot`, headers: { "content-type": "application/json" }, payload: { email: org.ownerEmail } }), 403, "csrf_failed");
});

test("19. a reset token works once, expires after 30 minutes, and revokes every session of the user", async () => {
  const org = await createOrg(A, sentA, { slug: "reset-org", mfaRequired: false });
  const s1 = await loginSession(A, org.slug, org.ownerEmail, org.ownerPassword);
  const s2 = await loginSession(A, org.slug, org.ownerEmail, org.ownerPassword);

  // Asking again replaces the earlier link.
  await forgot(A, org.slug, org.ownerEmail);
  const replaced = lastResetToken(sentA, org.ownerEmail);
  await forgot(A, org.slug, org.ownerEmail);
  const token = lastResetToken(sentA, org.ownerEmail);
  assert.notEqual(token, replaced);
  expectError(await resetPassword(A, org.slug, replaced, NEW_PW), 400, "invalid_token");
  const storedTokens = await rows<{ token_hash: Buffer }>(org.tenantId, "SELECT token_hash FROM password_reset_tokens WHERE tenant_id = $1", [org.tenantId]);
  assert.equal(storedTokens.length, 1);
  assert.equal(storedTokens[0].token_hash.includes(Buffer.from(token)), false, "only a hash of the token is stored");

  // A weak password is refused and does not use the token up. Nor does another organisation's address.
  expectError(await resetPassword(A, org.slug, token, "too-short"), 400, "weak_password");
  const other = await createOrg(A, sentA, { slug: "reset-other", mfaRequired: false });
  expectError(await resetPassword(A, other.slug, token, NEW_PW), 400, "invalid_token");
  assert.equal(await isAlive(A, s1.cookie), true);

  const done = await resetPassword(A, org.slug, token, NEW_PW);
  assert.equal(done.statusCode, 200, done.body);
  assert.deepEqual(done.json(), { status: "password_reset" });
  assert.equal(done.headers["set-cookie"], undefined, "a reset does not sign anyone in");
  assert.equal(await isAlive(A, s1.cookie), false);
  assert.equal(await isAlive(A, s2.cookie), false);
  const sessions = await rows<{ revoked_reason: string | null }>(org.tenantId, "SELECT revoked_reason FROM sessions WHERE tenant_id = $1", [org.tenantId]);
  assert.deepEqual([...new Set(sessions.map((s) => s.revoked_reason))], ["password_reset"]);
  assert.equal(mailsOf(sentA, "password_reset_done", org.ownerEmail).length, 1);
  assert.ok(hasAudit(await auditOf(org.tenantId), "auth.password.reset", "success", { sessions_revoked: 2 }));

  expectError(await resetPassword(A, org.slug, token, THIRD_PW), 400, "invalid_token"); // once
  assert.ok(hasAudit(await auditOf(org.tenantId), "auth.password.reset", "failure", { reason: "used" }));
  expectError(await login(A, org.slug, org.ownerEmail, org.ownerPassword), 401, "invalid_credentials");
  await loginSession(A, org.slug, org.ownerEmail, NEW_PW);

  // Thirty minutes.
  await forgot(A, org.slug, org.ownerEmail);
  const late = lastResetToken(sentA, org.ownerEmail);
  advance(1800);
  expectError(await resetPassword(A, org.slug, late, THIRD_PW), 400, "invalid_token");
  assert.ok(hasAudit(await auditOf(org.tenantId), "auth.password.reset", "failure", { reason: "expired" }));
  await loginSession(A, org.slug, org.ownerEmail, NEW_PW);

  await forgot(A, org.slug, org.ownerEmail);
  const inTime = lastResetToken(sentA, org.ownerEmail);
  advance(1799);
  assert.equal((await resetPassword(A, org.slug, inTime, THIRD_PW)).statusCode, 200, "one second before expiry");
  await loginSession(A, org.slug, org.ownerEmail, THIRD_PW);

  // A reset ends an account lock: the person has proved they own the mailbox.
  const { app: S, sent: sentS } = await makeApp(shared, { RL_LOGIN_FAILS_PER_ACCOUNT: "3" });
  for (let i = 0; i < 3; i++) await login(S, org.slug, org.ownerEmail, "not-the-right-passphrase");
  assert.notEqual((await userRow(org.tenantId, s1.userId)).locked_until, null);
  expectError(await login(S, org.slug, org.ownerEmail, THIRD_PW), 401, "invalid_credentials");
  await forgot(S, org.slug, org.ownerEmail);
  assert.equal((await resetPassword(S, org.slug, lastResetToken(sentS, org.ownerEmail), NEW_PW_2)).statusCode, 200);
  await loginSession(S, org.slug, org.ownerEmail, NEW_PW_2);
});

test("20. after a password reset, login still requires the second factor", async () => {
  const { org, owner } = await orgWithEnrolledOwner(A, sentA, "reset-mfa-org");
  const before = await factorSnapshot(org.tenantId, owner.userId);
  const openChallenge = await passwordStep(A, org.slug, owner.email, owner.password);

  await forgot(A, org.slug, owner.email);
  assert.equal((await resetPassword(A, org.slug, lastResetToken(sentA, owner.email), NEW_PW)).statusCode, 200);

  const after = await factorSnapshot(org.tenantId, owner.userId);
  assert.deepEqual(after.enr, before.enr, "the enrollment is untouched");
  assert.deepEqual(after.codes, before.codes, "the recovery codes are untouched");
  assert.equal((await rows<{ mfa_required: boolean }>(org.tenantId, "SELECT mfa_required FROM tenant_policies WHERE tenant_id = $1", [org.tenantId]))[0].mfa_required, true);
  assert.equal(await isAlive(A, owner.session.cookie), false);

  // A challenge opened with the old password cannot be finished.
  expectError(await verify(A, org.slug, openChallenge, { code: freshCode(owner.secret) }), 401, "mfa_verification_failed");

  // The new password alone is not a login.
  const pw = await login(A, org.slug, owner.email, NEW_PW);
  assert.deepEqual(pw.json(), { status: "mfa_required" });
  assert.equal(cookieFrom(pw.headers["set-cookie"], "sid"), undefined);
  const ch = must(cookieFrom(pw.headers["set-cookie"], "mfa"));
  expectError(await verify(A, org.slug, ch, { code: wrongCode(owner.secret) }), 401, "mfa_verification_failed");
  const ok = await verify(A, org.slug, ch, { code: freshCode(owner.secret) });
  assert.equal(ok.statusCode, 200, ok.body);
  assert.equal(ok.json<SessionAnswer>().session.scope, "full");
});

test("21. changing the password revokes the user's other sessions and rotates the current one", async () => {
  // Without a second factor.
  const org = await createOrg(A, sentA, { slug: "change-org", mfaRequired: false });
  const here = await loginSession(A, org.slug, org.ownerEmail, org.ownerPassword);
  const there = await loginSession(A, org.slug, org.ownerEmail, org.ownerPassword);

  expectError(await changePassword(A, here, "not-the-right-passphrase", NEW_PW), 401, "invalid_credentials");
  assert.equal((await userRow(org.tenantId, here.userId)).failed_login_count, 1, "a wrong current password counts toward the lockout");
  expectError(await changePassword(A, here, org.ownerPassword, "too-short"), 400, "weak_password");
  expectError(await A.inject({ method: "POST", url: "/me/password", headers: { ...sess(here), "x-csrf-token": "wrong" }, payload: { current_password: org.ownerPassword, new_password: NEW_PW } }), 403, "csrf_failed");
  assert.equal(await isAlive(A, there.cookie), true);

  const res = await changePassword(A, here, org.ownerPassword, NEW_PW);
  assert.equal(res.statusCode, 200, res.body);
  assert.equal(res.json<SessionAnswer>().status, "password_changed");
  assert.equal(res.json<SessionAnswer>().session.scope, "full");
  const rotated = must(cookieFrom(res.headers["set-cookie"], "sid"));
  assert.notEqual(rotated, here.cookie);
  assert.equal(await isAlive(A, here.cookie), false, "the old token of the current session stops working");
  assert.equal(await isAlive(A, there.cookie), false, "other sessions are revoked");
  const now = await whoAmI(A, rotated);
  const all = await rows<{ id: string; revoked_reason: string | null; parent_session_id: string | null; auth_time: Date; absolute_expires_at: Date }>(
    org.tenantId, "SELECT id, revoked_reason, parent_session_id, auth_time, absolute_expires_at FROM sessions WHERE tenant_id = $1", [org.tenantId]);
  const byId = new Map(all.map((r) => [r.id, r]));
  assert.equal(must(byId.get(here.sessionId)).revoked_reason, "rotated");
  assert.equal(must(byId.get(there.sessionId)).revoked_reason, "password_changed");
  assert.equal(must(byId.get(now.sessionId)).parent_session_id, here.sessionId);
  assert.equal(must(byId.get(now.sessionId)).absolute_expires_at.getTime(), must(byId.get(here.sessionId)).absolute_expires_at.getTime());
  assert.equal((await userRow(org.tenantId, here.userId)).failed_login_count, 0);

  expectError(await login(A, org.slug, org.ownerEmail, org.ownerPassword), 401, "invalid_credentials");
  await loginSession(A, org.slug, org.ownerEmail, NEW_PW);
  assert.equal(mailsOf(sentA, "password_changed", org.ownerEmail).length, 1);
  const audit = await auditOf(org.tenantId);
  assert.ok(hasAudit(audit, "auth.password.change", "failure", { reason: "bad_password" }));
  assert.ok(hasAudit(audit, "auth.password.change", "success", { sessions_revoked: 1 }));

  // With a second factor: fresh step-up first, and the rotated session keeps its second-factor state.
  const { org: org2, owner } = await orgWithEnrolledOwner(A, sentA, "change-mfa-org");
  const other = await mfaLogin(A, org2.slug, owner.email, owner.password, owner.secret);
  const verifiedAt = (await A.inject({ method: "GET", url: "/me", headers: { cookie: `sid=${other.cookie}` } })).json<MeBody>().session.mfa_verified_at;
  advance(301);
  expectError(await changePassword(A, other, owner.password, NEW_PW), 403, "step_up_required");
  await mfaLogin(A, org2.slug, owner.email, owner.password, owner.secret); // the password still works: nothing changed
  assert.equal((await stepUp(A, other, freshCode(owner.secret))).statusCode, 200);
  const steppedAt = nowIso();
  assert.notEqual(steppedAt, verifiedAt);
  const res2 = await changePassword(A, other, owner.password, NEW_PW);
  assert.equal(res2.statusCode, 200, res2.body);
  const me = (await A.inject({ method: "GET", url: "/me", headers: { cookie: `sid=${String(cookieFrom(res2.headers["set-cookie"], "sid"))}` } })).json<MeBody>();
  assert.equal(me.session.scope, "full");
  assert.equal(me.session.mfa_verified_at, steppedAt);
  assert.deepEqual((await rows<{ auth_methods: string[] }>(org2.tenantId, "SELECT auth_methods FROM sessions WHERE id = $1", [me.session.id]))[0].auth_methods, ["pwd", "otp"]);
  assert.equal(await isAlive(A, owner.session.cookie), false);
  // The second factor is still required with the new password.
  await mfaLogin(A, org2.slug, owner.email, NEW_PW, owner.secret);
});

// ------------------------------------------------------------------------------------------
// Admin reset and recovery
// ------------------------------------------------------------------------------------------

test("22. role rules: an admin cannot reset an admin or an owner; nobody can reset themselves; a member cannot reset anyone", async () => {
  const { org, owner } = await orgWithEnrolledOwner(A, sentA, "roles-org");
  const admin1 = await colleague(A, sentA, owner.session, org, "admin1@roles.test", "admin");
  const admin2 = await colleague(A, sentA, owner.session, org, "admin2@roles.test", "admin");
  const member = await colleague(A, sentA, owner.session, org, "member1@roles.test", "member");
  const member2 = await colleague(A, sentA, owner.session, org, "member2@roles.test", "member");
  const auditor = await colleague(A, sentA, owner.session, org, "auditor1@roles.test", "auditor");
  const owner2 = await colleague(A, sentA, owner.session, org, "second@roles.test", "admin");
  await rows(org.tenantId, "UPDATE users SET role = 'owner' WHERE id = $1", [owner2.userId]);

  // Everyone acting below has a fresh second-factor check, so only the role rules decide.
  const everyone = [owner, admin1, admin2, member, member2, auditor, owner2];
  const fresh = async () => { for (const p of [owner, admin1, member, auditor]) assert.equal((await stepUp(A, p.session, freshCode(p.secret))).statusCode, 200); };
  await fresh();
  const snapshot = async () => Promise.all(everyone.map((p) => factorSnapshot(org.tenantId, p.userId)));
  const before = await snapshot();

  const refusals: [string, Signed, string][] = [
    ["member → member", member.session, member2.userId],
    ["member → auditor", member.session, auditor.userId],
    ["member → admin", member.session, admin1.userId],
    ["member → owner", member.session, owner.userId],
    ["member → self", member.session, member.userId],
    ["auditor → member", auditor.session, member.userId],
    ["admin → admin", admin1.session, admin2.userId],
    ["admin → owner", admin1.session, owner.userId],
    ["admin → self", admin1.session, admin1.userId],
    ["owner → self", owner.session, owner.userId],
  ];
  for (const [, actor, target] of refusals) expectError(await resetMfaOf(A, actor, target), 403, "forbidden");
  assert.deepEqual(await snapshot(), before, "a refused reset changes nothing");

  const audit = await auditOf(org.tenantId);
  assert.equal(countAudit(audit, "mfa.reset", "failure", "role"), 2, "admin → admin and admin → owner");
  assert.equal(countAudit(audit, "mfa.reset", "failure", "self"), 2, "admin → self and owner → self");
  assert.equal(countAudit(audit, "mfa.reset", "success"), 0);

  expectError(await resetMfaOf(A, owner.session, randomUUID()), 404, "not_found");
  expectError(await resetMfaOf(A, owner.session, "not-a-uuid"), 400, "invalid_request");
  expectError(await A.inject({ method: "POST", url: `/users/${member.userId}/mfa/reset`, headers: { cookie: `sid=${owner.session.cookie}`, origin: ORIGIN } }), 403, "csrf_failed");
  expectError(await A.inject({ method: "POST", url: `/users/${member.userId}/mfa/reset`, headers: { origin: ORIGIN } }), 401, "unauthenticated");

  // What the rules allow.
  const allowed: [string, Signed, typeof member][] = [
    ["admin → member", admin1.session, member2],
    ["admin → auditor", admin1.session, auditor],
    ["owner → admin", owner.session, admin2],
    ["owner → owner", owner.session, owner2],
    ["owner → member", owner.session, member],
  ];
  for (const [name, actor, target] of allowed) {
    assert.equal((await resetMfaOf(A, actor, target.userId)).statusCode, 204, name);
    const gone = await factorSnapshot(org.tenantId, target.userId);
    assert.deepEqual([gone.enr.length, gone.pend.length, gone.codes.length], [0, 0, 0], name);
  }
  // Without fresh step-up the answer does not depend on the target at all.
  advance(301);
  expectError(await resetMfaOf(A, owner.session, admin1.userId), 403, "step_up_required");
  expectError(await resetMfaOf(A, owner.session, randomUUID()), 403, "step_up_required");
  assert.equal((await factorSnapshot(org.tenantId, admin1.userId)).enr.length, 1);
});

test("23. after a reset the target's sessions are dead and their next login is enroll_only", async () => {
  const { org, owner } = await orgWithEnrolledOwner(A, sentA, "wipe-org");
  const target = await colleague(A, sentA, owner.session, org, "target@wipe.test", "member");
  const second = await mfaLogin(A, org.slug, target.email, target.password, target.secret);
  const pendingStart = await startTotp(A, second); // a replacement in progress is wiped too
  assert.equal(pendingStart.statusCode, 200);
  const openChallenge = await passwordStep(A, org.slug, target.email, target.password);
  const ownerBefore = await factorSnapshot(org.tenantId, owner.userId);

  assert.equal((await stepUp(A, owner.session, freshCode(owner.secret))).statusCode, 200);
  const ownerFresh = await factorSnapshot(org.tenantId, owner.userId);
  const reset = await resetMfaOf(A, owner.session, target.userId);
  assert.equal(reset.statusCode, 204, reset.body);

  assert.equal(await isAlive(A, target.session.cookie), false);
  assert.equal(await isAlive(A, second.cookie), false);
  const wiped = await factorSnapshot(org.tenantId, target.userId);
  assert.deepEqual([wiped.enr.length, wiped.pend.length, wiped.codes.length], [0, 0, 0]);
  assert.deepEqual([...new Set(wiped.sessions.filter((s) => s.revoked_reason !== "rotated").map((s) => s.revoked_reason))], ["mfa_reset"]);
  assert.equal(wiped.sessions.filter((s) => s.revoked_at === null).length, 0);
  assert.deepEqual(await factorSnapshot(org.tenantId, owner.userId), ownerFresh, "the administrator's own factor and sessions are untouched");
  assert.equal(ownerBefore.enr.length, 1);
  assert.equal(mailsOf(sentA, "mfa_reset", target.email).length, 1, "the target is told");
  const event = must((await auditOf(org.tenantId)).find((r) => r.action === "mfa.reset" && r.outcome === "success"));
  assert.equal(event.actor_user_id, owner.userId);
  assert.deepEqual([event.resource_type, event.resource_id], ["user", target.userId]);
  assert.deepEqual(event.metadata, { target_role: "member", sessions_revoked: 2 });

  // A login that was half-way through cannot be finished with the old code or an old recovery code.
  expectError(await verify(A, org.slug, openChallenge, { code: freshCode(target.secret) }), 401, "mfa_verification_failed");
  expectError(await verify(A, org.slug, openChallenge, { recovery_code: target.recoveryCodes[0] }), 401, "mfa_verification_failed");

  // Next login: password only, a session that can do nothing but enroll.
  const next = await login(A, org.slug, target.email, target.password);
  assert.equal(next.statusCode, 200, next.body);
  assert.equal(next.json<SessionAnswer>().status, "authenticated");
  assert.equal(next.json<SessionAnswer>().session.scope, "enroll_only");
  const limited = await whoAmI(A, must(cookieFrom(next.headers["set-cookie"], "sid")));
  assert.equal(limited.scope, "enroll_only");
  expectError(await A.inject({ method: "GET", url: "/me/sessions", headers: { cookie: `sid=${limited.cookie}` } }), 403, "mfa_enrollment_required");
  const again = await enroll(A, limited);
  assert.equal(again.session.scope, "full");
  assert.notEqual(again.secret, target.secret);
});

test("24. iam recover-owner works in local mode and refuses to run in hosted mode", async () => {
  const hosted = cfgA;
  const local = testConfig({ DEPLOYMENT_MODE: "local" });
  assert.deepEqual([hosted.deploymentMode, local.deploymentMode], ["hosted", "local"]);

  const { org, owner } = await orgWithEnrolledOwner(A, sentA, "lost-org");
  const before = await factorSnapshot(org.tenantId, owner.userId);

  // Hosted: refuses, and touches nothing.
  await assert.rejects(runRecoverOwner({ slug: org.slug }, hosted, clock), /DEPLOYMENT_MODE is local/);
  assert.deepEqual(await factorSnapshot(org.tenantId, owner.userId), before);
  assert.equal(await isAlive(A, owner.session.cookie), true);
  assert.equal(countAudit(await auditOf(org.tenantId), "owner.recover", "success"), 0);

  // Local: one transaction, one link.
  await assert.rejects(runRecoverOwner({ slug: "no-such-org" }, local, clock), /No organisation/);
  const openChallenge = await passwordStep(A, org.slug, owner.email, owner.password);
  const out = await runRecoverOwner({ slug: org.slug }, local, clock);
  assert.equal(out.ownerEmail, owner.email);
  assert.equal(out.expiresAt.getTime(), nowMillis() + 1_800_000);
  const [linkBase, token] = out.resetLink.split("#token=");
  assert.equal(linkBase, `${local.origins.web}/t/${org.slug}/reset`);
  assert.match(token, /^[A-Za-z0-9_-]{43}$/);
  seen.tokens.add(token);

  const after = await factorSnapshot(org.tenantId, owner.userId);
  assert.deepEqual([after.enr.length, after.pend.length, after.codes.length], [0, 0, 0]);
  assert.equal(after.sessions.filter((s) => s.revoked_at === null).length, 0);
  assert.equal(await isAlive(A, owner.session.cookie), false);
  // Changed by the owner's decision on review finding 8 (docs/STAGE-2-REPORT.md): the command now
  // makes the old password unusable. This line used to assert that the row was left as it was.
  assert.deepEqual(after.user, [{ ...before.user[0], password_hash: null }], "the old password is cleared; nothing else on the row changes");
  assert.notEqual(before.user[0].password_hash, null);
  expectError(await verify(A, org.slug, openChallenge, { code: freshCode(owner.secret) }), 401, "mfa_verification_failed");
  const event = must((await auditOf(org.tenantId)).find((r) => r.action === "owner.recover"));
  assert.deepEqual([event.outcome, event.actor_user_id, event.resource_id, event.metadata.via], ["success", null, owner.userId, "cli"]);
  assert.equal(JSON.stringify(event).includes(token), false);

  // The owner uses the link, logs in, and is made to set up a second factor again.
  assert.equal((await resetPassword(A, org.slug, token, NEW_PW)).statusCode, 200);
  expectError(await resetPassword(A, org.slug, token, NEW_PW_2), 400, "invalid_token");
  const back = await loginSession(A, org.slug, owner.email, NEW_PW);
  assert.equal(back.scope, "enroll_only");
  assert.equal((await enroll(A, back)).session.scope, "full");

  // The link expires like any reset link.
  const again = await runRecoverOwner({ slug: org.slug }, local, clock);
  seen.tokens.add(again.resetLink.split("#token=")[1]);
  advance(1800);
  expectError(await resetPassword(A, org.slug, again.resetLink.split("#token=")[1], NEW_PW_2), 400, "invalid_token");

  // Two owners: the command will not guess.
  const { org: duo, owner: first } = await orgWithEnrolledOwner(A, sentA, "duo-org");
  const secondOwner = await colleague(A, sentA, first.session, duo, "second@duo.test", "admin");
  await rows(duo.tenantId, "UPDATE users SET role = 'owner' WHERE id = $1", [secondOwner.userId]);
  await assert.rejects(runRecoverOwner({ slug: duo.slug }, local, clock), /2 active owners.*--email/);
  await assert.rejects(runRecoverOwner({ slug: duo.slug, email: "nobody@duo.test" }, local, clock), /No active owner/);
  const picked = await runRecoverOwner({ slug: duo.slug, email: secondOwner.email }, local, clock);
  seen.tokens.add(picked.resetLink.split("#token=")[1]);
  assert.equal(picked.ownerEmail, secondOwner.email);
  assert.equal((await factorSnapshot(duo.tenantId, secondOwner.userId)).enr.length, 0);
  assert.equal((await factorSnapshot(duo.tenantId, first.userId)).enr.length, 1, "the other owner is not touched");
  assert.equal(await isAlive(A, first.session.cookie), true);

  // The real command, as an operator would run it.
  const { org: cli, owner: cliOwner } = await orgWithEnrolledOwner(A, sentA, "cli-org");
  const run = (mode: string) => {
    const env: Record<string, string> = {};
    for (const [k, v] of Object.entries({ ...process.env, ...makeTestEnv({ DEPLOYMENT_MODE: mode }) })) if (v !== undefined) env[k] = v;
    return spawnSync(process.execPath, [path.join(ROOT, "apps", "api", "src", "cli", "iam.ts"), "recover-owner", "--slug", cli.slug], { cwd: ROOT, env, encoding: "utf8", timeout: 60_000 });
  };
  const refused = run("hosted");
  assert.equal(refused.status, 1, refused.stderr);
  assert.match(refused.stderr, /Refusing to run/);
  assert.equal(refused.stdout.includes("#token="), false);
  assert.equal((await factorSnapshot(cli.tenantId, cliOwner.userId)).enr.length, 1);

  const worked = run("local");
  assert.equal(worked.status, 0, worked.stderr);
  const cliToken = /\/t\/cli-org\/reset#token=([A-Za-z0-9_-]{43})/.exec(worked.stdout)?.[1];
  assert.ok(cliToken, "the command prints the one-time link");
  seen.tokens.add(cliToken);
  assert.equal(worked.stderr, "");
  assert.equal((await factorSnapshot(cli.tenantId, cliOwner.userId)).enr.length, 0);
  assert.equal(await isAlive(A, cliOwner.session.cookie), false);
  assert.ok(hasAudit(await auditOf(cli.tenantId), "owner.recover", "success", { via: "cli" }));
  // That process ran on the system clock, so its link is redeemed on an app that does too.
  const real = await buildApp({ config: cfgA, blocklist: shared.blocklist, dummyHash: shared.dummyHash });
  try {
    const redeemed = await real.inject({ method: "POST", url: `/t/${cli.slug}/auth/password/reset`, headers: json, payload: { token: cliToken, password: NEW_PW } });
    assert.equal(redeemed.statusCode, 200, redeemed.body);
  } finally {
    await real.close();
  }
  assert.equal((await loginSession(A, cli.slug, cliOwner.email, NEW_PW)).scope, "enroll_only");

  // Hosted mode has no command, only a written procedure. Its SQL is run here exactly as the
  // runbook prints it, as the runtime role, so the document cannot drift from the schema.
  const runbook = (await readFile(path.join(ROOT, "docs", "runbooks", "owner-recovery.md"), "utf8")).replaceAll("\r\n", "\n");
  const block = /```sql\n(BEGIN;[\s\S]*?COMMIT;)\n```/.exec(runbook)?.[1];
  assert.ok(block, "the runbook must contain its SQL block");
  const { org: manual, owner: manualOwner } = await orgWithEnrolledOwner(A, sentA, "runbook-org");
  const bystander = await colleague(A, sentA, manualOwner.session, manual, "bystander@runbook.test", "admin");
  const pending = await passwordStep(A, manual.slug, manualOwner.email, manualOwner.password);
  // Changed by the owner's decision on the second review (R2-1): the runbook now makes the old
  // password unusable and stores a one-time link, so the block takes a fourth value.
  // Changed again by the owner's decision on the third review (R3-1): that fourth value is the
  // SHA-256 hash of the token, made on the operator's machine. The token itself is never given
  // to the database. This test used to pass the token.
  const runbookToken = randomBytes(32).toString("base64url");
  seen.tokens.add(runbookToken);
  const runBlock = async (given: Record<string, string>) => {
    const vars: Record<string, string> = { token_hash: createHash("sha256").update(runbookToken).digest("hex"), ...given };
    const sql = block.replace(/:'(\w+)'/g, (_m, name: string) => `'${vars[name].replaceAll("'", "''")}'`);
    const db = await pool.connect();
    try {
      await db.query(sql);
    } catch (err) {
      await db.query("ROLLBACK").catch(() => {});
      throw err;
    } finally {
      db.release();
    }
  };
  // Wrong values stop the block and change nothing.
  const untouched = await factorSnapshot(manual.tenantId, manualOwner.userId);
  await assert.rejects(runBlock({ slug: manual.slug, email: "nobody@runbook.test", ticket: "TEST-1" }), /invalid input syntax for type uuid/);
  await assert.rejects(runBlock({ slug: "no-such-org", email: manualOwner.email, ticket: "TEST-1" }));
  await assert.rejects(runBlock({ slug: manual.slug, email: bystander.email, ticket: "TEST-1" }), /invalid input syntax for type uuid/, "an admin is not an owner");
  assert.deepEqual(await factorSnapshot(manual.tenantId, manualOwner.userId), untouched);

  await runBlock({ slug: manual.slug, email: manualOwner.email, ticket: "TEST-1" });
  const cleared = await factorSnapshot(manual.tenantId, manualOwner.userId);
  assert.deepEqual([cleared.enr.length, cleared.pend.length, cleared.codes.length], [0, 0, 0]);
  assert.equal(cleared.sessions.filter((x) => x.revoked_at === null).length, 0);
  // This line used to assert that the row was left as it was ("the password is not touched").
  assert.equal(cleared.user[0].password_hash, null, "the old password is made unusable, as the command does");
  assert.notEqual(untouched.user[0].password_hash, null);
  // (R3-1) This line used to pass a token that was too short. The check is now on the hash.
  await assert.rejects(runBlock({ slug: manual.slug, email: manualOwner.email, ticket: "TEST-1", token_hash: "short" }), /division by zero/, "something that is not a SHA-256 hash stops the block");
  assert.equal(await isAlive(A, manualOwner.session.cookie), false);
  expectError(await verify(A, manual.slug, pending, { code: freshCode(manualOwner.secret) }), 401, "mfa_verification_failed");
  assert.equal((await factorSnapshot(manual.tenantId, bystander.userId)).enr.length, 1, "nobody else is touched");
  assert.equal(await isAlive(A, bystander.session.cookie), true);
  assert.ok(hasAudit(await auditOf(manual.tenantId), "owner.recover", "success", { via: "runbook", ticket: "TEST-1" }));
  assert.equal((await rows<{ broken: string | null }>(manual.tenantId, "SELECT audit_verify_chain() AS broken"))[0].broken, null);
  // This line used to log in with the old password and expect an enroll_only session.
  expectError(await login(A, manual.slug, manualOwner.email, manualOwner.password), 401, "invalid_credentials");
  // The runbook's link is the way in. (Its expiry is on the database's clock; this test's
  // service clock has been moved ahead, so the expiry is put on that clock first.)
  await rows(manual.tenantId, "UPDATE password_reset_tokens SET expires_at = $2 WHERE tenant_id = $1 AND user_id = $3 AND used_at IS NULL",
    [manual.tenantId, new Date(clock().getTime() + 1_800_000), manualOwner.userId]);
  assert.equal((await resetPassword(A, manual.slug, runbookToken, NEW_PW)).statusCode, 200);
  assert.equal((await loginSession(A, manual.slug, manualOwner.email, NEW_PW)).scope, "enroll_only");
});

// ------------------------------------------------------------------------------------------
// Isolation, audit and hygiene
// ------------------------------------------------------------------------------------------

test("25. a user of organisation A acting on an object of organisation B gets 404, and B's data is unchanged", async () => {
  const { org: orgA, owner: alice } = await orgWithEnrolledOwner(A, sentA, "iso-a");
  const { org: orgB, owner: bob } = await orgWithEnrolledOwner(A, sentA, "iso-b");
  const bobMate = await colleague(A, sentA, bob.session, orgB, "mate@iso-b.test", "member");
  await startTotp(A, bobMate.session); // B also has a pending enrollment to protect

  const snapshotB = async () => ({
    bob: await factorSnapshot(orgB.tenantId, bob.userId),
    mate: await factorSnapshot(orgB.tenantId, bobMate.userId),
    audit: (await auditOf(orgB.tenantId)).length,
    policy: await rows(orgB.tenantId, "SELECT mfa_required FROM tenant_policies WHERE tenant_id = $1", [orgB.tenantId]),
    resetTokens: (await rows(orgB.tenantId, "SELECT 1 FROM password_reset_tokens WHERE tenant_id = $1", [orgB.tenantId])).length,
  });
  await forgot(A, orgB.slug, bob.email);
  const bobResetToken = lastResetToken(sentA, bob.email);
  const before = await snapshotB();

  // The one new endpoint that names another user. Alice is an owner with a fresh second-factor
  // check, so in her own organisation this call would succeed.
  assert.equal((await stepUp(A, alice.session, freshCode(alice.secret))).statusCode, 200);
  for (const target of [bob.userId, bobMate.userId]) expectError(await resetMfaOf(A, alice.session, target), 404, "not_found");

  // The endpoints that act on "me" take their organisation and user from the session. Naming
  // another organisation or user in the body, the query string or a header is refused or ignored.
  const smuggled = { tenant_id: orgB.tenantId, user_id: bob.userId, slug: orgB.slug };
  const crossHeaders = { ...sess(alice.session), "x-tenant-id": orgB.tenantId, "x-user-id": bob.userId };
  expectError(await A.inject({ method: "POST", url: "/auth/step-up", headers: crossHeaders, payload: { code: codeFor(alice.secret), ...smuggled } }), 400, "invalid_request");
  expectError(await A.inject({ method: "POST", url: "/me/mfa/totp/confirm", headers: crossHeaders, payload: { code: codeFor(alice.secret), ...smuggled } }), 400, "invalid_request");
  expectError(await A.inject({ method: "POST", url: "/me/password", headers: crossHeaders, payload: { current_password: alice.password, new_password: NEW_PW, ...smuggled } }), 400, "invalid_request");
  const q = `?tenant_id=${orgB.tenantId}&user_id=${bob.userId}&slug=${orgB.slug}`;
  const noBody = { origin: ORIGIN, cookie: `sid=${alice.session.cookie}`, "x-csrf-token": alice.session.csrf, "x-tenant-id": orgB.tenantId, "x-user-id": bob.userId };
  const status = await A.inject({ method: "GET", url: `/me/mfa${q}`, headers: noBody });
  assert.equal(status.statusCode, 200);
  assert.equal(status.json<MfaStatus>().recovery_codes_remaining, 10);
  const regen = await A.inject({ method: "POST", url: `/me/mfa/recovery-codes/regenerate${q}`, headers: noBody });
  assert.equal(regen.statusCode, 200, regen.body);
  const start = await A.inject({ method: "POST", url: `/me/mfa/totp/start${q}`, headers: noBody });
  assert.equal(start.statusCode, 200, start.body);
  const confirm = await A.inject({ method: "POST", url: `/me/mfa/totp/confirm${q}`, headers: crossHeaders, payload: { code: freshCode(start.json<TotpStart>().secret) } });
  assert.equal(confirm.statusCode, 200, confirm.body);
  let aliceNow = await whoAmI(A, must(cookieFrom(confirm.headers["set-cookie"], "sid")));
  const changed = await A.inject({ method: "POST", url: `/me/password${q}`, headers: { ...sess(aliceNow), "x-tenant-id": orgB.tenantId }, payload: { current_password: alice.password, new_password: NEW_PW } });
  assert.equal(changed.statusCode, 200, changed.body);
  aliceNow = await whoAmI(A, must(cookieFrom(changed.headers["set-cookie"], "sid")));
  // Alice's own regenerated codes are hers only: B cannot log in with one, and A's reset token is no use at B's address.
  const bobChallenge = await passwordStep(A, orgB.slug, bob.email, bob.password);
  expectError(await verify(A, orgB.slug, bobChallenge, { recovery_code: regen.json<RecoveryCodes>().recovery_codes[0] }), 401, "mfa_verification_failed");
  expectError(await resetPassword(A, orgA.slug, bobResetToken, NEW_PW_2), 400, "invalid_token");
  await forgot(A, orgA.slug, alice.email);
  expectError(await resetPassword(A, orgB.slug, lastResetToken(sentA, alice.email), NEW_PW_2), 400, "invalid_token");
  // Step-up in A with a code that is valid in B.
  expectError(await stepUp(A, aliceNow, freshCode(bob.secret)), 401, "mfa_verification_failed");

  const after = await snapshotB();
  // The only things that changed in B are the ones B's own requests did above: one challenge
  // attempt with a wrong recovery code (a counted failure and its audit events).
  assert.deepEqual(after.bob.enr, before.bob.enr);
  assert.deepEqual(after.bob.codes, before.bob.codes);
  assert.deepEqual(after.bob.sessions, before.bob.sessions);
  assert.deepEqual({ ...after.bob.user[0], failed_login_count: 0 }, { ...before.bob.user[0], failed_login_count: 0 });
  assert.deepEqual(after.mate, before.mate);
  assert.deepEqual(after.policy, before.policy);
  assert.equal(after.resetTokens, before.resetTokens);
  const newInB = (await auditOf(orgB.tenantId)).slice(before.audit);
  // Changed by the owner's decision on the second review (R2-2): B's own wrong code after B's own
  // correct password is now also reported to B's user, which writes auth.password.exposed.
  assert.deepEqual(newInB.map((r) => r.action).sort(), ["auth.mfa.challenge", "auth.mfa.verify", "auth.password.exposed"], "nothing Alice did was written to B's log");
  assert.equal(await isAlive(A, bob.session.cookie), true);
  assert.equal(await isAlive(A, bobMate.session.cookie), true);

  // B's reset token still works at B's own address, and B still logs in with B's factor.
  assert.equal((await resetPassword(A, orgB.slug, bobResetToken, NEW_PW_2)).statusCode, 200);
  await mfaLogin(A, orgB.slug, bob.email, NEW_PW_2, bob.secret);
});

test("26. every endpoint writes its audit events, failures included, and audit_verify_chain() returns NULL", async () => {
  // A lockout after three failures and two reset emails an hour, so every failure branch can be reached.
  const { app: L, sent: sentL } = await makeApp(shared, { RL_LOGIN_FAILS_PER_ACCOUNT: "3", RL_RESET_PER_EMAIL_PER_HOUR: "2" });
  const org = await createOrg(L, sentL, { slug: "ledger-org", mfaRequired: false });
  const other = await createOrg(L, sentL, { slug: "ledger-other", mfaRequired: false });
  const plain = await loginSession(L, org.slug, org.ownerEmail, org.ownerPassword);
  const ownerId = plain.userId;
  const boss = await colleague(L, sentL, plain, org, "boss@ledger.test", "admin");
  await addUser(L, sentL, plain, org.slug, "mate@ledger.test", "member");
  const mateId = await userIdByEmail(org.tenantId, "mate@ledger.test");
  await addUser(L, sentL, plain, org.slug, "gone@ledger.test", "member");
  await rows(org.tenantId, "UPDATE users SET status = 'disabled' WHERE tenant_id = $1 AND email = $2", [org.tenantId, "gone@ledger.test"]);
  const setStatus = (userId: string, status: string) => rows(org.tenantId, "UPDATE users SET status = $2 WHERE id = $1", [userId, status]);
  const step = (password = org.ownerPassword) => passwordStep(L, org.slug, org.ownerEmail, password);

  // Enrollment.
  const secret = (await startTotp(L, plain)).json<TotpStart>().secret;
  expectError(await confirmTotp(L, plain, wrongCode(secret)), 401, "mfa_verification_failed");
  const confirmed = await confirmTotp(L, plain, freshCode(secret));
  assert.equal(confirmed.statusCode, 200, confirmed.body);
  let s = await whoAmI(L, must(cookieFrom(confirmed.headers["set-cookie"], "sid")));
  expectError(await confirmTotp(L, s, freshCode(secret)), 409, "enrollment_not_pending");

  // Step-up and recovery codes.
  advance(301);
  expectError(await regenerate(L, s), 403, "step_up_required");
  expectError(await stepUp(L, s, wrongCode(secret)), 401, "mfa_verification_failed");
  const stepCode = freshCode(secret);
  assert.equal((await stepUp(L, s, stepCode)).statusCode, 200);
  expectError(await stepUp(L, s, stepCode), 401, "mfa_verification_failed");
  const regen = await regenerate(L, s);
  assert.equal(regen.statusCode, 200, regen.body);
  const codes = regen.json<RecoveryCodes>().recovery_codes;

  // Login with a second factor.
  const ch1 = await step();
  expectError(await verify(L, org.slug, ch1, { code: wrongCode(secret) }), 401, "mfa_verification_failed");
  const loginCode = freshCode(secret);
  assert.equal((await verify(L, org.slug, ch1, { code: loginCode })).statusCode, 200);
  const ch2 = await step();
  expectError(await verify(L, org.slug, ch2, { code: loginCode }), 401, "mfa_verification_failed");
  expectError(await verify(L, org.slug, ch2, { recovery_code: "AAAA-BBBB-CCCC-DDDD" }), 401, "mfa_verification_failed");
  assert.equal((await verify(L, org.slug, ch2, { recovery_code: codes[0] })).statusCode, 200);
  const ch3 = await step();
  expectError(await verify(L, other.slug, ch3, { code: freshCode(secret) }), 401, "mfa_verification_failed");
  advance(301);
  expectError(await verify(L, org.slug, ch3, { code: codeFor(secret) }), 401, "mfa_verification_failed");
  const ch4 = await step();
  await setStatus(ownerId, "disabled");
  expectError(await verify(L, org.slug, ch4, { code: freshCode(secret) }), 401, "mfa_verification_failed");
  await setStatus(ownerId, "active");

  // Lockout, and what a locked account answers on each second-factor endpoint.
  s = await mfaLogin(L, org.slug, org.ownerEmail, org.ownerPassword, secret);
  const early = await step();
  for (let i = 0; i < 3 && (await userRow(org.tenantId, ownerId)).locked_until === null; i++) {
    expectError(await verify(L, org.slug, await step(), { code: wrongCode(secret) }), 401, "mfa_verification_failed");
  }
  assert.notEqual((await userRow(org.tenantId, ownerId)).locked_until, null);
  expectError(await verify(L, org.slug, early, { code: freshCode(secret) }), 401, "mfa_verification_failed");
  expectError(await stepUp(L, s, freshCode(secret)), 401, "mfa_verification_failed");
  expectError(await changePassword(L, s, org.ownerPassword, NEW_PW), 401, "invalid_credentials");
  advance(901);

  // Password change.
  s = await mfaLogin(L, org.slug, org.ownerEmail, org.ownerPassword, secret);
  expectError(await changePassword(L, s, "not-the-right-passphrase", NEW_PW), 401, "invalid_credentials");
  const changed = await changePassword(L, s, org.ownerPassword, NEW_PW);
  assert.equal(changed.statusCode, 200, changed.body);
  s = await whoAmI(L, must(cookieFrom(changed.headers["set-cookie"], "sid")));

  // Replacement start, administrator reset, removal.
  assert.equal((await startTotp(L, s)).statusCode, 200);
  expectError(await resetMfaOf(L, s, ownerId), 403, "forbidden");
  assert.equal((await stepUp(L, boss.session, freshCode(boss.secret))).statusCode, 200);
  expectError(await resetMfaOf(L, boss.session, ownerId), 403, "forbidden");
  assert.equal((await resetMfaOf(L, s, mateId)).statusCode, 204);
  await setMfaRequired(org.tenantId, true);
  expectError(await removeMfa(L, s), 403, "mfa_required_by_policy");
  await setMfaRequired(org.tenantId, false);
  assert.equal((await removeMfa(L, s)).statusCode, 204);

  // Forgotten password and reset.
  assert.equal((await forgot(L, org.slug, org.ownerEmail)).statusCode, 202);
  assert.equal((await forgot(L, org.slug, "nobody@ledger.test")).statusCode, 202);
  assert.equal((await forgot(L, org.slug, "gone@ledger.test")).statusCode, 202);
  const ownerToken = lastResetToken(sentL, org.ownerEmail);
  assert.equal((await resetPassword(L, org.slug, ownerToken, NEW_PW_2)).statusCode, 200);
  expectError(await resetPassword(L, org.slug, ownerToken, THIRD_PW), 400, "invalid_token");
  await forgot(L, org.slug, "mate@ledger.test");
  const expiredToken = lastResetToken(sentL, "mate@ledger.test");
  advance(1801);
  expectError(await resetPassword(L, org.slug, expiredToken, THIRD_PW), 400, "invalid_token");
  await forgot(L, org.slug, "mate@ledger.test");
  await setStatus(mateId, "disabled");
  expectError(await resetPassword(L, org.slug, lastResetToken(sentL, "mate@ledger.test"), THIRD_PW), 400, "invalid_token");
  await forgot(L, org.slug, org.ownerEmail);
  await forgot(L, org.slug, org.ownerEmail); // the third in an hour for this address

  // Owner recovery from the command line.
  seen.tokens.add((await runRecoverOwner({ slug: org.slug }, testConfig({ DEPLOYMENT_MODE: "local" }), clock)).resetLink.split("#token=")[1]);

  const audit = await auditOf(org.tenantId);
  const expected: [string, "success" | "failure", string?][] = [
    ["mfa.totp.start", "success"],
    ["mfa.totp.confirm", "success"], ["mfa.totp.confirm", "failure", "bad_code"], ["mfa.totp.confirm", "failure", "not_pending"],
    ["mfa.totp.remove", "success"], ["mfa.totp.remove", "failure", "policy"],
    ["auth.step_up.required", "failure"],
    ["auth.step_up", "success"], ["auth.step_up", "failure", "bad_code"], ["auth.step_up", "failure", "replayed_code"], ["auth.step_up", "failure", "locked"],
    ["mfa.recovery_codes.regenerate", "success"],
    ["auth.mfa.challenge", "success"],
    ["auth.login.success", "success"],
    ["mfa.recovery_code.used", "success"],
    ["auth.mfa.verify", "failure", "bad_code"], ["auth.mfa.verify", "failure", "replayed_code"],
    ["auth.mfa.verify", "failure", "bad_recovery_code"], ["auth.mfa.verify", "failure", "challenge_dead"],
    ["auth.mfa.verify", "failure", "locked"], ["auth.mfa.verify", "failure", "not_active"], ["auth.mfa.verify", "failure", "wrong_tenant"],
    ["auth.lockout", "failure"],
    ["auth.password.forgot", "success"], ["auth.password.forgot", "failure", "unknown_user"],
    ["auth.password.forgot", "failure", "not_active"], ["auth.password.forgot", "failure", "rate_limited"],
    ["auth.password.reset", "success"], ["auth.password.reset", "failure", "used"],
    ["auth.password.reset", "failure", "expired"], ["auth.password.reset", "failure", "not_active"],
    ["auth.password.change", "success"], ["auth.password.change", "failure", "bad_password"], ["auth.password.change", "failure", "locked"],
    ["mfa.reset", "success"], ["mfa.reset", "failure", "self"], ["mfa.reset", "failure", "role"],
    ["owner.recover", "success"],
  ];
  const got = audit.map((r) => `${r.action}/${r.outcome}/${(r.metadata.reason as string | undefined) ?? ""}`);
  for (const [action, outcome, reason] of expected) {
    assert.ok(countAudit(audit, action, outcome, reason) > 0, `missing ${action} ${outcome} ${reason ?? ""}; got ${[...new Set(got)].join(", ")}`);
  }
  assert.ok(hasAudit(audit, "mfa.totp.start", "success", { replacement: true }));
  assert.ok(hasAudit(audit, "auth.login.success", "success", { method: "otp" }));
  assert.ok(hasAudit(audit, "auth.login.success", "success", { method: "recovery" }));
  // Every second-factor event names who it was about.
  for (const r of audit.filter((x) => /^(mfa\.|auth\.mfa\.|auth\.step_up|auth\.password\.(reset|change))/.test(x.action))) {
    assert.ok(r.actor_user_id || r.resource_id, `${r.action} has neither an actor nor a resource`);
  }
  assert.equal((await auditOf(other.tenantId)).some((r) => r.action.startsWith("auth.mfa")), false, "a crossed challenge is logged in the challenge's organisation only");

  // The chain of every organisation in the database verifies, after everything this run did.
  const tenants = (await pool.query<{ id: string; slug: string }>("SELECT id, slug FROM tenants")).rows;
  assert.ok(tenants.length > 30);
  for (const t of tenants) {
    const broken = (await rows<{ broken: string | null }>(t.id, "SELECT audit_verify_chain() AS broken"))[0].broken;
    assert.equal(broken, null, `audit chain of ${t.slug} must verify`);
  }
});

test("27. a scan of all test-run logs and all audit metadata finds no code, secret, recovery code, token, password or cookie value", async () => {
  // First, the one output path the in-memory mailer bypasses: the real console mailer. Outside
  // development it must print nothing at all, so a reset link never reaches a server's output.
  const printed: string[] = [];
  // eslint-disable-next-line @typescript-eslint/unbound-method -- kept unbound, to be put back as it was; called with its own this below
  const original = { out: process.stdout.write, err: process.stderr.write };
  const tap = (target: "out" | "err") => function (this: unknown, chunk: unknown, ...rest: unknown[]) {
    printed.push(typeof chunk === "string" ? chunk : Buffer.from(chunk as Uint8Array).toString("latin1"));
    return (original[target] as (...a: unknown[]) => boolean).call(this, chunk, ...rest);
  };
  const consoleApp = await buildApp({ config: cfgA, blocklist: shared.blocklist, dummyHash: shared.dummyHash, clock });
  const org = await createOrg(A, sentA, { slug: "scan-org", mfaRequired: false });
  process.stdout.write = tap("out");
  process.stderr.write = tap("err");
  try {
    const res = await consoleApp.inject({ method: "POST", url: `/t/${org.slug}/auth/password/forgot`, headers: json, payload: { email: org.ownerEmail } });
    assert.equal(res.statusCode, 202);
    await new Promise((resolve) => setImmediate(resolve));
  } finally {
    process.stdout.write = original.out;
    process.stderr.write = original.err;
    await consoleApp.close();
  }
  assert.equal((await rows(org.tenantId, "SELECT 1 FROM password_reset_tokens WHERE tenant_id = $1", [org.tenantId])).length, 1, "the request did create a token");
  assert.equal(printed.join("").includes("#token="), false);
  assert.equal(printed.join("").includes("[mail:console]"), false);

  // Everything secret that crossed the API during this run, in either direction.
  for (const list of allSent) for (const m of list) if (typeof m.token === "string") seen.tokens.add(m.token);
  const long = new Map<string, string>();
  for (const p of seen.passwords) long.set(p, "password");
  for (const t of seen.tokens) long.set(t, "token");
  for (const c of seen.cookies) long.set(c, "cookie value");
  for (const s of seen.totpSecrets) {
    const raw = Buffer.from(base32Decode(s));
    for (const form of [s, s.toLowerCase(), raw.toString("hex"), raw.toString("base64"), raw.toString("base64url")]) long.set(form, "TOTP secret");
  }
  for (const c of seen.recoveryCodes) {
    for (const form of [c, c.toLowerCase(), c.replaceAll("-", ""), c.replaceAll("-", "").toLowerCase()]) long.set(form.trim(), "recovery code");
  }
  for (const k of [...Object.values(cfgA.keys.byVersion), cfgA.keys.recoveryPepper, cfgA.keys.csrfSecret]) {
    for (const form of [k.toString("base64"), k.toString("base64url"), k.toString("hex")]) long.set(form, "key");
  }
  long.delete("");
  assert.ok(seen.passwords.size >= 5 && seen.totpSecrets.size >= 30 && seen.codes.size >= 100
    && seen.recoveryCodes.size >= 300 && seen.tokens.size >= 60 && seen.cookies.size >= 100,
  `the record of secrets looks too small to mean anything: ${JSON.stringify(Object.fromEntries(Object.entries(seen).map(([k, v]) => [k, v.size])))}`);

  const STANDALONE_SIX_DIGITS = /(?<![0-9A-Za-z.])\d{6}(?![0-9A-Za-z])/g;
  function leaksIn(where: string, text: string): string[] {
    const found: string[] = [];
    for (const [value, kind] of long) if (text.includes(value)) found.push(`${kind} in ${where}`);
    for (const m of text.match(STANDALONE_SIX_DIGITS) ?? []) if (seen.codes.has(m)) found.push(`one-time code in ${where}`);
    return found;
  }

  // 1. The request log of every app built in this run, at trace level. The logger's own
  //    bookkeeping numbers are removed first so that they cannot be mistaken for a 6-digit code.
  const logs = capturedLogs();
  const completed = logs.split("\n").filter((l) => l.includes('"msg":"request completed"')).length;
  assert.ok(requestCount() > 500, `only ${String(requestCount())} requests were made`);
  assert.equal(completed, requestCount(), "the log capture holds one 'request completed' line for every request of the run");
  for (const marker of ['"msg":"incoming request"', '"msg":"request completed"', '"event":"auth.mfa.verify"', '"event":"auth.password.forgot"', '"msg":"unhandled request error"']) {
    assert.ok(logs.includes(marker), `the captured log should contain ${marker}`);
  }
  const logText = logs.replace(/"(pid|time|remotePort|responseTime)":[0-9.]+/g, "").replace(/"(hostname|reqId)":"[^"]*"/g, "");

  // 2. Every audit row of every organisation: the metadata, and every other column as well.
  const tenants = (await pool.query<{ id: string }>("SELECT id FROM tenants")).rows;
  let auditText = "";
  let auditRows = 0;
  for (const t of tenants) {
    for (const r of await rows<{ j: string }>(t.id, "SELECT row_to_json(a)::text AS j FROM audit_events a WHERE tenant_id = $1", [t.id])) {
      auditText += `${r.j}\n`;
      auditRows++;
    }
  }
  assert.ok(tenants.length > 30 && auditRows > 500, `expected the audit log of a whole run, found ${String(auditRows)} rows in ${String(tenants.length)} organisations`);

  // 3. Every notification email. (The three emails that exist to deliver a link carry their token on purpose.)
  const notifications = allSent.flat().filter((m) => !["verify", "invite", "password_reset"].includes(m.kind));
  assert.ok(notifications.length > 50);
  for (const kind of ["mfa_enrolled", "mfa_removed", "mfa_reset", "recovery_code_used", "password_changed", "password_reset_done"]) {
    assert.ok(notifications.some((m) => m.kind === kind), `no ${kind} email was sent in this run`);
  }

  // The scan can see: a planted value of each kind is found.
  const planted = `{"a":"${[...seen.passwords][0]}","b":" ${[...seen.codes][0]} ","c":"${[...seen.recoveryCodes][0]}"}`;
  assert.deepEqual(leaksIn("probe", planted).sort(), ["one-time code in probe", "password in probe", "recovery code in probe"]);

  const leaks = [...leaksIn("the request log", logText), ...leaksIn("the audit log", auditText), ...leaksIn("a notification email", JSON.stringify(notifications))];
  assert.deepEqual([...new Set(leaks)], []);
});

test("28. db/tests/rls_isolation.sql and db/tests/audit_tamper.sql still pass, with the new table covered", { timeout: 120_000 }, async () => {
  // The new table is in the isolation test's coverage list.
  const isolationSql = await readFile(path.join(ROOT, "db", "tests", "rls_isolation.sql"), "utf8");
  assert.match(isolationSql, /'audit_events','mfa_pending_enrollments'\]/);

  // As the runtime role sees it: every table with a tenant_id has row level security and a policy,
  // and all but the two documented pre-context tables have it forced.
  const tables = (await pool.query<{ name: string; rls: boolean; forced: boolean; policies: number }>(
    `SELECT c.relname AS name, c.relrowsecurity AS rls, c.relforcerowsecurity AS forced,
            (SELECT count(*)::int FROM pg_policies p WHERE p.schemaname = 'public' AND p.tablename = c.relname) AS policies
       FROM pg_class c JOIN pg_attribute a ON a.attrelid = c.oid AND a.attname = 'tenant_id' AND NOT a.attisdropped
      WHERE c.relkind = 'r' AND c.relnamespace = 'public'::regnamespace AND c.relname <> 'audit_chain_heads'`)).rows;
  assert.ok(tables.some((t) => t.name === "mfa_pending_enrollments"));
  for (const t of tables) {
    assert.ok(t.rls && t.policies > 0, `${t.name} must have row level security and a policy`);
    assert.ok(t.forced || ["sessions", "mfa_challenges"].includes(t.name), `${t.name} must have row level security forced`);
  }
  const fk = (await pool.query<{ def: string }>(
    `SELECT pg_get_constraintdef(oid) AS def FROM pg_constraint WHERE conrelid = 'public.mfa_pending_enrollments'::regclass AND contype = 'f'`)).rows;
  assert.ok(fk.some((r) => /FOREIGN KEY \(tenant_id, user_id\) REFERENCES users\(tenant_id, id\)/.test(r.def)), "composite foreign key to users");

  // And with real rows: no tenant context sees nothing; one organisation never sees another's.
  const { org: orgA, owner: alice } = await orgWithEnrolledOwner(A, sentA, "wall-a");
  const { org: orgB, owner: bob } = await orgWithEnrolledOwner(A, sentA, "wall-b");
  await startTotp(A, alice.session);
  await startTotp(A, bob.session);
  assert.equal((await pool.query("SELECT 1 FROM mfa_pending_enrollments")).rowCount, 0, "no tenant context, no rows");
  const visibleToA = await rows<{ tenant_id: string }>(orgA.tenantId, "SELECT tenant_id FROM mfa_pending_enrollments");
  assert.deepEqual(visibleToA.map((r) => r.tenant_id), [orgA.tenantId]);
  assert.equal((await rows(orgA.tenantId, "UPDATE mfa_pending_enrollments SET expires_at = now() WHERE tenant_id = $1 RETURNING id", [orgB.tenantId])).length, 0);
  assert.equal((await rows(orgA.tenantId, "DELETE FROM mfa_pending_enrollments WHERE user_id = $1 RETURNING id", [bob.userId])).length, 0);
  assert.equal((await rows(orgB.tenantId, "SELECT 1 FROM mfa_pending_enrollments")).length, 1);

  // The two SQL test files themselves, run here against a database made for the purpose.
  const adminUrl = process.env.IAM_TEST_OWNER_URL ?? `postgres://iam_owner:iam_owner_dev@127.0.0.1:${process.env.IAM_DB_PORT ?? "5433"}/postgres`;
  const dbName = `iam_test_sql_${String(process.pid)}`;
  const target = new URL(adminUrl);
  target.pathname = `/${dbName}`;
  const { migrate } = await import(pathToFileURL(path.join(ROOT, "scripts", "migrate.mjs")).href) as { migrate: (url: string, log: (m: string) => void) => Promise<void> };
  const { runSqlTests } = await import(pathToFileURL(path.join(ROOT, "scripts", "sql-tests.mjs")).href) as { runSqlTests: (url: string) => Promise<{ file: string; notice: string }[]> };
  const admin = new pg.Client({ connectionString: adminUrl });
  await admin.connect();
  try {
    await admin.query(`DROP DATABASE IF EXISTS ${dbName} WITH (FORCE)`);
    await admin.query(`CREATE DATABASE ${dbName}`);
    const applied: string[] = [];
    await migrate(target.toString(), (m) => applied.push(m));
    assert.ok(applied.some((m) => m.includes("003_stage2_mfa.sql")), applied.join("; "));
    const results = await runSqlTests(target.toString());
    // Stage 3 added three files (approved by the owner) and Stage 4a one; the two above are unchanged.
    assert.deepEqual(results.map((r) => r.file), ["audit_tamper.sql", "operator_only.sql", "platform_audit_tamper.sql", "rls_isolation.sql", "stage3_tables.sql", "stage4a_tables.sql"]);
    for (const r of results) assert.match(r.notice, /PASSED/);
  } finally {
    await admin.query(`DROP DATABASE IF EXISTS ${dbName} WITH (FORCE)`).catch(() => {});
    await admin.end();
  }
});
