// Stage 4a, Phase 2: what can be tested about passkeys without a browser (docs/api/
// stage-4a-contract.md). Every WebAuthn step itself runs in a real browser: apps/api/tests/browser.
import { test, after, before } from "node:test";
import assert from "node:assert/strict";
import { createHash, randomBytes, randomUUID } from "node:crypto";
import { readFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import pg from "pg";
import { runAppCommand } from "../src/cli/applications.ts";
import { runKeysCommand } from "../src/cli/keys.ts";
import { runPruneCommand } from "../src/cli/prune.ts";
import { runRecoverOwner } from "../src/cli/recover-owner.ts";
import { pool, withTenant } from "../src/db/tenant-db.ts";
import { messages } from "../src/email/mailer.ts";
import { stepUpRequired } from "../src/http/errors.ts";
import { replaceRecoveryCodes } from "../src/security/mfa.ts";
import { createDummyHash, loadBlocklist } from "../src/security/passwords.ts";
import {
  cookieFrom, createOrg, loginSession, must, setMfaRequired, testConfig, whoAmI,
  type App, type RecoveryCodes, type SentMail, type Signed, type TotpStart,
} from "./helpers.ts";
import {
  advance, auditOf, clock, closeApps, codeFor, colleague, expectError, freshCode, hasAudit, isAlive, makeApp, mfaLogin,
  orgWithEnrolledOwner, passwordStep, rows, sess, stepUp, userRow, verify, type Res,
} from "./stage2.helpers.ts";
import { Browser, codeOf, csrfOf, titleOf } from "./stage3.browser.ts";

const appUrl = new URL(process.env.DATABASE_URL ?? "postgres://iam_app:iam_app_dev@127.0.0.1:5433/iam_test");
const ownerUrl = new URL(process.env.IAM_TEST_OWNER_URL ?? `postgres://iam_owner:iam_owner_dev@127.0.0.1:${appUrl.port}/postgres`);
ownerUrl.pathname = appUrl.pathname;
const OWNER_ENV = { MIGRATION_DATABASE_URL: ownerUrl.toString() };
const cfg = testConfig(OWNER_ENV);
const owner = new pg.Client({ connectionString: ownerUrl.toString() });
const PRODUCT = { key: "passkey-product", redirect: "https://product.example.test/cb" };
const ROOT = path.join(path.dirname(fileURLToPath(import.meta.url)), "..", "..", "..");

let A: App;
let sentA: SentMail[];

before(async () => {
  await owner.connect();
  await runKeysCommand(["init"], cfg);
  await runAppCommand(["create", "--key", PRODUCT.key, "--name", "Product", "--type", "web", "--redirect-uri", PRODUCT.redirect], cfg);
  await runAppCommand(["role", "add", "--app", PRODUCT.key, "--role", "member"], cfg);
  ({ app: A, sent: sentA } = await makeApp({ blocklist: loadBlocklist(), dummyHash: await createDummyHash(cfg.argon2) }, OWNER_ENV));
});
after(async () => {
  await closeApps();
  await owner.end();
  await pool.end();
});

/**
 * A row that says the user has this passkey. A fixture, not a passkey: nothing here answers a
 * WebAuthn request with it (the browser tests do that, with real ones).
 */
async function passkeyRow(tenantId: string, userId: string, over: { disabled?: boolean } = {}): Promise<string> {
  return (await rows<{ id: string }>(tenantId,
    `INSERT INTO webauthn_credentials (tenant_id, user_id, credential_id, public_key, name, backup_eligible, backup_state, user_verified, disabled_at)
     VALUES ($1, $2, $3, '\\x00', 'Fixture', false, false, true, CASE WHEN $4 THEN now() END) RETURNING id`,
    [tenantId, userId, randomBytes(32), over.disabled ?? false]))[0].id;
}
/** Says how a session was signed in, as the sign-in records it (contract section 2.4). */
const signedInWith = (tenantId: string, s: Signed, methods: string[], passkeyIds: string[] = []) =>
  rows(tenantId, "UPDATE sessions SET auth_methods = $2, passkey_ids = $3 WHERE id = $1", [s.sessionId, methods, passkeyIds]);
const recorded = async (tenantId: string, sessionId: string) =>
  (await rows<{ auth_methods: string[]; passkey_ids: string[]; mfa_verified_at: Date | null; revoked_reason: string | null }>(tenantId,
    "SELECT auth_methods, passkey_ids, mfa_verified_at, revoked_reason FROM sessions WHERE id = $1", [sessionId]))[0];
/** Recovery codes, as a first second factor gives them. */
const recoveryCodesFor = (tenantId: string, userId: string) =>
  withTenant(tenantId, (db) => replaceRecoveryCodes(db, { tenantId, userId }, cfg.keys));
const factors = async (tenantId: string, userId: string) => (await rows<Record<"apps" | "pending" | "passkeys" | "codes" | "challenges", number>>(tenantId,
  `SELECT (SELECT count(*)::int FROM mfa_enrollments WHERE tenant_id = $1 AND user_id = $2) AS apps,
          (SELECT count(*)::int FROM mfa_pending_enrollments WHERE tenant_id = $1 AND user_id = $2) AS pending,
          (SELECT count(*)::int FROM webauthn_credentials WHERE tenant_id = $1 AND user_id = $2) AS passkeys,
          (SELECT count(*)::int FROM recovery_codes WHERE tenant_id = $1 AND user_id = $2) AS codes,
          (SELECT count(*)::int FROM webauthn_challenges WHERE tenant_id = $1 AND user_id = $2) AS challenges`, [tenantId, userId]))[0];
const NOTHING = { apps: 0, pending: 0, passkeys: 0, codes: 0, challenges: 0 };

const startTotp = (s: Signed, payload?: Record<string, unknown>) =>
  A.inject({ method: "POST", url: "/me/mfa/totp/start", headers: sess(s, payload !== undefined), ...(payload ? { payload } : {}) });
const confirmTotp = (s: Signed, code: string) => A.inject({ method: "POST", url: "/me/mfa/totp/confirm", headers: sess(s), payload: { code } });
const regenerate = (s: Signed) => A.inject({ method: "POST", url: "/me/mfa/recovery-codes/regenerate", headers: sess(s, false) });
const removeApp = (s: Signed) => A.inject({ method: "DELETE", url: "/me/mfa", headers: sess(s, false) });
const signedInBy = async (res: Res): Promise<Signed> => {
  assert.equal(res.statusCode, 200, res.body);
  return whoAmI(A, must(cookieFrom(res.headers["set-cookie"], "sid")));
};

// ---------- item 1: the schema ----------

test("iam prune deletes passkey challenges an hour after they were used or expired, and no passkey", async () => {
  const org = randomUUID();
  await owner.query("INSERT INTO tenants (id, slug, name, status) VALUES ($1, $2, 'Prune', 'active')", [org, `prune-${org.slice(0, 8)}`]);
  await withTenant(org, async (db) => {
    const user = (await db.query<{ id: string }>(
      "INSERT INTO users (tenant_id, email, role, status) VALUES ($1, 'p@prune.test', 'member', 'active') RETURNING id", [org])).rows[0].id;
    await db.query(
      `INSERT INTO webauthn_credentials (tenant_id, user_id, credential_id, public_key, name, backup_eligible, backup_state, user_verified, disabled_at)
       VALUES ($1, $2, $3, '\\x00', 'Old', false, false, true, now() - interval '1 year')`, [org, user, randomBytes(32)]);
    for (const [what, expires, used] of [
      ["live", "now() + interval '5 minutes'", "NULL"],
      ["expired 2h ago", "now() - interval '2 hours'", "NULL"],
      ["expired 30m ago", "now() - interval '30 minutes'", "NULL"],
      ["used 2h ago", "now() + interval '5 minutes'", "now() - interval '2 hours'"],
      ["used 30m ago", "now() + interval '5 minutes'", "now() - interval '30 minutes'"],
    ]) {
      await db.query(
        `INSERT INTO webauthn_challenges (tenant_id, purpose, challenge, interaction_hash, expires_at, used_at)
         VALUES ($1, 'passwordless', $2, convert_to($3, 'UTF8'), ${expires}, ${used})`, [org, randomBytes(32), what]);
    }
  });
  const lines = await runPruneCommand([], cfg);
  assert.match(lines.join(" "), /webauthn_challenges 2/);
  await withTenant(org, async (db) => {
    const left = (await db.query<{ what: string }>("SELECT convert_from(interaction_hash, 'UTF8') AS what FROM webauthn_challenges ORDER BY 1")).rows;
    assert.deepEqual(left.map((r) => r.what), ["expired 30m ago", "live", "used 30m ago"]);
    assert.equal((await db.query("SELECT 1 FROM webauthn_credentials")).rowCount, 1, "a passkey is never pruned, disabled or not");
  });
});

// ---------- item 2: one answer to "does this user have a second factor?" ----------

test("5. an account whose only second factor is a passkey is treated as enrolled everywhere the stage 2 rules ask", async () => {
  for (const disabled of [false, true]) {
    const org = await createOrg(A, sentA, { slug: disabled ? "only-disabled-passkey" : "only-passkey" });
    const enrollOnly = await loginSession(A, org.slug, org.ownerEmail, org.ownerPassword);
    assert.equal(enrollOnly.scope, "enroll_only");
    await passkeyRow(org.tenantId, enrollOnly.userId, { disabled });
    const codes = await recoveryCodesFor(org.tenantId, enrollOnly.userId);

    // withAuth(): a session without the check is no session any more.
    assert.equal(await isAlive(A, enrollOnly.cookie), false);
    // The password gives a challenge, not a session. A code from an app the user does not have is a
    // wrong second factor; a recovery code is right.
    const challenge = await passwordStep(A, org.slug, org.ownerEmail, org.ownerPassword);
    expectError(await verify(A, org.slug, challenge, { code: "123456" }), 401, "mfa_verification_failed");
    assert.equal((await rows<{ n: number }>(org.tenantId, "SELECT second_factor_failures AS n FROM users WHERE id = $1", [enrollOnly.userId]))[0].n, 1);
    const s = await signedInBy(await verify(A, org.slug, challenge, { recovery_code: codes[0] }));
    assert.equal(s.scope, "full");
    assert.deepEqual((await recorded(org.tenantId, s.sessionId)).auth_methods, ["pwd", "recovery"]);

    // Its recovery codes can be made again: it has a second factor.
    const regen = await regenerate(s);
    assert.equal(regen.statusCode, 200, regen.body);
    assert.equal(regen.json<RecoveryCodes>().recovery_codes.length, 10);
    // Adding the app needs step-up. The password is no way round it, and a right one gives back only
    // its own reservation: it does not clear the account's failures.
    advance(301);
    expectError(await startTotp(s), 403, "step_up_required");
    await rows(org.tenantId, "UPDATE users SET failed_login_count = 3 WHERE id = $1", [s.userId]);
    expectError(await startTotp(s, { current_password: org.ownerPassword }), 403, "step_up_required");
    assert.equal((await userRow(org.tenantId, s.userId)).failed_login_count, 3);
    // Step-up is there (and refuses a wrong code), although there is no app.
    expectError(await stepUp(A, s, "123456"), 401, "mfa_verification_failed");
  }
});

test("8. (B-3) recovery codes come with the first second factor of any kind and are kept when a factor is added or replaced", async () => {
  // The app first: ten codes. Replacing it returns none and keeps the ten.
  const { org, owner: o } = await orgWithEnrolledOwner(A, sentA, "codes-app-first");
  assert.equal(o.recoveryCodes.length, 10);
  const again = await startTotp(o.session);
  assert.equal(again.statusCode, 200, again.body);
  const replaced = await confirmTotp(o.session, freshCode(again.json<TotpStart>().secret));
  const s2 = await signedInBy(replaced);
  assert.equal("recovery_codes" in replaced.json<object>(), false, "no new batch");
  assert.equal(s2.scope, "full");
  const ch = await passwordStep(A, org.slug, o.email, o.password);
  assert.equal((await verify(A, org.slug, ch, { recovery_code: o.recoveryCodes[3] })).statusCode, 200, "an old code still works");
  const ch2 = await passwordStep(A, org.slug, o.email, o.password);
  expectError(await verify(A, org.slug, ch2, { recovery_code: o.recoveryCodes[3] }), 401, "mfa_verification_failed");

  // A passkey first (a row; registration itself: the browser tests). Adding the app returns none.
  const org2 = await createOrg(A, sentA, { slug: "codes-passkey-first" });
  const first = await loginSession(A, org2.slug, org2.ownerEmail, org2.ownerPassword);
  const passkey = await passkeyRow(org2.tenantId, first.userId);
  const codes = await recoveryCodesFor(org2.tenantId, first.userId);
  const s = await signedInBy(await verify(A, org2.slug, await passwordStep(A, org2.slug, org2.ownerEmail, org2.ownerPassword), { recovery_code: codes[0] }));
  // Say it was signed in with the passkey alone: confirming the app adds to what the session
  // records, and never says that a password was used.
  await signedInWith(org2.tenantId, s, ["passkey"], [passkey]);
  const start = await startTotp(s);
  assert.equal(start.statusCode, 200, start.body);
  assert.ok(hasAudit(await auditOf(org2.tenantId), "mfa.totp.start", "success", { replacement: false }));
  const confirmed = await confirmTotp(s, freshCode(start.json<TotpStart>().secret));
  const after2 = await signedInBy(confirmed);
  assert.equal("recovery_codes" in confirmed.json<object>(), false);
  assert.equal((await factors(org2.tenantId, first.userId)).codes, 10);
  const r = await recorded(org2.tenantId, after2.sessionId);
  assert.deepEqual([r.auth_methods, r.passkey_ids], [["passkey", "otp"], [passkey]]);
});

test("8. (B-3) the enrollment page shows no codes to a user who got theirs with another factor meanwhile", async () => {
  const org = await createOrg(A, sentA, { slug: "codes-on-the-page" });
  await runAppCommand(["enable", "--slug", org.slug, "--app", PRODUCT.key], cfg);
  const b = new Browser(A, cfg.origins.app);
  const { uid, page } = await b.interaction(PRODUCT);
  const enroll = await b.post(`/interaction/${uid}/login`, { csrf: csrfOf(page), org: org.slug, email: org.ownerEmail, password: org.ownerPassword });
  const start = await b.post(`/interaction/${uid}/enroll/start`, { csrf: csrfOf(enroll) });
  const secret = must(/<p class="secret">([A-Z2-7]+)<\/p>/.exec(start.body)?.[1]);
  const s = await whoAmI(A, must(b.jar.get("sid")));
  await rows(org.tenantId,
    `INSERT INTO user_application_roles (tenant_id, user_id, application_id, role_key) SELECT $1, $2, id, 'member' FROM applications WHERE key = $3`,
    [org.tenantId, s.userId, PRODUCT.key]);

  // In another tab, a passkey was registered: the first second factor, with its recovery codes.
  const passkey = await passkeyRow(org.tenantId, s.userId);
  await recoveryCodesFor(org.tenantId, s.userId);
  await rows(org.tenantId, "UPDATE sessions SET scope = 'full', mfa_verified_at = now(), auth_methods = '{pwd,passkey}', passkey_ids = ARRAY[$2::uuid] WHERE id = $1",
    [s.sessionId, passkey]);

  const done = await b.post(`/interaction/${uid}/enroll/confirm`, { csrf: csrfOf(start), code: freshCode(secret) });
  assert.equal(done.statusCode, 200, done.body);
  assert.equal(titleOf(done), "Second factor added");
  assert.doesNotMatch(done.body, /class="codes"/);
  assert.ok(codeOf(await b.resume(await b.post(`/interaction/${uid}/continue`, { csrf: csrfOf(done) })), PRODUCT));
});

test("7. (B-2) removing the app ends the sessions that used it and leaves a passkey session untouched", async () => {
  // The organisation requires a second factor: with a passkey left, the app may still go.
  const { org, owner: o } = await orgWithEnrolledOwner(A, sentA, "remove-app");
  const passkey = await passkeyRow(org.tenantId, o.userId);
  const other = await passkeyRow(org.tenantId, o.userId);
  const login = () => mfaLogin(A, org.slug, o.email, o.password, o.secret);
  const withApp = await login();
  const withPasskey = await login();
  await signedInWith(org.tenantId, withPasskey, ["pwd", "passkey"], [passkey]);
  const passkeyAlone = await login();
  await signedInWith(org.tenantId, passkeyAlone, ["passkey"], [other]);
  const withRecovery = await login();
  await signedInWith(org.tenantId, withRecovery, ["pwd", "recovery"]);
  const steppedUp = await login();
  await signedInWith(org.tenantId, steppedUp, ["pwd", "passkey", "otp"], [passkey]);

  advance(301);
  expectError(await removeApp(withApp), 403, "step_up_required");
  assert.deepEqual((await factors(org.tenantId, o.userId)).apps, 1, "nothing changed");
  assert.equal((await stepUp(A, withApp, freshCode(o.secret))).statusCode, 200);
  assert.equal((await removeApp(withApp)).statusCode, 204);

  // The app's sessions are gone, the one that asked included; the others are as they were.
  for (const s of [o.session, withApp, steppedUp]) {
    assert.equal(await isAlive(A, s.cookie), false);
    assert.equal((await recorded(org.tenantId, s.sessionId)).revoked_reason, "mfa_removed");
  }
  for (const s of [withPasskey, passkeyAlone, withRecovery]) assert.equal(await isAlive(A, s.cookie), true);
  assert.deepEqual((await recorded(org.tenantId, withPasskey.sessionId)).auth_methods, ["pwd", "passkey"], "untouched");
  assert.deepEqual(await factors(org.tenantId, o.userId), { ...NOTHING, passkeys: 2, codes: 10 }, "the recovery codes stay: a factor is left");
  assert.ok(hasAudit(await auditOf(org.tenantId), "mfa.totp.remove", "success"));

  // Asked from a session signed in with a passkey, the app goes and that session stays.
  const two = await orgWithEnrolledOwner(A, sentA, "remove-app-from-passkey");
  const pk = await passkeyRow(two.org.tenantId, two.owner.userId);
  const current = await mfaLogin(A, two.org.slug, two.owner.email, two.owner.password, two.owner.secret);
  await signedInWith(two.org.tenantId, current, ["passkey"], [pk]);
  assert.equal((await removeApp(current)).statusCode, 204);
  assert.equal(await isAlive(A, current.cookie), true);
  assert.equal(await isAlive(A, two.owner.session.cookie), false);
  // There is no app to remove any more, and a code is a wrong second factor.
  expectError(await removeApp(current), 409, "mfa_not_enrolled");
  const ch = await passwordStep(A, two.org.slug, two.owner.email, two.owner.password);
  expectError(await verify(A, two.org.slug, ch, { code: codeFor(two.owner.secret) }), 401, "mfa_verification_failed");
});

test("7. removing the app takes a replacement that was only started with it, also when a passkey is left", async () => {
  const { org, owner: o } = await orgWithEnrolledOwner(A, sentA, "remove-app-replacing");
  await passkeyRow(org.tenantId, o.userId);
  assert.equal((await startTotp(o.session)).statusCode, 200);
  assert.deepEqual(await factors(org.tenantId, o.userId), { ...NOTHING, apps: 1, pending: 1, passkeys: 1, codes: 10 });
  assert.equal((await removeApp(o.session)).statusCode, 204);
  assert.deepEqual(await factors(org.tenantId, o.userId), { ...NOTHING, passkeys: 1, codes: 10 });
});

test("7. the last factor follows stage 2: refused under the policy, and the session that asked keeps only what the password gives", async () => {
  const { org, owner: o } = await orgWithEnrolledOwner(A, sentA, "remove-last");
  expectError(await removeApp(o.session), 403, "mfa_required_by_policy");
  await setMfaRequired(org.tenantId, false);
  const other = await mfaLogin(A, org.slug, o.email, o.password, o.secret);
  assert.equal((await removeApp(o.session)).statusCode, 204);
  assert.equal(await isAlive(A, other.cookie), false);
  assert.equal(await isAlive(A, o.session.cookie), true);
  assert.deepEqual(await recorded(org.tenantId, o.session.sessionId), { auth_methods: ["pwd"], passkey_ids: [], mfa_verified_at: null, revoked_reason: null });
  assert.deepEqual(await factors(org.tenantId, o.userId), NOTHING, "the recovery codes go with the last factor");

  // A session that never saw the password has nothing left to stand on: it ends.
  const two = await orgWithEnrolledOwner(A, sentA, "remove-last-no-pwd", { mfaRequired: false });
  await signedInWith(two.org.tenantId, two.owner.session, ["otp"]);
  assert.equal((await removeApp(two.owner.session)).statusCode, 204);
  assert.equal(await isAlive(A, two.owner.session.cookie), false);
});

test("6. an administrator's reset, the owner recovery and the runbook remove every kind of factor, the recovery codes and the open challenges", async () => {
  const { org, owner: o } = await orgWithEnrolledOwner(A, sentA, "reset-every-kind");
  const person = await colleague(A, sentA, o.session, org, "every-kind@reset.test", "member");
  const everyKind = async (s: Signed) => {
    await passkeyRow(org.tenantId, s.userId);
    await passkeyRow(org.tenantId, s.userId, { disabled: true });
    await rows(org.tenantId,
      `INSERT INTO webauthn_challenges (tenant_id, purpose, challenge, user_id, session_id, expires_at) VALUES ($1, 'step_up', $2, $3, $4, $5)`,
      [org.tenantId, randomBytes(32), s.userId, s.sessionId, new Date(clock().getTime() + 300_000)]);
    assert.deepEqual(await factors(org.tenantId, s.userId), { apps: 1, pending: 0, passkeys: 2, codes: 10, challenges: 1 });
  };

  await everyKind(person.session);
  const reset = await A.inject({ method: "POST", url: `/users/${person.userId}/mfa/reset`, headers: sess(o.session, false) });
  assert.equal(reset.statusCode, 204, reset.body);
  assert.deepEqual(await factors(org.tenantId, person.userId), NOTHING);

  await everyKind(o.session);
  await runRecoverOwner({ slug: org.slug }, testConfig({ DEPLOYMENT_MODE: "local" }), clock);
  assert.deepEqual(await factors(org.tenantId, o.userId), NOTHING);

  // The runbook's SQL, exactly as the document prints it (as stage 2 acceptance test 24 runs it).
  const runbook = (await readFile(path.join(ROOT, "docs", "runbooks", "owner-recovery.md"), "utf8")).replaceAll("\r\n", "\n");
  const block = must(/```sql\n(BEGIN;[\s\S]*?COMMIT;)\n```/.exec(runbook)?.[1]);
  const { org: byHand, owner: h } = await orgWithEnrolledOwner(A, sentA, "runbook-every-kind");
  await passkeyRow(byHand.tenantId, h.userId);
  await rows(byHand.tenantId,
    `INSERT INTO webauthn_challenges (tenant_id, purpose, challenge, user_id, session_id, expires_at) VALUES ($1, 'step_up', $2, $3, $4, now())`,
    [byHand.tenantId, randomBytes(32), h.userId, h.session.sessionId]);
  const vars: Record<string, string> = {
    slug: byHand.slug, email: h.email, ticket: "TEST-4A", token_hash: createHash("sha256").update(randomBytes(32)).digest("hex"),
  };
  const db = await pool.connect();
  try { await db.query(block.replace(/:'(\w+)'/g, (_m, name: string) => `'${vars[name]}'`)); } finally { db.release(); }
  assert.deepEqual(await factors(byHand.tenantId, h.userId), NOTHING);
});

test("a request for step-up asks for no one-time code: the account may have a passkey only", () => {
  assert.equal(stepUpRequired().message, "Confirm your second factor to continue.");
});

test("the emails about second factors are true for an account with passkeys too (section 2.12)", () => {
  const text = (m: { subject: string; text: string }) => `${m.subject}\n${m.text}`;
  // An app is added beside a passkey, or replaces an app: the recovery codes stay (section 2.8).
  assert.doesNotMatch(text(messages.mfaEnrolled()), /new recovery codes|recovery codes no longer/);
  assert.match(text(messages.mfaEnrolled()), /app you used before no longer works/);
  // The app goes, and a passkey may be left.
  assert.match(text(messages.mfaRemoved()), /If it was your only second sign-in step/);
  assert.doesNotMatch(messages.mfaRemoved().subject, /second sign-in step was removed/);
  // An administrator's reset takes every kind, and an account may have no password (sections 5.2, 7).
  assert.match(text(messages.mfaReset()), /passkeys/);
  assert.match(text(messages.mfaReset()), /no password.*Forgot password/);
  // A blocked password that was removed (decision 136).
  assert.match(messages.passwordRemoved(true).text, /blocked.*you confirmed the removal with a passkey.*lifted/);
  assert.doesNotMatch(messages.passwordRemoved(false).text, /blocked/);
  // A blocked password, of someone who may have no app.
  for (const blocked of [messages.passwordResetRequired("https://web.example.test"), messages.unlockRequired()]) {
    assert.match(blocked.text, /Your second sign-in step is unchanged, and you will still need it\./);
    assert.doesNotMatch(blocked.text, /authenticator app/);
  }
});
