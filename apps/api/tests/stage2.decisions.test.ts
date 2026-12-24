// Tests for the decisions taken on the findings of the independent security review of stage 2
// (docs/STAGE-2-REPORT.md, "Decisions on the review"). Real PostgreSQL, runtime role iam_app.
//
// Each test was written before the change it checks and was run against the code as it was.
// The report says what each one showed then.
import { after, before, test } from "node:test";
import assert from "node:assert/strict";
import { readdir, readFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { runRecoverOwner } from "../src/cli/recover-owner.ts";
import { pool } from "../src/db/tenant-db.ts";
import { createDummyHash, loadBlocklist } from "../src/security/passwords.ts";
import {
  addUser, must, ALT_PW, cookieFrom, createOrg, json, login, loginSession, setMfaRequired, testConfig, whoAmI, type App,
  type SentMail, type SessionAnswer, type Signed, type TotpStart,
} from "./helpers.ts";
import {
  advance, auditOf, clock, closeApps, colleague, countAudit, enroll, expectError, factorSnapshot, freshCode, hasAudit,
  isAlive, makeApp, mfaLogin, nowMillis, orgWithEnrolledOwner, passwordStep, rows, sess, stepUp, userRow, verify,
  wrongCode, type Person, type Res, type Shared,
} from "./stage2.helpers.ts";

const NEW_PW = "fresh-lantern-velvet-harbour-31";

let shared: Shared;
let A: App;
let sentA: SentMail[];

before(async () => {
  shared = { blocklist: loadBlocklist(), dummyHash: await createDummyHash(testConfig().argon2) };
  ({ app: A, sent: sentA } = await makeApp(shared));
});

after(async () => {
  await closeApps();
  await pool.end();
});

const forgot = (app: App, slug: string, email: string) =>
  app.inject({ method: "POST", url: `/t/${slug}/auth/password/forgot`, headers: json, payload: { email } });
const resetPassword = (app: App, slug: string, token: string, password: string) =>
  app.inject({ method: "POST", url: `/t/${slug}/auth/password/reset`, headers: json, payload: { token, password } });
const resetMfaOf = (app: App, s: Signed, userId: string) =>
  app.inject({ method: "POST", url: `/users/${userId}/mfa/reset`, headers: sess(s, false) });

/** Complete a password reset by email, the way the account holder would. */
async function resetByEmail(app: App, sent: SentMail[], slug: string, email: string, password: string): Promise<void> {
  assert.equal((await forgot(app, slug, email)).statusCode, 202);
  const token = sent.findLast((m) => m.kind === "password_reset" && m.to === email)?.token;
  assert.ok(token, `a password reset email for ${email} was expected`);
  const res = await resetPassword(app, slug, token, password);
  assert.equal(res.statusCode, 200, res.body);
}

const mailsTo = (sent: SentMail[], kind: string, to: string): number => sent.filter((m) => m.kind === kind && m.to === to).length;

/** How many submitted codes were actually compared with the secret and found wrong. */
const guessesChecked = async (tenantId: string): Promise<number> => {
  const audit = await auditOf(tenantId);
  return countAudit(audit, "auth.mfa.verify", "failure", "bad_code") + countAudit(audit, "auth.mfa.verify", "failure", "bad_recovery_code")
    + countAudit(audit, "auth.step_up", "failure", "bad_code");
};

const lockoutState = async (tenantId: string, userId: string) =>
  (await rows<{ second_factor_failures: number; required: boolean; failed_login_count: number }>(tenantId,
    `SELECT second_factor_failures, password_reset_required_at IS NOT NULL AS required, failed_login_count
       FROM users WHERE tenant_id = $1 AND id = $2`, [tenantId, userId]))[0];

/** Submit `n` wrong codes on a fresh challenge. Every answer must be the one generic refusal. */
async function wrongCodes(app: App, slug: string, who: Person, n: number, password = who.password): Promise<void> {
  const ch = await passwordStep(app, slug, who.email, password);
  for (let i = 0; i < n; i++) expectError(await verify(app, slug, ch, { code: wrongCode(who.secret) }), 401, "mfa_verification_failed");
}

// ---------- Finding 2: ten second-factor guesses per account, then the password is compromised ----------

test("finding 2a: with the correct password an attacker gets at most 10 guesses, however many challenges they open", { timeout: 120_000 }, async () => {
  // The limits a real deployment has: 5 failures in 15 minutes lock the account. Four guesses per
  // window never reach that, which is how the reviewer guessed without end.
  const { app: F, sent } = await makeApp(shared, { RL_LOGIN_FAILS_PER_ACCOUNT: "5", RL_LOGIN_WINDOW_SECONDS: "900" });
  const { org, owner } = await orgWithEnrolledOwner(F, sent, "ten-guesses-org");

  const statuses: string[] = [];
  for (let window = 0; window < 24; window++) {
    const pw = await login(F, org.slug, owner.email, owner.password); // the attacker knows the password
    if (pw.statusCode === 200) {
      assert.deepEqual(pw.json(), { status: "mfa_required" });
      const ch = cookieFrom(pw.headers["set-cookie"], "mfa");
      assert.ok(ch);
      for (let i = 0; i < 4; i++) {
        const res = await verify(F, org.slug, ch, { code: wrongCode(owner.secret) });
        expectError(res, 401, "mfa_verification_failed");
      }
      statuses.push("challenge");
    } else {
      expectError(pw, 401, "invalid_credentials");
      statuses.push("refused");
    }
    advance(901); // the next 15-minute window
  }

  assert.equal(await guessesChecked(org.tenantId), 10, "ten wrong codes were compared with the secret, and no more");
  // 4 + 4 + 2: the third challenge is the last one, and from then on the password itself is refused.
  assert.deepEqual(statuses.slice(0, 4), ["challenge", "challenge", "challenge", "refused"]);
  assert.ok(statuses.slice(3).every((s) => s === "refused"), "once compromised, the password opens no more challenges");

  // The user was told, once, by email. The email carries nothing secret.
  assert.equal(mailsTo(sent, "password_reset_required", owner.email), 1);
  const audit = await auditOf(org.tenantId);
  assert.equal(countAudit(audit, "auth.password.reset_required", "failure"), 1);
  assert.ok(countAudit(audit, "auth.login.failure", "failure", "password_reset_required") >= 1);
  const state = await lockoutState(org.tenantId, owner.userId);
  assert.equal(state.required, true);
  assert.equal(state.second_factor_failures, 10);

  // Only a password reset by email ends it. Then the new password and the same authenticator work.
  await resetByEmail(F, sent, org.slug, owner.email, NEW_PW);
  // Changed by the owner's decision on the second review (R2-2): a reset lifts the block but
  // leaves 3 attempts. This line used to expect the count back at 0.
  assert.deepEqual(await lockoutState(org.tenantId, owner.userId), { second_factor_failures: 7, required: false, failed_login_count: 0 });
  expectError(await login(F, org.slug, owner.email, owner.password), 401, "invalid_credentials");
  assert.equal((await mfaLogin(F, org.slug, owner.email, NEW_PW, owner.secret)).scope, "full");
});

test("finding 2b: after the tenth wrong code even the right code is refused, on the same challenge and on step-up, until the password is reset by email", { timeout: 120_000 }, async () => {
  const { org, owner } = await orgWithEnrolledOwner(A, sentA, "right-code-org");
  const member = await colleague(A, sentA, owner.session, org, "member@right-code.test", "member");

  await wrongCodes(A, org.slug, member, 4);
  await wrongCodes(A, org.slug, member, 4);
  const ch = await passwordStep(A, org.slug, member.email, member.password);
  expectError(await verify(A, org.slug, ch, { code: wrongCode(member.secret) }), 401, "mfa_verification_failed");
  const tenth = await verify(A, org.slug, ch, { code: wrongCode(member.secret) });
  expectError(tenth, 401, "mfa_verification_failed");

  // The challenge has attempts left (2 of 5 used) and has not expired. The right code, and a
  // recovery code, get the same answer as a wrong one, and no session.
  const right = await verify(A, org.slug, ch, { code: freshCode(member.secret) });
  expectError(right, 401, "mfa_verification_failed");
  assert.deepEqual(right.json(), tenth.json(), "the refusal looks exactly like a wrong code");
  assert.equal(cookieFrom(right.headers["set-cookie"], "sid"), undefined);
  const byRecovery = await verify(A, org.slug, ch, { recovery_code: member.recoveryCodes[0] });
  expectError(byRecovery, 401, "mfa_verification_failed");
  assert.equal(cookieFrom(byRecovery.headers["set-cookie"], "sid"), undefined);
  assert.equal(await guessesChecked(org.tenantId), 10, "nothing was compared after the tenth");

  // The password opens no new challenge, and a session the member already had cannot step up.
  expectError(await login(A, org.slug, member.email, member.password), 401, "invalid_credentials");
  assert.equal(await isAlive(A, member.session.cookie), true, "an existing session is not ended by someone else's guessing");
  expectError(await stepUp(A, member.session, freshCode(member.secret)), 401, "mfa_verification_failed");
  // Nor can that session change the password: the old one is not accepted as proof any more.
  const change = await A.inject({
    method: "POST", url: "/me/password", headers: sess(member.session),
    payload: { current_password: member.password, new_password: NEW_PW },
  });
  assert.notEqual(change.statusCode, 200, change.body);

  assert.equal(mailsTo(sentA, "password_reset_required", member.email), 1, "one email, however many refusals follow");
  const audit = await auditOf(org.tenantId);
  assert.equal(countAudit(audit, "auth.password.reset_required", "failure"), 1);
  assert.ok(countAudit(audit, "auth.mfa.verify", "failure", "password_reset_required") >= 2);
  assert.ok(countAudit(audit, "auth.step_up", "failure", "password_reset_required") >= 1);

  // An administrator resetting the second factor does not make the compromised password usable:
  // otherwise whoever knows it would simply log in and set up their own authenticator.
  const ownerNow = await mfaLogin(A, org.slug, owner.email, owner.password, owner.secret);
  assert.equal((await resetMfaOf(A, ownerNow, member.userId)).statusCode, 204);
  expectError(await login(A, org.slug, member.email, member.password), 401, "invalid_credentials");
  assert.equal((await lockoutState(org.tenantId, member.userId)).required, true);

  // The reset by email is the way out. The second factor was reset above, so the next login enrolls.
  await resetByEmail(A, sentA, org.slug, member.email, NEW_PW);
  const back = await login(A, org.slug, member.email, NEW_PW);
  assert.equal(back.statusCode, 200, back.body);
  assert.equal(back.json<SessionAnswer>().session.scope, "enroll_only");
});

test("finding 2c: a correct password does not clear the count while the second factor is pending; a completed login does", { timeout: 120_000 }, async () => {
  const { org, owner } = await orgWithEnrolledOwner(A, sentA, "pending-count-org");

  // Nine wrong codes over five challenges. Each new challenge is a correct password in between.
  for (const n of [2, 2, 2, 2, 1]) await wrongCodes(A, org.slug, owner, n);
  assert.equal(mailsTo(sentA, "password_reset_required", owner.email), 0, "nine is not ten");

  // A completed login (password and a right code) clears the count...
  await mfaLogin(A, org.slug, owner.email, owner.password, owner.secret);
  // ...so nine more wrong codes are still not ten in a row.
  for (const n of [3, 3, 3]) await wrongCodes(A, org.slug, owner, n);
  assert.equal(mailsTo(sentA, "password_reset_required", owner.email), 0, "the completed login started a new count");
  const s = await mfaLogin(A, org.slug, owner.email, owner.password, owner.secret);

  // Changed by the owner's decision on the second review (R2-3). This part used to say that a
  // wrong step-up code is the tenth failure. Now a wrong step-up code does not count toward
  // the ten: after nine wrong codes at login it changes nothing, and the tenth wrong login code does.
  for (const n of [3, 3, 3]) await wrongCodes(A, org.slug, owner, n);
  expectError(await stepUp(A, s, wrongCode(owner.secret)), 401, "mfa_verification_failed");
  assert.equal(mailsTo(sentA, "password_reset_required", owner.email), 0, "a wrong step-up code says nothing about the password");
  assert.equal((await lockoutState(org.tenantId, owner.userId)).second_factor_failures, 9);
  await wrongCodes(A, org.slug, owner, 1);
  assert.equal(mailsTo(sentA, "password_reset_required", owner.email), 1, "ten in a row, across login challenges");
  expectError(await login(A, org.slug, owner.email, owner.password), 401, "invalid_credentials");
  expectError(await stepUp(A, s, freshCode(owner.secret)), 401, "mfa_verification_failed");
  assert.deepEqual(await lockoutState(org.tenantId, owner.userId).then((x) => [x.second_factor_failures, x.required]), [10, true]);
});

test("finding 2d: thirty guesses sent at the same moment across six challenges: ten are checked, twenty are not", { timeout: 120_000 }, async () => {
  const { org, owner } = await orgWithEnrolledOwner(A, sentA, "burst-guess-org");
  const challenges: string[] = [];
  for (let i = 0; i < 6; i++) challenges.push(await passwordStep(A, org.slug, owner.email, owner.password));

  const wrong = wrongCode(owner.secret);
  const answers: Res[] = await Promise.all(
    challenges.flatMap((ch) => Array.from({ length: 5 }, () => verify(A, org.slug, ch, { code: wrong }))));
  for (const res of answers) expectError(res, 401, "mfa_verification_failed");
  assert.equal(new Set(answers.map((r) => r.body)).size, 1, "every answer is the same answer");

  assert.equal(await guessesChecked(org.tenantId), 10, "the attempt is counted before the code is looked at, so a burst cannot exceed ten");
  assert.equal(mailsTo(sentA, "password_reset_required", owner.email), 1);
  assert.equal(countAudit(await auditOf(org.tenantId), "auth.password.reset_required", "failure"), 1);
});

// ---------- Finding 4: a first enrollment needs a recent password check on that session ----------

/** POST /me/mfa/totp/start, with the current password when one is given. */
const startTotp = (app: App, s: Signed, currentPassword?: string) =>
  app.inject({
    method: "POST", url: "/me/mfa/totp/start", headers: sess(s, currentPassword !== undefined),
    ...(currentPassword !== undefined ? { payload: { current_password: currentPassword } } : {}),
  });
const confirmTotp = (app: App, s: Signed, code: string) =>
  app.inject({ method: "POST", url: "/me/mfa/totp/confirm", headers: sess(s), payload: { code } });
const removeMfa = (app: App, s: Signed) => app.inject({ method: "DELETE", url: "/me/mfa", headers: sess(s, false) });
const changePassword = (app: App, s: Signed, current: string, next: string) =>
  app.inject({ method: "POST", url: "/me/password", headers: sess(s), payload: { current_password: current, new_password: next } });
const pendingSecrets = async (tenantId: string, userId: string): Promise<number> => (await factorSnapshot(tenantId, userId)).pend.length;

test("finding 4a: a first enrollment on a session whose password check is more than 10 minutes old asks for the password again", { timeout: 120_000 }, async () => {
  // The reviewer's case: the organisation does not require a second factor, the account has
  // none, and its session cookie is in the wrong hands.
  const org = await createOrg(A, sentA, { slug: "old-session-org", mfaRequired: false });
  const s = await loginSession(A, org.slug, org.ownerEmail, org.ownerPassword);
  assert.equal(s.scope, "full");
  advance(601);

  const refused = await startTotp(A, s);
  expectError(refused, 403, "password_required");
  assert.equal("secret" in refused.json(), false);
  assert.equal(await pendingSecrets(org.tenantId, s.userId), 0, "no pending secret was created");
  assert.ok(hasAudit(await auditOf(org.tenantId), "auth.password.required", "failure", { action: "mfa.totp.start" }));
  // So the cookie alone cannot give the account a second factor of the thief's own.
  expectError(await stepUp(A, s, "123456"), 409, "mfa_not_enrolled");

  // A wrong password is refused like any wrong password, and counts like one.
  const wrong = await startTotp(A, s, "not-the-password-at-all-17");
  expectError(wrong, 401, "invalid_credentials");
  assert.equal("secret" in wrong.json(), false);
  assert.equal(await pendingSecrets(org.tenantId, s.userId), 0);
  assert.equal((await userRow(org.tenantId, s.userId)).failed_login_count, 1);
  assert.ok(hasAudit(await auditOf(org.tenantId), "auth.password.confirm", "failure", { action: "mfa.totp.start", reason: "bad_password" }));

  // The right password: the enrollment starts, and the failure count is cleared as after a login.
  const ok = await startTotp(A, s, org.ownerPassword);
  assert.equal(ok.statusCode, 200, ok.body);
  assert.equal((await userRow(org.tenantId, s.userId)).failed_login_count, 0);
  const confirmed = await confirmTotp(A, s, freshCode(ok.json<TotpStart>().secret));
  assert.equal(confirmed.statusCode, 200, confirmed.body);
  assert.equal((await factorSnapshot(org.tenantId, s.userId)).enr.length, 1);
});

test("finding 4b: within 10 minutes of the password check nothing more is asked; the check belongs to one session", { timeout: 120_000 }, async () => {
  const org = await createOrg(A, sentA, { slug: "fresh-session-org" }); // the default: MFA required, so the session is enroll_only
  const older = await loginSession(A, org.slug, org.ownerEmail, org.ownerPassword);
  assert.equal(older.scope, "enroll_only");
  advance(600);
  assert.equal((await startTotp(A, older)).statusCode, 200, "still fresh at exactly ten minutes");
  advance(1);
  const newer = await loginSession(A, org.slug, org.ownerEmail, org.ownerPassword);

  // Same user, two sessions: the older one is asked, the one that has just logged in is not.
  expectError(await startTotp(A, older), 403, "password_required");
  assert.equal((await startTotp(A, newer)).statusCode, 200);

  // Giving the password on the older session makes THAT session fresh for ten minutes.
  assert.equal((await startTotp(A, older, org.ownerPassword)).statusCode, 200);
  advance(600);
  assert.equal((await startTotp(A, older)).statusCode, 200, "no password needed again within ten minutes");
  advance(1);
  expectError(await startTotp(A, older), 403, "password_required");
});

test("finding 4c: changing the password is a fresh check and survives the rotation; a session completed with a second factor is asked", { timeout: 120_000 }, async () => {
  const org = await createOrg(A, sentA, { slug: "rotated-check-org", mfaRequired: false });
  const s = await loginSession(A, org.slug, org.ownerEmail, org.ownerPassword);
  advance(601);
  expectError(await startTotp(A, s), 403, "password_required");

  // The password change verifies the current password, then rotates the session.
  const changed = await changePassword(A, s, org.ownerPassword, NEW_PW);
  assert.equal(changed.statusCode, 200, changed.body);
  const rotated = await whoAmI(A, must(cookieFrom(changed.headers["set-cookie"], "sid")));
  const start = await startTotp(A, rotated);
  assert.equal(start.statusCode, 200, start.body);
  const secret = start.json<TotpStart>().secret;
  const confirmed = await confirmTotp(A, rotated, freshCode(secret));
  assert.equal(confirmed.statusCode, 200, confirmed.body);

  // A login completed with a second factor, then the second factor removed (allowed here: the
  // organisation does not require one). Starting again is a first enrollment, and this session
  // has no password check on record that the service can vouch for: it asks.
  const viaMfa = await mfaLogin(A, org.slug, org.ownerEmail, NEW_PW, secret);
  assert.equal((await removeMfa(A, viaMfa)).statusCode, 204);
  expectError(await startTotp(A, viaMfa), 403, "password_required");
  assert.equal((await startTotp(A, viaMfa, NEW_PW)).statusCode, 200);
});

test("finding 4d: the password asked for at enrollment is a sign-in factor: it locks the account like one", { timeout: 120_000 }, async () => {
  const { app: L, sent } = await makeApp(shared, { RL_LOGIN_FAILS_PER_ACCOUNT: "3" });
  const org = await createOrg(L, sent, { slug: "enroll-lock-org", mfaRequired: false });
  const s = await loginSession(L, org.slug, org.ownerEmail, org.ownerPassword);
  advance(601);
  for (let i = 0; i < 3; i++) expectError(await startTotp(L, s, `wrong-password-number-${String(i)}-xyz`), 401, "invalid_credentials");
  const audit = await auditOf(org.tenantId);
  assert.equal(countAudit(audit, "auth.password.confirm", "failure", "bad_password"), 3);
  assert.equal(countAudit(audit, "auth.lockout", "failure"), 1, "the third wrong password locked the account");

  // Locked: the right password gets the same answer, and nothing is started.
  const locked = await startTotp(L, s, org.ownerPassword);
  expectError(locked, 401, "invalid_credentials");
  assert.equal(countAudit(await auditOf(org.tenantId), "auth.password.confirm", "failure", "locked"), 1);
  assert.equal(await pendingSecrets(org.tenantId, s.userId), 0);
  expectError(await login(L, org.slug, org.ownerEmail, org.ownerPassword), 401, "invalid_credentials");

  // When the lock has passed, the right password works.
  advance(901);
  assert.equal((await startTotp(L, s, org.ownerPassword)).statusCode, 200);
});

// ---------- Finding 3: inviting an administrator is a sensitive action ----------

/** POST /invitations, with the current password when one is given. */
const invite = (app: App, s: Signed, email: string, role: string, currentPassword?: string) =>
  app.inject({
    method: "POST", url: "/invitations", headers: sess(s),
    payload: { email, role, ...(currentPassword !== undefined ? { current_password: currentPassword } : {}) },
  });

const invitationsFor = (tenantId: string, email: string) =>
  rows<{ role: string }>(tenantId, "SELECT role FROM invitations WHERE tenant_id = $1 AND email = $2 AND accepted_at IS NULL", [tenantId, email]);

test("finding 3a: inviting an admin needs a fresh second-factor check; inviting a member or an auditor does not", { timeout: 120_000 }, async () => {
  const { org, owner } = await orgWithEnrolledOwner(A, sentA, "invite-admin-org");
  // A second administrator, created while the owner's check is still fresh.
  const admin = await colleague(A, sentA, owner.session, org, "admin@invite-admin.test", "admin");

  // Five minutes and a second later, the session is in the wrong hands.
  advance(301);
  const refused = await invite(A, owner.session, "newadmin@invite-admin.test", "admin");
  expectError(refused, 403, "step_up_required");
  assert.deepEqual(await invitationsFor(org.tenantId, "newadmin@invite-admin.test"), [], "no invitation was created");
  assert.equal(mailsTo(sentA, "invite", "newadmin@invite-admin.test"), 0, "and no email was sent");
  assert.ok(hasAudit(await auditOf(org.tenantId), "auth.step_up.required", "failure", { action: "user.invited" }));

  // The same holds for an administrator who invites: the rule is about the invited role.
  expectError(await invite(A, admin.session, "newadmin@invite-admin.test", "admin"), 403, "step_up_required");

  // Roles that cannot reset anyone or invite anyone are not affected.
  assert.equal((await invite(A, owner.session, "member@invite-admin.test", "member")).statusCode, 201);
  assert.equal((await invite(A, owner.session, "auditor@invite-admin.test", "auditor")).statusCode, 201);

  // Inviting the same address again as an admin is inviting an admin. The refusal leaves the
  // member invitation as it was.
  expectError(await invite(A, owner.session, "member@invite-admin.test", "admin"), 403, "step_up_required");
  assert.deepEqual(await invitationsFor(org.tenantId, "member@invite-admin.test"), [{ role: "member" }]);

  // After step-up it goes through, for exactly the step-up window.
  assert.equal((await stepUp(A, owner.session, freshCode(owner.secret))).statusCode, 200);
  const ok = await invite(A, owner.session, "newadmin@invite-admin.test", "admin");
  assert.equal(ok.statusCode, 201, ok.body);
  assert.deepEqual(await invitationsFor(org.tenantId, "newadmin@invite-admin.test"), [{ role: "admin" }]);
  advance(300);
  assert.equal((await invite(A, owner.session, "member@invite-admin.test", "admin")).statusCode, 201, "still fresh at exactly five minutes");
  advance(1);
  expectError(await invite(A, owner.session, "third@invite-admin.test", "admin"), 403, "step_up_required");

  // An owner cannot be invited at all, fresh check or not.
  assert.equal((await stepUp(A, owner.session, freshCode(owner.secret))).statusCode, 200);
  expectError(await invite(A, owner.session, "boss@invite-admin.test", "owner"), 400, "invalid_request");
  assert.deepEqual(await invitationsFor(org.tenantId, "boss@invite-admin.test"), []);
});

test("finding 3b: an inviter with no second factor needs a password check on that session within 10 minutes to invite an admin", { timeout: 120_000 }, async () => {
  // Only possible where the organisation does not require a second factor: anywhere else a
  // session without one cannot reach this endpoint at all.
  const org = await createOrg(A, sentA, { slug: "invite-nomfa-org", mfaRequired: false });
  const s = await loginSession(A, org.slug, org.ownerEmail, org.ownerPassword);
  assert.equal((await invite(A, s, "early@invite-nomfa.test", "admin")).statusCode, 201, "just logged in: nothing more is asked");

  advance(601);
  const refused = await invite(A, s, "late@invite-nomfa.test", "admin");
  expectError(refused, 403, "password_required");
  assert.deepEqual(await invitationsFor(org.tenantId, "late@invite-nomfa.test"), []);
  assert.equal(mailsTo(sentA, "invite", "late@invite-nomfa.test"), 0);
  assert.ok(hasAudit(await auditOf(org.tenantId), "auth.password.required", "failure", { action: "user.invited" }));
  assert.equal((await invite(A, s, "member@invite-nomfa.test", "member")).statusCode, 201, "a member can still be invited");

  // A wrong password is a wrong password: refused, counted, nothing created.
  expectError(await invite(A, s, "late@invite-nomfa.test", "admin", "not-the-password-at-all-17"), 401, "invalid_credentials");
  assert.deepEqual(await invitationsFor(org.tenantId, "late@invite-nomfa.test"), []);
  assert.equal((await userRow(org.tenantId, s.userId)).failed_login_count, 1);
  assert.ok(hasAudit(await auditOf(org.tenantId), "auth.password.confirm", "failure", { action: "user.invited", reason: "bad_password" }));

  // The right password: invited, and the session is fresh for ten minutes.
  const ok = await invite(A, s, "late@invite-nomfa.test", "admin", org.ownerPassword);
  assert.equal(ok.statusCode, 201, ok.body);
  assert.equal("current_password" in ok.json<{ invitation: object }>().invitation, false);
  assert.ok(hasAudit(await auditOf(org.tenantId), "auth.password.confirm", "success", { action: "user.invited" }));
  advance(600);
  assert.equal((await invite(A, s, "again@invite-nomfa.test", "admin")).statusCode, 201);
  advance(1);
  expectError(await invite(A, s, "oncemore@invite-nomfa.test", "admin"), 403, "password_required");
});

test("finding 3c: nothing changes a user's role after the account is created", async () => {
  // There is no endpoint that changes a role, so "changing a role to admin or owner needs fresh
  // step-up" has nothing to guard today. This test is the tripwire: whoever adds a statement that
  // writes users.role must make that route require fresh step-up (contract 2.6), test it, and
  // then list the file here.
  const src = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "src");
  const files = (await readdir(src, { recursive: true })).filter((f) => f.endsWith(".ts")).map((f) => f.replaceAll("\\", "/")).sort();
  assert.ok(files.length > 20, "the source tree was read");
  const setsRole: string[] = [];
  const createsUsers: string[] = [];
  for (const f of files) {
    const text = await readFile(path.join(src, f), "utf8");
    for (const m of text.matchAll(/UPDATE\s+users\s+SET([\s\S]*?)(?:\bWHERE\b|`|")/gi)) {
      if (/\brole\b/i.test(m[1])) setsRole.push(f);
    }
    if (/INSERT\s+INTO\s+users\b/i.test(text)) createsUsers.push(f);
  }
  assert.deepEqual(setsRole, [], "no statement updates users.role");
  // A role is given once, when the row is created: the first owner (signup, bootstrap) and an
  // accepted invitation, whose role was fixed by POST /invitations (findings 3a and 3b).
  assert.deepEqual(createsUsers, ["cli/bootstrap.ts", "routes/invitations.ts", "routes/signup.ts"]);
});

// ---------- Finding 8: iam recover-owner makes the old password unusable ----------

const tokenOf = (link: string): string => link.split("#token=")[1];

test("finding 8a: after iam recover-owner the old password opens nothing; only the printed link sets a new one", { timeout: 120_000 }, async () => {
  const local = testConfig({ DEPLOYMENT_MODE: "local" });
  const { org, owner } = await orgWithEnrolledOwner(A, sentA, "recover-pw-org");
  const first = await runRecoverOwner({ slug: org.slug }, local, clock);

  // The old password: the usual refusal, no session and no challenge. Before this change,
  // whoever knew it could log in here, ahead of the owner, and set up their own authenticator.
  const old = await login(A, org.slug, owner.email, owner.password);
  expectError(old, 401, "invalid_credentials");
  assert.equal(old.headers["set-cookie"], undefined, "no session and no challenge");
  assert.equal((await userRow(org.tenantId, owner.userId)).password_hash, null);
  const event = must((await auditOf(org.tenantId)).find((r) => r.action === "owner.recover"));
  assert.equal(event.metadata.password_cleared, true);
  assert.equal(JSON.stringify(event).includes(tokenOf(first.resetLink)), false);

  // It stays unusable when the link runs out unused. The link lives 30 minutes.
  assert.equal(first.expiresAt.getTime(), nowMillis() + 1_800_000);
  advance(1800);
  expectError(await resetPassword(A, org.slug, tokenOf(first.resetLink), NEW_PW), 400, "invalid_token");
  expectError(await login(A, org.slug, owner.email, owner.password), 401, "invalid_credentials");

  // The command can be run again. Its link sets a new password, once.
  const second = await runRecoverOwner({ slug: org.slug }, local, clock);
  assert.equal((await resetPassword(A, org.slug, tokenOf(second.resetLink), NEW_PW)).statusCode, 200);
  expectError(await resetPassword(A, org.slug, tokenOf(second.resetLink), "one-more-long-passphrase-for-reset-9"), 400, "invalid_token");
  expectError(await login(A, org.slug, owner.email, owner.password), 401, "invalid_credentials");

  // The new password logs in, and the first thing asked for is a second factor.
  const back = await loginSession(A, org.slug, owner.email, NEW_PW);
  assert.equal(back.scope, "enroll_only");
  assert.equal((await enroll(A, back)).session.scope, "full");
});

test("finding 8b: the link forces enrollment even where the organisation does not require a second factor", { timeout: 120_000 }, async () => {
  const local = testConfig({ DEPLOYMENT_MODE: "local" });
  const { org, owner } = await orgWithEnrolledOwner(A, sentA, "recover-optional-org", { mfaRequired: false });
  await addUser(A, sentA, owner.session, org.slug, "mate@recover-optional.test", "member");

  const out = await runRecoverOwner({ slug: org.slug }, local, clock);
  assert.equal((await resetPassword(A, org.slug, tokenOf(out.resetLink), NEW_PW)).statusCode, 200);

  // The organisation's policy would give a full session. The recovered owner gets one that can
  // only enroll.
  const back = await loginSession(A, org.slug, owner.email, NEW_PW);
  assert.equal(back.scope, "enroll_only");
  expectError(await A.inject({ method: "GET", url: "/users", headers: sess(back, false) }), 403, "mfa_enrollment_required");
  expectError(await invite(A, back, "new@recover-optional.test", "member"), 403, "mfa_enrollment_required");
  // Logging in again does not get round it.
  assert.equal((await loginSession(A, org.slug, owner.email, NEW_PW)).scope, "enroll_only");
  // Nobody else in the organisation is affected.
  assert.equal((await loginSession(A, org.slug, "mate@recover-optional.test", ALT_PW)).scope, "full");

  // Enrolling ends it: a full session, and the account follows the organisation's policy again.
  const enrolled = await enroll(A, back);
  assert.equal(enrolled.session.scope, "full");
  assert.equal((await A.inject({ method: "GET", url: "/users", headers: sess(enrolled.session, false) })).statusCode, 200);
  assert.deepEqual(
    await rows(org.tenantId, "SELECT mfa_enrollment_required_at FROM users WHERE tenant_id = $1 AND id = $2", [org.tenantId, owner.userId]),
    [{ mfa_enrollment_required_at: null }],
  );
});

// ---------- DELETE /me/mfa: kept only while all five of these hold ----------
//
// The endpoint is an addition to the brief (decision 24). The owner's condition for keeping it:
// it needs fresh step-up, is refused while the organisation requires MFA, ends the user's other
// sessions, emails the user, and is audited. One test per condition. All five already held, so
// none of these failed first; each was checked instead by taking its one line out of the handler
// and seeing the test fail (docs/STAGE-2-REPORT.md).

const liveSessions = async (tenantId: string, userId: string): Promise<number> =>
  (await factorSnapshot(tenantId, userId)).sessions.filter((x) => x.revoked_at === null).length;
const hasFactor = async (tenantId: string, userId: string): Promise<boolean> => {
  const f = await factorSnapshot(tenantId, userId);
  return f.enr.length === 1 && f.codes.length === 10;
};

test("remove mfa 1: removing your own second factor needs a fresh second-factor check", { timeout: 120_000 }, async () => {
  const { org, owner } = await orgWithEnrolledOwner(A, sentA, "remove-stepup-org", { mfaRequired: false });
  advance(300);
  // A request from another site (no CSRF token) is refused before anything else.
  const forged = await A.inject({ method: "DELETE", url: "/me/mfa", headers: { cookie: `sid=${owner.session.cookie}` } });
  assert.equal(forged.statusCode, 403, forged.body);
  advance(1);

  // Five minutes and one second after the last check: refused, and nothing is removed.
  expectError(await removeMfa(A, owner.session), 403, "step_up_required");
  assert.equal(await hasFactor(org.tenantId, owner.userId), true, "the second factor is untouched");
  assert.ok(hasAudit(await auditOf(org.tenantId), "auth.step_up.required", "failure", { action: "mfa.totp.remove" }));
  // The factor still guards the account.
  await mfaLogin(A, org.slug, owner.email, owner.password, owner.secret);

  // With a fresh check it goes through.
  assert.equal((await stepUp(A, owner.session, freshCode(owner.secret))).statusCode, 200);
  assert.equal((await removeMfa(A, owner.session)).statusCode, 204);
  const gone = await factorSnapshot(org.tenantId, owner.userId);
  assert.deepEqual([gone.enr.length, gone.pend.length, gone.codes.length], [0, 0, 0]);
});

test("remove mfa 2: it is refused while the organisation requires a second factor", { timeout: 120_000 }, async () => {
  const { org, owner } = await orgWithEnrolledOwner(A, sentA, "remove-policy-org"); // the default: required
  // The second-factor check is fresh (the owner has just enrolled), so only the policy decides.
  expectError(await removeMfa(A, owner.session), 403, "mfa_required_by_policy");
  assert.equal(await hasFactor(org.tenantId, owner.userId), true);
  assert.ok(hasAudit(await auditOf(org.tenantId), "mfa.totp.remove", "failure", { reason: "policy" }));
  assert.equal(mailsTo(sentA, "mfa_removed", owner.email), 0);

  // The same request once the organisation no longer requires one, and refused again when it does.
  await setMfaRequired(org.tenantId, false);
  await setMfaRequired(org.tenantId, true);
  expectError(await removeMfa(A, owner.session), 403, "mfa_required_by_policy");
  await setMfaRequired(org.tenantId, false);
  assert.equal((await removeMfa(A, owner.session)).statusCode, 204);
  assert.equal((await factorSnapshot(org.tenantId, owner.userId)).enr.length, 0);
});

test("remove mfa 3: it ends the user's other sessions", { timeout: 120_000 }, async () => {
  const { org, owner } = await orgWithEnrolledOwner(A, sentA, "remove-sessions-org", { mfaRequired: false });
  const mate = await colleague(A, sentA, owner.session, org, "mate@remove-sessions.test", "member");
  const second = await mfaLogin(A, org.slug, owner.email, owner.password, owner.secret);
  const third = await mfaLogin(A, org.slug, owner.email, owner.password, owner.secret);
  const halfway = await passwordStep(A, org.slug, owner.email, owner.password); // password given, code not yet
  assert.equal(await liveSessions(org.tenantId, owner.userId), 3);

  assert.equal((await stepUp(A, second, freshCode(owner.secret))).statusCode, 200);
  assert.equal((await removeMfa(A, second)).statusCode, 204);

  // The session that asked stays. Every other session of this user is over.
  assert.equal(await isAlive(A, second.cookie), true);
  assert.equal(await isAlive(A, owner.session.cookie), false);
  assert.equal(await isAlive(A, third.cookie), false);
  const after = await factorSnapshot(org.tenantId, owner.userId);
  // (The owner's very first session is also in this list: it was replaced when they enrolled.)
  assert.equal(after.sessions.filter((x) => x.revoked_reason === "mfa_removed").length, 2, "the two other sessions were ended by the removal");
  assert.equal(await liveSessions(org.tenantId, owner.userId), 1);
  // The one that stays no longer counts as checked by a second factor.
  assert.deepEqual(
    await rows(org.tenantId, "SELECT mfa_verified_at, auth_methods FROM sessions WHERE id = $1 AND tenant_id = $2", [second.sessionId, org.tenantId]),
    [{ mfa_verified_at: null, auth_methods: ["pwd"] }],
  );
  // A login that was waiting for its code cannot be finished with the removed secret.
  expectError(await verify(A, org.slug, halfway, { code: freshCode(owner.secret) }), 401, "mfa_verification_failed");
  // Nobody else is signed out.
  assert.equal(await isAlive(A, mate.session.cookie), true);
});

test("remove mfa 4: it emails the user", { timeout: 120_000 }, async () => {
  const { org, owner } = await orgWithEnrolledOwner(A, sentA, "remove-mail-org", { mfaRequired: false });
  assert.equal(mailsTo(sentA, "mfa_removed", owner.email), 0);
  // A refused attempt sends nothing.
  advance(301);
  expectError(await removeMfa(A, owner.session), 403, "step_up_required");
  assert.equal(mailsTo(sentA, "mfa_removed", owner.email), 0);

  assert.equal((await stepUp(A, owner.session, freshCode(owner.secret))).statusCode, 200);
  assert.equal((await removeMfa(A, owner.session)).statusCode, 204);
  const mails = sentA.filter((m) => m.kind === "mfa_removed" && m.to === owner.email);
  assert.equal(mails.length, 1, "one email, to the account's own address");
  assert.equal(mails[0].slug, org.slug);
  assert.equal(JSON.stringify(mails[0]).includes(owner.secret), false);
  // Nothing more is sent when there is nothing left to remove.
  expectError(await removeMfa(A, owner.session), 409, "mfa_not_enrolled");
  assert.equal(mailsTo(sentA, "mfa_removed", owner.email), 1);
});

test("remove mfa 5: it is audited", { timeout: 120_000 }, async () => {
  const { org, owner } = await orgWithEnrolledOwner(A, sentA, "remove-audit-org", { mfaRequired: false });
  assert.equal(countAudit(await auditOf(org.tenantId), "mfa.totp.remove", "success"), 0);
  assert.equal((await removeMfa(A, owner.session)).statusCode, 204);

  const events = (await auditOf(org.tenantId)).filter((r) => r.action === "mfa.totp.remove");
  assert.equal(events.length, 1);
  assert.deepEqual(
    [events[0].outcome, events[0].actor_user_id, events[0].resource_type, events[0].resource_id],
    ["success", owner.userId, "user", owner.userId],
  );
  const written = JSON.stringify(events[0]);
  for (const secret of [owner.secret, ...owner.recoveryCodes]) assert.equal(written.includes(secret), false);
  assert.deepEqual(await rows(org.tenantId, "SELECT audit_verify_chain() AS broken"), [{ broken: null }]);
});
