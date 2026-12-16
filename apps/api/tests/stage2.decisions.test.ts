// Tests for the decisions taken on the findings of the independent security review of stage 2
// (docs/STAGE-2-REPORT.md, "Decisions on the review"). Real PostgreSQL, runtime role iam_app.
//
// Each test was written before the change it checks and was run against the code as it was.
// The report says what each one showed then.
import { after, before, test } from "node:test";
import assert from "node:assert/strict";
import { pool } from "../src/db/tenant-db.ts";
import { createDummyHash, loadBlocklist } from "../src/security/passwords.ts";
import { cookieFrom, json, login, testConfig, type App, type SentMail, type Signed } from "./helpers.ts";
import {
  advance, auditOf, closeApps, colleague, countAudit, expectError, freshCode, isAlive, makeApp, mfaLogin,
  orgWithEnrolledOwner, passwordStep, rows, sess, stepUp, verify, wrongCode, type Person, type Res, type Shared,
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
  assert.deepEqual(await lockoutState(org.tenantId, owner.userId), { second_factor_failures: 0, required: false, failed_login_count: 0 });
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
  assert.equal(back.json().session.scope, "enroll_only");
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

  // A step-up counts on the same account: nine wrong codes at login, one wrong step-up is the tenth.
  for (const n of [3, 3, 3]) await wrongCodes(A, org.slug, owner, n);
  expectError(await stepUp(A, s, wrongCode(owner.secret)), 401, "mfa_verification_failed");
  assert.equal(mailsTo(sentA, "password_reset_required", owner.email), 1, "ten in a row, across login challenges and step-up");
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
