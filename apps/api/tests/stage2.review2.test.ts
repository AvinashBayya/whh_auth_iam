// Tests for the owner's decisions on the SECOND independent review (docs/STAGE-2-REPORT.md,
// findings R2-1 to R2-4) and for `iam unlock-user`. Real PostgreSQL, runtime role iam_app.
//
// Each test was written before the change it checks and was run against the code as it was.
import { after, before, test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import { readFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { runRecoverOwner } from "../src/cli/recover-owner.ts";
import { pool } from "../src/db/tenant-db.ts";
import { createDummyHash, loadBlocklist } from "../src/security/passwords.ts";
import {
  ALT_PW, cookieFrom, json, login, loginSession, makeTestEnv, testConfig, type App, type SentMail, type Signed,
} from "./helpers.ts";
import {
  advance, auditOf, capturedLogs, clock, closeApps, colleague, countAudit, enroll, expectError, factorSnapshot, freshCode,
  hasAudit, isAlive, makeApp, mfaLogin, nowMillis, orgWithEnrolledOwner, passwordStep, rows, seen, sess, stepUp,
  tapTransactions, userRow, verify, wrongCode, type Person, type Shared,
} from "./stage2.helpers.ts";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..", "..");
const NEW_PW = "fresh-lantern-velvet-harbour-31";
const NEW_PW_2 = "second-lantern-copper-meadow-47";
const local = testConfig({ DEPLOYMENT_MODE: "local" });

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
const mailsTo = (sent: SentMail[], kind: string, to: string): number => sent.filter((m) => m.kind === kind && m.to === to).length;
const tokenOf = (link: string): string => { const t = link.split("#token=")[1]; seen.tokens.add(t); return t; };

async function resetByEmail(app: App, sent: SentMail[], slug: string, email: string, password: string): Promise<void> {
  assert.equal((await forgot(app, slug, email)).statusCode, 202);
  const token = sent.findLast((m) => m.kind === "password_reset" && m.to === email)?.token;
  assert.ok(token, `a password reset email for ${email} was expected`);
  assert.equal((await resetPassword(app, slug, token, password)).statusCode, 200);
}

/** Submit `n` wrong codes on a fresh challenge. */
async function wrongCodes(app: App, slug: string, who: Person, n: number, password = who.password): Promise<void> {
  const ch = await passwordStep(app, slug, who.email, password);
  for (let i = 0; i < n; i++) expectError(await verify(app, slug, ch, { code: wrongCode(who.secret) }), 401, "mfa_verification_failed");
}

const lockoutState = async (tenantId: string, userId: string) =>
  (await rows<{ second_factor_failures: number; required: boolean }>(tenantId,
    "SELECT second_factor_failures, password_reset_required_at IS NOT NULL AS required FROM users WHERE tenant_id = $1 AND id = $2",
    [tenantId, userId]))[0];

const liveResetTokens = async (tenantId: string, userId: string): Promise<number> =>
  (await rows(tenantId, "SELECT 1 FROM password_reset_tokens WHERE tenant_id = $1 AND user_id = $2 AND used_at IS NULL", [tenantId, userId])).length;

// ---------- R2-1: while an account is in owner recovery, forgot-password does nothing ----------

test("r2-1a: after iam recover-owner, forgot-password answers 202, sends nothing and leaves the operator's link working", async () => {
  const { org, owner } = await orgWithEnrolledOwner(A, sentA, "recovery-forgot-org");
  const other = await forgot(A, org.slug, "nobody@recovery-forgot.test");
  const token = tokenOf((await runRecoverOwner({ slug: org.slug }, local, clock)).resetLink);
  const mailsBefore = mailsTo(sentA, "password_reset", owner.email);

  // Whoever reads the owner's mailbox, or merely knows the address, asks for a link.
  const res = await forgot(A, org.slug, owner.email);
  assert.equal(res.statusCode, 202);
  assert.deepEqual(res.json(), other.json(), "the same answer as for an address with no account");
  assert.equal(mailsTo(sentA, "password_reset", owner.email), mailsBefore, "no reset email is sent while the account is in recovery");
  assert.equal(await liveResetTokens(org.tenantId, owner.userId), 1, "one link is live: the operator's");
  assert.ok(hasAudit(await auditOf(org.tenantId), "auth.password.forgot", "failure", { reason: "owner_recovery" }));

  // The operator's link was neither deleted nor replaced.
  assert.equal((await resetPassword(A, org.slug, token, NEW_PW)).statusCode, 200);
});

test("r2-1b: the account stays in recovery until the owner has enrolled; then forgot-password works again", async () => {
  const { org, owner } = await orgWithEnrolledOwner(A, sentA, "recovery-window-org");
  const token = tokenOf((await runRecoverOwner({ slug: org.slug }, local, clock)).resetLink);
  assert.equal((await resetPassword(A, org.slug, token, NEW_PW)).statusCode, 200);

  // A new password is set but no second factor yet. A mailbox thief must still get nothing:
  // a reset link now would let them log in and set up their own authenticator.
  const before = mailsTo(sentA, "password_reset", owner.email);
  assert.equal((await forgot(A, org.slug, owner.email)).statusCode, 202);
  assert.equal(mailsTo(sentA, "password_reset", owner.email), before);
  assert.equal(await liveResetTokens(org.tenantId, owner.userId), 0);

  // The link is used up and expired links cannot be renewed by email: only the command issues another.
  const again = tokenOf((await runRecoverOwner({ slug: org.slug }, local, clock)).resetLink);
  assert.equal((await resetPassword(A, org.slug, again, NEW_PW_2)).statusCode, 200);

  const back = await loginSession(A, org.slug, owner.email, NEW_PW_2);
  assert.equal(back.scope, "enroll_only");
  await enroll(A, back);
  assert.equal((await forgot(A, org.slug, owner.email)).statusCode, 202);
  assert.equal(mailsTo(sentA, "password_reset", owner.email), before + 1, "recovery is over once the owner has a second factor");
});

test("r2-1c: the hosted runbook makes the old password unusable, issues the only link, and forgot-password sends nothing", async () => {
  const runbook = (await readFile(path.join(ROOT, "docs", "runbooks", "owner-recovery.md"), "utf8")).replaceAll("\r\n", "\n");
  const block = /```sql\n(BEGIN;[\s\S]*?COMMIT;)\n```/.exec(runbook)?.[1];
  assert.ok(block, "the runbook must contain its SQL block");
  const { org, owner } = await orgWithEnrolledOwner(A, sentA, "runbook-recovery-org");
  const token = randomBytes(32).toString("base64url");
  seen.tokens.add(token);
  // Changed by the owner's decision on the third review (R3-1): the block is given the SHA-256
  // hash of the token, not the token. This line used to pass `token`.
  const vars: Record<string, string> = { slug: org.slug, email: owner.email, ticket: "TEST-2", token_hash: createHash("sha256").update(token).digest("hex") };
  const db = await pool.connect();
  try {
    await db.query(block.replace(/:'(\w+)'/g, (_m, name: string) => `'${vars[name].replaceAll("'", "''")}'`));
  } catch (err) {
    await db.query("ROLLBACK").catch(() => {});
    throw err;
  } finally {
    db.release();
  }

  // The old password opens nothing.
  expectError(await login(A, org.slug, owner.email, owner.password), 401, "invalid_credentials");
  assert.equal((await userRow(org.tenantId, owner.userId)).password_hash, null);
  // Forgot-password sends nothing and leaves the runbook's link alone.
  const before = mailsTo(sentA, "password_reset", owner.email);
  assert.equal((await forgot(A, org.slug, owner.email)).statusCode, 202);
  assert.equal(mailsTo(sentA, "password_reset", owner.email), before);
  // The runbook stored only the hash of the token, valid for 30 minutes by the database's clock.
  const stored = await rows<{ token_hash: Buffer; ttl: number }>(org.tenantId,
    "SELECT token_hash, extract(epoch FROM expires_at - created_at)::int AS ttl FROM password_reset_tokens WHERE tenant_id = $1 AND user_id = $2 AND used_at IS NULL",
    [org.tenantId, owner.userId]);
  assert.equal(stored.length, 1);
  assert.equal(stored[0].ttl, 1800);
  assert.equal(stored[0].token_hash.includes(Buffer.from(token)), false);
  // (The tests run the service on a clock that is ahead of the database's; put the expiry on it.)
  await rows(org.tenantId, "UPDATE password_reset_tokens SET expires_at = $2 WHERE tenant_id = $1 AND used_at IS NULL", [org.tenantId, new Date(nowMillis() + 1_800_000)]);

  assert.equal((await resetPassword(A, org.slug, token, NEW_PW)).statusCode, 200);
  expectError(await resetPassword(A, org.slug, token, NEW_PW_2), 400, "invalid_token");
  assert.equal((await loginSession(A, org.slug, owner.email, NEW_PW)).scope, "enroll_only");
  const event = (await auditOf(org.tenantId)).find((r) => r.action === "owner.recover")!;
  assert.equal(JSON.stringify(event).includes(token), false);
});

// ---------- R2-2: tell the user early; a reset does not hand back ten guesses ----------

test("r2-2a: the first wrong code after a correct password emails the user, at most once in 24 hours", async () => {
  const { org, owner } = await orgWithEnrolledOwner(A, sentA, "early-warning-org");
  assert.equal(mailsTo(sentA, "password_known", owner.email), 0);

  await wrongCodes(A, org.slug, owner, 1);
  assert.equal(mailsTo(sentA, "password_known", owner.email), 1, "one wrong code is enough: someone has the password");
  const mail = sentA.findLast((m) => m.kind === "password_known" && m.to === owner.email)!;
  assert.equal(JSON.stringify(mail).includes(owner.password), false);
  assert.ok(hasAudit(await auditOf(org.tenantId), "auth.password.exposed", "failure", { reason: "wrong_code_after_password" }));

  // More wrong codes, on this and on new challenges, a completed login in between: no second email.
  await wrongCodes(A, org.slug, owner, 3);
  const s = await mfaLogin(A, org.slug, owner.email, owner.password, owner.secret);
  await wrongCodes(A, org.slug, owner, 2);
  advance(86_399 - 600);
  await wrongCodes(A, org.slug, owner, 1);
  assert.equal(mailsTo(sentA, "password_known", owner.email), 1, "at most one such email per account per 24 hours");

  // A wrong step-up code is not "after a correct password": it sends no such email.
  advance(1200);
  const s2 = await mfaLogin(A, org.slug, owner.email, owner.password, owner.secret);
  expectError(await stepUp(A, s2, wrongCode(owner.secret)), 401, "mfa_verification_failed");
  assert.equal(mailsTo(sentA, "password_known", owner.email), 1);
  // After 24 hours the next wrong code at login is reported again.
  await wrongCodes(A, org.slug, owner, 1);
  assert.equal(mailsTo(sentA, "password_known", owner.email), 2);
  assert.equal(countAudit(await auditOf(org.tenantId), "auth.password.exposed", "failure"), 2);
  void s;
});

test("r2-2b: a password reset lifts the block but leaves 3 attempts; only a completed second-factor sign-in clears the count", async () => {
  const { org, owner } = await orgWithEnrolledOwner(A, sentA, "three-left-org");
  const s = await mfaLogin(A, org.slug, owner.email, owner.password, owner.secret);

  // A step-up that succeeds and a password change do not clear the count. Only a sign-in does.
  await wrongCodes(A, org.slug, owner, 4);
  assert.equal((await stepUp(A, s, freshCode(owner.secret))).statusCode, 200);
  assert.equal((await lockoutState(org.tenantId, owner.userId)).second_factor_failures, 4, "a step-up is not a sign-in");
  await mfaLogin(A, org.slug, owner.email, owner.password, owner.secret);
  assert.equal((await lockoutState(org.tenantId, owner.userId)).second_factor_failures, 0, "a completed second-factor sign-in clears it");

  // A reset of an account that is not blocked leaves its count as it is.
  // (Changed by the owner's decision on the third review, R3-2. This check used to come at the
  // end of the test, after a second block; it is the same check, moved to before the blocks,
  // because a second reset after a block now leaves 1 attempt and a third block is no longer
  // lifted by email. Both of those are tested in stage2.review3.test.ts.)
  await wrongCodes(A, org.slug, owner, 1);
  await resetByEmail(A, sentA, org.slug, owner.email, NEW_PW_2);
  assert.deepEqual(await lockoutState(org.tenantId, owner.userId), { second_factor_failures: 1, required: false });
  await mfaLogin(A, org.slug, owner.email, NEW_PW_2, owner.secret);
  await resetByEmail(A, sentA, org.slug, owner.email, owner.password);
  advance(901);

  // Ten wrong codes: blocked.
  for (const n of [4, 4, 2]) { await wrongCodes(A, org.slug, owner, n); advance(901); }
  assert.deepEqual(await lockoutState(org.tenantId, owner.userId), { second_factor_failures: 10, required: true });

  // Whoever has the mailbox as well resets the password. The block is lifted, with 3 attempts left.
  await resetByEmail(A, sentA, org.slug, owner.email, NEW_PW);
  assert.deepEqual(await lockoutState(org.tenantId, owner.userId), { second_factor_failures: 7, required: false });
  await wrongCodes(A, org.slug, owner, 3, NEW_PW);
  assert.deepEqual(await lockoutState(org.tenantId, owner.userId), { second_factor_failures: 10, required: true });
  expectError(await login(A, org.slug, owner.email, NEW_PW), 401, "invalid_credentials");
  assert.equal(mailsTo(sentA, "password_reset_required", owner.email), 2);

  // The second reset after a block lifts it again, and leaves 1 attempt. (This used to expect
  // the count to be left as it was, 3 attempts, on the grounds that the account "was not
  // blocked": it was.)
  advance(901);
  await resetByEmail(A, sentA, org.slug, owner.email, NEW_PW_2);
  assert.deepEqual(await lockoutState(org.tenantId, owner.userId), { second_factor_failures: 9, required: false });
  // The account holder, with the right code, signs in and the count is gone.
  await mfaLogin(A, org.slug, owner.email, NEW_PW_2, owner.secret);
  assert.deepEqual(await lockoutState(org.tenantId, owner.userId), { second_factor_failures: 0, required: false });
});

// ---------- a right code sent again is refused, but it is not a guess ----------

test("replay: a right code sent again is refused every time, and never makes the password count as compromised", async () => {
  // Found by CI: acceptance test 7 sends one right code on 16 challenges at once. Each of the 15
  // refused replays counted toward the ten, so the account could be blocked in the middle of the
  // burst and the last answers had another reason. A replayed code was right when it was
  // compared: it is not a guess at the code, and says nothing new about the password.
  const { org, owner } = await orgWithEnrolledOwner(A, sentA, "replay-count-org");
  const used = freshCode(owner.secret);
  const first = await passwordStep(A, org.slug, owner.email, owner.password);
  assert.equal((await verify(A, org.slug, first, { code: used })).statusCode, 200);

  for (let i = 0; i < 12; i++) {
    const ch = await passwordStep(A, org.slug, owner.email, owner.password);
    expectError(await verify(A, org.slug, ch, { code: used }), 401, "mfa_verification_failed");
  }
  assert.equal(countAudit(await auditOf(org.tenantId), "auth.mfa.verify", "failure", "replayed_code"), 12, "all twelve were refused as replays");
  assert.deepEqual(await lockoutState(org.tenantId, owner.userId), { second_factor_failures: 0, required: false });
  assert.equal(mailsTo(sentA, "password_reset_required", owner.email), 0);
  assert.equal(mailsTo(sentA, "password_known", owner.email), 0, "whoever sent it had the code as well as the password");
  // They still count toward the 15-minute lock, like every failed attempt.
  assert.equal((await rows<{ n: number }>(org.tenantId, "SELECT failed_login_count AS n FROM users WHERE id = $1 AND tenant_id = $2", [owner.userId, org.tenantId]))[0].n, 12);
  assert.equal((await mfaLogin(A, org.slug, owner.email, owner.password, owner.secret)).scope, "full");
});

// ---------- R2-3: step-up failures end the session, and say nothing about the password ----------

test("r2-3a: wrong step-up codes do not count toward the ten, so a stolen session cannot force a password reset", async () => {
  const { org, owner } = await orgWithEnrolledOwner(A, sentA, "stepup-count-org");
  // Twelve wrong step-up codes, over three sessions.
  for (let i = 0; i < 3; i++) {
    const s = await mfaLogin(A, org.slug, owner.email, owner.password, owner.secret);
    for (let j = 0; j < 4; j++) expectError(await stepUp(A, s, wrongCode(owner.secret)), 401, "mfa_verification_failed");
    assert.equal((await lockoutState(org.tenantId, owner.userId)).second_factor_failures, 0);
    advance(901);
  }
  assert.deepEqual(await lockoutState(org.tenantId, owner.userId), { second_factor_failures: 0, required: false });
  assert.equal(mailsTo(sentA, "password_reset_required", owner.email), 0);
  assert.equal((await mfaLogin(A, org.slug, owner.email, owner.password, owner.secret)).scope, "full", "the password still works");
});

test("r2-3b: five wrong step-up codes on a session revoke that session, and only that session", async () => {
  const { org, owner } = await orgWithEnrolledOwner(A, sentA, "stepup-revoke-org");
  const stolen = await mfaLogin(A, org.slug, owner.email, owner.password, owner.secret);
  const other = await mfaLogin(A, org.slug, owner.email, owner.password, owner.secret);

  for (let i = 0; i < 4; i++) expectError(await stepUp(A, stolen, wrongCode(owner.secret)), 401, "mfa_verification_failed");
  // A right code in between does not give the session a new allowance.
  assert.equal((await stepUp(A, stolen, freshCode(owner.secret))).statusCode, 200);
  assert.equal(await isAlive(A, stolen.cookie), true);
  expectError(await stepUp(A, stolen, wrongCode(owner.secret)), 401, "mfa_verification_failed");

  assert.equal(await isAlive(A, stolen.cookie), false, "the fifth wrong code ended the session");
  expectError(await stepUp(A, stolen, freshCode(owner.secret)), 401, "unauthenticated");
  const row = (await rows<{ revoked_reason: string | null }>(org.tenantId, "SELECT revoked_reason FROM sessions WHERE id = $1 AND tenant_id = $2", [stolen.sessionId, org.tenantId]))[0];
  assert.equal(row.revoked_reason, "step_up_failures");
  assert.ok(hasAudit(await auditOf(org.tenantId), "session.revoked", "success", { reason: "step_up_failures" }));
  assert.equal(await isAlive(A, other.cookie), true, "the user's other session is not touched");
  assert.equal((await stepUp(A, other, freshCode(owner.secret))).statusCode, 200);
});

// ---------- R2-4: the unexpected-error handler logs the kind of error only ----------

test("r2-4: an unexpected error is logged with its class and kind, never its message", async () => {
  const { org, owner } = await orgWithEnrolledOwner(A, sentA, "error-log-org");
  const marker = `row-data-${randomBytes(8).toString("hex")}@error-log.test`;
  const mark = capturedLogs().length;
  const tap = tapTransactions(async (text, run) => {
    if (/SELECT email, role, status FROM users WHERE id = \$1 AND tenant_id = \$2/.test(text)) {
      throw Object.assign(new Error(`duplicate key: Key (email)=(${marker}) already exists`), { code: "23505" });
    }
    return run();
  });
  try {
    expectError(await A.inject({ method: "GET", url: "/me", headers: { cookie: `sid=${owner.session.cookie}` } }), 500, "internal_error");
  } finally {
    tap.restore();
  }
  const lines = capturedLogs().slice(mark).split("\n").filter((l) => l.includes('"msg":"unhandled request error"'));
  assert.equal(lines.length, 1);
  const line = JSON.parse(lines[0]) as Record<string, unknown>;
  assert.equal(line.level, 50);
  assert.deepEqual(line.err, { name: "Error", code: "23505" });
  assert.equal(capturedLogs().slice(mark).includes(marker), false, "the message of the error is not in the log");
  void org;
});

// ---------- iam unlock-user ----------

test("unlock 1: iam unlock-user prints a one-time link that lifts the block, leaves the second factor alone and is audited", async () => {
  const { runUnlockUser } = await import("../src/cli/unlock-user.ts");
  const { org, owner } = await orgWithEnrolledOwner(A, sentA, "unlock-org");
  const member = await colleague(A, sentA, owner.session, org, "member@unlock.test", "member");
  for (const n of [4, 4, 2]) { await wrongCodes(A, org.slug, member, n); advance(901); }
  assert.equal((await lockoutState(org.tenantId, member.userId)).required, true);
  const factorBefore = await factorSnapshot(org.tenantId, member.userId);

  const res = await runUnlockUser({ slug: org.slug, email: member.email }, local, clock);
  const token = tokenOf(res.resetLink);
  assert.match(res.resetLink, /\/t\/unlock-org\/reset#token=[A-Za-z0-9_-]{43}$/);
  assert.equal(res.email, member.email);
  assert.equal(res.expiresAt.getTime(), nowMillis() + 1_800_000, "30 minutes");
  // Nothing has changed yet except that a link exists: same factor, same sessions, still blocked.
  const factorAfter = await factorSnapshot(org.tenantId, member.userId);
  assert.deepEqual([factorAfter.enr, factorAfter.codes], [factorBefore.enr, factorBefore.codes], "the second factor is not touched");
  assert.equal((await lockoutState(org.tenantId, member.userId)).required, true);
  const event = (await auditOf(org.tenantId)).find((r) => r.action === "user.unlock")!;
  assert.deepEqual([event.outcome, event.actor_user_id, event.resource_id, event.metadata.via], ["success", null, member.userId, "cli"]);
  assert.equal(JSON.stringify(event).includes(token), false);

  // Single use; it sets a new password and lifts the block; the same authenticator is still needed.
  assert.equal((await resetPassword(A, org.slug, token, NEW_PW)).statusCode, 200);
  expectError(await resetPassword(A, org.slug, token, NEW_PW_2), 400, "invalid_token");
  assert.equal((await lockoutState(org.tenantId, member.userId)).required, false);
  const pw = await login(A, org.slug, member.email, NEW_PW);
  assert.deepEqual(pw.json(), { status: "mfa_required" });
  assert.equal((await mfaLogin(A, org.slug, member.email, NEW_PW, member.secret)).scope, "full");

  // It expires after 30 minutes, and a new link replaces the previous one.
  const first = tokenOf((await runUnlockUser({ slug: org.slug, email: member.email }, local, clock)).resetLink);
  const second = tokenOf((await runUnlockUser({ slug: org.slug, email: member.email }, local, clock)).resetLink);
  expectError(await resetPassword(A, org.slug, first, NEW_PW_2), 400, "invalid_token");
  advance(1800);
  expectError(await resetPassword(A, org.slug, second, NEW_PW_2), 400, "invalid_token");
});

test("unlock 2: iam unlock-user refuses hosted mode, unknown users and an account in owner recovery", async () => {
  const { runUnlockUser } = await import("../src/cli/unlock-user.ts");
  const { org, owner } = await orgWithEnrolledOwner(A, sentA, "unlock-refuse-org");
  const tokensBefore = await liveResetTokens(org.tenantId, owner.userId);

  await assert.rejects(runUnlockUser({ slug: org.slug, email: owner.email }, testConfig({ DEPLOYMENT_MODE: "hosted" }), clock), /Refusing to run/);
  await assert.rejects(runUnlockUser({ slug: org.slug, email: "nobody@unlock-refuse.test" }, local, clock), /No active user/);
  await assert.rejects(runUnlockUser({ slug: "no-such-org", email: owner.email }, local, clock), /organisation/i);
  assert.equal(await liveResetTokens(org.tenantId, owner.userId), tokensBefore);
  assert.equal(countAudit(await auditOf(org.tenantId), "user.unlock", "success"), 0);

  // The real command, in hosted mode: refused, nothing printed that could be a link.
  const env: Record<string, string> = {};
  for (const [k, v] of Object.entries({ ...process.env, ...makeTestEnv({ DEPLOYMENT_MODE: "hosted" }) })) if (v !== undefined) env[k] = v;
  const refused = spawnSync(process.execPath, [path.join(ROOT, "apps", "api", "src", "cli", "iam.ts"), "unlock-user", "--slug", org.slug, "--email", owner.email],
    { cwd: ROOT, env, encoding: "utf8", timeout: 60_000 });
  assert.equal(refused.status, 1, refused.stderr);
  assert.match(refused.stderr, /Refusing to run/);
  assert.equal(refused.stdout.includes("#token="), false);

  // An account in owner recovery gets its link from iam recover-owner and from nowhere else.
  const operatorToken = tokenOf((await runRecoverOwner({ slug: org.slug }, local, clock)).resetLink);
  await assert.rejects(runUnlockUser({ slug: org.slug, email: owner.email }, local, clock), /recover-owner/);
  assert.equal((await resetPassword(A, org.slug, operatorToken, NEW_PW)).statusCode, 200);
  void ALT_PW; void cookieFrom;
});
