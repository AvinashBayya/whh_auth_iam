// Overlapping requests (docs/api/stage-2-contract.md section 2.12).
//
// Two rules are tested here, against a real PostgreSQL as the runtime role iam_app:
//
//  1. One fixed lock order. Requests that used to lock the same rows in opposite orders are run
//     in exactly the interleaving that made PostgreSQL break a deadlock. Both must now finish.
//  2. If PostgreSQL does break a deadlock, the transaction is run once more. If that fails the
//     same way the answer is 503 with Retry-After. It is never 500.
//
// Nothing sleeps. A request is stopped at one database statement, the other is started, and the
// test asks PostgreSQL whether anything is waiting for a lock before letting the first one go.
import { after, before, test } from "node:test";
import assert from "node:assert/strict";
import { pool } from "../src/db/tenant-db.ts";
import { createDummyHash, loadBlocklist } from "../src/security/passwords.ts";
import { cookieFrom, json, login, testConfig, type ApiError, type App, type SentMail, type Signed, type TotpStart } from "./helpers.ts";
import {
  auditOf, blockedOrDone, closeApps, colleague, countAudit, expectError, factorSnapshot,
  failAsDeadlockVictim, freshCode, holdStatement, isAlive, makeApp, mfaLogin, orgWithEnrolledOwner, rows, sess,
  type Res, type Shared,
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

const startTotp = (app: App, s: Signed) => app.inject({ method: "POST", url: "/me/mfa/totp/start", headers: sess(s, false) });
const confirmTotp = (app: App, s: Signed, code: string) =>
  app.inject({ method: "POST", url: "/me/mfa/totp/confirm", headers: sess(s), payload: { code } });
const removeMfa = (app: App, s: Signed) => app.inject({ method: "DELETE", url: "/me/mfa", headers: sess(s, false) });
const resetMfaOf = (app: App, s: Signed, userId: string) =>
  app.inject({ method: "POST", url: `/users/${userId}/mfa/reset`, headers: sess(s, false) });
const logout = (app: App, s: Signed) => app.inject({ method: "POST", url: "/auth/logout", headers: sess(s, false) });
const forgot = (app: App, slug: string, email: string) =>
  app.inject({ method: "POST", url: `/t/${slug}/auth/password/forgot`, headers: json, payload: { email } });
const resetPassword = (app: App, slug: string, token: string, password: string) =>
  app.inject({ method: "POST", url: `/t/${slug}/auth/password/reset`, headers: json, payload: { token, password } });

async function resetTokenFor(app: App, sent: SentMail[], slug: string, email: string): Promise<string> {
  const res = await forgot(app, slug, email);
  assert.equal(res.statusCode, 202, res.body);
  const t = sent.findLast((m) => m.kind === "password_reset" && m.to === email)?.token;
  assert.ok(t, `a password reset email for ${email} was expected`);
  return t;
}

/** Neither request may be answered as a server error: no deadlock victim, no give-up. */
function assertNeitherFailed(first: Res, second: Res): void {
  for (const [name, res] of [["the held request", first], ["the overlapping request", second]] as const) {
    assert.ok(res.statusCode !== 500 && res.statusCode !== 503, `${name} was answered ${String(res.statusCode)}: ${res.body}`);
  }
}

// ---------- 1. one fixed lock order ----------

// A signed-in request used to slide its session's idle expiry forward INSIDE its own transaction,
// so it held its session row before it asked for a user row. A password reset holds the user row
// and then revokes that user's sessions: the opposite order.
test("overlap 1: a request that refreshes its session and a password reset for the same user both finish", { timeout: 60_000 }, async () => {
  const { org, owner } = await orgWithEnrolledOwner(A, sentA, "order-session-org");
  const token = await resetTokenFor(A, sentA, org.slug, owner.email);

  // Make the session due for its once-a-minute idle refresh.
  await rows(org.tenantId, "UPDATE sessions SET last_seen_at = now() - interval '2 minutes' WHERE id = $1 AND tenant_id = $2",
    [owner.session.sessionId, org.tenantId]);

  // The request: the owner asks to reset their own second factor. That is always refused, but
  // only after the handler has locked the target's user row, which here is the owner's own.
  const hold = holdStatement(/FROM users u JOIN tenants tn/);
  let held: Res;
  let reset: Res;
  try {
    const request = resetMfaOf(A, owner.session, owner.userId);
    await hold.reachedBy(request);
    const overlapping = resetPassword(A, org.slug, token, NEW_PW);
    await blockedOrDone(overlapping);
    hold.release();
    [held, reset] = await Promise.all([request, overlapping]);
  } finally {
    hold.release();
  }

  assertNeitherFailed(held, reset);
  assert.equal(reset.statusCode, 200, reset.body);
  expectError(held, 403, "forbidden");
  // The reset did all of its work: the new password is the password, and the session is gone.
  assert.equal((await login(A, org.slug, owner.email, owner.password)).statusCode, 401);
  assert.equal((await login(A, org.slug, owner.email, NEW_PW)).statusCode, 200);
  assert.equal(await isAlive(A, owner.session.cookie), false);
});

// Confirming a replacement locked the pending secret and then wrote the enrollment. An
// administrator's reset deleted the enrollment and then the pending secret: the opposite order.
test("overlap 2: confirming a replacement and an administrator's reset of the same user both finish", { timeout: 60_000 }, async () => {
  const { org, owner } = await orgWithEnrolledOwner(A, sentA, "order-reset-org");
  const member = await colleague(A, sentA, owner.session, org, "member@order-reset.test", "member");

  const start = await startTotp(A, member.session); // a replacement; the step-up from enrolling is still fresh
  assert.equal(start.statusCode, 200, start.body);
  const secret2 = start.json<TotpStart>().secret;

  const hold = holdStatement(/INSERT INTO mfa_enrollments/);
  let confirm: Res;
  let adminReset: Res;
  try {
    const request = confirmTotp(A, member.session, freshCode(secret2));
    await hold.reachedBy(request);
    const overlapping = resetMfaOf(A, owner.session, member.userId);
    assert.equal(await blockedOrDone(overlapping), "blocked", "the reset has to wait for the confirmation");
    hold.release();
    [confirm, adminReset] = await Promise.all([request, overlapping]);
  } finally {
    hold.release();
  }

  assertNeitherFailed(confirm, adminReset);
  assert.equal(confirm.statusCode, 200, confirm.body);
  assert.equal(adminReset.statusCode, 204, adminReset.body);
  // They took turns: the replacement was confirmed, then the reset removed it.
  const snap = await factorSnapshot(org.tenantId, member.userId);
  assert.deepEqual([snap.enr.length, snap.pend.length, snap.codes.length], [0, 0, 0]);
  assert.equal(snap.sessions.filter((s) => s.revoked_at === null).length, 0, "the reset ended every session of the member");
  const audit = await auditOf(org.tenantId);
  assert.equal(countAudit(audit, "mfa.reset", "success"), 1);
});

// The same pair of locks, taken by two sessions of one user: one confirms a replacement, the
// other removes the second factor.
test("overlap 3: confirming a replacement and removing the second factor from another session both finish", { timeout: 60_000 }, async () => {
  const { org, owner } = await orgWithEnrolledOwner(A, sentA, "order-remove-org", { mfaRequired: false });
  const other = await mfaLogin(A, org.slug, owner.email, owner.password, owner.secret);

  // Step-up again on the first session, then start a replacement there.
  const up = await A.inject({ method: "POST", url: "/auth/step-up", headers: sess(owner.session), payload: { code: freshCode(owner.secret) } });
  assert.equal(up.statusCode, 200, up.body);
  const start = await startTotp(A, owner.session);
  assert.equal(start.statusCode, 200, start.body);
  const secret2 = start.json<TotpStart>().secret;

  const hold = holdStatement(/INSERT INTO mfa_enrollments/);
  let confirm: Res;
  let removal: Res;
  try {
    const request = confirmTotp(A, owner.session, freshCode(secret2));
    await hold.reachedBy(request);
    const overlapping = removeMfa(A, other);
    assert.equal(await blockedOrDone(overlapping), "blocked", "the removal has to wait for the confirmation");
    hold.release();
    [confirm, removal] = await Promise.all([request, overlapping]);
  } finally {
    hold.release();
  }

  assertNeitherFailed(confirm, removal);
  assert.equal(confirm.statusCode, 200, confirm.body);
  // The confirmation ended the other session while its removal was waiting, so the removal is
  // refused: a session that has been ended does nothing more.
  expectError(removal, 401, "unauthenticated");
  const snap = await factorSnapshot(org.tenantId, owner.userId);
  assert.equal(snap.enr.length, 1, "the replacement stays");
  assert.equal(snap.codes.length, 10);
  // The replacement is the second factor now: a login with it works.
  const cookie = cookieFrom(confirm.headers["set-cookie"], "sid");
  assert.ok(cookie);
  await mfaLogin(A, org.slug, owner.email, owner.password, secret2);
});

// ---------- 2. a deadlock is retried once, then answered 503 ----------

test("overlap 4: a transaction that PostgreSQL ends as a deadlock victim is run once more, and its work is done exactly once", { timeout: 60_000 }, async () => {
  const { org, owner } = await orgWithEnrolledOwner(A, sentA, "retry-org");
  const token = await resetTokenFor(A, sentA, org.slug, owner.email);

  // An unauthenticated request (withTenant).
  let inject = failAsDeadlockVictim(/UPDATE users SET password_hash/, 1);
  let res: Res;
  try {
    res = await resetPassword(A, org.slug, token, NEW_PW);
  } finally {
    inject.restore();
  }
  assert.equal(inject.injected(), 1, "the deadlock was raised");
  assert.equal(res.statusCode, 200, res.body);
  assert.equal(countAudit(await auditOf(org.tenantId), "auth.password.reset", "success"), 1, "recorded once, not twice");
  assert.equal((await rows(org.tenantId, "SELECT id FROM password_reset_tokens WHERE tenant_id = $1 AND used_at IS NOT NULL", [org.tenantId])).length, 1);
  assert.equal(await isAlive(A, owner.session.cookie), false, "the reset revoked the sessions");

  // A signed-in request (withAuth).
  const s = await mfaLogin(A, org.slug, owner.email, NEW_PW, owner.secret);
  inject = failAsDeadlockVictim(/UPDATE sessions\s+SET revoked_at = now\(\), revoked_reason = 'logout'/, 1);
  try {
    res = await logout(A, s);
  } finally {
    inject.restore();
  }
  assert.equal(inject.injected(), 1, "the deadlock was raised");
  assert.equal(res.statusCode, 204, res.body);
  assert.equal(await isAlive(A, s.cookie), false);
  assert.equal(countAudit(await auditOf(org.tenantId), "auth.logout", "success"), 1, "recorded once, not twice");
});

test("overlap 5: a second deadlock in a row is answered 503 with Retry-After, never 500, and nothing is half done", { timeout: 60_000 }, async () => {
  const { org, owner } = await orgWithEnrolledOwner(A, sentA, "giveup-org");
  const token = await resetTokenFor(A, sentA, org.slug, owner.email);

  let inject = failAsDeadlockVictim(/UPDATE users SET password_hash/, 2);
  let res: Res;
  try {
    res = await resetPassword(A, org.slug, token, NEW_PW);
  } finally {
    inject.restore();
  }
  assert.equal(inject.injected(), 2, "the first run and the one retry both hit a deadlock; there is no third run");
  assert.equal(res.statusCode, 503, res.body);
  assert.equal(res.json<ApiError>().error.code, "service_unavailable", res.body);
  assert.match(String(res.headers["retry-after"]), /^[1-9]\d*$/, "Retry-After says when to try again");
  assert.equal(res.headers["cache-control"], "no-store");
  // Nothing was kept: the old password still works, the session is alive, the link is unused.
  assert.equal(await isAlive(A, owner.session.cookie), true);
  assert.equal(countAudit(await auditOf(org.tenantId), "auth.password.reset", "success"), 0);
  assert.equal((await rows(org.tenantId, "SELECT id FROM password_reset_tokens WHERE tenant_id = $1 AND used_at IS NULL", [org.tenantId])).length, 1);
  // Trying again, as the header asks, works.
  const again = await resetPassword(A, org.slug, token, NEW_PW);
  assert.equal(again.statusCode, 200, again.body);

  // The same for a signed-in request.
  const s = await mfaLogin(A, org.slug, owner.email, NEW_PW, owner.secret);
  inject = failAsDeadlockVictim(/UPDATE sessions\s+SET revoked_at = now\(\), revoked_reason = 'logout'/, 2);
  try {
    res = await logout(A, s);
  } finally {
    inject.restore();
  }
  assert.equal(inject.injected(), 2);
  assert.equal(res.statusCode, 503, res.body);
  assert.match(String(res.headers["retry-after"]), /^[1-9]\d*$/);
  assert.equal(await isAlive(A, s.cookie), true, "the logout did not happen");
  assert.equal((await logout(A, s)).statusCode, 204);
});
