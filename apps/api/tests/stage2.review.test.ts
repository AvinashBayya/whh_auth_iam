// Regression tests for the findings fixed after the independent security review of stage 2
// (docs/STAGE-2-REPORT.md, "Independent security review"). Real PostgreSQL, runtime role iam_app.
//
// Every finding here was a race: two requests whose steps interleave in one particular order.
// The tests make that order happen on purpose. holdQuery() stops one request at one database
// statement; the test runs the other request to the end, then lets the first one go. Nothing
// sleeps and nothing depends on timing.
import { after, before, test } from "node:test";
import assert from "node:assert/strict";
import { createHash, randomBytes } from "node:crypto";
import type { PoolClient } from "pg";
import { pool, withTenant } from "../src/db/tenant-db.ts";
import { consumeTotpStep } from "../src/security/mfa.ts";
import { createDummyHash, loadBlocklist } from "../src/security/passwords.ts";
import {
  cookieFrom, createOrg, json, login, loginSession, testConfig, whoAmI, type App, type SentMail, type Signed, type TotpStart,
} from "./helpers.ts";
import {
  advance, auditOf, clock, closeApps, codeFor, countAudit, expectError, factorSnapshot, freshCode, makeApp,
  mfaLogin, orgWithEnrolledOwner, passwordStep, rows, sess, userIdByEmail, userRow, verify, type Res, type Shared,
} from "./stage2.helpers.ts";

const NEW_PW = "fresh-lantern-velvet-harbour-31";
const NEW_PW_2 = "quiet-meadow-copper-window-58";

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
const changePassword = (app: App, s: Signed, current: string, next: string) =>
  app.inject({ method: "POST", url: "/me/password", headers: sess(s), payload: { current_password: current, new_password: next } });
const logout = (app: App, s: Signed) => app.inject({ method: "POST", url: "/auth/logout", headers: sess(s, false) });
const forgot = (app: App, slug: string, email: string) =>
  app.inject({ method: "POST", url: `/t/${slug}/auth/password/forgot`, headers: json, payload: { email } });
const resetPassword = (app: App, slug: string, token: string, password: string) =>
  app.inject({ method: "POST", url: `/t/${slug}/auth/password/reset`, headers: json, payload: { token, password } });
const lastResetToken = (sent: SentMail[], email: string): string => {
  const t = sent.findLast((m) => m.kind === "password_reset" && m.to === email)?.token;
  assert.ok(t, `a password reset email for ${email} was expected`);
  return t;
};
const liveSessions = async (tenantId: string, userId: string): Promise<number> =>
  (await factorSnapshot(tenantId, userId)).sessions.filter((s) => s.revoked_at === null).length;
const liveResetTokens = async (tenantId: string, userId: string): Promise<number> =>
  (await rows(tenantId, "SELECT id FROM password_reset_tokens WHERE tenant_id = $1 AND user_id = $2 AND used_at IS NULL", [tenantId, userId])).length;

/**
 * Stop the next transaction statement whose text matches `match` (and for which `when` is true)
 * just before it is sent to the database, and keep the request that issued it waiting there
 * until release(). Only statements inside withTenant()/withAuth() transactions are watched.
 */
function holdQuery(match: RegExp, when: () => Promise<boolean> = () => Promise.resolve(true)) {
  const connect = pool.connect.bind(pool) as unknown as (cb?: unknown) => Promise<PoolClient>;
  const watched: PoolClient[] = [];
  let armed = true;
  let asking = false; // true while `when` runs its own queries, so they are not watched themselves
  let open!: () => void;
  const opened = new Promise<void>((resolve) => { open = resolve; });
  let hit!: () => void;
  const reached = new Promise<void>((resolve) => { hit = resolve; });

  (pool as unknown as { connect: unknown }).connect = (cb?: unknown) => {
    if (cb) return connect(cb); // pool.query(): a single statement, not a transaction
    return connect().then((client) => {
      if (!armed || watched.includes(client)) return client;
      const query = client.query.bind(client) as unknown as (...args: unknown[]) => Promise<unknown>;
      watched.push(client);
      (client as unknown as { query: unknown }).query = async (...args: unknown[]) => {
        const text = typeof args[0] === "string" ? args[0] : "";
        if (armed && !asking && match.test(text)) {
          asking = true;
          let stop: boolean;
          try { stop = await when(); } finally { asking = false; }
          // eslint-disable-next-line @typescript-eslint/no-unnecessary-condition -- another statement can disarm it while `when` runs
          if (stop && armed) {
            armed = false;
            hit();
            await opened;
          }
        }
        return query(...args);
      };
      return client;
    });
  };

  return {
    /** Resolves when `request` is waiting at the held statement. Fails if it finishes without getting there. */
    reachedBy(request: Promise<Res>): Promise<void> {
      return Promise.race([
        reached,
        request.then((res) => { throw new Error(`the request finished (${String(res.statusCode)}) without reaching the held statement`); }),
      ]);
    },
    release(): void {
      armed = false;
      delete (pool as unknown as { connect?: unknown }).connect;
      for (const c of watched) delete (c as unknown as { query?: unknown }).query;
      open();
    },
  };
}

/** True once the user's sign-in attempt has been reserved, which login does just before checking the password. */
const attemptReserved = (tenantId: string, userId: string) => async (): Promise<boolean> =>
  (await userRow(tenantId, userId)).auth_attempts === 1;

// Finding 1. Login read the password hash, checked the password with no lock held, then created
// the session (or the challenge) without looking at the hash again. A password reset that
// finished in between could not revoke a session that did not exist yet.
test("review 1a: a login still in flight with the old password gets nothing once the password has been reset", { timeout: 60_000 }, async () => {
  // An account with no second factor yet: the stale login would have been handed a session.
  const org = await createOrg(A, sentA, { slug: "stale-org" });
  const userId = await userIdByEmail(org.tenantId, org.ownerEmail);
  assert.equal((await forgot(A, org.slug, org.ownerEmail)).statusCode, 202);
  const token = lastResetToken(sentA, org.ownerEmail);
  assert.equal((await userRow(org.tenantId, userId)).auth_attempts, 0);

  // Hold the login at the door of the transaction that follows its password check.
  let hold = holdQuery(/^BEGIN$/, attemptReserved(org.tenantId, userId));
  try {
    const stale = login(A, org.slug, org.ownerEmail, org.ownerPassword);
    await hold.reachedBy(stale);
    assert.equal((await resetPassword(A, org.slug, token, NEW_PW)).statusCode, 200);
    hold.release();
    const res = await stale;
    expectError(res, 401, "invalid_credentials");
    assert.equal(cookieFrom(res.headers["set-cookie"], "sid"), undefined);
  } finally {
    hold.release();
  }
  assert.equal(await liveSessions(org.tenantId, userId), 0, "the reset left no session, and the stale login made none");
  assert.equal(countAudit(await auditOf(org.tenantId), "auth.login.failure", "failure", "bad_password"), 1);
  expectError(await login(A, org.slug, org.ownerEmail, org.ownerPassword), 401, "invalid_credentials");
  assert.equal((await loginSession(A, org.slug, org.ownerEmail, NEW_PW)).scope, "enroll_only");

  // An account with a second factor: the stale login would have been handed a challenge that
  // the reset, which kills open challenges, had no chance to kill.
  const { org: org2, owner } = await orgWithEnrolledOwner(A, sentA, "stale-mfa-org");
  assert.equal((await forgot(A, org2.slug, owner.email)).statusCode, 202);
  const token2 = lastResetToken(sentA, owner.email);
  assert.equal((await userRow(org2.tenantId, owner.userId)).auth_attempts, 0);

  hold = holdQuery(/^BEGIN$/, attemptReserved(org2.tenantId, owner.userId));
  try {
    const stale = login(A, org2.slug, owner.email, owner.password);
    await hold.reachedBy(stale);
    assert.equal((await resetPassword(A, org2.slug, token2, NEW_PW)).statusCode, 200);
    hold.release();
    const res = await stale;
    expectError(res, 401, "invalid_credentials");
    assert.equal(cookieFrom(res.headers["set-cookie"], "mfa"), undefined);
  } finally {
    hold.release();
  }
  const open = await rows(org2.tenantId,
    "SELECT id FROM mfa_challenges WHERE tenant_id = $1 AND user_id = $2 AND consumed_at IS NULL", [org2.tenantId, owner.userId]);
  assert.equal(open.length, 0, "no challenge issued under the old password is left open");
  // The second factor is untouched and the new password works with it.
  assert.equal((await mfaLogin(A, org2.slug, owner.email, NEW_PW, owner.secret)).scope, "full");
});

// Finding 1, worse variant. When the stored hash was due for rehashing, the stale login wrote
// its rehash of the OLD password over the hash the reset had just stored.
test("review 1b: a rehash that was pending in a stale login does not put the old password back", { timeout: 60_000 }, async () => {
  // On B the cost setting is higher, so every hash written by A is due for rehashing at login.
  const { app: B } = await makeApp(shared, { ARGON2_T: "3" });
  const org = await createOrg(A, sentA, { slug: "rehash-org" });
  const userId = await userIdByEmail(org.tenantId, org.ownerEmail);
  assert.equal((await forgot(A, org.slug, org.ownerEmail)).statusCode, 202);
  const token = lastResetToken(sentA, org.ownerEmail);

  const hold = holdQuery(/^BEGIN$/, attemptReserved(org.tenantId, userId));
  try {
    const stale = login(B, org.slug, org.ownerEmail, org.ownerPassword);
    await hold.reachedBy(stale);
    assert.equal((await resetPassword(A, org.slug, token, NEW_PW)).statusCode, 200);
    const afterReset = (await userRow(org.tenantId, userId)).password_hash;
    hold.release();
    expectError(await stale, 401, "invalid_credentials");
    assert.equal((await userRow(org.tenantId, userId)).password_hash, afterReset, "the hash the reset stored is still there");
  } finally {
    hold.release();
  }
  expectError(await login(A, org.slug, org.ownerEmail, org.ownerPassword), 401, "invalid_credentials");
  assert.equal((await login(A, org.slug, org.ownerEmail, NEW_PW)).statusCode, 200);

  // A rehash still happens when nothing overtakes the login.
  const before = (await userRow(org.tenantId, userId)).password_hash;
  assert.equal((await login(B, org.slug, org.ownerEmail, NEW_PW)).statusCode, 200);
  const rehashed = (await userRow(org.tenantId, userId)).password_hash;
  assert.notEqual(rehashed, before);
  assert.match(rehashed ?? "", /t=3/);
  assert.equal((await login(A, org.slug, org.ownerEmail, NEW_PW)).statusCode, 200);
});

// Finding 1, same class. Rotation revoked the old session and created the new one without
// checking that the old one was still live, so a session ended by another request while its own
// request was in flight came back as a brand-new session.
test("review 1c: a session that is ended while its own request is in flight is not replaced by a new one", { timeout: 60_000 }, async () => {
  // Confirming an enrollment rotates the session.
  const org = await createOrg(A, sentA, { slug: "rotate-org" });
  const s = await loginSession(A, org.slug, org.ownerEmail, org.ownerPassword);
  const start = await startTotp(A, s);
  assert.equal(start.statusCode, 200, start.body);
  let hold = holdQuery(/FROM mfa_pending_enrollments/);
  try {
    const confirming = confirmTotp(A, s, freshCode(start.json<TotpStart>().secret));
    await hold.reachedBy(confirming);
    assert.equal((await logout(A, s)).statusCode, 204);
    hold.release();
    const res = await confirming;
    expectError(res, 401, "unauthenticated");
    assert.equal(cookieFrom(res.headers["set-cookie"], "sid"), undefined);
  } finally {
    hold.release();
  }
  const afterConfirm = await factorSnapshot(org.tenantId, s.userId);
  assert.equal(afterConfirm.sessions.filter((x) => x.revoked_at === null).length, 0, "logged out means logged out");
  assert.equal(afterConfirm.enr.length, 0, "and the enrollment was not made");

  // Changing the password rotates the session too.
  const org2 = await createOrg(A, sentA, { slug: "rotate-pw-org", mfaRequired: false });
  const s2 = await loginSession(A, org2.slug, org2.ownerEmail, org2.ownerPassword);
  hold = holdQuery(/UPDATE users SET password_hash = \$1[\s\S]*AND password_hash = \$4/);
  try {
    const changing = changePassword(A, s2, org2.ownerPassword, NEW_PW);
    await hold.reachedBy(changing);
    assert.equal((await logout(A, s2)).statusCode, 204);
    hold.release();
    const res = await changing;
    expectError(res, 401, "unauthenticated");
    assert.equal(cookieFrom(res.headers["set-cookie"], "sid"), undefined);
  } finally {
    hold.release();
  }
  assert.equal(await liveSessions(org2.tenantId, s2.userId), 0);
  expectError(await login(A, org2.slug, org2.ownerEmail, NEW_PW), 401, "invalid_credentials");
  assert.equal((await login(A, org2.slug, org2.ownerEmail, org2.ownerPassword)).statusCode, 200, "the password was not changed");
});

// Finding 5. Login verification read the enrollment, matched the code in memory, and then ran
// the replay statement by row id. A replacement keeps the row id, so a code from the OLD secret
// that was matched just before the replacement committed still passed the replay statement.
//
// Two things stop that now, and both are checked here.
//  - The lock order (contract 2.12): verification and the confirmation of a replacement both take
//    the account's row lock first, so the replacement cannot be confirmed between "the code was
//    matched" and "the step was recorded". (Before that rule this test held the verification at
//    the statement after the match and confirmed the replacement there. A verification that has
//    got that far now holds the account's lock and the confirmation waits for it, so the test
//    holds the verification at its first statement instead.)
//  - The replay statement itself refuses an enrollment whose secret has changed since it was read.
test("review 5: a code from a replaced secret cannot finish a login that was in flight when the replacement was confirmed", { timeout: 60_000 }, async () => {
  const { org, owner } = await orgWithEnrolledOwner(A, sentA, "swap-org");
  const signedIn = await mfaLogin(A, org.slug, owner.email, owner.password, owner.secret);
  const challenge = await passwordStep(A, org.slug, owner.email, owner.password);
  const who = { tenantId: org.tenantId, userId: owner.userId };
  const enrollmentRow = async () => (await rows<{ id: string; secret_nonce: Buffer }>(org.tenantId,
    "SELECT id, secret_nonce FROM mfa_enrollments WHERE tenant_id = $1 AND user_id = $2", [org.tenantId, owner.userId]))[0];
  const oldRow = await enrollmentRow();

  // The old secret's code for the NEXT time step: accepted by the window, and later than the
  // step the replacement is about to record as used.
  const oldCode = codeFor(owner.secret, 1);
  const hold = holdQuery(/SELECT email, status FROM users WHERE id = \$1 AND tenant_id = \$2 FOR NO KEY UPDATE/);
  let newSecret: string;
  try {
    const verifying = verify(A, org.slug, challenge, { code: oldCode });
    await hold.reachedBy(verifying); // its attempt is counted; it is about to take the account's lock
    const start = await startTotp(A, signedIn);
    assert.equal(start.statusCode, 200, start.body);
    newSecret = start.json<TotpStart>().secret;
    assert.equal((await confirmTotp(A, signedIn, codeFor(newSecret))).statusCode, 200);
    hold.release();
    const res = await verifying;
    expectError(res, 401, "mfa_verification_failed");
    assert.equal(cookieFrom(res.headers["set-cookie"], "sid"), undefined);
  } finally {
    hold.release();
  }
  assert.equal(await liveSessions(org.tenantId, owner.userId), 1, "only the session that made the replacement");

  // The replay statement on its own. The replacement kept the row and changed the secret.
  const newRow = await enrollmentRow();
  assert.equal(newRow.id, oldRow.id, "a replacement keeps the enrollment row");
  assert.notDeepEqual(newRow.secret_nonce, oldRow.secret_nonce);
  const laterStep = Math.floor(clock().getTime() / 30_000) + 5;
  assert.equal(
    await withTenant(org.tenantId, (db) => consumeTotpStep(db, who, oldRow, laterStep)), false,
    "an enrollment read before the replacement records nothing");
  // The same step IS accepted for the enrollment as it is now, so it was the changed secret that
  // refused it. Rolled back, so the step stays unused.
  const rolledBack = new Error("rolled back on purpose");
  await assert.rejects(withTenant(org.tenantId, async (db) => {
    assert.equal(await consumeTotpStep(db, who, newRow, laterStep), true);
    throw rolledBack;
  }), rolledBack);

  // The old secret is finished; the new one works.
  const again = await passwordStep(A, org.slug, owner.email, owner.password);
  advance(60);
  expectError(await verify(A, org.slug, again, { code: codeFor(owner.secret) }), 401, "mfa_verification_failed");
  assert.equal((await mfaLogin(A, org.slug, owner.email, owner.password, newSecret)).scope, "full");
});

// Finding 6. `start` decided "this is a first enrollment, no step-up needed" before it wrote
// the pending secret. A start that overlapped the first confirmation left a pending secret
// behind, created without step-up, that could later replace the confirmed one.
test("review 6: a start that overlaps the first confirmation leaves no pending secret behind", { timeout: 60_000 }, async () => {
  const org = await createOrg(A, sentA, { slug: "leftover-org" });
  const s = await loginSession(A, org.slug, org.ownerEmail, org.ownerPassword);
  const first = await startTotp(A, s);
  assert.equal(first.statusCode, 200, first.body);
  const secret = first.json<TotpStart>().secret;

  // Held at its first statement, the account's row lock. (Before the lock order of contract 2.12
  // this test held the start at its INSERT of the pending secret. A start that has got that far
  // now holds the account's lock, and the confirmation simply waits for it: there is no overlap
  // left to test at that point.)
  const hold = holdQuery(/FROM users WHERE id = \$1 AND tenant_id = \$2 AND status = 'active' FOR NO KEY UPDATE/);
  let confirmed: Res;
  let second: Res;
  try {
    const overlapping = startTotp(A, s); // has already been told "no confirmed enrollment"
    await hold.reachedBy(overlapping);
    confirmed = await confirmTotp(A, s, freshCode(secret));
    assert.equal(confirmed.statusCode, 200, confirmed.body);
    hold.release();
    second = await overlapping;
  } finally {
    hold.release();
  }
  assert.notEqual(second.statusCode, 200, second.body);
  assert.equal("secret" in second.json(), false);
  assert.equal((await factorSnapshot(org.tenantId, s.userId)).pend.length, 0, "no pending secret is left");

  // Ten minutes on (step-up no longer fresh, a pending secret would still be valid): the only
  // way to a new secret is step-up, and there is nothing to confirm.
  const cookie = cookieFrom(confirmed.headers["set-cookie"], "sid");
  assert.ok(cookie);
  const now = await whoAmI(A, cookie);
  advance(600);
  expectError(await startTotp(A, now), 403, "step_up_required");
  expectError(await confirmTotp(A, now, codeFor(secret)), 409, "enrollment_not_pending");
});

// Finding 7. Concurrent forgot-password requests each deleted "the previous link" before any of
// them had stored its own, so several links stayed valid, and using one left the others usable.
test("review 7: one reset link per user, and using a link ends every other link of that user", { timeout: 60_000 }, async () => {
  const org = await createOrg(A, sentA, { slug: "links-org", mfaRequired: false });
  const userId = await userIdByEmail(org.tenantId, org.ownerEmail);

  // Requests at the same moment still leave exactly one live link.
  const answers = await Promise.all(Array.from({ length: 6 }, () => forgot(A, org.slug, org.ownerEmail)));
  assert.deepEqual([...new Set(answers.map((r) => r.statusCode))], [202]);
  assert.equal(await liveResetTokens(org.tenantId, userId), 1);

  // Even if a second link exists, redeeming one ends the other. (It is put there directly: the
  // API can no longer create one.)
  const sibling = randomBytes(32).toString("base64url");
  await rows(org.tenantId,
    "INSERT INTO password_reset_tokens (tenant_id, user_id, token_hash, expires_at) VALUES ($1, $2, $3, $4)",
    [org.tenantId, userId, createHash("sha256").update(sibling).digest(), new Date(clock().getTime() + 1_800_000)]);
  assert.equal(await liveResetTokens(org.tenantId, userId), 2);

  const live = await rows<{ token_hash: Buffer }>(org.tenantId,
    "SELECT token_hash FROM password_reset_tokens WHERE tenant_id = $1 AND user_id = $2 AND used_at IS NULL", [org.tenantId, userId]);
  const emailed = sentA.filter((m) => m.kind === "password_reset" && m.to === org.ownerEmail).map((m) => m.token as string)
    .find((t) => live.some((r) => r.token_hash.equals(createHash("sha256").update(t).digest())));
  assert.ok(emailed, "the surviving link is one that was emailed");

  assert.equal((await resetPassword(A, org.slug, emailed, NEW_PW)).statusCode, 200);
  assert.equal(await liveResetTokens(org.tenantId, userId), 0);
  expectError(await resetPassword(A, org.slug, sibling, NEW_PW_2), 400, "invalid_token");
  expectError(await login(A, org.slug, org.ownerEmail, NEW_PW_2), 401, "invalid_credentials");
  assert.equal((await login(A, org.slug, org.ownerEmail, NEW_PW)).statusCode, 200);
});
