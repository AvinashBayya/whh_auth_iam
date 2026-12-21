// Tests for the owner's decisions on the THIRD independent review (docs/STAGE-2-REPORT.md,
// findings R3-1 to R3-4). Real PostgreSQL, runtime role iam_app.
//
// Each test was written before the change it checks and was run against the code as it was.
import { after, before, test } from "node:test";
import assert from "node:assert/strict";
import { createHash, randomBytes } from "node:crypto";
import { readFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { pool } from "../src/db/tenant-db.ts";
import type { Mailer } from "../src/email/mailer.ts";
import { createDummyHash, loadBlocklist } from "../src/security/passwords.ts";
import {
  json, login, loginSession, makeMemoryMailer, testConfig, type App, type Org, type SentMail, type Signed,
} from "./helpers.ts";
import {
  advance, auditOf, capturedLogs, clock, closeApps, colleague, countAudit, expectError, freshCode, hasAudit, makeApp,
  mfaLogin, nowMillis, orgWithEnrolledOwner, passwordStep, rows, seen, sess, stepUp, userRow, verify, wrongCode,
  type Person, type Shared,
} from "./stage2.helpers.ts";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..", "..");
const local = testConfig({ DEPLOYMENT_MODE: "local" });
const STEP_UP_SECONDS = testConfig().session.stepUpSeconds;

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
const unlock = (app: App, s: Signed, userId: string) =>
  app.inject({ method: "POST", url: `/users/${userId}/unlock`, headers: sess(s, false) });
const mailsTo = (sent: SentMail[], kind: string, to: string): SentMail[] => sent.filter((m) => m.kind === kind && m.to === to);
const lastResetToken = (sent: SentMail[], email: string): string => {
  const token = sent.findLast((m) => m.kind === "password_reset" && m.to === email)?.token;
  assert.ok(token, `a password reset email for ${email} was expected`);
  return token;
};

// A new password for every reset, so that no test depends on which one is current.
let pwSeq = 0;
const nextPassword = (): string => `lantern-velvet-harbour-meadow-${++pwSeq}-${randomBytes(3).toString("hex")}`;

async function resetByEmail(app: App, sent: SentMail[], slug: string, email: string): Promise<string> {
  const password = nextPassword();
  assert.equal((await forgot(app, slug, email)).statusCode, 202);
  assert.equal((await resetPassword(app, slug, lastResetToken(sent, email), password)).statusCode, 200);
  return password;
}

/** `n` wrong codes after the correct password, a few per challenge and per 15-minute window. */
async function wrongCodes(app: App, slug: string, who: Person, n: number, password: string): Promise<void> {
  for (let left = n; left > 0;) {
    const k = Math.min(4, left);
    const ch = await passwordStep(app, slug, who.email, password);
    for (let i = 0; i < k; i++) expectError(await verify(app, slug, ch, { code: wrongCode(who.secret) }), 401, "mfa_verification_failed");
    left -= k;
    advance(901);
  }
}

type Lockout = { failures: number; blocked: boolean; blocks: number };
const lockoutState = async (tenantId: string, userId: string): Promise<Lockout> =>
  (await rows<Lockout>(tenantId,
    `SELECT second_factor_failures AS failures, password_reset_required_at IS NOT NULL AS blocked, second_factor_blocks AS blocks
       FROM users WHERE tenant_id = $1 AND id = $2`, [tenantId, userId]))[0];

const liveResetTokens = async (tenantId: string, userId: string): Promise<number> =>
  (await rows(tenantId, "SELECT 1 FROM password_reset_tokens WHERE tenant_id = $1 AND user_id = $2 AND used_at IS NULL", [tenantId, userId])).length;

/**
 * Block the account three times with no completed second-factor sign-in in between: ten wrong
 * codes, a reset by email, three wrong codes, a reset by email, one wrong code.
 * Returns the password that is current (and refused) at the end.
 */
async function blockThreeTimes(app: App, sent: SentMail[], org: Org, who: Person): Promise<string> {
  await wrongCodes(app, org.slug, who, 10, who.password);
  let password = await resetByEmail(app, sent, org.slug, who.email);
  await wrongCodes(app, org.slug, who, 3, password);
  password = await resetByEmail(app, sent, org.slug, who.email);
  await wrongCodes(app, org.slug, who, 1, password);
  assert.deepEqual(await lockoutState(org.tenantId, who.userId), { failures: 10, blocked: true, blocks: 3 });
  return password;
}

// ---------- R3-1: the hosted runbook gives the database the hash of the token, never the token ----------

test("r3-1: the hosted runbook passes only the hash of the token to the database", async () => {
  const runbook = (await readFile(path.join(ROOT, "docs", "runbooks", "owner-recovery.md"), "utf8")).replaceAll("\r\n", "\n");
  const block = /```sql\n(BEGIN;[\s\S]*?COMMIT;)\n```/.exec(runbook)?.[1];
  assert.ok(block, "the runbook must contain its SQL block");

  // No psql variable holds the token: nothing in the runbook can put it into a statement.
  assert.equal(/:'?token\b(?!_)/.test(runbook), false, "no statement or psql line may use a variable called token");
  assert.equal(/\\set\s+token\b(?!_)/.test(runbook), false, "the token is never given to psql");
  assert.match(block, /:'token_hash'/);
  // The hash is made on the operator's machine, in the shell.
  assert.match(runbook, /openssl dgst -sha256/);

  const { org, owner } = await orgWithEnrolledOwner(A, sentA, "hash-only-org");
  const token = randomBytes(32).toString("base64url");
  seen.tokens.add(token);
  const tokenHash = createHash("sha256").update(token).digest("hex");
  const sqlFor = (given: Record<string, string>): string => {
    const vars: Record<string, string> = { slug: org.slug, email: owner.email, ticket: "TEST-3", token_hash: tokenHash, ...given };
    return block.replace(/:'(\w+)'/g, (_m, name: string) => {
      assert.ok(name in vars, `the block uses a value the runbook does not set: ${name}`);
      return `'${vars[name].replaceAll("'", "''")}'`;
    });
  };
  const run = async (sql: string) => {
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

  // Something that is not a SHA-256 hash in hexadecimal stops the block: the raw token, for one.
  const hashBefore = (await userRow(org.tenantId, owner.userId)).password_hash;
  await assert.rejects(run(sqlFor({ token_hash: "short" })), /division by zero/);
  await assert.rejects(run(sqlFor({ token_hash: tokenHash.toUpperCase() })), /division by zero/);
  await assert.rejects(run(sqlFor({ token_hash: `${tokenHash}00` })), /division by zero/);
  assert.equal((await userRow(org.tenantId, owner.userId)).password_hash, hashBefore, "nothing was changed");

  const sql = sqlFor({});
  assert.equal(sql.includes(token), false, "the text sent to the database does not contain the token");
  await run(sql);

  const stored = await rows<{ token_hash: Buffer; ttl: number; issued_by: string }>(org.tenantId,
    `SELECT token_hash, extract(epoch FROM expires_at - created_at)::int AS ttl, issued_by
       FROM password_reset_tokens WHERE tenant_id = $1 AND user_id = $2 AND used_at IS NULL`, [org.tenantId, owner.userId]);
  assert.equal(stored.length, 1);
  assert.equal(stored[0].token_hash.toString("hex"), tokenHash);
  assert.equal(stored[0].ttl, 1800);
  assert.equal(stored[0].issued_by, "operator");
  assert.equal((await userRow(org.tenantId, owner.userId)).password_hash, null);

  // The link made from the token the operator kept is the way in.
  // (The tests run the service on a clock that is ahead of the database's; put the expiry on it.)
  await rows(org.tenantId, "UPDATE password_reset_tokens SET expires_at = $2 WHERE tenant_id = $1 AND used_at IS NULL", [org.tenantId, new Date(nowMillis() + 1_800_000)]);
  assert.equal((await resetPassword(A, org.slug, token, nextPassword())).statusCode, 200);
  const audit = await auditOf(org.tenantId);
  assert.ok(hasAudit(audit, "owner.recover", "success", { via: "runbook", ticket: "TEST-3" }));
  assert.equal(JSON.stringify(audit).includes(token), false);
});

// ---------- R3-2: each block leaves fewer attempts; the third needs a person ----------

test("r3-2a: the first reset after a block leaves 3 attempts, the second leaves 1, and after the third block email no longer lifts it", async () => {
  const { org, owner } = await orgWithEnrolledOwner(A, sentA, "third-block-org");

  await wrongCodes(A, org.slug, owner, 10, owner.password);
  assert.deepEqual(await lockoutState(org.tenantId, owner.userId), { failures: 10, blocked: true, blocks: 1 });
  let password = await resetByEmail(A, sentA, org.slug, owner.email);
  assert.deepEqual(await lockoutState(org.tenantId, owner.userId), { failures: 7, blocked: false, blocks: 1 }, "3 attempts left");

  await wrongCodes(A, org.slug, owner, 3, password);
  assert.deepEqual(await lockoutState(org.tenantId, owner.userId), { failures: 10, blocked: true, blocks: 2 });
  password = await resetByEmail(A, sentA, org.slug, owner.email);
  assert.deepEqual(await lockoutState(org.tenantId, owner.userId), { failures: 9, blocked: false, blocks: 2 }, "1 attempt left");

  // A link asked for now, while the account is not blocked, and not used yet.
  assert.equal((await forgot(A, org.slug, owner.email)).statusCode, 202);
  const earlier = lastResetToken(sentA, owner.email);

  await wrongCodes(A, org.slug, owner, 1, password);
  assert.deepEqual(await lockoutState(org.tenantId, owner.userId), { failures: 10, blocked: true, blocks: 3 });

  // Third block. Forgot-password answers as always, sends nothing and changes nothing.
  const other = await forgot(A, org.slug, "nobody@third-block.test");
  const mails = mailsTo(sentA, "password_reset", owner.email).length;
  const live = await liveResetTokens(org.tenantId, owner.userId);
  const res = await forgot(A, org.slug, owner.email);
  assert.deepEqual([res.statusCode, res.json()], [202, other.json()], "the same answer as for an address with no account");
  assert.equal(mailsTo(sentA, "password_reset", owner.email).length, mails, "no link is emailed after the third block");
  assert.equal(await liveResetTokens(org.tenantId, owner.userId), live);
  assert.ok(hasAudit(await auditOf(org.tenantId), "auth.password.forgot", "failure", { reason: "unlock_required" }));

  // The link that was emailed before the third block does not lift it either.
  expectError(await resetPassword(A, org.slug, earlier, nextPassword()), 400, "invalid_token");
  assert.ok(hasAudit(await auditOf(org.tenantId), "auth.password.reset", "failure", { reason: "unlock_required" }));
  assert.deepEqual(await lockoutState(org.tenantId, owner.userId), { failures: 10, blocked: true, blocks: 3 });
  expectError(await login(A, org.slug, owner.email, password), 401, "invalid_credentials");
});

test("r3-2b: after the third block an owner or admin lifts it, with a fresh step-up and never for themselves", async () => {
  const { org, owner } = await orgWithEnrolledOwner(A, sentA, "admin-unlock-org");
  const admin = await colleague(A, sentA, owner.session, org, "admin@admin-unlock.test", "admin");
  const member = await colleague(A, sentA, owner.session, org, "member@admin-unlock.test", "member");
  const { org: elsewhere, owner: stranger } = await orgWithEnrolledOwner(A, sentA, "admin-unlock-other-org");
  await blockThreeTimes(A, sentA, org, member);

  // Who may not: nobody without a session, a member, an auditor's kind of role, someone from another organisation.
  expectError(await A.inject({ method: "POST", url: `/users/${member.userId}/unlock`, headers: { origin: "http://localhost:5173" } }), 401, "unauthenticated");
  const otherMember = await colleague(A, sentA, owner.session, org, "member2@admin-unlock.test", "member");
  expectError(await unlock(A, await mfaLogin(A, org.slug, otherMember.email, otherMember.password, otherMember.secret), member.userId), 403, "forbidden");
  expectError(await unlock(A, await mfaLogin(A, elsewhere.slug, stranger.email, stranger.password, stranger.secret), member.userId), 404, "not_found");

  // An admin whose second factor was not checked recently is asked for it first.
  const adminSession = await mfaLogin(A, org.slug, admin.email, admin.password, admin.secret);
  advance(STEP_UP_SECONDS + 61);
  expectError(await unlock(A, adminSession, member.userId), 403, "step_up_required");
  assert.equal((await stepUp(A, adminSession, freshCode(admin.secret))).statusCode, 200);

  // An account that is not blocked has nothing to unlock; nobody unlocks themselves.
  expectError(await unlock(A, adminSession, otherMember.userId), 409, "cannot_unlock");
  expectError(await unlock(A, adminSession, admin.userId), 403, "forbidden");
  assert.ok(hasAudit(await auditOf(org.tenantId), "user.unlock", "failure", { reason: "self" }));
  assert.equal(countAudit(await auditOf(org.tenantId), "user.unlock", "success"), 0);

  // The admin unlocks the member: the member is emailed a one-time link. Nothing else changes yet.
  const mails = mailsTo(sentA, "password_reset", member.email).length;
  assert.equal((await unlock(A, adminSession, member.userId)).statusCode, 204);
  assert.equal(mailsTo(sentA, "password_reset", member.email).length, mails + 1);
  const token = lastResetToken(sentA, member.email);
  assert.deepEqual(await lockoutState(org.tenantId, member.userId), { failures: 10, blocked: true, blocks: 3 });
  const event = (await auditOf(org.tenantId)).find((r) => r.action === "user.unlock" && r.outcome === "success")!;
  assert.deepEqual([event.actor_user_id, event.resource_id, event.metadata.via], [admin.userId, member.userId, "admin"]);
  assert.equal(JSON.stringify(event).includes(token), false);

  // Forgot-password still sends nothing, and does not delete or replace the admin's link.
  assert.equal((await forgot(A, org.slug, member.email)).statusCode, 202);
  assert.equal(mailsTo(sentA, "password_reset", member.email).length, mails + 1);
  assert.equal(await liveResetTokens(org.tenantId, member.userId), 1);

  // The link sets a new password and lifts the block, with one attempt. The second factor is as it was.
  const password = nextPassword();
  assert.equal((await resetPassword(A, org.slug, token, password)).statusCode, 200);
  assert.deepEqual(await lockoutState(org.tenantId, member.userId), { failures: 9, blocked: false, blocks: 3 });
  assert.equal((await mfaLogin(A, org.slug, member.email, password, member.secret)).scope, "full");
  assert.deepEqual(await lockoutState(org.tenantId, member.userId), { failures: 0, blocked: false, blocks: 0 });
});

test("r3-2c: iam unlock-user lifts a third block, and a completed second-factor sign-in clears the history", async () => {
  const { runUnlockUser } = await import("../src/cli/unlock-user.ts");
  const { org, owner } = await orgWithEnrolledOwner(A, sentA, "cli-third-block-org");
  await blockThreeTimes(A, sentA, org, owner);

  const link = (await runUnlockUser({ slug: org.slug, email: owner.email }, local, clock)).resetLink;
  const token = link.split("#token=")[1];
  seen.tokens.add(token);
  let password = nextPassword();
  assert.equal((await resetPassword(A, org.slug, token, password)).statusCode, 200);
  assert.deepEqual(await lockoutState(org.tenantId, owner.userId), { failures: 9, blocked: false, blocks: 3 });

  // The account holder signs in with the second factor: the history is gone.
  await mfaLogin(A, org.slug, owner.email, password, owner.secret);
  assert.deepEqual(await lockoutState(org.tenantId, owner.userId), { failures: 0, blocked: false, blocks: 0 });
  // So the next block is a first block again: email lifts it and leaves 3 attempts.
  await wrongCodes(A, org.slug, owner, 10, password);
  assert.deepEqual(await lockoutState(org.tenantId, owner.userId), { failures: 10, blocked: true, blocks: 1 });
  password = await resetByEmail(A, sentA, org.slug, owner.email);
  assert.deepEqual(await lockoutState(org.tenantId, owner.userId), { failures: 7, blocked: false, blocks: 1 });
});

test("r3-2d: the organisation's owners and admins are emailed at every block", async () => {
  const { org, owner } = await orgWithEnrolledOwner(A, sentA, "block-notice-org");
  const admin = await colleague(A, sentA, owner.session, org, "admin@block-notice.test", "admin");
  const member = await colleague(A, sentA, owner.session, org, "member@block-notice.test", "member");
  const auditor = await colleague(A, sentA, owner.session, org, "auditor@block-notice.test", "auditor");
  const notices = (to: string) => mailsTo(sentA, "account_blocked", to);

  // First block of the member.
  await wrongCodes(A, org.slug, member, 10, member.password);
  assert.deepEqual([notices(owner.email).length, notices(admin.email).length], [1, 1]);
  assert.deepEqual([notices(member.email).length, notices(auditor.email).length], [0, 0], "only owners and admins");
  assert.deepEqual(notices(owner.email)[0].args, [member.email, false], "who was blocked; email can still lift it");
  assert.deepEqual(mailsTo(sentA, "password_reset_required", member.email).at(-1)!.args, [false]);

  // Second and third block.
  let password = await resetByEmail(A, sentA, org.slug, member.email);
  await wrongCodes(A, org.slug, member, 3, password);
  assert.deepEqual([notices(owner.email).length, notices(admin.email).length], [2, 2]);
  password = await resetByEmail(A, sentA, org.slug, member.email);
  await wrongCodes(A, org.slug, member, 1, password);
  assert.deepEqual([notices(owner.email).length, notices(admin.email).length], [3, 3]);
  assert.deepEqual(notices(admin.email).at(-1)!.args, [member.email, true], "the third block needs one of them");
  assert.deepEqual(mailsTo(sentA, "password_reset_required", member.email).at(-1)!.args, [true], "the user is told to ask them");
  assert.ok(hasAudit(await auditOf(org.tenantId), "auth.password.reset_required", "failure", { block: 3, unlock_required: true }));

  // When the blocked account is the owner's, the owner gets their own email. The admin is not
  // told: an admin may not unlock an owner (stage 3 phase 0, R4-2; changed with the owner's
  // approval, from [3, 4]).
  await wrongCodes(A, org.slug, owner, 10, owner.password);
  assert.deepEqual([notices(owner.email).length, notices(admin.email).length], [3, 3]);
  assert.equal(mailsTo(sentA, "password_reset_required", owner.email).length, 1);

  // Nothing secret is in any of these emails.
  const text = JSON.stringify(sentA.filter((m) => m.kind === "account_blocked"));
  for (const secret of [member.password, password, member.secret, owner.password]) assert.equal(text.includes(secret), false);
});

test("r3-2e: who may unlock whom: the same rules as resetting a second factor", async () => {
  // An admin may unlock a member or an auditor. Only an owner may unlock an admin or another
  // owner. Nobody unlocks themselves, so a blocked sole owner needs the operator.
  const { org, owner } = await orgWithEnrolledOwner(A, sentA, "unlock-roles-org");
  const admin = await colleague(A, sentA, owner.session, org, "admin@unlock-roles.test", "admin");
  const admin2 = await colleague(A, sentA, owner.session, org, "admin2@unlock-roles.test", "admin");
  const member = await colleague(A, sentA, owner.session, org, "member@unlock-roles.test", "member");
  const auditor = await colleague(A, sentA, owner.session, org, "auditor@unlock-roles.test", "auditor");
  const owner2 = await colleague(A, sentA, owner.session, org, "owner2@unlock-roles.test", "admin");
  await rows(org.tenantId, "UPDATE users SET role = 'owner' WHERE tenant_id = $1 AND id = $2", [org.tenantId, owner2.userId]);
  // The four who will try are signed in, with a second-factor check that is fresh.
  const ownerS = await whoIs(owner);
  const adminS = await whoIs(admin);
  const memberS = await whoIs(member);
  const auditorS = await whoIs(auditor);
  // Then the four targets are blocked for the third time. (The state is written directly: how
  // an account gets there is tested above.)
  await rows(org.tenantId, "UPDATE users SET password_reset_required_at = $3, second_factor_failures = 10, second_factor_blocks = 3 WHERE tenant_id = $1 AND id = ANY($2)",
    [org.tenantId, [member.userId, auditor.userId, admin2.userId, owner2.userId], clock()]);

  // A member and an auditor unlock nobody.
  expectError(await unlock(A, memberS.s, auditor.userId), 403, "forbidden");
  expectError(await unlock(A, auditorS.s, member.userId), 403, "forbidden");

  // An admin: a member and an auditor, yes. Another admin, an owner, themselves: no.
  assert.equal((await unlock(A, adminS.s, member.userId)).statusCode, 204);
  assert.equal((await unlock(A, adminS.s, auditor.userId)).statusCode, 204);
  const linksBefore = mailsTo(sentA, "password_reset", admin2.email).length + mailsTo(sentA, "password_reset", owner2.email).length;
  expectError(await unlock(A, adminS.s, admin2.userId), 403, "forbidden");
  expectError(await unlock(A, adminS.s, owner2.userId), 403, "forbidden");
  expectError(await unlock(A, adminS.s, admin.userId), 403, "forbidden");
  assert.equal(mailsTo(sentA, "password_reset", admin2.email).length + mailsTo(sentA, "password_reset", owner2.email).length, linksBefore, "a refused unlock sends no link");
  assert.equal(await liveResetTokens(org.tenantId, admin2.userId) + await liveResetTokens(org.tenantId, owner2.userId), 0);
  const audit = await auditOf(org.tenantId);
  assert.equal(countAudit(audit, "user.unlock", "failure", "role"), 2);
  assert.equal(countAudit(audit, "user.unlock", "failure", "self"), 1);
  assert.ok(audit.some((r) => r.action === "user.unlock" && r.outcome === "failure" && r.metadata.target_role === "owner" && r.actor_user_id === admin.userId));

  // An owner: an admin and another owner, yes. Themselves: no.
  assert.equal((await unlock(A, ownerS.s, admin2.userId)).statusCode, 204);
  assert.equal((await unlock(A, ownerS.s, owner2.userId)).statusCode, 204);
  expectError(await unlock(A, ownerS.s, owner.userId), 403, "forbidden");
  assert.equal(countAudit(await auditOf(org.tenantId), "user.unlock", "success"), 4);
  assert.equal(await liveResetTokens(org.tenantId, admin2.userId) + await liveResetTokens(org.tenantId, owner2.userId), 2);

  async function whoIs(p: Person): Promise<{ s: Signed }> { return { s: await mfaLogin(A, org.slug, p.email, p.password, p.secret) }; }
});

// ---------- R3-3: the 24-hour slot is used only by an email that was sent ----------

test("r3-3: the warning email is sent after the answer, never delays it, and uses the 24-hour slot only if it was sent", async () => {
  // The same memory mailer as every other test, except that this one email can hang or fail.
  const { mailer: memory, sent } = makeMemoryMailer();
  let mode: "hang" | "fail" | "work" = "hang";
  let calls = 0;
  let verifyAnswers = 0; // answers to mfa/verify that the service has started to send
  const answersWhenCalled: number[] = [];
  let called!: () => void;
  const firstCall = new Promise<void>((resolve) => { called = resolve; });
  const mailer = new Proxy(memory, {
    get(target, prop, receiver) {
      const send = Reflect.get(target, prop, receiver) as unknown;
      if (prop !== "sendPasswordKnown") return send;
      // Decided when the email is sent, not when the app picks the function up at start.
      return (...args: unknown[]): Promise<void> => {
        calls++;
        answersWhenCalled.push(verifyAnswers);
        called();
        if (mode === "hang") return new Promise<void>(() => {}); // a mail server that accepts the connection and says nothing
        if (mode === "fail") return Promise.reject(new Error("the mail server refused"));
        return (send as (...a: unknown[]) => Promise<void>)(...args);
      };
    },
  }) as Mailer;
  // The send timeout is a timer in the service. Here the test owns it: nothing sleeps.
  const expire: Array<() => void> = [];
  const timeout = (_ms: number) => {
    let fire!: () => void;
    const promise = new Promise<void>((resolve) => { fire = resolve; });
    expire.push(fire);
    return { promise, cancel: () => {} };
  };
  const { app: M } = await makeApp({ ...shared, mailer, timeout } as Shared);
  M.addHook("onSend", async (req) => { if (req.url.endsWith("/auth/mfa/verify")) verifyAnswers++; });
  const idle = () => M.backgroundIdle();
  const { org, owner } = await orgWithEnrolledOwner(M, sent, "notice-slot-org");
  const slot = async () => (await rows<{ at: Date | null; claimed: Date | null }>(org.tenantId,
    "SELECT password_known_notice_at AS at, password_known_notice_claimed_at AS claimed FROM users WHERE tenant_id = $1 AND id = $2",
    [org.tenantId, owner.userId]))[0];
  const ch = await passwordStep(M, org.slug, owner.email, owner.password);
  const wrong = () => verify(M, org.slug, ch, { code: wrongCode(owner.secret) });

  // 1. The mail server hangs. The answer arrives all the same. (If the service waited for the
  //    mail server this request would never be answered; two seconds after the email was
  //    started the test gives up on it.)
  const mark = capturedLogs().length;
  const gaveUp = firstCall.then(() => new Promise<"no answer">((resolve) => { setTimeout(() => resolve("no answer"), 2000).unref(); }));
  const first = await Promise.race([wrong(), gaveUp]);
  assert.notEqual(first, "no answer", "the answer must not wait for the mail server");
  expectError(first as Awaited<ReturnType<typeof wrong>>, 401, "mfa_verification_failed");
  await firstCall;
  assert.equal(calls, 1, "the email was started");
  assert.deepEqual(answersWhenCalled, [1], "and only after the answer to the wrong code had been sent");
  assert.equal((await slot()).at, null, "the slot is not used while nothing has been sent");
  // While that send is in the air a second wrong code does not start a second email.
  expectError(await wrong(), 401, "mfa_verification_failed");
  assert.equal(calls, 1);

  // 2. The send times out. Nothing is marked, the failure is logged, and the claim is given back.
  assert.equal(expire.length, 1, "one send, one timeout");
  expire[0]();
  await idle();
  assert.deepEqual(await slot(), { at: null, claimed: null });
  assert.match(capturedLogs().slice(mark), /"event":"mail.send_failed","mail":"password_known"/);

  // 3. The mail server refuses outright: the same.
  mode = "fail";
  expectError(await wrong(), 401, "mfa_verification_failed");
  await idle();
  assert.equal(calls, 2);
  assert.deepEqual(await slot(), { at: null, claimed: null });
  assert.equal(mailsTo(sent, "password_known", owner.email).length, 0);

  // 4. The mail server is back. The next wrong code is reported, and that uses the slot.
  mode = "work";
  expectError(await wrong(), 401, "mfa_verification_failed");
  await idle();
  assert.equal(mailsTo(sent, "password_known", owner.email).length, 1);
  assert.deepEqual(await slot(), { at: clock(), claimed: null });
  const ch2 = await passwordStep(M, org.slug, owner.email, owner.password);
  expectError(await verify(M, org.slug, ch2, { code: wrongCode(owner.secret) }), 401, "mfa_verification_failed");
  await idle();
  assert.equal(calls, 3, "at most one per 24 hours");
  assert.deepEqual(answersWhenCalled, [1, 3, 4], "every one of them after its request had been answered");
});

// ---------- R3-4: step-up failures have one limit, the session's ----------

test("r3-4: wrong step-up codes do not count toward the account lock at all", async () => {
  // The default lock: five failures in 15 minutes.
  const { app: S, sent: sentS } = await makeApp(shared, { RL_LOGIN_FAILS_PER_ACCOUNT: "5" });
  const { org, owner } = await orgWithEnrolledOwner(S, sentS, "stepup-lock-org");
  const counts = async () => {
    const u = await userRow(org.tenantId, owner.userId);
    return [u.failed_login_count, u.auth_attempts, u.locked_until];
  };

  // Two wrong passwords from somewhere else are on the account.
  for (let i = 0; i < 2; i++) expectError(await login(S, org.slug, owner.email, "not-the-right-passphrase"), 401, "invalid_credentials");
  assert.deepEqual(await counts(), [2, 2, null]);

  // Eight wrong step-up codes over two sessions, in one window, and a right code sent twice.
  const first = await mfaLogin(S, org.slug, owner.email, owner.password, owner.secret);
  const second = await mfaLogin(S, org.slug, owner.email, owner.password, owner.secret);
  assert.deepEqual(await counts(), [0, 0, null]);
  for (let i = 0; i < 2; i++) expectError(await login(S, org.slug, owner.email, "not-the-right-passphrase"), 401, "invalid_credentials");
  for (const s of [first, second]) {
    for (let i = 0; i < 4; i++) expectError(await stepUp(S, s, wrongCode(owner.secret)), 401, "mfa_verification_failed");
  }
  const code = freshCode(owner.secret);
  assert.equal((await stepUp(S, second, code)).statusCode, 200);
  assert.equal(countAudit(await auditOf(org.tenantId), "auth.step_up", "failure", "bad_code"), 8);

  // The account is as the wrong passwords left it. (A step-up that succeeds clears the window, as before.)
  assert.equal(countAudit(await auditOf(org.tenantId), "auth.lockout", "failure"), 0, "the account was never locked");
  expectError(await stepUp(S, first, code), 401, "mfa_verification_failed");
  assert.equal(countAudit(await auditOf(org.tenantId), "auth.step_up", "failure", "replayed_code"), 1);
  assert.deepEqual(await counts(), [0, 0, null], "a replayed step-up code is not counted on the account either");
  assert.equal((await mfaLogin(S, org.slug, owner.email, owner.password, owner.secret)).scope, "full", "the account holder can still sign in");
  void loginSession;
});
