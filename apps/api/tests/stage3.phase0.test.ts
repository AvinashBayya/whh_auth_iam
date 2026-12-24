// Stage 3, phase 0: the fixes carried over from the fourth review of stage 2 (R4-1 to R4-3) and
// from the stage 1 audit (M-5, trusted proxies). Real PostgreSQL, runtime role iam_app.
//
// Each test was written before the change it checks and was run against the code as it was.
import { after, before, test } from "node:test";
import assert from "node:assert/strict";
import net from "node:net";
import { pool } from "../src/db/tenant-db.ts";
import { messages } from "../src/email/mailer.ts";
import { createDummyHash, loadBlocklist } from "../src/security/passwords.ts";
import { addUser, json, login, must, ORIGIN, testConfig, type App, type MeBody, type SentMail, type Signed } from "./helpers.ts";
import {
  advance, auditOf, clock, closeApps, colleague, countAudit, expectError, makeApp, mfaLogin, orgWithEnrolledOwner, passwordStep, rows,
  sess, verify, wrongCode, type Person, type Shared,
} from "./stage2.helpers.ts";

let shared: Shared;

before(async () => {
  shared = { blocklist: loadBlocklist(), dummyHash: await createDummyHash(testConfig().argon2) };
});

after(async () => {
  await closeApps();
  await pool.end();
});

const mailsTo = (sent: SentMail[], kind: string, to: string): SentMail[] => sent.filter((m) => m.kind === kind && m.to === to);

/** Ask the database until `done` says yes. It does not sleep; it gives up after `tries` questions. */
async function until<T>(ask: () => Promise<T>, done: (v: T) => boolean, tries = 2000): Promise<T> {
  let last = await ask();
  for (let i = 0; i < tries && !done(last); i++) {
    await new Promise<void>((resolve) => setImmediate(resolve));
    last = await ask();
  }
  return last;
}

// ---------- R4-1: the warning email does not depend on the client staying connected ----------

test("r4-1: a client that closes the connection before the answer still causes the warning email, and does not silence the next one", async () => {
  const { app: M, sent } = await makeApp(shared);
  const { org, owner } = await orgWithEnrolledOwner(M, sent, "abort-notice-org");
  const address = await M.listen({ port: 0, host: "127.0.0.1" });
  const port = Number(new URL(address).port);
  const state = async () => (await rows<{ failures: number; at: Date | null; claimed: Date | null }>(org.tenantId,
    `SELECT second_factor_failures AS failures, password_known_notice_at AS at, password_known_notice_claimed_at AS claimed
       FROM users WHERE tenant_id = $1 AND id = $2`, [org.tenantId, owner.userId]))[0];

  // Someone who has only the password: the password step, then one wrong code sent over a real
  // connection that is closed as soon as the request has been written.
  const ch = await passwordStep(M, org.slug, owner.email, owner.password);
  const body = JSON.stringify({ code: wrongCode(owner.secret) });
  await new Promise<void>((resolve, reject) => {
    const sock = net.connect(port, "127.0.0.1", () => {
      sock.write(
        `POST /t/${org.slug}/auth/mfa/verify HTTP/1.1\r\nHost: 127.0.0.1:${String(port)}\r\nOrigin: ${ORIGIN}\r\n` +
        `Content-Type: application/json\r\nCookie: mfa=${ch}\r\nContent-Length: ${String(Buffer.byteLength(body))}\r\n\r\n${body}`,
        () => { sock.destroy(); },
      );
    });
    sock.on("close", () => { resolve(); });
    sock.on("error", reject);
  });

  // The wrong code is counted whether or not anyone is there to read the answer...
  assert.equal((await until(state, (s) => s.failures === 1)).failures, 1, "the wrong code was compared and counted");
  // ...and so the account holder is told.
  const settled = await until(state, (s) => s.at !== null);
  await M.backgroundIdle();
  assert.equal(mailsTo(sent, "password_known", owner.email).length, 1, "the email is sent although the client had gone");
  assert.notEqual(settled.at, null, "and the 24-hour slot is marked by it");
  assert.equal((await state()).claimed, null, "no claim is left behind");
  assert.equal(countAudit(await auditOf(org.tenantId), "auth.password.exposed", "failure"), 1);

  // An ordinary wrong code straight afterwards is answered as usual and sends no second email.
  expectError(await verify(M, org.slug, ch, { code: wrongCode(owner.secret) }), 401, "mfa_verification_failed");
  await M.backgroundIdle();
  assert.equal(mailsTo(sent, "password_known", owner.email).length, 1);
});

// ---------- R4-3: unlocking is limited per target and per actor ----------

const unlock = (app: App, s: Signed, userId: string) =>
  app.inject({ method: "POST", url: `/users/${userId}/unlock`, headers: sess(s, false) });
/** Block accounts for the third time. (Written directly: how an account gets there is tested in stage 2.) */
const block = (tenantId: string, userIds: string[]) =>
  rows(tenantId, "UPDATE users SET password_reset_required_at = $3, second_factor_failures = 10, second_factor_blocks = 3 WHERE tenant_id = $1 AND id = ANY($2)",
    [tenantId, userIds, clock()]);
const liveLinks = async (tenantId: string, userId: string): Promise<number> =>
  (await rows(tenantId, "SELECT 1 FROM password_reset_tokens WHERE tenant_id = $1 AND user_id = $2 AND used_at IS NULL", [tenantId, userId])).length;

test("r4-3: an account can be unlocked 3 times in 24 hours, and one actor can unlock a limited number", async () => {
  const { UNLOCK_PER_TARGET_PER_DAY, UNLOCK_PER_ACTOR_PER_DAY, unlockTargetBucket, unlockActorBucket } = await import("../src/routes/users.ts");
  assert.equal(UNLOCK_PER_TARGET_PER_DAY, 3);
  const { app: A, sent } = await makeApp(shared);
  const { org, owner } = await orgWithEnrolledOwner(A, sent, "unlock-limit-org");
  const admin = await colleague(A, sent, owner.session, org, "admin@unlock-limit.test", "admin");
  const admin2 = await colleague(A, sent, owner.session, org, "admin2@unlock-limit.test", "admin");
  const member = await colleague(A, sent, owner.session, org, "member@unlock-limit.test", "member");
  const auditor = await colleague(A, sent, owner.session, org, "auditor@unlock-limit.test", "auditor");
  const signIn = (p: Person) => mfaLogin(A, org.slug, p.email, p.password, p.secret);
  const ownerS = await signIn(owner);
  const adminS = await signIn(admin);
  await block(org.tenantId, [member.userId, auditor.userId, admin2.userId]);
  const links = () => mailsTo(sent, "password_reset", member.email).length;

  // Per target: three, whoever asks.
  for (let i = 0; i < 2; i++) assert.equal((await unlock(A, ownerS, member.userId)).statusCode, 204);
  assert.equal((await unlock(A, adminS, member.userId)).statusCode, 204);
  const before = links();
  for (const s of [ownerS, adminS]) {
    const res = await unlock(A, s, member.userId);
    expectError(res, 429, "rate_limited");
    assert.equal(res.headers["retry-after"], "86400");
  }
  assert.equal(links(), before, "a refused unlock sends no link");
  assert.equal(await liveLinks(org.tenantId, member.userId), 1, "and leaves the last link alone");
  const audit = await auditOf(org.tenantId);
  assert.equal(countAudit(audit, "user.unlock", "success"), 3);
  assert.equal(audit.filter((r) => r.action === "user.unlock" && r.outcome === "failure" && r.metadata.reason === "rate_limited" && r.metadata.limit === "target").length, 2);
  // Another account is not affected.
  assert.equal((await unlock(A, adminS, auditor.userId)).statusCode, 204);

  // After 24 hours the account can be unlocked again. (The window is on the database's clock;
  // the test moves the stored start of the window, it does not wait.)
  await pool.query("UPDATE rate_limits SET window_start = window_start - interval '24 hours' WHERE bucket_key = $1", [unlockTargetBucket(org.tenantId, member.userId)]);
  assert.equal((await unlock(A, ownerS, member.userId)).statusCode, 204);

  // An attempt that is refused for another reason does not use up the account's three.
  for (let i = 0; i < 5; i++) expectError(await unlock(A, adminS, admin2.userId), 403, "forbidden"); // an admin may not unlock an admin
  for (let i = 0; i < 3; i++) assert.equal((await unlock(A, ownerS, admin2.userId)).statusCode, 204);

  // Per actor: the owner has used 7 of the day's allowance. Put the count at the limit.
  assert.equal((await pool.query<{ hits: number }>("SELECT hits FROM rate_limits WHERE bucket_key = $1", [unlockActorBucket(org.tenantId, owner.userId)])).rows[0].hits, 7);
  await pool.query("UPDATE rate_limits SET hits = $2 WHERE bucket_key = $1", [unlockActorBucket(org.tenantId, owner.userId), UNLOCK_PER_ACTOR_PER_DAY]);
  const refused = await unlock(A, ownerS, auditor.userId);
  expectError(refused, 429, "rate_limited");
  assert.equal(refused.headers["retry-after"], "86400");
  assert.ok((await auditOf(org.tenantId)).some((r) => r.action === "user.unlock" && r.outcome === "failure" && r.metadata.reason === "rate_limited" && r.metadata.limit === "actor"));
  // The limit is the actor's own: the admin can still unlock the auditor.
  assert.equal((await unlock(A, adminS, auditor.userId)).statusCode, 204);
});

// ---------- M-5: forwarded headers count only when the connecting peer is a trusted proxy ----------

test("m-5: the client address, scheme and host come from forwarded headers only when the peer is in TRUSTED_PROXIES", async () => {
  const PROXY = "10.9.8.7";
  const forwarded = { "x-forwarded-for": "203.0.113.50", "x-forwarded-proto": "https", "x-forwarded-host": "login.example.org" };
  const run = async (slug: string, env: Record<string, string>) => {
    const { app, sent } = await makeApp(shared, env);
    const seenBy: { ip: string; protocol: string; host: string }[] = [];
    app.addHook("onRequest", (req) => { seenBy.push({ ip: req.ip, protocol: req.protocol, host: req.host }); return Promise.resolve(); });
    const { org, owner } = await orgWithEnrolledOwner(app, sent, slug);
    /** One failed sign-in from `peer`; what the app took the request to be, and the address it wrote to the audit log. */
    const from = async (peer: string, headers: Record<string, string>) => {
      const res = await app.inject({
        method: "POST", url: `/t/${org.slug}/auth/login`, remoteAddress: peer,
        headers: { origin: ORIGIN, "content-type": "application/json", host: "api.internal:3000", ...headers },
        payload: { email: owner.email, password: "not the password 1!" },
      });
      assert.equal(res.statusCode, 401, res.body);
      const audited = (await rows<{ ip: string }>(org.tenantId,
        "SELECT host(ip) AS ip FROM audit_events WHERE tenant_id = $1 AND action = 'auth.login.failure' ORDER BY chain_seq DESC LIMIT 1", [org.tenantId]))[0].ip;
      return { ...must(seenBy.at(-1)), audited };
    };
    return from;
  };

  // No proxy is trusted by default: the headers are ignored, whoever sends them.
  const plain = await run("proxy-none-org", {});
  assert.deepEqual(await plain(PROXY, forwarded), { ip: PROXY, protocol: "http", host: "api.internal:3000", audited: PROXY });

  const behind = await run("proxy-one-org", { TRUSTED_PROXIES: `${PROXY}, 172.16.0.0/24` });
  // From the trusted proxy: the forwarded values are used.
  assert.deepEqual(await behind(PROXY, forwarded), { ip: "203.0.113.50", protocol: "https", host: "login.example.org", audited: "203.0.113.50" });
  assert.equal((await behind("172.16.0.200", forwarded)).audited, "203.0.113.50", "a peer inside a listed range is trusted");
  // From anyone else: the same headers change nothing.
  assert.deepEqual(await behind("198.51.100.9", forwarded), { ip: "198.51.100.9", protocol: "http", host: "api.internal:3000", audited: "198.51.100.9" });
  // A client cannot choose its own address by sending the header through the proxy: the proxy
  // appends the address it saw, and the last address that is not a trusted proxy is the client.
  assert.equal((await behind(PROXY, { ...forwarded, "x-forwarded-for": "1.2.3.4, 203.0.113.77" })).audited, "203.0.113.77");
  // The trusted proxy with no header at all: the peer itself.
  assert.equal((await behind(PROXY, {})).audited, PROXY);
});

// ---------- R4-2: a block is announced to the people who can lift it, in words that are true ----------

/** `n` wrong codes after the right password, across as many sign-in attempts as that takes. */
async function wrongCodes(app: App, slug: string, who: Person, n: number): Promise<void> {
  for (let left = n; left > 0;) {
    const k = Math.min(4, left);
    const ch = await passwordStep(app, slug, who.email, who.password);
    for (let i = 0; i < k; i++) expectError(await verify(app, slug, ch, { code: wrongCode(who.secret) }), 401, "mfa_verification_failed");
    left -= k;
    advance(901);
  }
}
/** The next block of this account will be its third. (How blocks are counted is tested in stage 2.) */
const twoBlocksBehind = (tenantId: string, userId: string) =>
  rows(tenantId, "UPDATE users SET second_factor_blocks = 2 WHERE tenant_id = $1 AND id = $2", [tenantId, userId]);

test("r4-2: a block is emailed only to active people who may unlock that account; with nobody, the user is sent to the operator", async () => {
  const { app: A, sent } = await makeApp(shared);
  const { org, owner } = await orgWithEnrolledOwner(A, sent, "block-who-org");
  // A second owner. (An invitation cannot make an owner; the role is set directly.)
  const owner2 = await colleague(A, sent, owner.session, org, "owner2@block-who.test", "admin");
  await rows(org.tenantId, "UPDATE users SET role = 'owner' WHERE tenant_id = $1 AND id = $2", [org.tenantId, owner2.userId]);
  const admin = await colleague(A, sent, owner.session, org, "admin@block-who.test", "admin");
  const admin2 = await colleague(A, sent, owner.session, org, "admin2@block-who.test", "admin");
  const gone = await colleague(A, sent, owner.session, org, "gone@block-who.test", "admin");
  const member = await colleague(A, sent, owner.session, org, "member@block-who.test", "member");
  const auditor = await colleague(A, sent, owner.session, org, "auditor@block-who.test", "auditor");
  await rows(org.tenantId, "UPDATE users SET status = 'disabled' WHERE tenant_id = $1 AND id = $2", [org.tenantId, gone.userId]);
  const everyone = [owner, owner2, admin, admin2, gone, member, auditor];
  /** Who has been sent an `account_blocked` email about `blocked` so far. */
  const told = (blocked: Person) =>
    sent.filter((m) => m.kind === "account_blocked" && (m.args as unknown[])[0] === blocked.email).map((m) => m.to).sort();
  const emails = (...people: Person[]) => people.map((p) => p.email).sort();

  // A member: owners and admins may unlock a member. The disabled admin is not told.
  await wrongCodes(A, org.slug, member, 10);
  assert.deepEqual(told(member), emails(owner, owner2, admin, admin2));
  // An admin: only owners may unlock an admin. The other admin is not told.
  await wrongCodes(A, org.slug, admin, 10);
  assert.deepEqual(told(admin), emails(owner, owner2));
  // An owner, at the block that needs an unlock: only the other owner. No admin is asked to do
  // what the role rules forbid.
  await twoBlocksBehind(org.tenantId, owner.userId);
  await wrongCodes(A, org.slug, owner, 10);
  assert.deepEqual(told(owner), emails(owner2));
  assert.deepEqual(must(sent.filter((m) => m.kind === "account_blocked" && m.to === owner2.email).at(-1)).args, [owner.email, true]);
  assert.deepEqual(must(mailsTo(sent, "password_reset_required", owner.email).at(-1)).args, [true], "the owner is told to ask someone who can");
  assert.equal(sent.filter((m) => m.kind === "operator_unlock_required").length, 0, "somebody in the organisation can unlock each of these");
  for (const p of everyone) assert.equal(told(p).includes(p.email), false, "nobody is told about their own account this way");

  // An organisation with one owner. Nobody inside it may unlock the owner.
  const { app: B, sent: sentB } = await makeApp(shared);
  const { org: solo, owner: only } = await orgWithEnrolledOwner(B, sentB, "block-solo-org");
  const soloAdmin = await colleague(B, sentB, only.session, solo, "admin@block-solo.test", "admin");
  // First block: email still lifts it, so the owner gets the ordinary email. The admin, who could do nothing, gets none.
  await wrongCodes(B, solo.slug, only, 10);
  assert.deepEqual(mailsTo(sentB, "password_reset_required", only.email).map((m) => m.args), [[false]]);
  assert.equal(mailsTo(sentB, "account_blocked", soloAdmin.email).length, 0);
  // The block that needs an unlock: the owner is told that the operator must do it.
  await rows(solo.tenantId, "UPDATE users SET password_reset_required_at = NULL, second_factor_failures = 0, second_factor_blocks = 2 WHERE tenant_id = $1 AND id = $2", [solo.tenantId, only.userId]);
  await wrongCodes(B, solo.slug, only, 10);
  assert.equal(mailsTo(sentB, "operator_unlock_required", only.email).length, 1);
  assert.equal(mailsTo(sentB, "password_reset_required", only.email).length, 1, "not also the email that says to ask an administrator");
  assert.equal(sentB.filter((m) => m.kind === "account_blocked").length, 0);
  assert.ok((await auditOf(solo.tenantId)).some((r) => r.action === "auth.password.reset_required" && r.metadata.block === 3 && r.metadata.unlock_required === true));

  // The words. Every reader of "account blocked" is someone who may unlock that account, so
  // it must not say that any owner or administrator can; and the user's own email must not
  // promise an administrator where only an owner will do.
  const helper = messages.accountBlocked("blocked@example.test", true, "https://web.example.test/t/x/login");
  assert.doesNotMatch(helper.text, /owners or administrators has to unlock/);
  assert.doesNotMatch(helper.text, /because you are an owner or administrator/);
  assert.match(helper.text, /you are allowed to unlock/i);
  const user = messages.unlockRequired();
  assert.doesNotMatch(user.text, /Ask an owner or administrator of your organisation to unlock it/);
  assert.match(user.text, /an owner/);
  assert.match(user.text, /member or an auditor/);
  const operator = messages.operatorUnlockRequired();
  assert.match(operator.subject, /operator/);
  assert.match(operator.text, /Nobody in your organisation is allowed to unlock/);
  assert.match(operator.text, /operator/);
  assert.doesNotMatch(operator.text, /administrator of your organisation to unlock|Forgot password" on/);
});

// ---------- Audit, phase 0: a user without a password ----------

test("audit: a user with no password is refused cleanly everywhere a password is asked for, and can get one by email", async () => {
  const { app: A, sent } = await makeApp(shared);
  const { org, owner } = await orgWithEnrolledOwner(A, sent, "no-password-org");
  // With a second factor, and a session made while the password still existed.
  const member = await colleague(A, sent, owner.session, org, "member@no-password.test", "member");
  const memberS = await mfaLogin(A, org.slug, member.email, member.password, member.secret);
  // Without a second factor yet, and a session (enroll_only) made while the password still existed.
  await addUser(A, sent, owner.session, org.slug, "fresh@no-password.test", "member", member.password);
  const freshFirst = await login(A, org.slug, "fresh@no-password.test", member.password);
  assert.equal(freshFirst.statusCode, 200, freshFirst.body);
  await rows(org.tenantId, "UPDATE users SET password_hash = NULL WHERE tenant_id = $1 AND email IN ($2, $3)",
    [org.tenantId, member.email, "fresh@no-password.test"]);
  const freshCookie = must(String(freshFirst.headers["set-cookie"]).match(/sid=([^;]+)/))[1];
  const me = await A.inject({ method: "GET", url: "/me", headers: { cookie: `sid=${freshCookie}` } });
  assert.equal(me.statusCode, 200, me.body);
  const freshS = { cookie: freshCookie, csrf: me.json<MeBody>().csrf_token };

  // Sign-in: the one generic answer, whatever is typed.
  for (const pw of [member.password, "anything at all 1!", "x"]) {
    expectError(await login(A, org.slug, member.email, pw), 401, "invalid_credentials");
  }
  // Changing "the current password": the same generic answer.
  expectError(await A.inject({
    method: "POST", url: "/me/password", headers: sess(memberS),
    payload: { current_password: member.password, new_password: "A brand new passphrase 2026!" },
  }), 401, "invalid_credentials");
  // Starting an enrollment that asks for the password again: the same.
  expectError(await A.inject({
    method: "POST", url: "/me/mfa/totp/start", headers: sess(freshS), payload: { current_password: member.password },
  }), 401, "invalid_credentials");
  // Nothing above counted against the account or wrote a server error.
  const state = await rows<{ email: string; failed: number; locked: boolean }>(org.tenantId,
    "SELECT email, failed_login_count AS failed, locked_until IS NOT NULL AS locked FROM users WHERE tenant_id = $1 AND password_hash IS NULL ORDER BY email", [org.tenantId]);
  assert.deepEqual(state, [
    { email: "fresh@no-password.test", failed: 0, locked: false },
    { email: member.email, failed: 0, locked: false },
  ]);
  // The way to a password is the emailed link.
  const forgot = await A.inject({ method: "POST", url: `/t/${org.slug}/auth/password/forgot`, headers: json, payload: { email: member.email } });
  assert.equal(forgot.statusCode, 202, forgot.body);
  assert.equal(mailsTo(sent, "password_reset", member.email).length, 1);
});
