// Follow-up to docs/STAGE-1-AUDIT.md: the findings that were left to be confirmed or fixed.
// Real PostgreSQL, runtime role iam_app, the request logger on at trace level.
//
//   M-2   routes refuse an enroll_only session by default
//   M-3   the log scan runs with the logger on, covers every endpoint, and scans audit metadata
//   L-2   an expired invitation link
//   L-3   session.revoked is written
//   L-4   an attacker-chosen session cookie at login
//   L-5   Cache-Control: no-store on every response
//   L-7   a failed audit write on the login path is logged, not swallowed
//   L-12  accepting an invitation for an email that is already a user
//   L-9   the queries that run outside withTenant() are the ones README rule 1 names
//
// M-4 (counting Argon2id verifications) is in stage1.argon2.test.ts: it has to load the password
// library before anything else does.
//
// The first test must stay first: `iam bootstrap` only works on an empty database.
import { after, before, test } from "node:test";
import assert from "node:assert/strict";
import { randomBytes, randomUUID } from "node:crypto";
import { readdir, readFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { base32Decode } from "../../../packages/core/src/base32.ts";
import { runBootstrap } from "../src/cli/bootstrap.ts";
import { runRecoverOwner } from "../src/cli/recover-owner.ts";
import { hashToken } from "../src/db/auth-context.ts";
import { pool } from "../src/db/tenant-db.ts";
import { createDummyHash, loadBlocklist } from "../src/security/passwords.ts";
import { STAGE3_ROUTES } from "./stage3-routes.ts";
import { STAGE4A_ROUTES } from "./stage4a-routes.ts";
import {
  addUser, must, ALT_PW, cookieFrom, createOrg, json, login, loginSession, ORIGIN, testConfig, THIRD_PW, whoAmI,
  type ApiError, type App, type SentMail, type Signed, type TotpStart,
} from "./helpers.ts";
import {
  advance, allSent, answered, auditOf, capturedLogs, clock, closeApps, countAudit, enroll, expectError,
  freshCode, hasAudit, isAlive, makeApp, mfaLogin, nowMillis, requestCount, rows, seen, sess, stepUp, tapTransactions,
  userIdByEmail, userRow, type Res, type Shared,
} from "./stage2.helpers.ts";

const NEW_PW = "fresh-lantern-velvet-harbour-31";
const WRONG_PW = "wrong-password-never-right-83521";
const UNLOCK_PW = "unlocked-lantern-copper-harbour-58";
/** The mail relay's password in the local-mode app. No email is sent with it; it must never be logged. */
const RELAY_PW = randomBytes(18).toString("base64url");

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

// ---------- the route table, read from the running app ----------

/** Every route the app serves, as "METHOD /path", from Fastify's own table. HEAD is left out: it is GET. */
function routeTable(app: App): string[] {
  const out: string[] = [];
  const path: string[] = [];
  for (const line of app.printRoutes({ commonPrefix: false }).split("\n")) {
    const m = /^((?:[│ ] {3}|[├└]── )+)(\S+)(?: \(([A-Z, ]+)\))?$/.exec(line);
    if (!m) continue;
    path.length = m[1].length / 4 - 1;
    path.push(m[2]);
    for (const method of ((m[3] as string | undefined) ?? "").split(", ")) if (method && method !== "HEAD") out.push(`${method} ${path.join("")}`);
  }
  return out.sort();
}

/** Reached without a session. */
const PUBLIC = [
  "GET /healthz", "GET /readyz", "POST /signup", "POST /t/:slug/signup/verify", "POST /t/:slug/setup/verify",
  "POST /t/:slug/auth/login", "POST /t/:slug/auth/mfa/verify", "POST /t/:slug/auth/password/forgot",
  "POST /t/:slug/auth/password/reset", "POST /t/:slug/invitations/accept",
  // Stage 3 (the owner's approval of M-2, and list additions under the standing permission): the
  // sign-in library's addresses, with the CORS preflight of token and userinfo.
  "GET /.well-known/openid-configuration", "GET /oidc/jwks", "GET /oidc/auth", "GET /oidc/auth/:uid",
  "POST /oidc/token", "OPTIONS /oidc/token", "GET /oidc/userinfo", "POST /oidc/userinfo", "OPTIONS /oidc/userinfo",
  "GET /oidc/session/end", "POST /oidc/session/end/confirm", "GET /oidc/session/end/success",
  // The sign-in pages (M-2 approval).
  "GET /signin/style.css", "GET /interaction/:uid", "POST /interaction/:uid/login", "POST /interaction/:uid/mfa",
  "POST /interaction/:uid/enroll/start", "POST /interaction/:uid/enroll/confirm", "POST /interaction/:uid/continue",
  // Stage 4a: a passkey on the enrollment page, and the passkey pages' script.
  "GET /signin/passkey.js", "POST /interaction/:uid/enroll/passkey/start", "POST /interaction/:uid/enroll/passkey",
  "POST /t/:slug/auth/mfa/options", "POST /interaction/:uid/passkey/start", "POST /interaction/:uid/passkey",
  "POST /t/:slug/invitations/accept/options",
  // The account pages need a full session too, and refuse with a page: browser/passkeys.test.ts tests each.
  "GET /account/passkeys", "POST /account/passkeys/add", "POST /account/passkeys/register", "POST /account/passkeys/:id/rename",
  "POST /account/passkeys/:id/remove", "POST /account/password/remove", "POST /account/step-up",
];
/** The routes that have opted in to an enroll_only session: who am I, sign out, and enrolling. */
const ENROLL_ONLY_ALLOWED = ["GET /me", "POST /auth/logout", "GET /me/mfa", "POST /me/mfa/totp/start", "POST /me/mfa/totp/confirm",
  // Stage 4a: a passkey can be the first second factor too.
  "GET /me/mfa/passkeys", "POST /me/mfa/passkeys/options", "POST /me/mfa/passkeys"];
/** Everything else needs a full session. The body is a valid one, so that only the session decides. */
const FULL_ONLY: Record<string, { payload?: Record<string, unknown> }> = {
  "GET /me/sessions": {},
  "DELETE /me/sessions/:id": {},
  "POST /me/password": { payload: { current_password: "correct-horse-battery-staple-99", new_password: NEW_PW } },
  "DELETE /me/mfa": {},
  "POST /me/mfa/recovery-codes/regenerate": {},
  "POST /auth/step-up": { payload: { code: "123456" } },
  "POST /auth/step-up/options": {}, // stage 4a
  "DELETE /me/password": {},
  "PATCH /me/mfa/passkeys/:id": { payload: { name: "A name" } },
  "DELETE /me/mfa/passkeys/:id": {},
  "POST /invitations": { payload: { email: "someone@m2.test", role: "member" } },
  "GET /invitations": {},
  "DELETE /invitations/:id": {},
  "GET /users": {},
  "POST /users/:id/mfa/reset": {},
  // Added with the endpoint (third review of stage 2, R3-2).
  "POST /users/:id/unlock": {},
  // Stage 3, build item 7 (the owner's decision on M-2).
  "GET /applications": {},
  "GET /users/:id/applications": {},
  "PUT /users/:id/applications/:applicationId/roles": { payload: { roles: [] } },
  // Stage 3, build item 10.
  "GET /audit/events": {},
};

const urlOf = (route: string, slug = "no-such-org"): { method: string; url: string } => {
  const [method, pattern] = route.split(" ");
  return { method, url: pattern.replace(":slug", slug).replace(":applicationId", randomUUID()).replace(":id", randomUUID()) };
};

const as = (app: App, s: Signed, route: string, payload?: Record<string, unknown>): Promise<Res> =>
  app.inject({ ...urlOf(route), headers: sess(s, payload !== undefined), ...(payload !== undefined ? { payload } : {}) });

const invite = (app: App, s: Signed, email: string, role: string, currentPassword?: string) =>
  app.inject({
    method: "POST", url: "/invitations", headers: sess(s),
    payload: { email, role, ...(currentPassword !== undefined ? { current_password: currentPassword } : {}) },
  });
const accept = (app: App, slug: string, token: string, password: string) =>
  app.inject({ method: "POST", url: `/t/${slug}/invitations/accept`, headers: json, payload: { token, password } });
const inviteToken = (sent: SentMail[], email: string): string => {
  const t = sent.findLast((m) => m.kind === "invite" && m.to === email)?.token;
  assert.ok(t, `an invitation email for ${email} was expected`);
  return t;
};

/** The captured log from `mark` on, one parsed object per line. */
const logSince = (mark: number): Array<Record<string, unknown>> =>
  capturedLogs().slice(mark).split("\n").filter(Boolean).map((l) => JSON.parse(l) as Record<string, unknown>);

// ---------- M-3, first part: the local-mode flow, which needs an empty database ----------

test("M-3 (local mode): bootstrap, setup and first login run with the logger on", async () => {
  // A local installation whose mail relay has no TLS: the service starts, and says so in the log.
  const mark = capturedLogs().length;
  const { app: local, config } = await makeApp(shared, {
    DEPLOYMENT_MODE: "local", EMAIL_PROVIDER: "smtp", SMTP_HOST: "127.0.0.1", SMTP_PORT: "2525", SMTP_USER: "relay",
    SMTP_PASS: RELAY_PW, SMTP_ALLOW_PLAINTEXT: "true",
  });
  seen.passwords.add(RELAY_PW);
  const warned = logSince(mark).filter((l) => l.event === "config.warning");
  assert.deepEqual(warned.map((l) => l.level), [40], "one configuration warning, at warn level");
  assert.match(String(warned[0].msg), /^SMTP_ALLOW_PLAINTEXT is true/);
  const boot = await runBootstrap({ orgName: "Local Org", slug: "local-org", email: "owner@local-org.test" }, config.origins.web);
  const token = boot.setupLink.split("#token=")[1];
  seen.tokens.add(token);
  const setup = await local.inject({ method: "POST", url: "/t/local-org/setup/verify", headers: json, payload: { token, password: THIRD_PW } });
  assert.equal(setup.statusCode, 200, setup.body);
  // Signup does not exist in local mode.
  assert.equal((await local.inject({ method: "POST", url: "/signup", headers: json, payload: { org_name: "Another Org", slug: "another-org", email: "owner@another-org.test" } })).statusCode, 404);
  const s = await loginSession(local, "local-org", "owner@local-org.test", THIRD_PW);
  assert.equal(s.scope, "enroll_only");
  assert.equal((await enroll(local, s)).session.scope, "full");
});

// ---------- M-2 ----------

test("M-2: every route refuses an enroll_only session unless it has opted in", async () => {
  // A new route appears in the app's table and in none of the three lists: this fails until
  // someone decides which list it belongs to, and the loops below then check that decision.
  assert.deepEqual([...PUBLIC, ...ENROLL_ONLY_ALLOWED, ...Object.keys(FULL_ONLY)].sort(), routeTable(A),
    "every route must be listed as public, open to enroll_only, or full-session only");

  const org = await createOrg(A, sentA, { slug: "m2-org" }); // a second factor is required and the owner has none
  const s = await loginSession(A, org.slug, org.ownerEmail, org.ownerPassword);
  assert.equal(s.scope, "enroll_only");
  const other = await loginSession(A, org.slug, org.ownerEmail, org.ownerPassword);

  for (const [route, how] of Object.entries(FULL_ONLY)) {
    const res = await as(A, s, route, how.payload);
    assert.equal(res.statusCode, 403, `${route}: ${res.body}`);
    assert.equal(res.json<ApiError>().error.code, "mfa_enrollment_required", route);
  }
  // And none of those refused requests did anything.
  assert.deepEqual(await rows(org.tenantId, "SELECT 1 FROM invitations WHERE tenant_id = $1", [org.tenantId]), []);
  assert.equal(await isAlive(A, other.cookie), true);
  assert.equal((await login(A, org.slug, org.ownerEmail, org.ownerPassword)).statusCode, 200, "the password was not changed");

  // The routes that opted in are not refused for that reason.
  assert.equal((await as(A, s, "GET /me")).statusCode, 200);
  assert.equal((await as(A, s, "GET /me/mfa")).statusCode, 200);
  assert.equal((await as(A, s, "POST /me/mfa/totp/start")).statusCode, 200);
  expectError(await as(A, s, "POST /me/mfa/totp/confirm", { code: "000000" }), 401, "mfa_verification_failed");
  assert.equal((await as(A, s, "POST /auth/logout")).statusCode, 204);
});

// ---------- L-5 ----------

test("L-5: every response carries Cache-Control: no-store, on every route and for every kind of answer", async () => {
  const statuses = new Set<number>();
  const noStore = (res: Res, what: string): void => {
    statuses.add(res.statusCode);
    assert.equal(res.headers["cache-control"], "no-store", `${what} was answered ${String(res.statusCode)} without Cache-Control: no-store`);
  };
  const table = routeTable(A);

  // Every route, called by a stranger.
  for (const route of table) {
    const { method, url } = urlOf(route);
    noStore(await A.inject({ method, url, headers: method === "POST" ? json : { origin: ORIGIN }, ...(method === "POST" ? { payload: {} } : {}) }), `${route} (no session)`);
  }
  // Every route, called by a signed-in owner. Signing out goes last.
  const org = await createOrg(A, sentA, { slug: "l5-org", mfaRequired: false });
  const s = await loginSession(A, org.slug, org.ownerEmail, org.ownerPassword);
  for (const route of [...table.filter((r) => r !== "POST /auth/logout"), "POST /auth/logout"]) {
    const { method, url } = urlOf(route, org.slug);
    noStore(await A.inject({ method, url, headers: sess(s, method === "POST"), ...(method === "POST" ? { payload: {} } : {}) }), `${route} (signed in)`);
  }

  // Each kind of answer the service can give.
  const s2 = await loginSession(A, org.slug, org.ownerEmail, org.ownerPassword);
  noStore(await A.inject({ method: "GET", url: "/no/such/route" }), "an unknown route");
  noStore(await A.inject({ method: "HEAD", url: "/healthz" }), "HEAD");
  noStore(await A.inject({ method: "OPTIONS", url: "/me", headers: { origin: ORIGIN, "access-control-request-method": "GET" } }), "a CORS preflight");
  noStore(await A.inject({ method: "POST", url: "/signup", headers: json, payload: "{ not json" }), "malformed JSON");
  noStore(await A.inject({ method: "POST", url: "/signup", headers: json, payload: { org_name: "x".repeat(20_000), slug: "big", email: "a@b.test" } }), "a body over the size limit");
  noStore(await A.inject({ method: "POST", url: "/signup", headers: { origin: ORIGIN, "content-type": "text/xml" }, payload: "<a/>" }), "a body that is not JSON");
  noStore(await A.inject({ method: "POST", url: "/auth/logout", headers: { cookie: `sid=${s2.cookie}`, origin: ORIGIN } }), "a request without its CSRF token");
  noStore(await A.inject({ method: "GET", url: "/users", headers: { cookie: `sid=${s2.cookie}`, origin: ORIGIN } }), "a success");
  noStore(await A.inject({ method: "POST", url: `/t/${org.slug}/auth/password/forgot`, headers: json, payload: { email: org.ownerEmail } }), "an accepted request");

  // The same database behind a second app that allows one login attempt a minute from an address.
  const { app: limited } = await makeApp(shared, { RL_LOGIN_PER_IP_PER_MIN: "1" });
  const quiet = await createOrg(A, sentA, { slug: "l5-limited", mfaRequired: false });
  noStore(await login(limited, quiet.slug, quiet.ownerEmail, WRONG_PW), "a refused login");
  const tooMany = await login(limited, quiet.slug, quiet.ownerEmail, WRONG_PW);
  assert.equal(tooMany.statusCode, 429, tooMany.body);
  noStore(tooMany, "a rate-limited request");

  // An error nobody planned for.
  const tap = tapTransactions(async (text, run) => {
    if (/SELECT email, role, status FROM users WHERE id = \$1 AND tenant_id = \$2/.test(text)) throw new Error("something broke (raised by the test)");
    return run();
  });
  try {
    const broken = await A.inject({ method: "GET", url: "/me", headers: { cookie: `sid=${s2.cookie}` } });
    expectError(broken, 500, "internal_error");
    noStore(broken, "an unexpected error");
  } finally {
    tap.restore();
  }

  for (const expected of [200, 202, 204, 400, 401, 403, 404, 413, 415, 429, 500]) {
    assert.ok(statuses.has(expected), `no response with status ${String(expected)} was looked at (saw ${[...statuses].sort().join(", ")})`);
  }
});

// ---------- L-7 ----------

test("L-7: when the audit record of a failed login cannot be written, that is logged as an error with nothing secret in it", async () => {
  const { app: L, sent } = await makeApp(shared, { RL_LOGIN_FAILS_PER_ACCOUNT: "3" });
  const org = await createOrg(L, sent, { slug: "l7-org", mfaRequired: false });
  const owner = await loginSession(L, org.slug, org.ownerEmail, org.ownerPassword);
  await addUser(L, sent, owner, org.slug, "gone@l7-org.test", "member");
  await rows(org.tenantId, "UPDATE users SET status = 'disabled' WHERE tenant_id = $1 AND email = $2", [org.tenantId, "gone@l7-org.test"]);
  const dormant = await createOrg(L, sent, { slug: "l7-dormant", mfaRequired: false });
  await pool.query("UPDATE tenants SET status = 'suspended' WHERE id = $1", [dormant.tenantId]);

  const auditBefore = (await auditOf(org.tenantId)).length;
  const mark = capturedLogs().length;
  let refusedWrites = 0;
  const tap = tapTransactions(async (text, run) => {
    if (/INSERT INTO audit_events/.test(text)) {
      refusedWrites++;
      throw new Error("the audit log cannot be written (raised by the test)");
    }
    return run();
  });
  try {
    // Each failure path of the login route. The answer is the usual one every time.
    expectError(await login(L, dormant.slug, dormant.ownerEmail, dormant.ownerPassword), 401, "invalid_credentials"); // inactive organisation
    expectError(await login(L, org.slug, "nobody@l7-org.test", WRONG_PW), 401, "invalid_credentials"); // unknown user
    expectError(await login(L, org.slug, "gone@l7-org.test", ALT_PW), 401, "invalid_credentials"); // disabled user
    for (let i = 0; i < 3; i++) expectError(await login(L, org.slug, org.ownerEmail, WRONG_PW), 401, "invalid_credentials"); // wrong password; the third locks
    expectError(await login(L, org.slug, org.ownerEmail, org.ownerPassword), 401, "invalid_credentials"); // locked
  } finally {
    tap.restore();
  }

  // Seven refusals and one lock: eight events, none of which could be written.
  assert.equal(refusedWrites, 8);
  assert.equal((await auditOf(org.tenantId)).length, auditBefore, "no audit row was written while the audit log was down");
  const errors = logSince(mark).filter((l) => l.event === "audit.write_failed");
  assert.deepEqual(
    errors.map((l) => l.action).sort(),
    [...Array.from({ length: 7 }, () => "auth.login.failure"), "auth.lockout"].sort(),
    "each audit write that failed is in the log",
  );
  for (const line of errors) {
    assert.equal(line.level, 50, "at error level");
    assert.deepEqual(line.err, { name: "Error" }, "the kind of error and nothing else: the message of a database error can quote the row");
    const text = JSON.stringify(line);
    for (const secret of [WRONG_PW, ALT_PW, org.ownerPassword, owner.cookie]) assert.equal(text.includes(secret), false, "no password or cookie in the log line");
  }
  // The refusals themselves were not lost: the failures were counted and the account is locked.
  const row = await userRow(org.tenantId, owner.userId);
  assert.equal(row.failed_login_count, 3);
  assert.ok(row.locked_until !== null);
});

// ---------- L-12 ----------

test("L-12: accepting an invitation for an email that is already a user answers 409, not 500", async () => {
  const org = await createOrg(A, sentA, { slug: "l12-org", mfaRequired: false });
  const owner = await loginSession(A, org.slug, org.ownerEmail, org.ownerPassword);
  const email = "twice@l12-org.test";
  assert.equal((await invite(A, owner, email, "member")).statusCode, 201);
  const token = inviteToken(sentA, email);
  // The address becomes a user some other way while the invitation is still open.
  await rows(org.tenantId,
    "INSERT INTO users (id, tenant_id, email, role, status) VALUES ($1, $2, $3, 'auditor', 'active')", [randomUUID(), org.tenantId, email]);
  const existing = await userRow(org.tenantId, await userIdByEmail(org.tenantId, email));

  const res = await accept(A, org.slug, token, ALT_PW);
  expectError(res, 409, "already_member");

  // The account that exists is not touched: not its role, and above all not its password.
  assert.deepEqual(await userRow(org.tenantId, await userIdByEmail(org.tenantId, email)), existing);
  assert.equal(existing.password_hash, null);
  assert.deepEqual(await rows(org.tenantId, "SELECT count(*)::int AS n FROM users WHERE tenant_id = $1 AND email = $2", [org.tenantId, email]), [{ n: 1 }]);
  expectError(await login(A, org.slug, email, ALT_PW), 401, "invalid_credentials");
  // The refusal is on record, and asking again gets the same answer.
  assert.ok(hasAudit(await auditOf(org.tenantId), "user.activated", "failure", { reason: "already_member" }));
  expectError(await accept(A, org.slug, token, ALT_PW), 409, "already_member");
});

// ---------- L-2 ----------

test("L-2: an invitation link works until it expires and not after", async () => {
  const org = await createOrg(A, sentA, { slug: "l2-org", mfaRequired: false });
  const owner = await loginSession(A, org.slug, org.ownerEmail, org.ownerPassword);
  for (const email of ["early@l2-org.test", "late@l2-org.test"]) assert.equal((await invite(A, owner, email, "member")).statusCode, 201);
  // Both links run out one minute from now, by the service's clock.
  await rows(org.tenantId, "UPDATE invitations SET expires_at = $2 WHERE tenant_id = $1", [org.tenantId, new Date(nowMillis() + 60_000)]);

  advance(59);
  assert.equal((await accept(A, org.slug, inviteToken(sentA, "early@l2-org.test"), ALT_PW)).statusCode, 200, "one second before it expires");
  advance(1);
  const late = await accept(A, org.slug, inviteToken(sentA, "late@l2-org.test"), ALT_PW);
  expectError(late, 400, "invalid_token");
  assert.deepEqual(await rows(org.tenantId, "SELECT 1 FROM users WHERE tenant_id = $1 AND email = $2", [org.tenantId, "late@l2-org.test"]), [], "no account was created");
  expectError(await login(A, org.slug, "late@l2-org.test", ALT_PW), 401, "invalid_credentials");
  // The same answer as for a link that never existed.
  const unknown = await accept(A, org.slug, randomBytes(32).toString("base64url"), ALT_PW);
  assert.deepEqual([unknown.statusCode, unknown.body], [late.statusCode, late.body]);
});

// ---------- L-3 ----------

test("L-3: revoking one of your sessions writes session.revoked", async () => {
  const org = await createOrg(A, sentA, { slug: "l3-org", mfaRequired: false });
  const mine = await loginSession(A, org.slug, org.ownerEmail, org.ownerPassword);
  const other = await loginSession(A, org.slug, org.ownerEmail, org.ownerPassword);
  await addUser(A, sentA, mine, org.slug, "mate@l3-org.test", "member");
  const mate = await loginSession(A, org.slug, "mate@l3-org.test", ALT_PW);
  const revoke = (s: Signed, sessionId: string) => A.inject({ method: "DELETE", url: `/me/sessions/${sessionId}`, headers: sess(s, false) });

  assert.equal((await revoke(mine, other.sessionId)).statusCode, 204);
  assert.equal(await isAlive(A, other.cookie), false);
  const events = (await auditOf(org.tenantId)).filter((r) => r.action === "session.revoked");
  assert.equal(events.length, 1);
  assert.deepEqual(
    [events[0].outcome, events[0].actor_user_id, events[0].resource_type, events[0].resource_id],
    ["success", mine.userId, "session", other.sessionId],
  );
  // Someone else's session, and one that is already gone: 404, and no event claims otherwise.
  expectError(await revoke(mine, mate.sessionId), 404, "not_found");
  expectError(await revoke(mine, other.sessionId), 404, "not_found");
  assert.equal(await isAlive(A, mate.cookie), true);
  assert.equal(countAudit(await auditOf(org.tenantId), "session.revoked", "success"), 1);
});

// ---------- L-4 ----------

test("L-4: a session cookie chosen by an attacker gains nothing when the victim logs in", async () => {
  const org = await createOrg(A, sentA, { slug: "l4-org", mfaRequired: false });
  const first = await loginSession(A, org.slug, org.ownerEmail, org.ownerPassword);
  await addUser(A, sentA, first, org.slug, "attacker@l4-org.test", "member");

  // 1. A value the attacker made up and planted in the victim's browser.
  const planted = randomBytes(32).toString("base64url");
  seen.cookies.add(planted);
  const res1 = await login(A, org.slug, org.ownerEmail, org.ownerPassword, { cookie: `sid=${planted}` });
  assert.equal(res1.statusCode, 200, res1.body);
  const issued1 = cookieFrom(res1.headers["set-cookie"], "sid");
  assert.ok(issued1 && issued1 !== planted, "the session token is new, not the one presented");
  assert.equal(await isAlive(A, planted), false, "the planted value is not a session");
  assert.deepEqual(await pool.query<Record<string, unknown>>("SELECT 1 FROM auth_session_lookup($1)", [hashToken(planted)]).then((r) => r.rows), []);

  // 2. The attacker's own, valid session cookie, planted the same way.
  const attacker = await loginSession(A, org.slug, "attacker@l4-org.test", ALT_PW);
  const res2 = await login(A, org.slug, org.ownerEmail, org.ownerPassword, { cookie: `sid=${attacker.cookie}` });
  assert.equal(res2.statusCode, 200, res2.body);
  const issued2 = cookieFrom(res2.headers["set-cookie"], "sid");
  assert.ok(issued2 && issued2 !== attacker.cookie && issued2 !== issued1);
  // The attacker's cookie is still the attacker and nobody else; the victim's new one is the victim.
  assert.equal((await whoAmI(A, attacker.cookie)).userId, attacker.userId);
  assert.equal((await whoAmI(A, issued2)).userId, first.userId);
  assert.notEqual(attacker.userId, first.userId);
});

// ---------- L-9 ----------

test("L-9: the connection pool is used directly only by the helpers that README rule 1 names", async () => {
  const here = path.dirname(fileURLToPath(import.meta.url));
  const src = path.resolve(here, "..", "src");
  const files = (await readdir(src, { recursive: true })).filter((f) => f.endsWith(".ts")).map((f) => f.replaceAll("\\", "/")).sort();
  assert.ok(files.length > 20, "the source tree was read");
  const direct: string[] = [];
  const driver: string[] = [];
  for (const f of files) {
    const text = await readFile(path.join(src, f), "utf8");
    // Every statement sent on the pool itself, and every connection taken from it.
    for (const m of text.matchAll(/\bpool\s*\.\s*(query|connect)\s*(?:<[^>]*>)?\(\s*(?:"([^"]*)")?/g)) {
      direct.push(`${f}: ${m[1]}${(m[2] as string | undefined) === undefined ? "" : ` ${m[2]}`}`);
    }
    // Only one file may hold the database driver itself; the others import its types.
    if (/^import\s+(?!type\b)[^;]*from\s+"pg"/m.test(text) || /require\(\s*"pg"\s*\)/.test(text)) driver.push(f);
  }
  assert.deepEqual(driver, ["db/tenant-db.ts"]);
  assert.deepEqual(direct, [
    "db/auth-context.ts: query SELECT * FROM auth_session_lookup($1)", // withAuth(): the only way to find a session
    "db/auth-context.ts: query SELECT status FROM tenants WHERE id = $1", // withAuth(): is the organisation active
    "db/auth-context.ts: query SELECT * FROM auth_challenge_lookup($1)", // findChallenge(): the only way to find a challenge
    // Stage 3 (added with the owner's standing permission): the library's records, only through their functions,
    // by a hashed code, token or cookie before any organisation is known; and two platform-wide tables.
    "db/oidc-records.ts: query SELECT oidc_record_upsert($1, $2, $3, $4, $5, $6, $7)", // oidcRecordUpsert()
    "db/oidc-records.ts: query SELECT payload, consumed FROM oidc_record_find($1, $2)", // oidcRecordFind()
    "db/oidc-records.ts: query SELECT payload, consumed FROM oidc_record_find_by_uid($1)", // oidcRecordFindByUid()
    "db/oidc-records.ts: query SELECT oidc_record_consume($1, $2) AS ok", // oidcRecordConsume()
    "db/oidc-records.ts: query SELECT oidc_record_destroy($1, $2)", // oidcRecordDestroy()
    "db/oidc-records.ts: query SELECT oidc_record_revoke_grant($1)", // oidcRecordRevokeGrant()
    "db/oidc-records.ts: query SELECT tenant_id, user_id, session_id FROM oidc_grant_owner($1)", // oidcGrantOwner()
    "db/oidc-records.ts: query SELECT tenant_id, user_id, session_id FROM oidc_session_owner($1)", // oidcSessionOwner()
    "db/oidc-records.ts: query SELECT tenant_id, user_id, session_id, client_id, expired, live FROM oidc_source_owner($1, $2)", // oidcSourceOwner()
    "db/oidc-records.ts: query", // findApplicationByKey(): applications, addresses, sealed secret
    "db/oidc-records.ts: query", // loadSigningKeys(): the keys to publish
    // Stage 4a (standing permission): at startup, what the service's own role is, from the system catalogue.
    "db/runtime-role.ts: query", // runtimeRoleProblems()
    "db/tenant-db.ts: connect", // withTenant()
    "db/tenant-db.ts: connect", // recordAudit()
    "db/tenant-db.ts: query SELECT rate_limit_hit($1, $2, $3) AS ok", // rateLimitHit()
    // Stage 3 (standing permission): reads a counter without counting, for failed client authentication.
    "db/tenant-db.ts: query SELECT EXISTS (SELECT 1 FROM rate_limits WHERE bucket_key = $1 AND window_start + make_interval(secs => $2) > now() AND hits >= $3) AS reached", // rateLimitReached()
    "db/tenant-db.ts: query SELECT id, slug, name, status FROM tenants WHERE slug = $1", // findTenantBySlug()
    "db/tenant-db.ts: query SELECT EXISTS (SELECT 1 FROM tenants) AS exists", // hasAnyTenant()
    "db/tenant-db.ts: query SELECT 1", // isDbReady()
  ], "a new query outside withTenant() must be justified, and named in README rule 1");
  const readme = await readFile(path.resolve(here, "..", "..", "..", "README.md"), "utf8");
  for (const name of ["findTenantBySlug()", "hasAnyTenant()", "isDbReady()", "rateLimitHit()", "auth_session_lookup()", "auth_challenge_lookup()", "recordAudit()",
    "oidcRecordUpsert()", "oidcRecordFind()", "oidcRecordFindByUid()", "oidcRecordConsume()", "oidcRecordDestroy()", "oidcRecordRevokeGrant()",
    "findApplicationByKey()", "loadSigningKeys()", "rateLimitReached()", "oidcGrantOwner()", "oidcSourceOwner()",
    "runtimeRoleProblems()", "oidcSessionOwner()"]) {
    assert.ok(readme.includes(`\`${name}\``), `README rule 1 names ${name}`);
  }
});

// ---------- M-3 ----------

test("M-3: with the logger on, every endpoint succeeds at least once, and no secret is in the log, in any audit row or in a notification email", async () => {
  // A tour of every endpoint, so that the scan below does not depend on what other tests happen to call.
  const org = await createOrg(A, sentA, { slug: "tour-org", mfaRequired: false }); // POST /signup, POST /t/:slug/signup/verify
  let owner = await loginSession(A, org.slug, org.ownerEmail, org.ownerPassword); // POST /t/:slug/auth/login, GET /me
  const spare = await loginSession(A, org.slug, org.ownerEmail, org.ownerPassword);
  assert.equal((await A.inject({ method: "GET", url: "/healthz" })).statusCode, 200);
  assert.equal((await A.inject({ method: "GET", url: "/readyz" })).statusCode, 200);
  assert.equal((await A.inject({ method: "GET", url: "/me/sessions", headers: sess(owner, false) })).statusCode, 200);
  assert.equal((await A.inject({ method: "DELETE", url: `/me/sessions/${spare.sessionId}`, headers: sess(owner, false) })).statusCode, 204);

  // Invitations: create, list, cancel, accept. One invitation is for an admin and is made after
  // the password check has gone stale, so the password travels in the request (review finding 3).
  assert.equal((await invite(A, owner, "dropped@tour-org.test", "member")).statusCode, 201);
  const listed = await A.inject({ method: "GET", url: "/invitations", headers: sess(owner, false) });
  assert.equal(listed.statusCode, 200);
  const dropped = must(listed.json<{ invitations: Array<{ id: string; email: string }> }>().invitations.find((i) => i.email === "dropped@tour-org.test"));
  assert.equal((await A.inject({ method: "DELETE", url: `/invitations/${dropped.id}`, headers: sess(owner, false) })).statusCode, 204);
  advance(601);
  expectError(await invite(A, owner, "admin@tour-org.test", "admin"), 403, "password_required");
  expectError(await invite(A, owner, "admin@tour-org.test", "admin", WRONG_PW), 401, "invalid_credentials");
  assert.equal((await invite(A, owner, "admin@tour-org.test", "admin", org.ownerPassword)).statusCode, 201);
  assert.equal((await accept(A, org.slug, inviteToken(sentA, "admin@tour-org.test"), ALT_PW)).statusCode, 200); // POST /t/:slug/invitations/accept
  assert.equal((await A.inject({ method: "GET", url: "/users", headers: sess(owner, false) })).statusCode, 200);

  // The second factor: enroll (with the password asked for again), status, step-up, new codes.
  advance(601);
  expectError(await A.inject({ method: "POST", url: "/me/mfa/totp/start", headers: sess(owner, false) }), 403, "password_required");
  const start = await A.inject({ method: "POST", url: "/me/mfa/totp/start", headers: sess(owner), payload: { current_password: org.ownerPassword } });
  assert.equal(start.statusCode, 200, start.body);
  const secret = start.json<TotpStart>().secret;
  const confirm = await A.inject({ method: "POST", url: "/me/mfa/totp/confirm", headers: sess(owner), payload: { code: freshCode(secret) } });
  assert.equal(confirm.statusCode, 200, confirm.body);
  owner = await whoAmI(A, must(cookieFrom(confirm.headers["set-cookie"], "sid")));
  assert.equal((await A.inject({ method: "GET", url: "/me/mfa", headers: sess(owner, false) })).statusCode, 200);
  assert.equal((await stepUp(A, owner, freshCode(secret))).statusCode, 200); // POST /auth/step-up
  assert.equal((await A.inject({ method: "POST", url: "/me/mfa/recovery-codes/regenerate", headers: sess(owner, false) })).statusCode, 200);

  // An administrator resets a colleague's second factor.
  const admin = await loginSession(A, org.slug, "admin@tour-org.test", ALT_PW);
  const adminFactor = await enroll(A, admin);
  assert.equal((await A.inject({ method: "POST", url: `/users/${adminFactor.session.userId}/mfa/reset`, headers: sess(owner, false) })).statusCode, 204);

  // An administrator unlocks a colleague whose password is blocked. (Added with the endpoint,
  // third review of stage 2, R3-2. The block is written directly; how an account gets there is
  // tested in stage2.review3.test.ts.) The link that is emailed is used, so its token is scanned for.
  await rows(org.tenantId, "UPDATE users SET password_reset_required_at = $3, second_factor_failures = 10, second_factor_blocks = 3 WHERE tenant_id = $1 AND id = $2",
    [org.tenantId, adminFactor.session.userId, clock()]);
  assert.equal((await A.inject({ method: "POST", url: `/users/${adminFactor.session.userId}/unlock`, headers: sess(owner, false) })).statusCode, 204);
  const unlockToken = must(must(sentA.findLast((m) => m.kind === "password_reset" && m.to === "admin@tour-org.test")).token);
  assert.equal((await A.inject({ method: "POST", url: `/t/${org.slug}/auth/password/reset`, headers: json, payload: { token: unlockToken, password: UNLOCK_PW } })).statusCode, 200);

  // Password: change it, forget it, reset it. Then the two-step login.
  const changed = await A.inject({ method: "POST", url: "/me/password", headers: sess(owner), payload: { current_password: org.ownerPassword, new_password: NEW_PW } });
  assert.equal(changed.statusCode, 200, changed.body);
  assert.equal((await A.inject({ method: "POST", url: `/t/${org.slug}/auth/password/forgot`, headers: json, payload: { email: org.ownerEmail } })).statusCode, 202);
  const resetToken = must(must(sentA.findLast((m) => m.kind === "password_reset" && m.to === org.ownerEmail)).token);
  assert.equal((await A.inject({ method: "POST", url: `/t/${org.slug}/auth/password/reset`, headers: json, payload: { token: resetToken, password: THIRD_PW } })).statusCode, 200);
  owner = await mfaLogin(A, org.slug, org.ownerEmail, THIRD_PW, secret); // POST /t/:slug/auth/mfa/verify

  // Remove the second factor, sign out.
  assert.equal((await A.inject({ method: "DELETE", url: "/me/mfa", headers: sess(owner, false) })).statusCode, 204);
  assert.equal((await A.inject({ method: "POST", url: "/auth/logout", headers: sess(owner, false) })).statusCode, 204);

  // The operator's command: its link is a secret too.
  const { org: lost, owner: lostOwner } = await (async () => {
    const o = await createOrg(A, sentA, { slug: "tour-lost-org" });
    const first = await loginSession(A, o.slug, o.ownerEmail, o.ownerPassword);
    return { org: o, owner: await enroll(A, first) };
  })();
  const recovered = await runRecoverOwner({ slug: lost.slug }, testConfig({ DEPLOYMENT_MODE: "local" }), clock);
  const recoveryToken = recovered.resetLink.split("#token=")[1];
  seen.tokens.add(recoveryToken);
  assert.equal((await A.inject({ method: "POST", url: `/t/${lost.slug}/auth/password/reset`, headers: json, payload: { token: recoveryToken, password: NEW_PW } })).statusCode, 200);
  assert.equal(await isAlive(A, lostOwner.session.cookie), false);

  // 1. Every route in the app's table was answered with a success at least once in this run.
  for (const route of routeTable(A)) {
    // The owner's decision on M-3 (option A): the stage 3 routes are toured, and checked the same
    // way, by stage3.acceptance.test.ts (stage3-routes.ts). The stage 4a routes need a real browser:
    // browser/passkeys.test.ts tours and checks them the same way (stage4a-routes.ts).
    if ([...STAGE3_ROUTES, ...STAGE4A_ROUTES].includes(route)) continue;
    const [method, pattern] = route.split(" ");
    const shape = new RegExp(`^${pattern.replace(/:[a-z]+/g, "[^/?]+")}(\\?.*)?$`);
    assert.ok(answered.some((r) => r.method === method && shape.test(r.url) && r.status >= 200 && r.status < 300), `${route} never succeeded in this run`);
  }

  // 2. The log capture is complete: one "request completed" line for every request made.
  const logs = capturedLogs();
  assert.equal(logs.split("\n").filter((l) => l.includes('"msg":"request completed"')).length, requestCount(),
    "the log capture holds one 'request completed' line for every request of the run");
  assert.ok(requestCount() > 150, `only ${String(requestCount())} requests were made`);
  for (const marker of ['"msg":"incoming request"', '"event":"audit.write_failed"', '"msg":"unhandled request error"', '"event":"config.warning"']) {
    assert.ok(logs.includes(marker), `the captured log should contain ${marker}`);
  }

  // 3. Everything secret that crossed the API in this run, in either direction.
  for (const list of allSent) for (const m of list) if (typeof m.token === "string") seen.tokens.add(m.token);
  const secrets = new Map<string, string>();
  for (const p of seen.passwords) secrets.set(p, "password");
  for (const t of seen.tokens) secrets.set(t, "token");
  for (const c of seen.cookies) secrets.set(c, "cookie value");
  for (const s of seen.totpSecrets) {
    const raw = Buffer.from(base32Decode(s));
    for (const form of [s, s.toLowerCase(), raw.toString("hex"), raw.toString("base64"), raw.toString("base64url")]) secrets.set(form, "TOTP secret");
  }
  for (const c of seen.recoveryCodes) {
    for (const form of [c, c.toLowerCase(), c.replaceAll("-", ""), c.replaceAll("-", "").toLowerCase()]) secrets.set(form.trim(), "recovery code");
  }
  const cfg = testConfig();
  for (const k of [...Object.values(cfg.keys.byVersion), cfg.keys.recoveryPepper, cfg.keys.csrfSecret]) {
    for (const form of [k.toString("base64"), k.toString("base64url"), k.toString("hex")]) secrets.set(form, "key");
  }
  secrets.delete("");
  for (const [kind, set] of Object.entries(seen)) assert.ok(set.size >= 3, `the record of ${kind} is too small to mean anything (${String(set.size)})`);
  for (const pw of [WRONG_PW, ALT_PW, NEW_PW, THIRD_PW, org.ownerPassword]) assert.ok(seen.passwords.has(pw));

  const STANDALONE_SIX_DIGITS = /(?<![0-9A-Za-z.])\d{6}(?![0-9A-Za-z])/g;
  const leaksIn = (where: string, text: string): string[] => {
    const found: string[] = [];
    for (const [value, kind] of secrets) if (text.includes(value)) found.push(`${kind} in ${where}`);
    for (const m of text.match(STANDALONE_SIX_DIGITS) ?? []) if (seen.codes.has(m)) found.push(`one-time code in ${where}`);
    return found;
  };
  // The logger's own bookkeeping numbers are removed so that they cannot be mistaken for a code.
  const logText = logs.replace(/"(pid|time|remotePort|responseTime)":[0-9.]+/g, "").replace(/"(hostname|reqId)":"[^"]*"/g, "");

  // 4. Every audit row of every organisation: the metadata, and every other column as well.
  const tenants = (await pool.query<{ id: string }>("SELECT id FROM tenants")).rows;
  let auditText = "";
  let auditRows = 0;
  for (const t of tenants) {
    for (const r of await rows<{ j: string }>(t.id, "SELECT row_to_json(a)::text AS j FROM audit_events a WHERE tenant_id = $1", [t.id])) {
      auditText += `${r.j}\n`;
      auditRows++;
    }
  }
  assert.ok(tenants.length >= 10 && auditRows >= 80, `expected the audit log of a whole run, found ${String(auditRows)} rows in ${String(tenants.length)} organisations`);
  for (const action of ["tenant.created", "user.invited", "user.invitation.cancelled", "user.activated", "auth.login.success", "auth.login.failure",
    "auth.logout", "session.revoked", "auth.password.confirm", "auth.password.required", "owner.recover"]) {
    assert.ok(auditText.includes(`"action":"${action}"`), `no ${action} event was written in this run`);
  }

  // 5. Every notification email. (The emails that exist to deliver a link carry their token on purpose.)
  const notifications = allSent.flat().filter((m) => !["verify", "invite", "password_reset"].includes(m.kind));
  assert.ok(notifications.length >= 5);

  // The scan can see: a planted value of each kind is found.
  const planted = `{"a":"${WRONG_PW}","b":" ${[...seen.codes][0]} ","c":"${[...seen.recoveryCodes][0]}","d":"${recoveryToken}"}`;
  assert.deepEqual(leaksIn("probe", planted).sort(), ["one-time code in probe", "password in probe", "recovery code in probe", "token in probe"]);

  const leaks = [...leaksIn("the request log", logText), ...leaksIn("the audit log", auditText), ...leaksIn("a notification email", JSON.stringify(notifications))];
  assert.deepEqual([...new Set(leaks)], []);
});
