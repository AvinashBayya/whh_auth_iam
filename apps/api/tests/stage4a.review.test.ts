// Stage 4a, Phase 0: fixes F1 to F4 of the Stage 3 review (docs/stage-4a-prompt.md), each test
// built from the reviewer's proof. F5 is in stage4a.fixes.test.ts. Real PostgreSQL, the real
// sign-in library, nothing mocked.
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { runAppCommand } from "../src/cli/applications.ts";
import { runKeysCommand } from "../src/cli/keys.ts";
import { pool } from "../src/db/tenant-db.ts";
import { createDummyHash, loadBlocklist } from "../src/security/passwords.ts";
import { createOrg, loginSession, setMfaRequired, testConfig, whoAmI, ORIGIN, type Org, type SentMail } from "./helpers.ts";
import { auditOf, closeApps, freshCode, makeApp, orgWithEnrolledOwner, rows, userIdByEmail } from "./stage2.helpers.ts";
import {
  Browser, codeOf, csrfOf, readIdToken, titleOf, tokenRequest, tokensFor, userinfo, type Client, type Person, type Tokens,
} from "./stage3.browser.ts";

const appUrl = new URL(process.env.DATABASE_URL ?? "postgres://iam_app:iam_app_dev@127.0.0.1:5433/iam_test");
const ownerUrl = new URL(process.env.IAM_TEST_OWNER_URL ?? `postgres://iam_owner:iam_owner_dev@127.0.0.1:${appUrl.port}/postgres`);
ownerUrl.pathname = appUrl.pathname;
const OWNER = { MIGRATION_DATABASE_URL: ownerUrl.toString() };
const cfg = testConfig(OWNER);
const ISSUER = cfg.origins.app;
const COOKIE = cfg.session.cookieName;
const OFFLINE = { scope: "openid offline_access", prompt: "consent" };

const WEB = { key: "fx-web", redirect: "https://shop.example.test/cb" };
let webSecret = "";
const web = (): Client => ({ key: WEB.key, redirect: WEB.redirect, secret: webSecret });
const who = (org: Org): Person => ({ org: org.slug, email: org.ownerEmail, password: org.ownerPassword });
const PUB = { key: "fx-spa", redirect: "http://localhost:4100/cb" };
const pub = (): Client => ({ key: PUB.key, redirect: PUB.redirect });

type App = Awaited<ReturnType<typeof makeApp>>["app"];
let P: App;
let sentP: SentMail[];

before(async () => {
  await runKeysCommand(["init"], cfg);
  const lines = await runAppCommand(["create", "--key", WEB.key, "--name", "Fixes", "--type", "web", "--redirect-uri", WEB.redirect], cfg);
  webSecret = /: ([A-Za-z0-9_-]{43})$/.exec(lines.find((l) => /secret/i.test(l)) ?? "")?.[1] ?? "";
  assert.ok(webSecret, "the application's secret");
  await runAppCommand(["role", "add", "--app", WEB.key, "--role", "viewer"], cfg);
  await runAppCommand(["create", "--key", PUB.key, "--name", "Fixes SPA", "--type", "public", "--redirect-uri", PUB.redirect], cfg);
  await runAppCommand(["role", "add", "--app", PUB.key, "--role", "viewer"], cfg);
  ({ app: P, sent: sentP } = await makeApp({ blocklist: loadBlocklist(), dummyHash: await createDummyHash(cfg.argon2) }, OWNER));
});
after(async () => {
  await closeApps();
  await pool.end();
});

/** The organisation has the application, and its owner one of the application's roles. */
async function grantWeb(org: Org): Promise<void> {
  await runAppCommand(["enable", "--slug", org.slug, "--app", WEB.key], cfg);
  const userId = await userIdByEmail(org.tenantId, org.ownerEmail);
  await rows(org.tenantId,
    `INSERT INTO user_application_roles (tenant_id, user_id, application_id, role_key)
     SELECT $1, $2, id, 'viewer' FROM applications WHERE key = $3`, [org.tenantId, userId, WEB.key]);
}
const refresh = (refreshToken: string) =>
  tokenRequest(P as never, ISSUER, web(), { grant_type: "refresh_token", refresh_token: refreshToken });
const claimsOf = async (t: Tokens) => (await readIdToken(P as never, ISSUER, t.id_token)).claims;
/** A sign-in on the pages with the password and the second factor, with a refresh token. */
async function signInWithFactor(b: Browser, org: Org, owner: { email: string; password: string; secret: string }): Promise<Tokens> {
  const { uid, page } = await b.interaction(web(), OFFLINE);
  const pw = await b.post(`/interaction/${uid}/login`, { csrf: csrfOf(page), org: org.slug, email: owner.email, password: owner.password });
  assert.equal(titleOf(pw), "Second factor", pw.body);
  const done = await b.post(`/interaction/${uid}/mfa`, { csrf: csrfOf(pw), org: org.slug, code: freshCode(owner.secret) });
  const t = await tokensFor(P as never, ISSUER, web(), codeOf(await b.resume(done), web()));
  assert.ok(t.refresh_token, "a refresh token");
  return t;
}

// ---------- F1: a signed-out person is signed out everywhere ----------

async function grantPub(org: Org): Promise<void> {
  await runAppCommand(["enable", "--slug", org.slug, "--app", PUB.key], cfg);
  const userId = await userIdByEmail(org.tenantId, org.ownerEmail);
  await rows(org.tenantId,
    `INSERT INTO user_application_roles (tenant_id, user_id, application_id, role_key)
     SELECT $1, $2, id, 'viewer' FROM applications WHERE key = $3`, [org.tenantId, userId, PUB.key]);
}
const sessionRow = async (org: Org, id: string) =>
  (await rows<{ revoked_reason: string | null; auth_time: Date }>(org.tenantId,
    "SELECT revoked_reason, auth_time FROM sessions WHERE id = $1 AND tenant_id = $2", [id, org.tenantId]))[0]!;
const xsrfOf = (body: string): string => /<input type="hidden" name="xsrf" value="([^"]+)"\/>/.exec(body)![1]!;
const sessionOf = async (b: Browser) => (await whoAmI(P, b.jar.get(COOKIE)!)).sessionId;
/** The product's grant is gone: its refresh token and its access token no longer work. */
async function grantEnded(t: Tokens, what: string): Promise<void> {
  const r = await refresh(t.refresh_token!);
  assert.equal(r.statusCode, 400, `${what}: ${r.body}`);
  assert.equal(r.json().error, "invalid_grant", what);
  assert.equal((await userinfo(P as never, ISSUER, t.access_token)).statusCode, 401, what);
}
async function replacedOnRecord(org: Org, sessionId: string, what: string): Promise<void> {
  assert.equal((await sessionRow(org, sessionId)).revoked_reason, "replaced", what);
  assert.ok((await auditOf(org.tenantId)).some((r) => r.action === "session.revoked" && r.outcome === "success"
    && r.resource_id === sessionId && r.metadata.reason === "replaced"), `${what}: session.revoked, reason replaced`);
}

test("F1a: a new sign-in of the same person (prompt=login, max_age) ends the session it replaces and its grants; a confirmed sign-out from a product ends the last one", async () => {
  const org = await createOrg(P, sentP, { slug: "fx-one", mfaRequired: false });
  await grantWeb(org);
  await grantPub(org);
  const b = new Browser(P as never, ISSUER);
  const first = await tokensFor(P as never, ISSUER, web(), await b.signIn(web(), who(org), OFFLINE));
  const s1 = await sessionOf(b);

  // prompt=login from a second product: the same person signs in again.
  const second = await tokensFor(P as never, ISSUER, pub(), await b.signIn(pub(), who(org), { prompt: "login" }));
  const s2 = await sessionOf(b);
  assert.notEqual(s2, s1);
  await replacedOnRecord(org, s1, "prompt=login");
  await grantEnded(first, "the first product, after prompt=login");
  assert.equal((await claimsOf(second)).auth_time, Math.floor((await sessionRow(org, s2)).auth_time.getTime() / 1000), "auth_time is the new sign-in's");

  // max_age exceeded: the sign-in of s2 is made two hours old (no sleep).
  await rows(org.tenantId, "UPDATE sessions SET auth_time = auth_time - interval '2 hours' WHERE id = $1", [s2]);
  const third = await tokensFor(P as never, ISSUER, web(), await b.signIn(web(), who(org), { ...OFFLINE, max_age: "3600" }));
  const s3 = await sessionOf(b);
  assert.notEqual(s3, s2);
  await replacedOnRecord(org, s2, "max_age");
  assert.equal((await userinfo(P as never, ISSUER, second.access_token)).statusCode, 401, "the second product, after max_age");

  // The person signs out from a product (RP-initiated logout, confirmed): nothing is left.
  const ask = await b.get(`/oidc/session/end?${new URLSearchParams({ client_id: WEB.key })}`);
  assert.equal(titleOf(ask), "Sign out", ask.body);
  const done = await b.post("/oidc/session/end/confirm", { xsrf: xsrfOf(ask.body), logout: "yes" });
  assert.equal(done.statusCode, 303, done.body);
  assert.equal((await sessionRow(org, s3)).revoked_reason, "rp_logout");
  await grantEnded(third, "after the sign-out");
});

test("F1b: another person signing in on the pages ends the first person's session and grants; the same authorization request is made once more, without login, and ends with a code for the second person", async () => {
  const a = await createOrg(P, sentP, { slug: "fx-sw-a", mfaRequired: false });
  const { org: bee, owner } = await orgWithEnrolledOwner(P, sentP, "fx-sw-b", { mfaRequired: false });
  await grantWeb(a);
  await grantWeb(bee);
  const br = new Browser(P as never, ISSUER);
  const aTokens = await tokensFor(P as never, ISSUER, web(), await br.signIn(web(), who(a), OFFLINE));
  const sA = await sessionOf(br);

  // The second person signs in with the password and the second factor.
  const over = { scope: "openid offline_access", prompt: "login consent", max_age: "600", ui_locales: "en", login_hint: owner.email };
  const { uid, page } = await br.interaction(web(), over);
  const pw = await br.post(`/interaction/${uid}/login`, { csrf: csrfOf(page), org: bee.slug, email: owner.email, password: owner.password });
  assert.equal(titleOf(pw), "Second factor", pw.body);
  const signedIn = await br.post(`/interaction/${uid}/mfa`, { csrf: csrfOf(pw), org: bee.slug, code: freshCode(owner.secret) });
  const sB = await sessionOf(br);
  assert.notEqual(sB, sA);
  await replacedOnRecord(a, sA, "another person signed in");
  await grantEnded(aTokens, "the first person's product");

  // The same request once more, every parameter kept but login.
  assert.equal(signedIn.statusCode, 303, signedIn.body);
  const again = new URL(String(signedIn.headers.location), ISSUER);
  assert.equal(again.origin + again.pathname, `${ISSUER}/oidc/auth`);
  const expected = new URLSearchParams(br.authUrl(web(), over).split("?")[1]);
  expected.set("prompt", "consent");
  assert.deepEqual([...again.searchParams].sort(), [...expected].sort());

  // It needs no page and no question: the pages finish it at once, and the code is the second person's.
  const toPages = await br.get(br.local(signedIn.headers.location));
  assert.equal(toPages.statusCode, 303, toPages.body);
  assert.match(String(toPages.headers.location), /^\/interaction\/[A-Za-z0-9_-]+$/);
  const finished = await br.get(br.local(toPages.headers.location));
  assert.equal(finished.statusCode, 303, `no page: ${titleOf(finished)}`);
  const bTokens = await tokensFor(P as never, ISSUER, web(), codeOf(await br.resume(finished), web()));
  const claims = await claimsOf(bTokens);
  assert.equal(claims.sub, owner.userId);
  assert.equal(claims.auth_time, Math.floor((await sessionRow(bee, sB)).auth_time.getTime() / 1000), "auth_time is the new sign-in's");
  assert.ok(bTokens.refresh_token, "the request was the same: offline_access with consent");
  assert.equal(await sessionOf(br), sB, "the second person's session stays");
});

test("F1: a confirmed sign-out ends the service session behind the library's session, also when the browser's cookie names another one", async () => {
  // RP-initiated logout. The browser then gets another session of the same person from the
  // service's own sign-in: its cookie names that one, the library's session still belongs to the first.
  const org = await createOrg(P, sentP, { slug: "fx-out", mfaRequired: false });
  await grantWeb(org);
  const b = new Browser(P as never, ISSUER);
  const t = await tokensFor(P as never, ISSUER, web(), await b.signIn(web(), who(org), OFFLINE));
  const s1 = await sessionOf(b);
  const s0 = await loginSession(P, org.slug, org.ownerEmail, org.ownerPassword);
  b.jar.set(COOKIE, s0.cookie);
  const ask = await b.get(`/oidc/session/end?${new URLSearchParams({ client_id: WEB.key })}`);
  const done = await b.post("/oidc/session/end/confirm", { xsrf: xsrfOf(ask.body), logout: "yes" });
  assert.equal(done.statusCode, 303, done.body);
  assert.equal((await sessionRow(org, s1)).revoked_reason, "rp_logout", "the session behind the library's");
  assert.equal((await sessionRow(org, s0.sessionId)).revoked_reason, "rp_logout", "the browser's own");
  await grantEnded(t, "after the sign-out");

  // "Someone else is signed in to this browser. Sign them out?" The second person signed in with
  // the service's own sign-in, so the library still has the first person's session.
  const a = await createOrg(P, sentP, { slug: "fx-q-a", mfaRequired: false });
  const bee = await createOrg(P, sentP, { slug: "fx-q-b", mfaRequired: false });
  await grantWeb(a);
  await grantWeb(bee);
  const br = new Browser(P as never, ISSUER);
  const aTokens = await tokensFor(P as never, ISSUER, web(), await br.signIn(web(), who(a), OFFLINE));
  const sA = await sessionOf(br);
  const sB = await loginSession(P, bee.slug, bee.ownerEmail, bee.ownerPassword);
  br.jar.set(COOKIE, sB.cookie);
  const { page } = await br.interaction(web());
  const question = await br.resume(page);
  assert.match(question.body, /Someone else is signed in to this browser\. Sign them out to go on\?/);
  assert.equal(titleOf(question), "Sign out");
  assert.doesNotMatch(question.body, /<script/i, "a page with a button, no script");
  const confirmed = await br.post("/oidc/session/end/confirm", { xsrf: xsrfOf(question.body), logout: "yes" });
  assert.equal(confirmed.statusCode, 303, confirmed.body);
  const code = codeOf(await br.resume(confirmed), web());
  assert.equal((await claimsOf(await tokensFor(P as never, ISSUER, web(), code))).sub, sB.userId);
  assert.equal((await sessionRow(a, sA)).revoked_reason, "rp_logout", "the first person's session, behind the library's");
  await grantEnded(aTokens, "the first person's product");
  assert.equal((await sessionRow(bee, sB.sessionId)).revoked_reason, null, "the second person's session stays");
});

// ---------- F3: refresh and userinfo apply the organisation's policy, as authorization does ----------

test("F3: once a second factor is required, refresh and userinfo give a user without one nothing; a user with one keeps them", async () => {
  // Under the organisation's policy.
  const org = await createOrg(P, sentP, { slug: "fx-pol", mfaRequired: false });
  await grantWeb(org);
  const b = new Browser(P as never, ISSUER);
  const first = await tokensFor(P as never, ISSUER, web(), await b.signIn(web(), who(org), OFFLINE));
  const allowed = await refresh(first.refresh_token!);
  assert.equal(allowed.statusCode, 200, allowed.body);
  const t = allowed.json() as Tokens;
  assert.equal((await userinfo(P as never, ISSUER, t.access_token)).statusCode, 200, "before the policy changes");

  await setMfaRequired(org.tenantId, true);
  assert.equal((await whoAmI(P, b.jar.get(COOKIE)!)).scope, "enroll_only", "the routes treat the session as enroll_only");
  const refused = await refresh(t.refresh_token!);
  assert.equal(refused.statusCode, 400, refused.body);
  assert.equal(refused.json().error, "invalid_grant");
  assert.equal((await userinfo(P as never, ISSUER, t.access_token)).statusCode, 401, "userinfo");

  // For one account that must set up a second factor (after an owner recovery), the same.
  const org2 = await createOrg(P, sentP, { slug: "fx-acct", mfaRequired: false });
  await grantWeb(org2);
  const t2 = await tokensFor(P as never, ISSUER, web(), await new Browser(P as never, ISSUER).signIn(web(), who(org2), OFFLINE));
  await rows(org2.tenantId, "UPDATE users SET mfa_enrollment_required_at = now() WHERE tenant_id = $1 AND email = $2",
    [org2.tenantId, org2.ownerEmail]);
  assert.equal((await refresh(t2.refresh_token!)).statusCode, 400, "refresh, account must enroll");
  assert.equal((await userinfo(P as never, ISSUER, t2.access_token)).statusCode, 401, "userinfo, account must enroll");

  // A user who has a second factor and signed in with it keeps both under the same policy.
  const { org: org3, owner } = await orgWithEnrolledOwner(P, sentP, "fx-held", { mfaRequired: true });
  await grantWeb(org3);
  const kept = await refresh((await signInWithFactor(new Browser(P as never, ISSUER), org3, owner)).refresh_token!);
  assert.equal(kept.statusCode, 200, kept.body);
  assert.equal((await userinfo(P as never, ISSUER, (kept.json() as Tokens).access_token)).statusCode, 200);
});

// ---------- F4: a refreshed ID token never claims a factor the user no longer has ----------

test("F4: when the second factor used at sign-in is removed, the next refresh fails, and the next product sign-in says what is left", async () => {
  const { org, owner } = await orgWithEnrolledOwner(P, sentP, "fx-acr", { mfaRequired: false });
  await grantWeb(org);
  const b = new Browser(P as never, ISSUER);
  const t = await signInWithFactor(b, org, owner);
  assert.equal((await claimsOf(t)).acr, "urn:whh:acr:mfa");
  const held = await refresh(t.refresh_token!);
  assert.equal(held.statusCode, 200, held.body);
  const heldTokens = held.json() as Tokens;
  assert.deepEqual((await claimsOf(heldTokens)).amr, ["pwd", "otp", "mfa"], "while the factor is held");

  // The person removes their only second factor, from this same session (just signed in with it).
  const s = await whoAmI(P, b.jar.get(COOKIE)!);
  const del = await P.inject({ method: "DELETE", url: "/me/mfa", headers: { cookie: `${COOKIE}=${s.cookie}`, origin: ORIGIN, "x-csrf-token": s.csrf } });
  assert.equal(del.statusCode, 204, del.body);

  const refused = await refresh(heldTokens.refresh_token!);
  assert.equal(refused.statusCode, 400, refused.body);
  assert.equal(refused.json().error, "invalid_grant");

  // The browser is still signed in to the service. Its next product sign-in needs no page and
  // says what the session has now: the password only.
  const next = await claimsOf(await tokensFor(P as never, ISSUER, web(), await b.silent(web())));
  assert.equal(next.acr, "urn:whh:acr:pwd");
  assert.deepEqual(next.amr, ["pwd"]);
});
