// Stage 4a, Phase 0: fixes F1 to F4 of the Stage 3 review (docs/stage-4a-prompt.md), each test
// built from the reviewer's proof. F5 is in stage4a.fixes.test.ts. Real PostgreSQL, the real
// sign-in library, nothing mocked.
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { runAppCommand } from "../src/cli/applications.ts";
import { runKeysCommand } from "../src/cli/keys.ts";
import { pool } from "../src/db/tenant-db.ts";
import { createDummyHash, loadBlocklist } from "../src/security/passwords.ts";
import { createOrg, setMfaRequired, testConfig, whoAmI, ORIGIN, type Org, type SentMail } from "./helpers.ts";
import { closeApps, freshCode, makeApp, orgWithEnrolledOwner, rows, userIdByEmail } from "./stage2.helpers.ts";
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

type App = Awaited<ReturnType<typeof makeApp>>["app"];
let P: App;
let sentP: SentMail[];

before(async () => {
  await runKeysCommand(["init"], cfg);
  const lines = await runAppCommand(["create", "--key", WEB.key, "--name", "Fixes", "--type", "web", "--redirect-uri", WEB.redirect], cfg);
  webSecret = /: ([A-Za-z0-9_-]{43})$/.exec(lines.find((l) => /secret/i.test(l)) ?? "")?.[1] ?? "";
  assert.ok(webSecret, "the application's secret");
  await runAppCommand(["role", "add", "--app", WEB.key, "--role", "viewer"], cfg);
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
