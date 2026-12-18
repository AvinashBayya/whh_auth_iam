// Stage 3 acceptance tests (docs/api/stage-3-contract.md section 12), real PostgreSQL, nothing
// mocked. The numbers are the contract's. They are added with the build item that makes them
// provable; where one is only partly provable so far, the rest is added with its item and says so.
//
// Build item 4 (the provider wiring): 1, 3 (without a code: the wrong verifier comes with item 6),
// 4, 7, and decision D-2.
// Build item 6 (entitlement, roles and claims): 3 and 7 completed, 5, 6, 9, 10, 11, 12, 13, 14,
// 15, 16, 21. Their apps come from stage2.helpers.ts's makeApp(): a clock the tests move, and the
// log of every request kept for the scans of tests 31 and 32. Where the library reads the system
// clock, the tests move stored timestamps; nothing sleeps.
// Build item 7 (the tenant API for product roles): 17, and 18 as far as the next authorization
// (the refresh comes with item 8).
// Build item 8 (refresh and logout): 8 (its audit event comes with item 9), 18 completed, 22, 23,
// and the refresh's effect on the service session's idle expiry.
// Build item 9 (the event catalogue and the protocol's audit): 31 (with the audit event of 8),
// and 28, which stays the last test of the file: it reads everything the run wrote.
// Build item 10 (the audit read API and export): 29, 30.
import { test, after, before } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtemp, readdir, readFile, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import pg from "pg";
import type { AppConfig } from "../../../packages/core/src/config.ts";
import { buildApp } from "../src/app.ts";
import { runAppCommand } from "../src/cli/applications.ts";
import { runKeysCommand } from "../src/cli/keys.ts";
import { runAuditExport } from "../src/cli/audit.ts";
import { LINE_FIELDS, verifyExport, verifyMessage } from "../src/audit/export-format.ts";
import { AUDIT_CATALOGUE } from "../src/audit/catalogue.ts";
import { pool } from "../src/db/tenant-db.ts";
import { createDummyHash, loadBlocklist } from "../src/security/passwords.ts";
import { addUser, createOrg, json, loginSession, testConfig, whoAmI, type Org, type SentMail } from "./helpers.ts";
import {
  advance, auditOf, capturedLogs, clock, closeApps, codeFor, colleague, countAudit, expectError, freshCode, hasAudit, makeApp, mfaLogin,
  orgWithEnrolledOwner, rows, sess, stepUp, userIdByEmail, userRow, wrongCode, type Shared,
} from "./stage2.helpers.ts";
import {
  Browser, BROWSER_ACCEPT, CODE_FAILED, csrfOf, codeOf, errorOf, LOGIN_FAILED, readIdToken, redeem, sha256, titleOf, tokenRequest as clientTokenRequest, tokensFor,
  userinfo, VERIFIER, type Client, type Person, type Tokens,
} from "./stage3.browser.ts";

// The owner role on the test database: the operator commands' MIGRATION_DATABASE_URL.
const appUrl = new URL(process.env.DATABASE_URL ?? "postgres://iam_app:iam_app_dev@127.0.0.1:5433/iam_test");
const ownerUrl = new URL(process.env.IAM_TEST_OWNER_URL ?? `postgres://iam_owner:iam_owner_dev@127.0.0.1:${appUrl.port}/postgres`);
ownerUrl.pathname = appUrl.pathname;
const cfg: AppConfig = testConfig({ MIGRATION_DATABASE_URL: ownerUrl.toString() });
const ISSUER = cfg.origins.app;
const HOST = { host: new URL(ISSUER).host };

const owner = new pg.Client({ connectionString: ownerUrl.toString() });
type App = Awaited<ReturnType<typeof buildApp>>;
const apps: App[] = [];
/** An app built now: it reads the signing keys as they are at this moment, as a restarted server does. */
async function startApp(): Promise<App> {
  const app = await buildApp({ config: cfg });
  apps.push(app);
  return app;
}

const WEB = { key: "shop-web", redirect: "https://shop.example.test/cb", postLogout: "https://shop.example.test/bye" };
const PUB = { key: "shop-spa", redirect: "http://localhost:4100/cb" };
let webSecret = "";
let A: App;

before(async () => {
  await owner.connect();
  await runKeysCommand(["init"], cfg);
  const lines = await runAppCommand(["create", "--key", WEB.key, "--name", "Shop", "--type", "web", "--redirect-uri", WEB.redirect, "--post-logout-uri", WEB.postLogout], cfg);
  webSecret = /: ([A-Za-z0-9_-]{43})$/.exec(lines.find((l) => /secret/i.test(l)) ?? "")?.[1] ?? "";
  assert.ok(webSecret, "the secret was printed once");
  await runAppCommand(["create", "--key", PUB.key, "--name", "Shop app", "--type", "public", "--redirect-uri", PUB.redirect], cfg);
  A = await startApp();
});
// The apps of build item 6 onwards (makeApp()), closed before the pool ends.
after(async () => { await closeApps(); });
after(async () => {
  for (const app of apps) await app.close();
  await owner.end();
  await pool.end();
});

const CHALLENGE = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"; // RFC 7636 appendix B
const authParams = (over: Record<string, string | undefined> = {}): Record<string, string> => {
  const all: Record<string, string | undefined> = {
    client_id: WEB.key, redirect_uri: WEB.redirect, response_type: "code", scope: "openid",
    code_challenge: CHALLENGE, code_challenge_method: "S256", state: "state-1", nonce: "nonce-1", ...over,
  };
  return Object.fromEntries(Object.entries(all).filter((e): e is [string, string] => e[1] !== undefined));
};
const authorize = (app: App, over: Record<string, string | undefined> = {}) =>
  app.inject({ method: "GET", url: `/oidc/auth?${new URLSearchParams(authParams(over))}`, headers: HOST });
const basic = (id: string, secret: string) => `Basic ${Buffer.from(`${encodeURIComponent(id)}:${encodeURIComponent(secret)}`).toString("base64")}`;
const tokenRequest = (app: App, form: Record<string, string>, auth = basic(WEB.key, webSecret)) =>
  app.inject({
    method: "POST", url: "/oidc/token",
    headers: { ...HOST, authorization: auth, "content-type": "application/x-www-form-urlencoded" },
    payload: new URLSearchParams(form).toString(),
  });

/** The query or fragment parameters of a redirect to the registered address. */
function redirectParams(location: string, registered: string): URLSearchParams {
  assert.ok(location.startsWith(`${registered}?`) || location.startsWith(`${registered}#`), `redirected to ${location}`);
  return new URLSearchParams(location.slice(registered.length + 1));
}
/** The browser was sent to the registered address with an error and without a code. */
function refusedToRegistered(res: Awaited<ReturnType<App["inject"]>>, error: string): void {
  assert.equal(res.statusCode, 303, res.body);
  const p = redirectParams(String(res.headers.location), WEB.redirect);
  assert.equal(p.get("error"), error, String(res.headers.location));
  assert.equal(p.get("code"), null);
  assert.equal(p.get("state"), "state-1");
  assert.equal(p.get("iss"), ISSUER);
}
/** The plain error page: the browser is sent nowhere. */
function errorPageShown(res: Awaited<ReturnType<App["inject"]>>): void {
  assert.equal(res.statusCode, 400, res.body);
  assert.equal(res.headers.location, undefined);
  assert.match(String(res.headers["content-type"]), /^text\/html/);
  assert.match(res.body, /<title>Sign-in error<\/title>/);
  assert.doesNotMatch(res.body, /<script/i);
}

test("1. discovery and the published keys are correct; the issuer is the setting; nothing that is off is advertised", async () => {
  const res = await A.inject({ method: "GET", url: "/.well-known/openid-configuration", headers: HOST });
  assert.equal(res.statusCode, 200);
  assert.equal(res.headers["cache-control"], "no-store");
  const d = res.json() as Record<string, unknown>;
  // Exactly these fields: nothing of a feature that is off (registration, introspection, revocation,
  // pushed requests, device flow, back-channel, DPoP, request objects, mTLS, …).
  assert.deepEqual(Object.keys(d).sort(), [
    "acr_values_supported", "authorization_endpoint", "authorization_response_iss_parameter_supported", "claim_types_supported",
    "claims_parameter_supported", "claims_supported", "code_challenge_methods_supported", "end_session_endpoint",
    "grant_types_supported", "id_token_signing_alg_values_supported", "issuer", "jwks_uri", "request_uri_parameter_supported",
    "response_modes_supported", "response_types_supported", "scopes_supported", "subject_types_supported", "token_endpoint",
    "token_endpoint_auth_methods_supported", "userinfo_endpoint",
  ]);
  assert.equal(d.issuer, ISSUER);
  assert.equal(d.authorization_endpoint, `${ISSUER}/oidc/auth`);
  assert.equal(d.token_endpoint, `${ISSUER}/oidc/token`);
  assert.equal(d.userinfo_endpoint, `${ISSUER}/oidc/userinfo`);
  assert.equal(d.jwks_uri, `${ISSUER}/oidc/jwks`);
  assert.equal(d.end_session_endpoint, `${ISSUER}/oidc/session/end`);
  assert.deepEqual(d.response_types_supported, ["code"]);
  assert.deepEqual(d.response_modes_supported, ["query"], "decision D-2");
  assert.deepEqual(d.grant_types_supported, ["authorization_code", "refresh_token"]);
  assert.deepEqual(d.code_challenge_methods_supported, ["S256"]);
  assert.deepEqual(d.token_endpoint_auth_methods_supported, ["client_secret_basic", "none"]);
  assert.deepEqual(d.scopes_supported, ["openid", "profile", "email", "offline_access"]);
  assert.deepEqual(d.acr_values_supported, ["urn:whh:acr:pwd", "urn:whh:acr:mfa"]);
  assert.deepEqual(d.id_token_signing_alg_values_supported, ["RS256"]);
  assert.deepEqual(d.subject_types_supported, ["public"]);
  assert.deepEqual((d.claims_supported as string[]).toSorted(),
    ["acr", "amr", "auth_time", "email", "email_verified", "iss", "name", "org_id", "org_slug", "roles", "sid", "sub"]);
  assert.deepEqual(d.claim_types_supported, ["normal"]);
  assert.equal(d.claims_parameter_supported, false);
  assert.equal(d.request_uri_parameter_supported, false);
  assert.equal(d.authorization_response_iss_parameter_supported, true);
  for (const [name, value] of Object.entries(d)) {
    if (typeof value === "string" && value.startsWith("http")) assert.ok(value.startsWith(`${ISSUER}/`) || value === ISSUER, `${name} starts with the issuer`);
  }

  // The published keys: the active key, then the next one, public parts only.
  type Row = { kid: string; state: string };
  const rows = async () => (await owner.query<Row>("SELECT kid, state FROM signing_keys ORDER BY CASE state WHEN 'active' THEN 0 WHEN 'next' THEN 1 ELSE 2 END, created_at DESC")).rows;
  const published = async (app: App): Promise<Array<Record<string, unknown>>> => {
    const r = await app.inject({ method: "GET", url: "/oidc/jwks", headers: HOST });
    assert.equal(r.statusCode, 200);
    assert.equal(r.headers["cache-control"], "no-store");
    const keys = (r.json() as { keys: Array<Record<string, unknown>> }).keys;
    for (const k of keys) assert.deepEqual(Object.keys(k).sort(), ["alg", "e", "kid", "kty", "n", "use"], "public parts only");
    for (const k of keys) assert.deepEqual([k.kty, k.alg, k.use, k.e], ["RSA", "RS256", "sig", "AQAB"]);
    return keys;
  };
  const first = await rows();
  assert.deepEqual(first.map((r) => r.state), ["active", "next"]);
  assert.deepEqual((await published(A)).map((k) => k.kid), first.map((r) => r.kid));

  // After a rotation, a restarted server publishes the new active key, the new next key and the
  // retired one; 24 hours later (the stored time moved, not waited for) the retired key is gone.
  await runKeysCommand(["rotate"], cfg);
  const second = await rows();
  assert.deepEqual(second.map((r) => r.state), ["active", "next", "retired"]);
  assert.equal(second[0]!.kid, first[1]!.kid, "the next key became the active one");
  assert.equal(second[2]!.kid, first[0]!.kid, "the active key was retired");
  assert.deepEqual((await published(await startApp())).map((k) => k.kid), second.map((r) => r.kid));
  await owner.query("UPDATE signing_keys SET published_until = now() - interval '1 second' WHERE state = 'retired'");
  assert.deepEqual((await published(await startApp())).map((k) => k.kid), second.slice(0, 2).map((r) => r.kid));
  // A server that has not been restarted still publishes what it read at start.
  assert.deepEqual((await published(A)).map((k) => k.kid), first.map((r) => r.kid));
});

test("3. PKCE: a request without a challenge or with method plain is refused (the wrong verifier: build item 6)", async () => {
  // The exact request with S256 is accepted and goes to the sign-in page.
  const ok = await authorize(A);
  assert.equal(ok.statusCode, 303);
  assert.match(String(ok.headers.location), /^\/interaction\/[A-Za-z0-9_-]+$/);

  refusedToRegistered(await authorize(A, { code_challenge: undefined, code_challenge_method: undefined }), "invalid_request");
  refusedToRegistered(await authorize(A, { code_challenge_method: undefined }), "invalid_request");
  refusedToRegistered(await authorize(A, { code_challenge_method: "plain" }), "invalid_request");
  refusedToRegistered(await authorize(A, { code_challenge_method: "plain", code_challenge: "a".repeat(43) }), "invalid_request");
  refusedToRegistered(await authorize(A, { code_challenge: undefined }), "invalid_request");
  // A public application too: PKCE is required for every client.
  const pub = await authorize(A, { client_id: PUB.key, redirect_uri: PUB.redirect, code_challenge: undefined, code_challenge_method: undefined });
  assert.equal(pub.statusCode, 303);
  assert.equal(redirectParams(String(pub.headers.location), PUB.redirect).get("error"), "invalid_request");
});

test("4. redirect address: every variant of the registered one is refused and the browser is never sent to it", async () => {
  const variants = [
    "https://shop.example.test/cb/extra",          // extra path
    "https://shop.example.test/cb?next=1",         // extra query
    "https://SHOP.example.test/cb",                // other case (host)
    "https://shop.example.test/CB",                // other case (path)
    "http://shop.example.test/cb",                 // other scheme
    "https://shop.example.test/cb/",               // trailing slash
    "https://shop.example.test@evil.example/cb",   // the userinfo trick
    "https://shop.example.test.evil.example/cb",   // a look-alike host
    "https://evil.shop.example.test/cb",           // another subdomain
    "https://shop.example.test:8443/cb",           // another port
    "https://evil.example/cb",                     // not registered at all
    "https://shop.example.test/cb#x",              // a fragment
    PUB.redirect,                                  // another application's address
  ];
  for (const redirect_uri of variants) {
    const res = await authorize(A, { redirect_uri });
    errorPageShown(res);
    assert.ok(!res.body.includes("evil"), `${redirect_uri}: the page does not repeat the address`);
  }
  // No redirect_uri at all: it is always required, even with one registered address.
  errorPageShown(await authorize(A, { redirect_uri: undefined }));
  // An unknown client: the error page, never a redirect.
  errorPageShown(await authorize(A, { client_id: "no-such-app" }));
  // The registered address, exactly, is accepted.
  assert.equal((await authorize(A)).statusCode, 303);
});

test("7. every flow, grant and parameter that is off is refused; the registration endpoint does not exist", async () => {
  // Response types other than code (implicit, hybrid, none): no code, no token, refused.
  for (const response_type of ["token", "id_token", "id_token token", "code id_token", "code token", "code id_token token", "none"]) {
    const res = await authorize(A, { response_type });
    assert.equal(res.statusCode, 303, `${response_type}: ${res.body}`);
    const p = redirectParams(String(res.headers.location), WEB.redirect);
    assert.ok(p.get("error"), `${response_type} was refused`);
    for (const issued of ["code", "access_token", "id_token"]) assert.equal(p.get(issued), null, `${response_type}: no ${issued}`);
  }
  // Parameters that are off.
  refusedToRegistered(await authorize(A, { request: "eyJhbGciOiJub25lIn0.e30." }), "request_not_supported");
  refusedToRegistered(await authorize(A, { request_uri: "https://evil.example/request" }), "request_uri_not_supported");
  refusedToRegistered(await authorize(A, { registration: "{}" }), "registration_not_supported");
  // A scope that is not one of the four is ignored, as OpenID Connect Core 3.1.2.1 says, not
  // refused; it is never granted (checked on the token with build item 6).
  const extraScope = await authorize(A, { scope: "openid admin" });
  assert.equal(extraScope.statusCode, 303);
  assert.match(String(extraScope.headers.location), /^\/interaction\//);

  // Grants that are off, with a correctly authenticated client.
  for (const grant_type of [
    "password", "client_credentials", "implicit",
    "urn:ietf:params:oauth:grant-type:device_code",
    "urn:ietf:params:oauth:grant-type:token-exchange",
    "urn:ietf:params:oauth:grant-type:jwt-bearer",
    "urn:ietf:params:oauth:grant-type:saml2-bearer",
    "urn:openid:params:grant-type:ciba",
  ]) {
    const res = await tokenRequest(A, { grant_type, username: "a@b.test", password: "x", scope: "openid" });
    assert.equal(res.statusCode, 400, `${grant_type}: ${res.body}`);
    assert.equal(res.json().error, "unsupported_grant_type", grant_type);
    assert.equal(res.json().access_token, undefined);
  }

  // Endpoints that do not exist: registration, introspection, revocation, pushed requests, device
  // authorization, back-channel authentication, the library's default addresses.
  for (const url of ["/oidc/reg", "/oidc/reg/shop-web", "/oidc/token/introspection", "/oidc/token/revocation", "/oidc/request",
    "/oidc/device/auth", "/oidc/device", "/oidc/backchannel", "/oidc/challenge", "/oidc/credential", "/oidc/me", "/oidc/session",
    "/reg", "/token", "/auth", "/jwks", "/session/end"]) {
    for (const method of ["GET", "POST"] as const) {
      const res = await A.inject({ method, url, headers: { ...HOST, "content-type": "application/json" }, ...(method === "POST" ? { payload: "{}" } : {}) });
      assert.equal(res.statusCode, 404, `${method} ${url}`);
      assert.equal(res.json().error.code, "not_found", `${method} ${url}`);
    }
  }
});

test("D-2: response_mode form_post and fragment are refused for every application", async () => {
  // fragment: the error goes back to the registered address; no code.
  const fragment = await authorize(A, { response_mode: "fragment" });
  assert.equal(fragment.statusCode, 303);
  const loc = String(fragment.headers.location);
  assert.ok(loc.startsWith(`${WEB.redirect}#`), loc);
  const p = new URLSearchParams(loc.slice(WEB.redirect.length + 1));
  assert.equal(p.get("error"), "invalid_request");
  assert.equal(p.get("code"), null);

  // form_post: the library delivers the same error in the mode that was asked for; no code. (Its
  // page submits itself with an inline script, which the service's Content-Security-Policy does
  // not allow: recorded in the contract, section 16.)
  const formPost = await authorize(A, { response_mode: "form_post" });
  assert.equal(formPost.statusCode, 400);
  assert.match(formPost.body, /<input type="hidden" name="error" value="invalid_request"\/>/);
  assert.doesNotMatch(formPost.body, /name="code"/);
  assert.equal(formPost.headers["content-security-policy"], "default-src 'self'; frame-ancestors 'none'");

  // The same for a public application, and query is accepted.
  for (const response_mode of ["form_post", "fragment"]) {
    const res = await authorize(A, { client_id: PUB.key, redirect_uri: PUB.redirect, response_mode });
    assert.ok(res.statusCode === 303 || res.statusCode === 400, res.body);
    assert.ok(!String(res.headers.location ?? "").includes("code="));
    assert.doesNotMatch(res.body, /name="code"/);
  }
  const query = await authorize(A, { response_mode: "query" });
  assert.equal(query.statusCode, 303);
  assert.match(String(query.headers.location), /^\/interaction\//);
});

// ------------------------------------------------------------------------------------------
// Build item 6: tokens, claims, entitlement and roles
// ------------------------------------------------------------------------------------------

// Limits high enough that only the tests about a limit trip one (tests 14 and 35 build their own).
const ROOMY_OIDC = {
  MIGRATION_DATABASE_URL: ownerUrl.toString(),
  RL_OIDC_AUTHORIZE_PER_IP_PER_MIN: "6000", RL_OIDC_AUTHORIZE_PER_CLIENT_PER_MIN: "6000",
  RL_OIDC_TOKEN_PER_IP_PER_MIN: "6000", RL_OIDC_TOKEN_PER_CLIENT_PER_MIN: "6000",
};
const STRICT = { key: "acc-strict", redirect: "https://payroll.example.test/cb" };
let strictSecret = "";
let shared: Shared;
let P: App;
let sentP: SentMail[];
let one: Org; // no second factor required; the owner has none
let oneMember = { email: "m1@acc-one.test", password: "" };
let two: Awaited<ReturnType<typeof orgWithEnrolledOwner>>; // the owner has an authenticator app
let three: Org; // the organisation requires a second factor; the owner has none (enroll_only)
let bee: Org; // another organisation

const web = (): Client => ({ key: WEB.key, redirect: WEB.redirect, secret: webSecret });
const pub = (): Client => ({ key: PUB.key, redirect: PUB.redirect });
const strict = (): Client => ({ key: STRICT.key, redirect: STRICT.redirect, secret: strictSecret });
const who = (org: Org, email = org.ownerEmail, password = org.ownerPassword): Person => ({ org: org.slug, email, password });
const browser = (app: App = P) => new Browser(app as never, ISSUER);

/** The owner role, inside one transaction, with the organisation set when given (row level security). */
async function asOwner(sql: string, params: unknown[] = [], tenantId?: string): Promise<void> {
  await owner.query("BEGIN");
  try {
    if (tenantId) await owner.query("SELECT set_config('app.tenant_id', $1, true)", [tenantId]);
    await owner.query(sql, params);
    await owner.query("COMMIT");
  } catch (err) {
    await owner.query("ROLLBACK");
    throw err;
  }
}

async function enableAll(org: Org): Promise<void> {
  for (const key of [WEB.key, PUB.key, STRICT.key]) await runAppCommand(["enable", "--slug", org.slug, "--app", key], cfg);
}
async function grant(org: Org, email: string, appKey: string, roles: string[]): Promise<void> {
  const userId = await userIdByEmail(org.tenantId, email);
  for (const role of roles) {
    await rows(org.tenantId,
      `INSERT INTO user_application_roles (tenant_id, user_id, application_id, role_key)
       SELECT $1, $2, id, $4 FROM applications WHERE key = $3`, [org.tenantId, userId, appKey, role]);
  }
}
/** A new organisation with every application enabled and the owner given `member`-like roles in each. */
async function newOrg(app: App, sent: SentMail[], slug: string, mfaRequired = false): Promise<Org> {
  const org = await createOrg(app, sent, { slug, mfaRequired });
  await enableAll(org);
  await grant(org, org.ownerEmail, WEB.key, ["viewer"]);
  await grant(org, org.ownerEmail, PUB.key, ["member"]);
  await grant(org, org.ownerEmail, STRICT.key, ["member"]);
  return org;
}
async function idOf(c: Client, code: string, app: App = P) {
  const tokens = await tokensFor(app as never, ISSUER, c, code);
  const { kid, claims } = await readIdToken(app as never, ISSUER, tokens.id_token);
  return { tokens, kid, claims };
}
/** Enrollment on the pages, from the enrollment page of `uid`; returns the answer to Continue. */
async function enrollOnPages(b: Browser, uid: string, csrf: string) {
  const start = await b.post(`/interaction/${uid}/enroll/start`, { csrf });
  const secret = /<p class="secret">([A-Z2-7]+)<\/p>/.exec(start.body)?.[1];
  assert.ok(secret, start.body);
  const confirmed = await b.post(`/interaction/${uid}/enroll/confirm`, { csrf, code: freshCode(secret) });
  assert.equal(titleOf(confirmed), "Your recovery codes", confirmed.body);
  return { secret, cont: await b.post(`/interaction/${uid}/continue`, { csrf }) };
}
/** Continue answered either by the end of the interaction or by the same request made again. */
async function codeAfterContinue(b: Browser, cont: Awaited<ReturnType<Browser["get"]>>, c: Client): Promise<string> {
  let res = await b.resume(cont);
  if (res.statusCode === 303 && String(res.headers.location).startsWith("/interaction/")) res = await b.resume(await b.get(b.local(res.headers.location)));
  return codeOf(res, c);
}

test("set-up (build item 6): organisations, the applications enabled, role keys", async () => {
  shared = { blocklist: loadBlocklist(), dummyHash: await createDummyHash(cfg.argon2) };
  const lines = await runAppCommand(["create", "--key", STRICT.key, "--name", "Payroll", "--type", "web", "--redirect-uri", STRICT.redirect, "--require-mfa"], cfg);
  strictSecret = /: ([A-Za-z0-9_-]{43})$/.exec(lines.find((l) => /secret/i.test(l)) ?? "")?.[1] ?? "";
  assert.ok(strictSecret);
  for (const [key, role] of [[WEB.key, "editor"], [WEB.key, "viewer"], [PUB.key, "member"], [STRICT.key, "member"]] as const) {
    await runAppCommand(["role", "add", "--app", key, "--role", role], cfg);
  }
  ({ app: P, sent: sentP } = await makeApp(shared, ROOMY_OIDC));

  one = await createOrg(P, sentP, { slug: "acc-one", mfaRequired: false });
  await enableAll(one);
  // Given in this order; the claim is sorted.
  await grant(one, one.ownerEmail, WEB.key, ["viewer", "editor"]);
  await grant(one, one.ownerEmail, PUB.key, ["member"]);
  await grant(one, one.ownerEmail, STRICT.key, ["member"]);
  const oneOwner = await loginSession(P, one.slug, one.ownerEmail, one.ownerPassword);
  oneMember = { email: "m1@acc-one.test", password: "a-member-passphrase-of-some-length" };
  await addUser(P, sentP, oneOwner, one.slug, oneMember.email, "member", oneMember.password);
  await grant(one, oneMember.email, PUB.key, ["member"]); // and no role in WEB

  two = await orgWithEnrolledOwner(P, sentP, "acc-two", { mfaRequired: false });
  await enableAll(two.org);
  await grant(two.org, two.org.ownerEmail, WEB.key, ["editor"]);
  await grant(two.org, two.org.ownerEmail, STRICT.key, ["member"]);

  three = await newOrg(P, sentP, "acc-three", true);
  bee = await newOrg(P, sentP, "acc-bee");
});

test("3 (build item 6). PKCE: a wrong or missing verifier is refused at the token endpoint", async () => {
  const b = browser();
  const wrong = await redeem(P as never, ISSUER, web(), await b.signIn(web(), who(one)), "a".repeat(43));
  assert.equal(wrong.statusCode, 400, wrong.body);
  assert.equal(wrong.json().error, "invalid_grant");
  const missing = await redeem(P as never, ISSUER, web(), await b.silent(web()), "");
  assert.equal(missing.statusCode, 400, missing.body);
  assert.ok(["invalid_grant", "invalid_request"].includes(missing.json().error), missing.body);
  // The right verifier, for comparison.
  assert.equal((await redeem(P as never, ISSUER, web(), await b.silent(web()), VERIFIER)).statusCode, 200);
});

test("7 (build item 6). a scope that is not one of the four is never granted", async () => {
  const b = browser();
  const { tokens } = await idOf(web(), await b.signIn(web(), who(one), { scope: "openid admin email" }));
  assert.deepEqual(tokens.scope.split(" ").sort(), ["email", "openid"]);
});

test("5. a code works once; a second use fails and revokes the first use's tokens; of 16 concurrent redemptions exactly one succeeds", async () => {
  const b = browser();
  const code = await b.signIn(web(), who(one));
  const first = await tokensFor(P as never, ISSUER, web(), code);
  assert.equal((await userinfo(P as never, ISSUER, first.access_token)).statusCode, 200);
  const second = await redeem(P as never, ISSUER, web(), code);
  assert.equal(second.statusCode, 400, second.body);
  assert.equal(second.json().error, "invalid_grant");
  const revoked = await userinfo(P as never, ISSUER, first.access_token);
  assert.equal(revoked.statusCode, 401, "the first use's access token is revoked");
  assert.match(String(revoked.headers["www-authenticate"]), /invalid_token/);

  const contested = await b.silent(web());
  const all = await Promise.all(Array.from({ length: 16 }, () => redeem(P as never, ISSUER, web(), contested)));
  assert.equal(all.filter((r) => r.statusCode === 200).length, 1, all.map((r) => r.statusCode).join(","));
  for (const r of all.filter((x) => x.statusCode !== 200)) {
    assert.equal(r.statusCode, 400);
    assert.equal(r.json().error, "invalid_grant");
  }
});

test("6. a code cannot be redeemed by another client, with a wrong secret, or after 60 seconds", async () => {
  const b = browser();
  const code = await b.signIn(web(), who(one));
  // Another client: the public application, which authenticates as itself.
  const other = await redeem(P as never, ISSUER, { key: PUB.key, redirect: WEB.redirect }, code);
  assert.equal(other.statusCode, 400, other.body);
  assert.equal(other.json().error, "invalid_grant");
  // The right client with a wrong secret.
  const wrongSecret = await redeem(P as never, ISSUER, web(), await b.silent(web()), VERIFIER, basic(WEB.key, "x".repeat(43)));
  assert.equal(wrongSecret.statusCode, 401, wrongSecret.body);
  assert.equal(wrongSecret.json().error, "invalid_client");
  // After 60 seconds: the stored code's expiry is moved into the past (no sleep).
  const late = await b.silent(web());
  await asOwner("UPDATE oidc_records SET expires_at = now() - interval '1 second' WHERE kind = 'AuthorizationCode' AND id_hash = $1",
    [sha256(late)], one.tenantId);
  const expired = await redeem(P as never, ISSUER, web(), late);
  assert.equal(expired.statusCode, 400, expired.body);
  assert.equal(expired.json().error, "invalid_grant");
});

test("9. an enrolled user never gets a code with the password alone; amr and acr are right for a code and for a recovery code", async () => {
  const p = two.owner;
  const signInTo = async (b: Browser) => {
    const { uid, page } = await b.interaction(web());
    const csrf = csrfOf(page);
    const pw = await b.post(`/interaction/${uid}/login`, { csrf, org: two.org.slug, email: p.email, password: p.password });
    assert.equal(pw.statusCode, 200, pw.body);
    assert.equal(titleOf(pw), "Second factor");
    assert.equal(pw.headers.location, undefined, "no code, no redirect");
    return { uid, csrf };
  };
  // The password alone: going to the library's own address does not give a code either.
  const skipper = browser();
  const skipped = await signInTo(skipper);
  const resumed = await skipper.get(`/oidc/auth/${skipped.uid}`);
  assert.ok(!String(resumed.headers.location ?? "").includes("code="), String(resumed.headers.location));

  const b = browser();
  const s = await signInTo(b);
  const code = codeOf(await b.resume(await b.post(`/interaction/${s.uid}/mfa`, { csrf: s.csrf, org: two.org.slug, code: freshCode(p.secret) })), web());
  const withCode = (await idOf(web(), code)).claims;
  assert.deepEqual(withCode.amr, ["pwd", "otp", "mfa"]);
  assert.equal(withCode.acr, "urn:whh:acr:mfa");

  const r = browser();
  const rs = await signInTo(r);
  const rcode = codeOf(await r.resume(await r.post(`/interaction/${rs.uid}/mfa`, { csrf: rs.csrf, org: two.org.slug, recovery_code: p.recoveryCodes[0]! })), web());
  const withRecovery = (await idOf(web(), rcode)).claims;
  assert.deepEqual(withRecovery.amr, ["pwd", "mfa"]);
  assert.equal(withRecovery.acr, "urn:whh:acr:mfa");
});

test("10. an enroll_only session cannot authorize; the user is taken to enrollment and the flow then completes", async () => {
  const b = browser();
  const { uid, page } = await b.interaction(web());
  const csrf = csrfOf(page);
  const signed = await b.post(`/interaction/${uid}/login`, { csrf, org: three.slug, email: three.ownerEmail, password: three.ownerPassword });
  assert.equal(titleOf(signed), "Set up a second factor", signed.body);
  assert.ok(b.jar.get("sid"), "the enroll_only session");
  // Another authorization with that session: the enrollment page again, never a code.
  const again = await b.interaction(web());
  assert.equal(titleOf(again.page), "Set up a second factor");
  // prompt=none: no page and no code (contract section 16, G-5: login_required).
  assert.equal(errorOf(await b.authorize(web(), { prompt: "none" }), web()), "login_required");

  const { cont } = await enrollOnPages(b, uid, csrf);
  const { claims } = await idOf(web(), await codeAfterContinue(b, cont, web()));
  assert.deepEqual(claims.amr, ["pwd", "otp", "mfa"]);
  assert.equal(claims.acr, "urn:whh:acr:mfa");
});

test("11. require_mfa and acr_values force a second factor where the organisation does not; never answered at a lower level", async () => {
  for (const [c, over, slug] of [[strict(), {}, "acc-want-app"], [web(), { acr_values: "urn:whh:acr:mfa" }, "acc-want-acr"]] as const) {
    const org = await newOrg(P, sentP, slug);
    const b = browser();
    // Signed in to another application with the password only.
    const pwOnly = (await idOf(pub(), await b.signIn(pub(), who(org)))).claims;
    assert.equal(pwOnly.acr, "urn:whh:acr:pwd");
    // prompt=none cannot show the enrollment page.
    assert.equal(errorOf(await b.authorize(c, { ...over, prompt: "none" }), c), "interaction_required");
    const { uid, page } = await b.interaction(c, over);
    assert.equal(titleOf(page), "Set up a second factor", `${slug}: ${page.body}`);
    const { cont } = await enrollOnPages(b, uid, csrfOf(page));
    const { claims } = await idOf(c, await codeAfterContinue(b, cont, c));
    assert.equal(claims.acr, "urn:whh:acr:mfa", slug);
    assert.deepEqual(claims.amr, ["pwd", "otp", "mfa"], slug);
  }
  // A user who has a second factor always signs in with it, so the level asked for is there.
  const b = browser();
  const { uid, page } = await b.interaction(strict(), { acr_values: "urn:whh:acr:mfa" });
  const csrf = csrfOf(page);
  await b.post(`/interaction/${uid}/login`, { csrf, org: two.org.slug, email: two.owner.email, password: two.owner.password });
  const code = codeOf(await b.resume(await b.post(`/interaction/${uid}/mfa`, { csrf, org: two.org.slug, code: freshCode(two.owner.secret) })), strict());
  assert.equal((await idOf(strict(), code)).claims.acr, "urn:whh:acr:mfa");
});

test("12. prompt=login and max_age force a fresh password and second factor; prompt=none without a session answers login_required with no page", async () => {
  const p = two.owner;
  const passwordAndCode = async (b: Browser, over: Record<string, string>) => {
    const { uid, page } = await b.interaction(web(), over);
    assert.equal(titleOf(page), "Sign in", page.body);
    const csrf = csrfOf(page);
    const pw = await b.post(`/interaction/${uid}/login`, { csrf, org: two.org.slug, email: p.email, password: p.password });
    assert.equal(titleOf(pw), "Second factor");
    return codeOf(await b.resume(await b.post(`/interaction/${uid}/mfa`, { csrf, org: two.org.slug, code: freshCode(p.secret) })), web());
  };
  // prompt=login, with a live session that has a second-factor check.
  const b = browser();
  await idOf(web(), await passwordAndCode(b, {}));
  const before = b.jar.get("sid");
  const fresh = (await idOf(web(), await passwordAndCode(b, { prompt: "login" }))).claims;
  assert.notEqual(b.jar.get("sid"), before, "a new service session");
  assert.deepEqual(fresh.amr, ["pwd", "otp", "mfa"]);

  // max_age: a session whose sign-in is two hours old (the stored time is moved; no sleep).
  const m = browser();
  const s = await mfaLogin(P, two.org.slug, p.email, p.password, p.secret);
  m.jar.set("sid", s.cookie);
  await rows(two.org.tenantId, "UPDATE sessions SET auth_time = auth_time - interval '2 hours' WHERE id = $1", [s.sessionId]);
  const young = (await idOf(web(), await m.silent(web(), { max_age: "86400" }))).claims;
  const old = (await idOf(web(), await passwordAndCode(m, { max_age: "3600" }))).claims;
  assert.ok(Number(old.auth_time) - Number(young.auth_time) >= 7200 - 60, "a new sign-in, two hours later than the old one");

  // prompt=none without any session: straight back to the application.
  const none = await browser().authorize(web(), { prompt: "none" });
  assert.equal(errorOf(none, web()), "login_required");
});

test("13. a locked, blocked or disabled user and a suspended organisation cannot authorize; the pages are as generic as stages 1 and 2", async () => {
  const org = await newOrg(P, sentP, "acc-four");
  const userId = await userIdByEmail(org.tenantId, org.ownerEmail);
  const b = browser();
  await b.signIn(web(), who(org));
  const generic = (body: string) => body.replace(/name="csrf" value="[^"]+"/, "").replace(/\/interaction\/[^/"]+\//, "/interaction/{uid}/");
  // The answer to a wrong password, to compare with.
  const ref = await b.interaction(web(), { prompt: "login" });
  const wrongPw = await b.post(`/interaction/${ref.uid}/login`, { csrf: csrfOf(ref.page), org: org.slug, email: org.ownerEmail, password: "not-the-password-at-all" });
  assert.equal(wrongPw.statusCode, 401);

  const conditions: Array<[string, () => Promise<void>, () => Promise<void>]> = [
    ["locked", () => rows(org.tenantId, "UPDATE users SET locked_until = now() + interval '1 day' WHERE id = $1", [userId]).then(() => {}),
      () => rows(org.tenantId, "UPDATE users SET locked_until = NULL, failed_login_count = 0 WHERE id = $1", [userId]).then(() => {})],
    ["blocked", () => rows(org.tenantId, "UPDATE users SET password_reset_required_at = now() WHERE id = $1", [userId]).then(() => {}),
      () => rows(org.tenantId, "UPDATE users SET password_reset_required_at = NULL, failed_login_count = 0 WHERE id = $1", [userId]).then(() => {})],
    ["disabled", () => rows(org.tenantId, "UPDATE users SET status = 'disabled' WHERE id = $1", [userId]).then(() => {}),
      () => rows(org.tenantId, "UPDATE users SET status = 'active', failed_login_count = 0 WHERE id = $1", [userId]).then(() => {})],
    ["suspended", () => asOwner("UPDATE tenants SET status = 'suspended' WHERE id = $1", [org.tenantId], org.tenantId),
      () => asOwner("UPDATE tenants SET status = 'active' WHERE id = $1", [org.tenantId], org.tenantId)],
  ];
  for (const [name, apply, undo] of conditions) {
    await apply();
    assert.equal(errorOf(await b.authorize(web(), { prompt: "none" }), web()), "login_required", name);
    const { uid, page } = await b.interaction(web());
    assert.equal(titleOf(page), "Sign in", name);
    assert.equal(page.statusCode, name === "locked" ? 401 : 200, name);
    // The right password: the same answer as a wrong one.
    const res = await b.post(`/interaction/${uid}/login`, { csrf: csrfOf(page), org: org.slug, email: org.ownerEmail, password: org.ownerPassword });
    assert.equal(res.statusCode, 401, `${name}: ${res.body}`);
    assert.equal(generic(res.body), generic(wrongPw.body), `${name}: as generic as a wrong password`);
    await undo();
    await b.silent(web()); // and with the condition gone, the session signs in again
  }
});

test("14. stage 1 and 2 limits hold through the pages: five wrong passwords lock, ten wrong codes block, replayed codes are refused", async () => {
  // Five wrong passwords lock (the default lockout).
  const { app: L, sent: sentL } = await makeApp(shared, { ...ROOMY_OIDC, RL_LOGIN_FAILS_PER_ACCOUNT: "5" });
  const org = await newOrg(L, sentL, "acc-lock");
  const b = browser(L);
  const { uid, page } = await b.interaction(web());
  const csrf = csrfOf(page);
  for (let i = 0; i < 5; i++) {
    const res = await b.post(`/interaction/${uid}/login`, { csrf, org: org.slug, email: org.ownerEmail, password: `wrong-password-number-${i}` });
    assert.equal(res.statusCode, 401);
  }
  const right = await b.post(`/interaction/${uid}/login`, { csrf, org: org.slug, email: org.ownerEmail, password: org.ownerPassword });
  assert.equal(right.statusCode, 401, "locked: the right password gets the generic failure");
  assert.match(right.body, new RegExp(LOGIN_FAILED));
  assert.equal(b.jar.get("sid"), undefined);
  const userId = await userIdByEmail(org.tenantId, org.ownerEmail);
  assert.notEqual((await userRow(org.tenantId, userId)).locked_until, null);
  assert.ok(hasAudit(await auditOf(org.tenantId), "auth.lockout", "failure"));

  // Ten wrong codes block: ten wrong second factors at sign-in, over any number of challenges,
  // mark the password as known to someone without the second factor (stage 2, finding 2). From
  // then on the right password gets the generic failure and no code is compared.
  const { app: M, sent: sentM } = await makeApp(shared, ROOMY_OIDC);
  const { org: morg, owner: mo } = await orgWithEnrolledOwner(M, sentM, "acc-codes", { mfaRequired: false });
  await enableAll(morg);
  await grant(morg, mo.email, WEB.key, ["viewer"]);
  const mb = browser(M);
  let wrong = 0;
  for (let round = 0; round < 2; round++) { // five wrong attempts end a challenge
    const { uid: u, page: pg2 } = await mb.interaction(web());
    const c = csrfOf(pg2);
    assert.equal(titleOf(await mb.post(`/interaction/${u}/login`, { csrf: c, org: morg.slug, email: mo.email, password: mo.password })), "Second factor");
    for (let i = 0; i < 5; i++, wrong++) {
      const res = await mb.post(`/interaction/${u}/mfa`, { csrf: c, org: morg.slug, code: wrongCode(mo.secret) });
      assert.equal(res.statusCode, 401, `wrong code ${wrong + 1}`);
      assert.match(res.body, new RegExp(CODE_FAILED));
    }
  }
  assert.equal(wrong, 10);
  const blockedRow = (await rows<{ blocked: boolean }>(morg.tenantId,
    "SELECT password_reset_required_at IS NOT NULL AS blocked FROM users WHERE id = $1", [mo.userId]))[0]!;
  assert.equal(blockedRow.blocked, true, "the password is blocked");
  const { uid: u3, page: p3 } = await mb.interaction(web());
  const blocked = await mb.post(`/interaction/${u3}/login`, { csrf: csrfOf(p3), org: morg.slug, email: mo.email, password: mo.password });
  assert.equal(blocked.statusCode, 401, blocked.body);
  assert.equal(titleOf(blocked), "Sign in", "no second-factor page");
  assert.match(blocked.body, new RegExp(LOGIN_FAILED));

  // A code is accepted once: the same code in the same time step is refused.
  const first = browser();
  const used = freshCode(two.owner.secret);
  const f = await first.interaction(web());
  await first.post(`/interaction/${f.uid}/login`, { csrf: csrfOf(f.page), org: two.org.slug, email: two.owner.email, password: two.owner.password });
  codeOf(await first.resume(await first.post(`/interaction/${f.uid}/mfa`, { csrf: csrfOf(f.page), org: two.org.slug, code: used })), web());
  const replay = browser();
  const r = await replay.interaction(web());
  await replay.post(`/interaction/${r.uid}/login`, { csrf: csrfOf(r.page), org: two.org.slug, email: two.owner.email, password: two.owner.password });
  assert.equal(codeFor(two.owner.secret), used, "still the same time step");
  const replayed = await replay.post(`/interaction/${r.uid}/mfa`, { csrf: csrfOf(r.page), org: two.org.slug, code: used });
  assert.equal(replayed.statusCode, 401);
  assert.match(replayed.body, new RegExp(CODE_FAILED));
});

test("15. no entitlement or no role: access_denied, no token", async () => {
  // A user of an organisation that has the application, with no role in it: no page, access_denied.
  const b = browser();
  const { uid, page } = await b.interaction(web());
  const res = await b.post(`/interaction/${uid}/login`, { csrf: csrfOf(page), org: one.slug, email: oneMember.email, password: oneMember.password });
  assert.equal(errorOf(await b.resume(res), web()), "access_denied");
  // Signed in to another application: the next authorization, and prompt=none, are refused alike.
  await b.silent(pub()); // the service session from the page above: no page
  assert.equal(errorOf(await b.authorize(web(), { prompt: "none" }), web()), "access_denied");
  const again = await b.authorize(web());
  assert.equal(errorOf(await b.resume(await b.get(b.local(again.headers.location))), web()), "access_denied");

  // The entitlement revoked after a code was issued: no token for that code, and no new code.
  const org = await newOrg(P, sentP, "acc-revoked");
  const r = browser();
  const issued = await r.signIn(web(), who(org));
  await runAppCommand(["revoke", "--slug", org.slug, "--app", WEB.key], cfg);
  const exchange = await redeem(P as never, ISSUER, web(), issued);
  assert.equal(exchange.statusCode, 400, exchange.body);
  assert.equal(exchange.json().error, "invalid_grant");
  assert.equal(errorOf(await r.authorize(web(), { prompt: "none" }), web()), "access_denied");

  // The last role removed: the same.
  const roleless = await newOrg(P, sentP, "acc-roleless");
  const x = browser();
  const before = await x.signIn(web(), who(roleless));
  await rows(roleless.tenantId, "DELETE FROM user_application_roles WHERE tenant_id = $1 AND user_id = $2",
    [roleless.tenantId, await userIdByEmail(roleless.tenantId, roleless.ownerEmail)]);
  assert.equal((await redeem(P as never, ISSUER, web(), before)).json().error, "invalid_grant");
  assert.equal(errorOf(await x.authorize(web(), { prompt: "none" }), web()), "access_denied");
});

test("16. roles holds only the requesting application's keys; nothing of organisation B reaches a user of A; org cannot change whose identity is issued", async () => {
  const oneOwnerId = await userIdByEmail(one.tenantId, one.ownerEmail);
  const activeKid = (await owner.query<{ kid: string }>("SELECT kid FROM signing_keys WHERE state = 'active'")).rows[0]!.kid;
  const b = browser();
  const { tokens, kid, claims } = await idOf(web(), await b.signIn(web(), who(one), { scope: "openid email profile" }));
  assert.equal(kid, activeKid, "signed with the active key");
  assert.equal(claims.iss, ISSUER);
  assert.equal(claims.aud, WEB.key);
  assert.equal(claims.nonce, "nonce-1");
  assert.equal(Number(claims.exp) - Number(claims.iat), 600);
  assert.equal(claims.sub, oneOwnerId);
  assert.equal(claims.org_id, one.tenantId);
  assert.equal(claims.org_slug, one.slug);
  assert.deepEqual(claims.roles, ["editor", "viewer"], "this application's keys only, sorted");
  assert.equal(typeof claims.auth_time, "number");
  assert.equal(claims.sid, (await whoAmI(P, b.jar.get("sid")!)).sessionId, "the service session's id");
  assert.equal(claims.email, undefined, "email is a userinfo claim");
  assert.equal(claims.name, undefined);

  const info = await userinfo(P as never, ISSUER, tokens.access_token);
  assert.equal(info.statusCode, 200, info.body);
  // No sid, acr, amr or auth_time in userinfo: those belong to the ID token.
  assert.deepEqual(info.json(), {
    sub: oneOwnerId, org_id: one.tenantId, org_slug: one.slug, roles: ["editor", "viewer"], email: one.ownerEmail, email_verified: true,
  });

  // Another application: its own keys only.
  assert.deepEqual((await idOf(pub(), await b.silent(pub()))).claims.roles, ["member"]);

  // A user of organisation B: B's identity and B's keys; nothing of A.
  const bb = browser();
  const fromB = (await idOf(web(), await bb.signIn(web(), who(bee)))).claims;
  assert.equal(fromB.org_id, bee.tenantId);
  assert.equal(fromB.org_slug, bee.slug);
  assert.deepEqual(fromB.roles, ["viewer"]);
  assert.notEqual(fromB.sub, oneOwnerId);

  // The org parameter names B while A's user is signed in: still A's identity.
  const named = (await idOf(web(), await b.silent(web(), { org: bee.slug }))).claims;
  assert.equal(named.sub, oneOwnerId);
  assert.equal(named.org_id, one.tenantId);
  assert.deepEqual(named.roles, ["editor", "viewer"]);
});

test("21. a second product signs in without a password while the session is live, with the same auth_time", async () => {
  const b = browser();
  const first = (await idOf(web(), await b.signIn(web(), who(one)))).claims;
  const second = (await idOf(pub(), await b.silent(pub()))).claims;
  assert.equal(second.aud, PUB.key);
  assert.equal(second.sub, first.sub);
  assert.equal(second.auth_time, first.auth_time);
  assert.equal(second.sid, first.sid);
});

// ------------------------------------------------------------------------------------------
// Build item 7: the tenant API for product roles
// ------------------------------------------------------------------------------------------

test("17. the role API enforces its role rules and step-up; a cross-organisation call gets 404 and changes nothing", async () => {
  // An organisation with an owner and an admin who have an authenticator app, a second admin, a
  // member, an auditor, and an admin with no second factor. WEB and PUB enabled; STRICT is not.
  const { org, owner: o } = await orgWithEnrolledOwner(P, sentP, "acc-roles", { mfaRequired: false });
  for (const key of [WEB.key, PUB.key]) await runAppCommand(["enable", "--slug", org.slug, "--app", key], cfg);
  const os = await mfaLogin(P, org.slug, o.email, o.password, o.secret);
  const admin = await colleague(P, sentP, os, org, "admin@acc-roles.test", "admin");
  const admin2 = await colleague(P, sentP, os, org, "admin2@acc-roles.test", "admin");
  const plain = { email: "plain-admin@acc-roles.test", password: "quiet-harbour-lantern-41" };
  await addUser(P, sentP, os, org.slug, plain.email, "admin", plain.password);
  const member = { email: "member@acc-roles.test", password: "copper-meadow-violin-27" };
  await addUser(P, sentP, os, org.slug, member.email, "member", member.password);
  const auditor = { email: "auditor@acc-roles.test", password: "silver-orchard-pebble-63" };
  await addUser(P, sentP, os, org.slug, auditor.email, "auditor", auditor.password);
  const memberId = await userIdByEmail(org.tenantId, member.email);
  const auditorId = await userIdByEmail(org.tenantId, auditor.email);
  const plainId = await userIdByEmail(org.tenantId, plain.email);
  const beeOwnerId = await userIdByEmail(bee.tenantId, bee.ownerEmail);
  const appId = async (key: string) => (await owner.query<{ id: string }>("SELECT id FROM applications WHERE key = $1", [key])).rows[0]!.id;
  const [webId, pubId, strictId] = [await appId(WEB.key), await appId(PUB.key), await appId(STRICT.key)];

  type S = { cookie: string; csrf: string };
  const put = (s: S, userId: string, applicationId: string, roles: unknown, extra: Record<string, unknown> = {}) =>
    P.inject({ method: "PUT", url: `/users/${userId}/applications/${applicationId}/roles`, headers: sess(s), payload: { roles, ...extra } });
  const get = (s: S, url: string) => P.inject({ method: "GET", url, headers: sess(s, false) });
  const held = async (tenantId: string, userId: string) =>
    (await rows<{ k: string }>(tenantId,
      `SELECT a.key || ':' || r.role_key AS k FROM user_application_roles r JOIN applications a ON a.id = r.application_id
        WHERE r.tenant_id = $1 AND r.user_id = $2 ORDER BY 1`, [tenantId, userId])).map((r) => r.k);
  const events = async () => (await auditOf(org.tenantId)).filter((e) => e.action.startsWith("application.role"));

  // GET /applications: the enabled applications, sorted by key, with their role keys; no address, no secret.
  const list = await get(os, "/applications");
  assert.equal(list.statusCode, 200, list.body);
  const apps = list.json().applications as Array<Record<string, unknown>>;
  assert.deepEqual(apps.map((a) => a.key), [WEB.key, PUB.key].sort());
  for (const a of apps) assert.deepEqual(Object.keys(a).sort(), ["id", "key", "name", "require_mfa", "roles", "status", "type"]);
  assert.deepEqual(apps.find((a) => a.key === WEB.key)!.roles, ["editor", "viewer"]);
  assert.equal(apps.find((a) => a.key === WEB.key)!.id, webId);
  assert.doesNotMatch(list.body, /https?:|secret/i);

  // Reading: owner, admin and auditor; not a member. Every enabled application, roles or not.
  const auditorS = await loginSession(P, org.slug, auditor.email, auditor.password);
  const memberS = await loginSession(P, org.slug, member.email, member.password);
  assert.equal((await get(auditorS, "/applications")).statusCode, 200);
  expectError(await get(memberS, "/applications"), 403, "forbidden");
  expectError(await get(memberS, `/users/${memberId}/applications`), 403, "forbidden");
  const none = await get(auditorS, `/users/${memberId}/applications`);
  assert.equal(none.statusCode, 200, none.body);
  assert.deepEqual(none.json(), { applications: [WEB, PUB].map((a) => a.key).sort().map((key) => ({
    id: key === WEB.key ? webId : pubId, key, name: apps.find((x) => x.key === key)!.name, roles: [],
  })) });
  // Another organisation's user, and nobody at all: 404.
  expectError(await get(os, `/users/${beeOwnerId}/applications`), 404, "not_found");
  expectError(await get(os, `/users/${crypto.randomUUID()}/applications`), 404, "not_found");

  // Changing: owner and admin only.
  expectError(await put(auditorS, memberId, webId, ["viewer"]), 403, "forbidden");
  expectError(await put(memberS, memberId, webId, ["viewer"]), 403, "forbidden");
  // The browser checks of every state-changing request.
  const noCsrf = await P.inject({ method: "PUT", url: `/users/${memberId}/applications/${webId}/roles`,
    headers: { ...sess(os), "x-csrf-token": "wrong" }, payload: { roles: ["viewer"] } });
  expectError(noCsrf, 403, "csrf_failed");

  // Fresh step-up first: checked before the target, so a user of another organisation gets the same answer.
  advance(testConfig().session.stepUpSeconds + 61);
  expectError(await put(os, memberId, webId, ["viewer"]), 403, "step_up_required");
  expectError(await put(os, beeOwnerId, webId, ["viewer"]), 403, "step_up_required");
  assert.equal((await stepUp(P, os, freshCode(o.secret))).statusCode, 200);

  // An actor with no second factor: a recent password check on this session instead.
  const plainS = await loginSession(P, org.slug, plain.email, plain.password);
  advance(601);
  expectError(await put(plainS, memberId, webId, ["viewer"]), 403, "password_required");
  expectError(await put(plainS, memberId, webId, ["viewer"], { current_password: "not-the-password-at-all" }), 401, "invalid_credentials");
  assert.equal((await put(plainS, memberId, webId, ["viewer"], { current_password: plain.password })).statusCode, 200);
  assert.deepEqual(await held(org.tenantId, memberId), [`${WEB.key}:viewer`]);
  assert.equal((await stepUp(P, os, freshCode(o.secret))).statusCode, 200);

  // Another organisation's user, an application not enabled here, no such application: 404, nothing written.
  const beeBefore = await held(bee.tenantId, beeOwnerId);
  const eventsBefore = (await events()).length;
  expectError(await put(os, beeOwnerId, webId, ["editor"]), 404, "not_found");
  expectError(await put(os, memberId, strictId, ["member"]), 404, "not_found");
  expectError(await put(os, memberId, crypto.randomUUID(), ["member"]), 404, "not_found");
  assert.deepEqual(await held(bee.tenantId, beeOwnerId), beeBefore);
  assert.deepEqual(await held(org.tenantId, memberId), [`${WEB.key}:viewer`]);
  assert.equal((await events()).length, eventsBefore);
  assert.equal(countAudit(await auditOf(bee.tenantId), "application.role.grant", "success"), 0);

  // The role rules: an admin may change a member or an auditor, not an admin, an owner or themselves.
  const adminS = await mfaLogin(P, org.slug, admin.email, admin.password, admin.secret);
  assert.equal((await put(adminS, auditorId, pubId, ["member"])).statusCode, 200);
  for (const target of [admin2.userId, o.userId, admin.userId]) {
    // The role rules come before the keys: an unknown key changes nothing in the answer.
    expectError(await put(adminS, target, webId, ["no-such-key"]), 403, "forbidden");
  }
  const refused = (await events()).filter((e) => e.action === "application.roles.update");
  assert.equal(refused.length, 3);
  for (const e of refused) {
    assert.equal(e.outcome, "failure");
    assert.equal(e.actor_user_id, admin.userId);
    assert.deepEqual(e.metadata, { reason: "role", application: WEB.key, target_role: refused.indexOf(e) === 1 ? "owner" : "admin" });
  }
  assert.deepEqual(await held(org.tenantId, admin2.userId), []);
  // An owner may change an admin, and their own.
  assert.equal((await put(os, admin2.userId, webId, ["editor"])).statusCode, 200);
  assert.equal((await put(os, o.userId, webId, ["viewer"])).statusCode, 200);
  assert.deepEqual(await held(org.tenantId, o.userId), [`${WEB.key}:viewer`]);

  // The keys: the application's own, no repeats, at most 50.
  for (const roles of [["no-such-key"], ["member"], ["viewer", "viewer"], Array.from({ length: 51 }, (_, i) => `k${i}`), "viewer"]) {
    const res = await put(os, memberId, webId, roles);
    expectError(res, 400, "invalid_request");
    assert.ok(res.json().error.fields?.roles, res.body);
  }
  assert.deepEqual(await held(org.tenantId, memberId), [`${WEB.key}:viewer`]);

  // The audit: what was added, what was removed, nothing when nothing changed.
  const at = (await events()).length;
  const first = await put(os, memberId, webId, ["viewer", "editor"]);
  assert.equal(first.statusCode, 200, first.body);
  assert.deepEqual(first.json(), { application_id: webId, roles: ["editor", "viewer"] });
  assert.equal((await put(os, memberId, webId, ["editor", "viewer"])).statusCode, 200);
  assert.equal((await put(os, memberId, webId, ["editor"])).statusCode, 200);
  assert.deepEqual((await put(os, memberId, webId, [])).json(), { application_id: webId, roles: [] });
  const written = (await events()).slice(at);
  assert.deepEqual(written.map((e) => [e.action, e.outcome, e.actor_user_id, e.resource_type, e.resource_id, e.metadata]), [
    ["application.role.grant", "success", o.userId, "user", memberId, { application: WEB.key, keys: ["editor"] }],
    ["application.role.revoke", "success", o.userId, "user", memberId, { application: WEB.key, keys: ["viewer"] }],
    ["application.role.revoke", "success", o.userId, "user", memberId, { application: WEB.key, keys: ["editor"] }],
  ]);
  assert.ok(hasAudit(await auditOf(org.tenantId), "application.role.grant", "success", { application: PUB.key }));
  assert.deepEqual(await held(org.tenantId, memberId), []);
});

test("18 (build item 7). a role change reaches the product at its next authorization; with the last role removed it is refused", async () => {
  const { org, owner: o } = await orgWithEnrolledOwner(P, sentP, "acc-roles-next", { mfaRequired: false });
  await runAppCommand(["enable", "--slug", org.slug, "--app", WEB.key], cfg);
  const os = await mfaLogin(P, org.slug, o.email, o.password, o.secret);
  const member = { org: org.slug, email: "member@acc-roles-next.test", password: "copper-meadow-violin-27" };
  await addUser(P, sentP, os, org.slug, member.email, "member", member.password);
  const memberId = await userIdByEmail(org.tenantId, member.email);
  const webId = (await owner.query<{ id: string }>("SELECT id FROM applications WHERE key = $1", [WEB.key])).rows[0]!.id;
  const put = (roles: string[]) =>
    P.inject({ method: "PUT", url: `/users/${memberId}/applications/${webId}/roles`, headers: sess(os), payload: { roles } });

  const b = browser();
  assert.equal((await put(["viewer"])).statusCode, 200);
  assert.deepEqual((await idOf(web(), await b.signIn(web(), member))).claims.roles, ["viewer"]);
  assert.equal((await put(["editor", "viewer"])).statusCode, 200);
  assert.deepEqual((await idOf(web(), await b.silent(web()))).claims.roles, ["editor", "viewer"]);
  // A code issued before the last role was removed gives no token; the next authorization is refused.
  const issued = await b.silent(web());
  assert.equal((await put([])).statusCode, 200);
  assert.equal((await redeem(P as never, ISSUER, web(), issued)).json().error, "invalid_grant");
  assert.equal(errorOf(await b.authorize(web(), { prompt: "none" }), web()), "access_denied");
});

// ------------------------------------------------------------------------------------------
// Build item 8: refresh and logout
// ------------------------------------------------------------------------------------------

/** offline_access needs prompt=consent (owner's decision before the build); no page for these applications. */
const OFFLINE = { scope: "openid offline_access", prompt: "consent" };
const refresh = (c: Client, refreshToken: string) =>
  clientTokenRequest(P as never, ISSUER, c, { grant_type: "refresh_token", refresh_token: refreshToken });
async function refreshed(c: Client, refreshToken: string): Promise<Tokens> {
  const res = await refresh(c, refreshToken);
  assert.equal(res.statusCode, 200, res.body);
  return res.json() as Tokens;
}
async function refreshRefused(c: Client, refreshToken: string, what: string): Promise<void> {
  const res = await refresh(c, refreshToken);
  assert.equal(res.statusCode, 400, `${what}: ${res.body}`);
  assert.equal(res.json().error, "invalid_grant", what);
}
const endSession = (params: Record<string, string>) => `/oidc/session/end?${new URLSearchParams(params)}`;
const xsrfOf = (res: Awaited<ReturnType<Browser["get"]>>): string => {
  const m = /<input type="hidden" name="xsrf" value="([^"]+)"\/>/.exec(res.body);
  assert.ok(m, res.body);
  return m[1]!;
};

test("8. refresh rotates; reuse of an old refresh token revokes the grant", async () => {
  const b = browser();
  // offline_access without prompt=consent: no refresh token.
  const plain = await tokensFor(P as never, ISSUER, web(), await b.signIn(web(), who(one), { scope: "openid offline_access" }));
  assert.equal(plain.refresh_token, undefined);
  assert.doesNotMatch(plain.scope, /offline_access/);
  // With prompt=consent: a refresh token, and no consent page (silent() fails on any page).
  const first = await tokensFor(P as never, ISSUER, web(), await b.silent(web(), OFFLINE));
  assert.ok(first.refresh_token);
  assert.match(first.scope, /offline_access/);

  // Another client cannot use it.
  await refreshRefused(pub(), first.refresh_token, "another client");
  // Each use gives a new refresh token, a new access token and a new ID token.
  const second = await refreshed(web(), first.refresh_token);
  assert.ok(second.refresh_token);
  assert.notEqual(second.refresh_token, first.refresh_token);
  assert.notEqual(second.access_token, first.access_token);
  assert.equal((await readIdToken(P as never, ISSUER, second.id_token)).claims.sub, await userIdByEmail(one.tenantId, one.ownerEmail));
  assert.equal((await userinfo(P as never, ISSUER, second.access_token)).statusCode, 200);

  // The first one again: refused, and the whole grant with it.
  await refreshRefused(web(), first.refresh_token, "reused");
  await refreshRefused(web(), second.refresh_token!, "the newest refresh token of the revoked grant");
  assert.equal((await userinfo(P as never, ISSUER, second.access_token)).statusCode, 401);
  // The sign-in itself is not ended: the next authorization gets a new grant without a page.
  const again = await tokensFor(P as never, ISSUER, web(), await b.silent(web(), OFFLINE));
  assert.ok((await refreshed(web(), again.refresh_token!)).refresh_token);
});

test("18 (build item 8). a role change reaches the product at its next refresh; removing the last role makes the next refresh fail", async () => {
  const { org, owner: o } = await orgWithEnrolledOwner(P, sentP, "acc-roles-refresh", { mfaRequired: false });
  await runAppCommand(["enable", "--slug", org.slug, "--app", WEB.key], cfg);
  const os = await mfaLogin(P, org.slug, o.email, o.password, o.secret);
  const member = { org: org.slug, email: "member@acc-roles-refresh.test", password: "copper-meadow-violin-27" };
  await addUser(P, sentP, os, org.slug, member.email, "member", member.password);
  const memberId = await userIdByEmail(org.tenantId, member.email);
  const webId = (await owner.query<{ id: string }>("SELECT id FROM applications WHERE key = $1", [WEB.key])).rows[0]!.id;
  const put = async (roles: string[]) => assert.equal((await P.inject({
    method: "PUT", url: `/users/${memberId}/applications/${webId}/roles`, headers: sess(os), payload: { roles },
  })).statusCode, 200);

  await put(["viewer"]);
  const b = browser();
  const tokens = await tokensFor(P as never, ISSUER, web(), await b.signIn(web(), member, OFFLINE));
  assert.deepEqual((await readIdToken(P as never, ISSUER, tokens.id_token)).claims.roles, ["viewer"]);

  await put(["editor", "viewer"]);
  const next = await refreshed(web(), tokens.refresh_token!);
  assert.deepEqual((await readIdToken(P as never, ISSUER, next.id_token)).claims.roles, ["editor", "viewer"]);
  assert.deepEqual((await userinfo(P as never, ISSUER, next.access_token)).json().roles, ["editor", "viewer"]);

  await put([]);
  await refreshRefused(web(), next.refresh_token!, "no role left");
  assert.equal((await userinfo(P as never, ISSUER, next.access_token)).statusCode, 401);
});

test("refresh (build item 8): the service session's idle expiry moves, at most once a minute, never beyond its absolute expiry", async () => {
  const org = await newOrg(P, sentP, "acc-idle");
  const b = browser();
  let tokens = await tokensFor(P as never, ISSUER, web(), await b.signIn(web(), who(org), OFFLINE));
  const sessionId = (await whoAmI(P, b.jar.get("sid")!)).sessionId;
  type Times = { idle: Date; absolute: Date };
  const times = async (): Promise<Times> => (await rows<Times>(org.tenantId,
    "SELECT idle_expires_at AS idle, absolute_expires_at AS absolute FROM sessions WHERE id = $1", [sessionId]))[0]!;
  // The library reads the system clock, so the session's stored times are moved.
  const set = (sql: string) => asOwner(`UPDATE sessions SET ${sql} WHERE id = $1`, [sessionId], org.tenantId);

  // Idle for five minutes, two minutes left: a refresh moves the idle expiry.
  await set("last_seen_at = now() - interval '5 minutes', idle_expires_at = now() + interval '2 minutes'");
  const before = await times();
  tokens = await refreshed(web(), tokens.refresh_token!);
  const moved = await times();
  assert.ok(moved.idle.getTime() - before.idle.getTime() > 30 * 60_000, `${before.idle.toISOString()} -> ${moved.idle.toISOString()}`);

  // At most once a minute: right after, another refresh moves nothing.
  await set("idle_expires_at = now() + interval '2 minutes'");
  const held = await times();
  tokens = await refreshed(web(), tokens.refresh_token!);
  assert.equal((await times()).idle.getTime(), held.idle.getTime());

  // Never beyond the absolute expiry.
  await set("last_seen_at = now() - interval '5 minutes', idle_expires_at = now() + interval '10 seconds', absolute_expires_at = now() + interval '40 seconds'");
  tokens = await refreshed(web(), tokens.refresh_token!);
  const capped = await times();
  assert.equal(capped.idle.getTime(), capped.absolute.getTime());

  // Past the absolute expiry the refresh token stops working with its session, whatever its own lifetime.
  await set("idle_expires_at = now() - interval '1 second', absolute_expires_at = now() - interval '1 second'");
  await refreshRefused(web(), tokens.refresh_token!, "past the session's absolute expiry");
});

test("22. logout, session revocation, password reset, an administrator's reset and a suspended organisation each end single sign-on at once and make the next refresh fail", async () => {
  const { org, owner: o } = await orgWithEnrolledOwner(P, sentP, "acc-end", { mfaRequired: false });
  await runAppCommand(["enable", "--slug", org.slug, "--app", WEB.key], cfg);
  const os = await mfaLogin(P, org.slug, o.email, o.password, o.secret);
  let n = 0;
  /** A member signed in to WEB in a browser, with a refresh token. */
  async function signedIn() {
    n++;
    const person = { org: org.slug, email: `p${n}@acc-end.test`, password: `river-stone-candle-${n}0${n}-lantern` };
    await addUser(P, sentP, os, org.slug, person.email, "member", person.password);
    await grant(org, person.email, WEB.key, ["viewer"]);
    const b = browser();
    const tokens = await tokensFor(P as never, ISSUER, web(), await b.signIn(web(), person, OFFLINE));
    assert.ok(tokens.refresh_token);
    return { person, b, tokens, s: await whoAmI(P, b.jar.get("sid")!), userId: await userIdByEmail(org.tenantId, person.email) };
  }
  async function ended(x: Awaited<ReturnType<typeof signedIn>>, what: string) {
    await refreshRefused(web(), x.tokens.refresh_token!, what);
    assert.equal((await userinfo(P as never, ISSUER, x.tokens.access_token)).statusCode, 401, what);
    assert.equal(errorOf(await x.b.authorize(web(), { prompt: "none" }), web()), "login_required", what);
  }

  const a = await signedIn();
  assert.equal((await P.inject({ method: "POST", url: "/auth/logout", headers: sess(a.s, false) })).statusCode, 204);
  await ended(a, "logout");

  const r = await signedIn();
  const elsewhere = await loginSession(P, org.slug, r.person.email, r.person.password);
  assert.equal((await P.inject({ method: "DELETE", url: `/me/sessions/${r.s.sessionId}`, headers: sess(elsewhere, false) })).statusCode, 204);
  await ended(r, "session revoked");

  const p = await signedIn();
  assert.equal((await P.inject({ method: "POST", url: `/t/${org.slug}/auth/password/forgot`, headers: json, payload: { email: p.person.email } })).statusCode, 202);
  const token = sentP.findLast((m) => m.kind === "password_reset" && m.to === p.person.email)?.token;
  assert.ok(token);
  const reset = await P.inject({ method: "POST", url: `/t/${org.slug}/auth/password/reset`, headers: json, payload: { token, password: "harbour-violet-compass-88" } });
  assert.equal(reset.statusCode, 200, reset.body);
  await ended(p, "password reset");

  const m = await signedIn();
  assert.equal((await stepUp(P, os, freshCode(o.secret))).statusCode, 200);
  assert.equal((await P.inject({ method: "POST", url: `/users/${m.userId}/mfa/reset`, headers: sess(os, false) })).statusCode, 204);
  await ended(m, "administrator's reset");

  const z = await signedIn();
  await asOwner("UPDATE tenants SET status = 'suspended' WHERE id = $1", [org.tenantId], org.tenantId);
  await ended(z, "suspended organisation");
});

test("23. RP-initiated logout ends the service session; an unregistered post-logout address is refused", async () => {
  const org = await newOrg(P, sentP, "acc-rp");
  const b = browser();
  let webTokens = await tokensFor(P as never, ISSUER, web(), await b.signIn(web(), who(org), OFFLINE));
  const pubTokens = await tokensFor(P as never, ISSUER, pub(), await b.silent(pub(), OFFLINE));
  const sessionId = (await whoAmI(P, b.jar.get("sid")!)).sessionId;

  // An address not registered as a post-logout address of the application: the plain error page
  // (to a request that accepts HTML; the library's JSON error otherwise), the browser goes nowhere,
  // nothing ends.
  for (const uri of [`${WEB.postLogout}/x`, "https://evil.example.test/bye", WEB.redirect, PUB.redirect]) {
    const url = endSession({ id_token_hint: webTokens.id_token, post_logout_redirect_uri: uri, state: "s-bad" });
    const bad = await b.get(url, BROWSER_ACCEPT);
    assert.equal(bad.statusCode, 400, `${uri}: ${bad.body}`);
    assert.equal(bad.headers.location, undefined);
    assert.equal(titleOf(bad), "Sign-in error", `${String(bad.headers["content-type"])} ${bad.body}`);
    assert.doesNotMatch(bad.body, /<form|evil/);
    const asJson = await b.get(url);
    assert.equal(asJson.statusCode, 400);
    assert.equal(asJson.headers.location, undefined);
    assert.equal(asJson.json().error, "invalid_request");
  }
  webTokens = await refreshed(web(), webTokens.refresh_token!);

  // A confirmation without the library's form token: refused, nothing ends.
  const page = await b.get(endSession({ id_token_hint: webTokens.id_token, post_logout_redirect_uri: WEB.postLogout, state: "s-23" }));
  assert.equal(page.statusCode, 200, page.body);
  assert.equal(titleOf(page), "Sign out");
  assert.doesNotMatch(page.body, /<script/i);
  assert.equal(page.headers["content-security-policy"], "default-src 'none'; style-src 'self'; img-src 'self'; base-uri 'none'; frame-ancestors 'none'");
  const forged = await b.post("/oidc/session/end/confirm", { xsrf: "not-the-token", logout: "yes" });
  assert.equal(forged.headers.location, undefined, forged.body);
  webTokens = await refreshed(web(), webTokens.refresh_token!);

  // Confirmed: the library session and the service session end, then the browser is sent back with state.
  const done = await b.post("/oidc/session/end/confirm", { xsrf: xsrfOf(page), logout: "yes" });
  assert.equal(done.statusCode, 303, done.body);
  assert.equal(done.headers.location, `${WEB.postLogout}?state=s-23`);
  assert.match(String(done.headers["set-cookie"]), new RegExp(`(^|,)\\s*${cfg.session.cookieName}=;`));
  const row = (await rows<{ revoked_reason: string | null }>(org.tenantId, "SELECT revoked_reason FROM sessions WHERE id = $1", [sessionId]))[0]!;
  assert.equal(row.revoked_reason, "rp_logout");
  assert.ok(hasAudit(await auditOf(org.tenantId), "oidc.logout", "success", { application: WEB.key }));
  // Every product of that session: no refresh, no userinfo, no single sign-on.
  await refreshRefused(web(), webTokens.refresh_token!, "web after logout");
  await refreshRefused(pub(), pubTokens.refresh_token!, "the other product after logout");
  assert.equal((await userinfo(P as never, ISSUER, pubTokens.access_token)).statusCode, 401);
  assert.equal(errorOf(await b.authorize(web(), { prompt: "none" }), web()), "login_required");

  // No session in this browser: the same confirmation page, no script (the library's own would
  // need one); confirming sends the browser back, and nothing else happens.
  const fresh = browser();
  const none = await fresh.get(endSession({ client_id: WEB.key, post_logout_redirect_uri: WEB.postLogout, state: "s-none" }));
  assert.equal(none.statusCode, 200, none.body);
  assert.equal(titleOf(none), "Sign out");
  assert.doesNotMatch(none.body, /<script/i);
  assert.equal(none.headers["content-security-policy"], page.headers["content-security-policy"]);
  const back = await fresh.post("/oidc/session/end/confirm", { xsrf: xsrfOf(none), logout: "yes" });
  assert.equal(back.statusCode, 303, back.body);
  assert.equal(back.headers.location, `${WEB.postLogout}?state=s-none`);
  assert.doesNotMatch(String(back.headers["set-cookie"] ?? ""), new RegExp(`${cfg.session.cookieName}=;`));
});

test("another person signing in on the pages of a browser where someone is signed in: the first is signed out after a question, the second goes on", async () => {
  const first = await newOrg(P, sentP, "acc-switch-a");
  const second = await newOrg(P, sentP, "acc-switch-b");
  const b = browser();
  const firstSession = (await (async () => { await b.signIn(web(), who(first)); return whoAmI(P, b.jar.get("sid")!); })()).sessionId;

  // prompt=login: the sign-in page; the second person signs in.
  const { uid, page } = await b.interaction(web(), { prompt: "login" });
  assert.equal(titleOf(page), "Sign in");
  const signedIn = await b.post(`/interaction/${uid}/login`, { csrf: csrfOf(page), org: second.slug, email: second.ownerEmail, password: second.ownerPassword });
  const secondSession = (await whoAmI(P, b.jar.get("sid")!)).sessionId;
  assert.notEqual(secondSession, firstSession);

  // The library asks for the first person's sign-out: a page with a button, no script.
  const ask = await b.resume(signedIn);
  assert.equal(ask.statusCode, 200, ask.body);
  assert.equal(titleOf(ask), "Sign out");
  assert.doesNotMatch(ask.body, /<script/i);
  const confirmed = await b.post("/oidc/session/end/confirm", { xsrf: xsrfOf(ask), logout: "yes" });
  assert.equal(confirmed.statusCode, 303, confirmed.body);
  // Back to the authorization, which ends with a code for the second person.
  const code = codeOf(await b.resume(confirmed), web());
  assert.equal((await idOf(web(), code)).claims.sub, await userIdByEmail(second.tenantId, second.ownerEmail));
  // The second person's service session was not ended by the first one's sign-out.
  assert.equal((await whoAmI(P, b.jar.get("sid")!)).sessionId, secondSession);
});

// ------------------------------------------------------------------------------------------
// Build item 9: the protocol's audit and the event catalogue
// ------------------------------------------------------------------------------------------

type LogLine = { msg?: string; event?: string; outcome?: string; reason?: string; client_id?: string | null };
const logLines = (): LogLine[] => capturedLogs().split("\n").filter(Boolean).map((l) => JSON.parse(l) as LogLine);
const protocolLogged = (event: string, outcome: string, reason: string, clientId?: string): boolean =>
  logLines().some((l) => l.msg === "protocol event" && l.event === event && l.outcome === outcome && l.reason === reason
    && (clientId === undefined || l.client_id === clientId));
const same = (a: unknown, b: unknown): boolean => JSON.stringify(a) === JSON.stringify(b);
/** The organisation's events of one action, newest last. */
const eventsOf = async (org: Org, action: string) => (await auditOf(org.tenantId)).filter((e) => e.action === action);
async function audited(org: Org, action: string, outcome: "success" | "failure", meta: Record<string, unknown>): Promise<void> {
  const list = await eventsOf(org, action);
  assert.ok(list.some((e) => e.outcome === outcome && Object.entries(meta).every(([k, v]) => same(e.metadata?.[k], v))),
    `${action} ${outcome} ${JSON.stringify(meta)} in ${JSON.stringify(list.map((e) => [e.outcome, e.metadata]))}`);
}

test("31. every protocol outcome is audited, failures included; every chain verifies afterwards, the operator chain included", async () => {
  const org = await newOrg(P, sentP, "acc-audit");
  const ownerId = await userIdByEmail(org.tenantId, org.ownerEmail);
  const sessionOf = async (b: Browser) => (await whoAmI(P, b.jar.get("sid")!)).sessionId;
  const roles = (keys: string[]) => (async () => {
    await rows(org.tenantId, `DELETE FROM user_application_roles WHERE tenant_id = $1 AND user_id = $2
      AND application_id = (SELECT id FROM applications WHERE key = $3)`, [org.tenantId, ownerId, WEB.key]);
    await grant(org, org.ownerEmail, WEB.key, keys);
  })();
  const expire = (kind: string, value: string) =>
    asOwner("UPDATE oidc_records SET expires_at = now() - interval '1 second' WHERE kind = $1 AND id_hash = $2", [kind, sha256(value)], org.tenantId);

  // ---- authorization: issued, on the pages and without a page
  const b = browser();
  const viaPages = await b.signIn(web(), who(org));
  const sid = await sessionOf(b);
  await audited(org, "oidc.authorize", "success", { application: WEB.key, scopes: ["openid"], acr: "urn:whh:acr:pwd", amr: ["pwd"], sso: false });
  const silentCode = await b.silent(pub());
  await audited(org, "oidc.authorize", "success", { application: PUB.key, sso: true });
  const issued = (await eventsOf(org, "oidc.authorize")).at(-1)!;
  assert.equal(issued.actor_user_id, ownerId);
  assert.equal(issued.resource_type, "application");

  // ---- code exchange
  assert.equal((await redeem(P as never, ISSUER, web(), viaPages)).statusCode, 200);
  await audited(org, "oidc.token.issue", "success", { application: WEB.key, scopes: ["openid"], refresh_token: false, roles: ["viewer"] });
  const exchange = (await eventsOf(org, "oidc.token.issue")).at(-1)!;
  assert.deepEqual([exchange.actor_user_id, exchange.resource_type, exchange.resource_id], [ownerId, "session", sid]);
  assert.equal((await redeem(P as never, ISSUER, web(), viaPages)).statusCode, 400);
  await audited(org, "oidc.token.issue", "failure", { application: WEB.key, reason: "code_reused" });
  assert.equal((await redeem(P as never, ISSUER, pub(), silentCode)).statusCode, 200);

  const c3 = await b.silent(web());
  assert.equal((await redeem(P as never, ISSUER, pub(), c3)).statusCode, 400);
  await audited(org, "oidc.token.issue", "failure", { application: WEB.key, reason: "wrong_client" });
  const otherAddress = await clientTokenRequest(P as never, ISSUER, web(), { grant_type: "authorization_code", code: c3, redirect_uri: `${WEB.redirect}/other`, code_verifier: VERIFIER });
  assert.equal(otherAddress.statusCode, 400, otherAddress.body);
  await audited(org, "oidc.token.issue", "failure", { reason: "wrong_redirect_uri" });
  assert.equal((await redeem(P as never, ISSUER, web(), c3, "b".repeat(43))).statusCode, 400);
  await audited(org, "oidc.token.issue", "failure", { reason: "pkce_failed" });
  const c4 = await b.silent(web());
  await expire("AuthorizationCode", c4);
  assert.equal((await redeem(P as never, ISSUER, web(), c4)).statusCode, 400);
  await audited(org, "oidc.token.issue", "failure", { reason: "code_expired" });
  const c5 = await b.silent(web());
  await roles([]);
  assert.equal((await redeem(P as never, ISSUER, web(), c5)).statusCode, 400);
  await audited(org, "oidc.token.issue", "failure", { reason: "no_role" });
  await roles(["viewer"]);
  // Nobody's code, and a client that cannot authenticate: the log only.
  assert.equal((await redeem(P as never, ISSUER, web(), "no-such-code")).statusCode, 400);
  assert.ok(protocolLogged("oidc.token.issue", "failure", "unknown_code", WEB.key));
  assert.equal((await redeem(P as never, ISSUER, web(), await b.silent(web()), VERIFIER, `Basic ${Buffer.from(`${WEB.key}:wrong`).toString("base64")}`)).statusCode, 401);
  assert.ok(protocolLogged("oidc.client_auth", "failure", "invalid_client", WEB.key));

  // ---- refresh
  let tokens = await tokensFor(P as never, ISSUER, web(), await b.silent(web(), OFFLINE));
  await audited(org, "oidc.token.issue", "success", { refresh_token: true, scopes: ["openid", "offline_access"] });
  const first = tokens.refresh_token!;
  tokens = await refreshed(web(), first);
  await audited(org, "oidc.token.refresh", "success", { application: WEB.key, roles: ["viewer"], roles_changed: false });
  await grant(org, org.ownerEmail, WEB.key, ["editor"]);
  tokens = await refreshed(web(), tokens.refresh_token!);
  await audited(org, "oidc.token.refresh", "success", { roles: ["editor", "viewer"], roles_changed: true });
  await refreshRefused(pub(), tokens.refresh_token!, "another client");
  await audited(org, "oidc.token.refresh", "failure", { application: WEB.key, reason: "wrong_client" });
  await roles([]);
  await refreshRefused(web(), tokens.refresh_token!, "no role");
  await audited(org, "oidc.token.refresh", "failure", { reason: "no_role" });

  // ---- userinfo
  await roles(["viewer"]);
  assert.equal((await userinfo(P as never, ISSUER, tokens.access_token)).statusCode, 200);
  await audited(org, "oidc.userinfo", "success", { application: WEB.key, scopes: ["openid", "offline_access"] });
  await roles([]);
  assert.equal((await userinfo(P as never, ISSUER, tokens.access_token)).statusCode, 401);
  await audited(org, "oidc.userinfo", "failure", { application: WEB.key, reason: "no_role" });
  await roles(["viewer"]);
  assert.equal((await userinfo(P as never, ISSUER, "no-such-token")).statusCode, 401);
  assert.ok(protocolLogged("oidc.userinfo", "failure", "unknown_token"));

  // ---- refresh: an expired one, a reused one (test 8's audit event), nobody's
  const live = await refreshed(web(), tokens.refresh_token!);
  await expire("RefreshToken", live.refresh_token!);
  await refreshRefused(web(), live.refresh_token!, "expired");
  await audited(org, "oidc.token.refresh", "failure", { reason: "expired" });
  const again = await tokensFor(P as never, ISSUER, web(), await b.silent(web(), OFFLINE));
  const rotated = await refreshed(web(), again.refresh_token!);
  await refreshRefused(web(), again.refresh_token!, "reused");
  await audited(org, "oidc.refresh.reuse", "failure", { application: WEB.key });
  await refreshRefused(web(), rotated.refresh_token!, "the revoked grant's newest");
  await refreshRefused(web(), "no-such-refresh-token", "nobody's");
  assert.ok(protocolLogged("oidc.token.refresh", "failure", "unknown_token", WEB.key));

  // ---- authorization refused
  await roles([]);
  assert.equal(errorOf(await b.authorize(web(), { prompt: "none" }), web()), "access_denied");
  await audited(org, "oidc.authorize", "failure", { application: WEB.key, reason: "no_role" });
  await roles(["viewer"]);
  assert.equal(errorOf(await b.authorize(strict(), { prompt: "none" }), strict()), "interaction_required");
  await audited(org, "oidc.authorize", "failure", { application: STRICT.key, reason: "interaction_required" });
  const ownerRow = { lock: new Date(clock().getTime() + 3600_000) };
  await asOwner("UPDATE users SET locked_until = $1 WHERE id = $2", [ownerRow.lock, ownerId], org.tenantId);
  assert.equal(errorOf(await b.authorize(web(), { prompt: "none" }), web()), "login_required");
  await audited(org, "oidc.authorize", "failure", { application: WEB.key, reason: "locked" });
  const lockedPage = await b.interaction(web());
  assert.equal(lockedPage.page.statusCode, 401);
  assert.equal((await eventsOf(org, "oidc.authorize")).filter((e) => e.metadata.reason === "locked").length, 2, "the prompt=none refusal and the page");
  await asOwner("UPDATE users SET locked_until = NULL WHERE id = $1", [ownerId], org.tenantId);
  await runAppCommand(["revoke", "--slug", org.slug, "--app", PUB.key], cfg);
  assert.equal(errorOf(await b.authorize(pub(), { prompt: "none" }), pub()), "access_denied");
  await audited(org, "oidc.authorize", "failure", { application: PUB.key, reason: "no_entitlement" });
  // No organisation known: the log only.
  assert.equal(errorOf(await browser().authorize(web(), { prompt: "none" }), web()), "login_required");
  assert.ok(protocolLogged("oidc.authorize", "failure", "login_required", WEB.key));
  assert.equal((await browser().authorize({ key: "no-such-app", redirect: WEB.redirect })).statusCode, 400);
  assert.ok(protocolLogged("oidc.authorize", "failure", "invalid_client"));

  // ---- the session ends: a code, a refresh token and an access token of it are refused as such
  const x = browser();
  const xTokens = await tokensFor(P as never, ISSUER, web(), await x.signIn(web(), who(org), OFFLINE));
  const pending = await x.silent(web());
  const xs = await whoAmI(P, x.jar.get("sid")!);
  assert.equal((await P.inject({ method: "POST", url: "/auth/logout", headers: sess(xs, false) })).statusCode, 204);
  assert.equal((await redeem(P as never, ISSUER, web(), pending)).statusCode, 400);
  await audited(org, "oidc.token.issue", "failure", { reason: "session_ended" });
  await refreshRefused(web(), xTokens.refresh_token!, "session ended");
  await audited(org, "oidc.token.refresh", "failure", { reason: "session_ended" });
  assert.equal((await userinfo(P as never, ISSUER, xTokens.access_token)).statusCode, 401);
  assert.ok(protocolLogged("oidc.userinfo", "failure", "session_ended", WEB.key));

  // ---- logout with nobody to sign out: the log only
  const nobody = browser();
  const ask = await nobody.get(endSession({ client_id: WEB.key, post_logout_redirect_uri: WEB.postLogout, state: "s-31" }));
  assert.equal((await nobody.post("/oidc/session/end/confirm", { xsrf: xsrfOf(ask), logout: "yes" })).statusCode, 303);
  assert.ok(protocolLogged("oidc.logout", "success", "no_session", WEB.key));

  // Nothing secret in any of it: no code, token or verifier in the metadata of these events.
  const all = JSON.stringify(await auditOf(org.tenantId));
  for (const secret of [viaPages, silentCode, c3, c4, c5, first, tokens.access_token, xTokens.refresh_token!, VERIFIER]) {
    assert.ok(!all.includes(secret), "no code, token or verifier in audit metadata");
  }

  // Every chain of the run verifies: each organisation's, and the operator chain.
  for (const { id } of (await pool.query<{ id: string }>("SELECT id FROM tenants")).rows) {
    assert.equal((await rows<{ broken: unknown }>(id, "SELECT audit_verify_chain() AS broken"))[0]!.broken, null, `chain of ${id}`);
  }
  assert.equal((await owner.query("SELECT platform_audit_verify_chain() AS broken")).rows[0].broken, null);
});

// ------------------------------------------------------------------------------------------
// Build item 10: the audit read API and the export
// ------------------------------------------------------------------------------------------

const EVENT_FIELDS = ["action", "actor_user_id", "ip", "metadata", "outcome", "reason", "resource_id", "resource_type", "seq", "time", "user_agent"];
const MICRO_TIME = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}Z$/;
type ReadEvent = { seq: number; time: string; action: string; outcome: string; reason: string | null; actor_user_id: string | null; metadata: Record<string, unknown> };

test("29. GET /audit/events enforces permission and organisation, and pages in sequence order", async () => {
  const org = await newOrg(P, sentP, "acc-read");
  const os = await loginSession(P, org.slug, org.ownerEmail, org.ownerPassword);
  const PW = "harbour-violet-compass-88";
  const s: Record<string, Awaited<ReturnType<typeof loginSession>>> = { owner: os };
  for (const role of ["admin", "auditor", "member"]) {
    await addUser(P, sentP, os, org.slug, `${role}@acc-read.test`, role, PW);
    s[role] = await loginSession(P, org.slug, `${role}@acc-read.test`, PW);
  }
  // A refused login, so that a failure with a reason is in the chain.
  assert.equal((await P.inject({ method: "POST", url: `/t/${org.slug}/auth/login`, headers: json, payload: { email: "member@acc-read.test", password: "not-the-password-at-all" } })).statusCode, 401);
  const read = (who: { cookie: string; csrf: string }, query = "", headers: Record<string, string> = {}) =>
    P.inject({ method: "GET", url: `/audit/events${query}`, headers: { ...sess(who, false), ...headers } });
  const chainLength = async () => (await auditOf(org.tenantId)).length;
  const length = await chainLength();
  assert.ok(length >= 10, `${length} events`);

  // Permission audit:read: owner, admin and auditor; not a member; nobody without a session.
  for (const role of ["owner", "admin", "auditor"]) assert.equal((await read(s[role]!)).statusCode, 200, role);
  const refused = await read(s.member!);
  assert.equal(refused.statusCode, 403);
  assert.equal(refused.json().error.code, "forbidden");
  assert.equal((await P.inject({ method: "GET", url: "/audit/events" })).statusCode, 401);

  // The whole chain in one page: every event of this organisation, in sequence order, each field as documented.
  const whole = (await read(s.auditor!, "?limit=500")).json() as { events: ReadEvent[]; next_after_seq: number | null };
  assert.deepEqual(whole.events.map((e) => e.seq), Array.from({ length }, (_, i) => i + 1));
  assert.equal(whole.next_after_seq, null, "not a full page");
  assert.deepEqual(whole.events.map((e) => e.action), (await auditOf(org.tenantId)).map((e) => e.action));
  for (const e of whole.events) {
    assert.deepEqual(Object.keys(e).sort(), EVENT_FIELDS);
    assert.match(e.time, MICRO_TIME);
    assert.equal(e.reason, typeof e.metadata.reason === "string" ? e.metadata.reason : null);
  }
  const refusal = whole.events.find((e) => e.action === "auth.login.failure")!;
  assert.equal(refusal.reason, "bad_password");
  assert.ok(whole.events.some((e) => (e as Record<string, unknown>).ip === "127.0.0.1"), "the address as text");

  // Keyset pages of 3: each page in order, next_after_seq the last seq of a full page and null after the last.
  const paged: ReadEvent[] = [];
  let after = 0;
  for (let pages = 0; ; pages++) {
    assert.ok(pages < 100);
    const page = (await read(s.admin!, `?limit=3&after_seq=${after}`)).json() as { events: ReadEvent[]; next_after_seq: number | null };
    assert.ok(page.events.length <= 3);
    assert.equal(page.next_after_seq, page.events.length === 3 ? page.events.at(-1)!.seq : null);
    paged.push(...page.events);
    if (page.next_after_seq === null) break;
    after = page.next_after_seq;
  }
  assert.deepEqual(paged, whole.events, "the pages together are the whole chain");

  // The organisation is the session's: another organisation's reader sees only its own chain, and
  // naming another organisation in the query or a header changes nothing.
  const beeOwner = await loginSession(P, bee.slug, bee.ownerEmail, bee.ownerPassword);
  const beeEvents = (await read(beeOwner, "?limit=500")).json().events as ReadEvent[];
  assert.deepEqual(beeEvents.map((e) => e.action), (await auditOf(bee.tenantId)).map((e) => e.action));
  const ours = new Set([...(await rows<{ id: string }>(org.tenantId, "SELECT id FROM users WHERE tenant_id = $1", [org.tenantId])).map((r) => r.id)]);
  assert.ok(whole.events.every((e) => e.actor_user_id === null || ours.has(e.actor_user_id)));
  const named = await read(s.auditor!, `?limit=500&org=${bee.slug}&tenant_id=${bee.tenantId}`, { "x-tenant-id": bee.tenantId, "x-org": bee.slug });
  assert.equal(named.statusCode, 200);
  assert.deepEqual(named.json().events.map((e: ReadEvent) => e.seq), whole.events.map((e) => e.seq));

  // Filters: action, actor, and a time range (since inclusive, until exclusive).
  const logins = (await read(s.owner!, "?limit=500&action=auth.login.success")).json().events as ReadEvent[];
  assert.deepEqual(logins.map((e) => e.seq), whole.events.filter((e) => e.action === "auth.login.success").map((e) => e.seq));
  assert.ok(logins.length >= 4);
  const adminId = s.admin!.userId;
  const byAdmin = (await read(s.owner!, `?limit=500&actor=${adminId}`)).json().events as ReadEvent[];
  assert.ok(byAdmin.length > 0);
  assert.deepEqual(byAdmin.map((e) => e.seq), whole.events.filter((e) => e.actor_user_id === adminId).map((e) => e.seq));
  const middle = whole.events[Math.floor(length / 2)]!;
  const since = (await read(s.owner!, `?limit=500&since=${encodeURIComponent(middle.time)}`)).json().events as ReadEvent[];
  const until = (await read(s.owner!, `?limit=500&until=${encodeURIComponent(middle.time)}`)).json().events as ReadEvent[];
  assert.equal(since[0]!.seq, middle.seq, "since is inclusive");
  assert.ok(until.every((e) => e.seq < middle.seq), "until is exclusive");
  assert.deepEqual([...until, ...since].map((e) => e.seq), whole.events.map((e) => e.seq));
  // An offset other than Z means the same instant.
  const shifted = new Date(Date.parse(middle.time)).toISOString().replace("Z", "+00:00");
  assert.equal((await read(s.owner!, `?limit=1&since=${encodeURIComponent(shifted)}`)).statusCode, 200);

  // Malformed queries.
  for (const q of ["?limit=0", "?limit=501", "?after_seq=-1", "?after_seq=x", "?actor=nobody", "?since=2026-12-17", "?until=yesterday", "?action="]) {
    const bad = await read(s.owner!, q);
    assert.equal(bad.statusCode, 400, q);
    assert.equal(bad.json().error.code, "invalid_request", q);
  }

  // Reading writes no audit event.
  assert.equal(await chainLength(), length);
});

test("30. an export verifies with iam audit verify; a changed, removed or reordered line is reported at the right sequence", async () => {
  const org = await newOrg(P, sentP, "acc-export");
  assert.equal((await P.inject({ method: "POST", url: `/t/${org.slug}/auth/login`, headers: json, payload: { email: org.ownerEmail, password: "not-the-password-at-all" } })).statusCode, 401);
  // Metadata that verifies only if the check writes PostgreSQL's jsonb text exactly: keys of
  // different lengths and bytes, nesting, escapes, characters beyond ASCII, and numbers that
  // the database keeps as written (1.50) or rewrites (1e2 is 100, -0.0 is 0.0).
  await asOwner(`INSERT INTO audit_events (tenant_id, action, resource_type, outcome, metadata) VALUES ($1, 'auth.logout', 'session', 'success', $2::jsonb)`,
    [org.tenantId, String.raw`{"zz": 1, "a": "x", "bb": [1.50, 1e2, -0.0, 12345678901234567890123, 0.000001, -7], "quote\"d": "tab\tnew\nline \u0001 \u001f é 😀 \\ / <", "nested": {"b": true, "a": null, "ä": {}, "aa": []}, "reason": "probe"}`],
    org.tenantId);
  // One more event after it, so that the tampering below is in the middle of the file. (A cut
  // at the end leaves a valid shorter chain: the export's own event records how far it went.)
  assert.equal((await P.inject({ method: "POST", url: `/t/${org.slug}/auth/login`, headers: json, payload: { email: org.ownerEmail, password: "still-not-the-password" } })).statusCode, 401);
  const dir = await mkdtemp(join(tmpdir(), "iam-export-"));
  const file = join(dir, "all.jsonl");
  const before = (await auditOf(org.tenantId)).length;

  const printed = await runAuditExport(["--slug", org.slug, "--out", file], cfg);
  assert.match(printed.join("\n"), new RegExp(`Exported ${before} events`));
  const text = await readFile(file, "utf8");
  const lines = text.split("\n");
  assert.equal(lines.pop(), "", "every line ends with a newline");
  assert.equal(lines.length, before);
  const parsed = lines.map((l) => JSON.parse(l) as Record<string, unknown>);
  for (const [i, l] of parsed.entries()) {
    assert.deepEqual(Object.keys(l), [...LINE_FIELDS], "the documented fields, in order; no address or user agent");
    assert.equal(l.seq, i + 1);
    assert.equal(l.org_id, org.tenantId);
    assert.match(l.time as string, MICRO_TIME);
  }
  assert.equal(parsed[0]!.prev_hash, null);
  const dbHashes = (await rows<{ h: string }>(org.tenantId, "SELECT encode(hash, 'hex') AS h FROM audit_events WHERE tenant_id = $1 ORDER BY chain_seq", [org.tenantId])).map((r) => r.h);
  assert.deepEqual(parsed.map((l) => l.hash), dbHashes.slice(0, before), "the database's own hashes");
  const probe = parsed.findIndex((l) => l.reason === "probe");
  assert.ok(probe > 0 && probe < lines.length - 1, `${probe} of ${lines.length}`);
  assert.ok(lines[probe]!.includes(`"bb": [1.50, 100, 0.0, 12345678901234567890123, 0.000001, -7]`), lines[probe]);
  assert.equal(parsed.find((l) => l.action === "auth.login.failure")!.reason, "bad_password");

  // Intact, by the function and by the command, which needs no database and no settings.
  assert.equal(verifyMessage(verifyExport(text)), `intact: ${before} events, seq 1 to ${before}`);
  const iam = fileURLToPath(new URL("../src/cli/iam.ts", import.meta.url));
  const bare = { PATH: process.env.PATH ?? "", ...(process.env.SystemRoot ? { SystemRoot: process.env.SystemRoot } : {}) };
  const cli = (path: string) => spawnSync(process.execPath, [iam, "audit", "verify", "--in", path], { env: bare, encoding: "utf8" });
  const ok = cli(file);
  assert.equal(ok.status, 0, ok.stderr);
  assert.equal(ok.stdout.trim(), `intact: ${before} events, seq 1 to ${before}`);
  // Line endings changed to CRLF by another tool: still intact.
  assert.equal(verifyExport(lines.map((l) => `${l}\r\n`).join("")).intact, true);

  // The export is audited, last, with no actor.
  const exported = (await auditOf(org.tenantId)).at(-1)!;
  assert.deepEqual([exported.action, exported.outcome, exported.actor_user_id, exported.resource_type, exported.resource_id],
    ["audit.export", "success", null, "tenant", org.tenantId]);
  assert.deepEqual(exported.metadata, { via: "operator", since_seq: 0, last_seq: before, count: before });

  // Tampering, each reported at the first line that fails.
  const k = probe + 1; // the probe's seq
  const join_ = (ls: string[]) => `${ls.join("\n")}\n`;
  const variants: Array<[string, string, string]> = [
    ["a number written another way (1.50 as 1.5)", join_(lines.map((l, i) => (i === probe ? l.replace("[1.50, ", "[1.5, ") : l))), `broken at seq ${k}: hash`],
    ["a changed action", join_(lines.map((l, i) => (i === 2 ? l.replace(/"action":"[^"]+"/, '"action":"auth.logout"') : l))), "broken at seq 3: hash"],
    ["a changed time", join_(lines.map((l, i) => (i === 1 ? l.replace(/\.(\d{6})Z/, (_m, us: string) => `.${String((Number(us) + 1) % 1e6).padStart(6, "0")}Z`) : l))), "broken at seq 2: hash"],
    ["a removed line", join_(lines.filter((_, i) => i !== probe)), `broken at seq ${k + 1}: sequence`],
    ["two lines swapped", join_(lines.map((l, i) => (i === probe ? lines[probe + 1]! : i === probe + 1 ? lines[probe]! : l))), `broken at seq ${k + 1}: sequence`],
    ["a changed prev_hash", join_(lines.map((l, i) => (i === probe ? l.replace(/"prev_hash":"[0-9a-f]+"/, `"prev_hash":"${"0".repeat(64)}"`) : l))), `broken at seq ${k}: prev_hash`],
    ["a changed hash", join_(lines.map((l, i) => (i === probe ? l.replace(/"hash":"[0-9a-f]+"}$/, `"hash":"${"1".repeat(64)}"}`) : l))), `broken at seq ${k}: hash`],
    ["a line that is not JSON", join_(lines.map((l, i) => (i === probe ? "not json" : l))), `broken at seq ${k}: unreadable line`],
    ["a reason that disagrees with the metadata", join_(lines.map((l, i) => (i === probe ? l.replace('"reason":"probe"', '"reason":"other"') : l))), `broken at seq ${k}: unreadable line`],
    ["an added field", join_(lines.map((l, i) => (i === probe ? l.replace(/}$/, ',"ip":"203.0.113.5"}') : l))), `broken at seq ${k}: unreadable line`],
    ["the first line with a prev_hash", join_(lines.map((l, i) => (i === 0 ? l.replace('"prev_hash":null', `"prev_hash":"${"0".repeat(64)}"`) : l))), "broken at seq 1: prev_hash"],
    ["a first line that is not JSON", join_(["{", ...lines.slice(1)]), "broken at line 1: unreadable line"],
  ];
  // A changed line whose hash is recomputed (by the database's own function): the next line's
  // prev_hash no longer matches.
  await owner.query("BEGIN");
  await owner.query("SELECT set_config('app.tenant_id', $1, true)", [org.tenantId]);
  const rehashed = (await owner.query<{ h: string }>(
    `SELECT encode(audit_event_digest(prev_hash, tenant_id, chain_seq, actor_user_id, 'auth.logout', resource_type, resource_id,
            outcome, metadata, created_at), 'hex') AS h FROM audit_events WHERE tenant_id = $1 AND chain_seq = 3`, [org.tenantId])).rows[0]!.h;
  await owner.query("COMMIT");
  variants.push(["a changed line with its hash recomputed", join_(lines.map((l, i) => (i === 2
    ? l.replace(/"action":"[^"]+"/, '"action":"auth.logout"').replace(/"hash":"[0-9a-f]+"}$/, `"hash":"${rehashed}"}`) : l))), "broken at seq 4: prev_hash"]);
  for (const [what, content, expected] of variants) assert.equal(verifyMessage(verifyExport(content)), expected, what);
  const tampered = join(dir, "tampered.jsonl");
  await writeFile(tampered, variants[3]![1]);
  const broken = cli(tampered);
  assert.equal(broken.status, 1, "exit 1");
  assert.equal(broken.stdout.trim(), `broken at seq ${k + 1}: sequence`);

  // A partial export: the events after seq m; its first line is trusted as the start, and links
  // to the full export's line m.
  const m = 3;
  const part = join(dir, "part.jsonl");
  await runAuditExport(["--slug", org.slug, "--since-seq", String(m), "--out", part], cfg);
  const partText = await readFile(part, "utf8");
  const partLines = partText.trimEnd().split("\n").map((l) => JSON.parse(l) as Record<string, unknown>);
  assert.equal(partLines[0]!.seq, m + 1);
  assert.equal(partLines[0]!.prev_hash, parsed[m - 1]!.hash);
  assert.equal(partLines.length, before + 1 - m, "the first export's own event is in the second");
  assert.equal(verifyMessage(verifyExport(partText)), `intact: ${before + 1 - m} events, seq ${m + 1} to ${before + 1}`);
  assert.deepEqual((await auditOf(org.tenantId)).at(-1)!.metadata, { via: "operator", since_seq: m, last_seq: before + 1, count: before + 1 - m });

  // Refusals: an existing file is never replaced; an unknown organisation; a bad --since-seq.
  const sizeBefore = (await readFile(file, "utf8")).length;
  await assert.rejects(runAuditExport(["--slug", org.slug, "--out", file], cfg), (e: Error & { reason?: string }) => e.reason === "exists");
  assert.equal((await readFile(file, "utf8")).length, sizeBefore);
  assert.deepEqual((await auditOf(org.tenantId)).at(-1)!.metadata, { via: "operator", since_seq: 0, reason: "exists" });
  await assert.rejects(runAuditExport(["--slug", "no-such-org", "--out", join(dir, "x.jsonl")], cfg), (e: Error & { reason?: string }) => e.reason === "unknown_organisation");
  const op = (await owner.query<{ action: string; outcome: string; metadata: Record<string, unknown> }>(
    "SELECT action, outcome, metadata FROM platform_audit_events ORDER BY chain_seq DESC LIMIT 1")).rows[0]!;
  assert.deepEqual([op.action, op.outcome, op.metadata.reason], ["audit.export", "failure", "unknown_organisation"]);
  for (const bad of [["--since-seq", "-1"], ["--since-seq", "x"], ["--since-seq", "01"]]) {
    await assert.rejects(runAuditExport(["--slug", org.slug, ...bad, "--out", join(dir, "y.jsonl")], cfg), (e: Error & { reason?: string }) => e.reason === "bad_arguments");
  }
  await assert.rejects(runAuditExport(["--slug", org.slug], cfg), (e: Error & { reason?: string }) => e.reason === "bad_arguments");

  // The organisation's chain still verifies in the database.
  assert.equal((await rows<{ broken: unknown }>(org.tenantId, "SELECT audit_verify_chain() AS broken"))[0]!.broken, null);
});

// Keep this test the last of the file: it reads everything the file's run wrote. Every other test
// file's actions are checked by scripts/db-test.mjs after that file, before its database is reset:
// together, the whole run.
test("28. every action written during the run is in the catalogue; the document matches the constant", async () => {
  // The document: the catalogue table of docs/events.md, one row per name, with its chains.
  const doc = await readFile(new URL("../../../docs/events.md", import.meta.url), "utf8");
  const table = doc.slice(doc.indexOf("## Catalogue"));
  const documented = new Map<string, string[]>();
  for (const m of table.matchAll(/^\| `([a-z_.]+)` \| ([a-z, ]+) \|/gm)) {
    assert.ok(!documented.has(m[1]!), `${m[1]} is documented once`);
    documented.set(m[1]!, m[2]!.split(",").map((c) => c.trim()));
  }
  const constant = new Map(Object.entries(AUDIT_CATALOGUE).map(([name, chains]) => [name, [...chains]]));
  assert.deepEqual([...documented.keys()].sort(), [...constant.keys()].sort(), "the same names");
  for (const [name, chains] of constant) assert.deepEqual(documented.get(name), chains, `the same chains for ${name}`);

  const on = (chain: string) => new Set([...constant].filter(([, chains]) => chains.includes(chain as never)).map(([name]) => name));
  // Every organisation's chain.
  const tenants = (await pool.query<{ id: string }>("SELECT id FROM tenants")).rows;
  assert.ok(tenants.length > 10);
  const written = new Set<string>();
  for (const { id } of tenants) {
    for (const r of await rows<{ action: string }>(id, "SELECT DISTINCT action FROM audit_events")) written.add(r.action);
  }
  for (const action of written) assert.ok(on("organisation").has(action), `${action} (an organisation's chain) is in the catalogue`);
  // The operator chain.
  const operator = (await owner.query<{ action: string }>("SELECT DISTINCT action FROM platform_audit_events")).rows.map((r) => r.action);
  assert.ok(operator.length > 0);
  for (const action of operator) assert.ok(on("operator").has(action), `${action} (the operator chain) is in the catalogue`);
  // The log: every line that names an event is an audit name written to the log, or one of the
  // service's own operational events, which are not audit events.
  const OPERATIONAL = new Set(["audit.write_failed", "background.failed", "config.warning", "db.deadlock", "mail.not_implemented",
    "mail.send_failed", "notice.settle_failed", "page.error"]);
  const logged = new Set(logLines().map((l) => l.event).filter((e): e is string => typeof e === "string"));
  assert.ok(logged.has("oidc.client_auth"));
  for (const event of logged) assert.ok(on("log").has(event) || OPERATIONAL.has(event), `${event} (the log) is in the catalogue`);
  // The type checker holds the audit writers and protocolLog() to the catalogue, but not a log
  // line written as an object literal: every event name in the code's log lines is checked here.
  const src = new URL("../src/", import.meta.url);
  let literals = 0;
  for (const file of (await readdir(src, { recursive: true })).filter((f) => f.endsWith(".ts"))) {
    for (const m of (await readFile(new URL(file.replaceAll("\\", "/"), src), "utf8")).matchAll(/\bevent: "([a-z_.]+)"/g)) {
      literals += 1;
      assert.ok(on("log").has(m[1]!) || OPERATIONAL.has(m[1]!), `${m[1]} (logged in ${file}) is in the catalogue`);
    }
  }
  assert.ok(literals >= 11, `the scan found the code's log lines (${literals})`);
  // Every stage 3 protocol name was written somewhere in this run.
  for (const name of ["oidc.authorize", "oidc.token.issue", "oidc.token.refresh", "oidc.refresh.reuse", "oidc.userinfo", "oidc.logout",
    "application.role.grant", "application.role.revoke", "application.roles.update", "application.enable", "application.revoke",
    "audit.export"]) {
    assert.ok(written.has(name), `${name} was written in this run`);
  }
});
