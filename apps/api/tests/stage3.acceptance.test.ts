// Stage 3 acceptance tests (docs/api/stage-3-contract.md section 12), real PostgreSQL, nothing
// mocked. The numbers are the contract's. They are added with the build item that makes them
// provable; where one is only partly provable so far, the rest is added with its item and says so.
//
// Build item 4 (the provider wiring): 1, 3 (without a code: the wrong verifier comes with item 6),
// 4, 7, and decision D-2.
import { test, after, before } from "node:test";
import assert from "node:assert/strict";
import pg from "pg";
import type { AppConfig } from "../../../packages/core/src/config.ts";
import { buildApp } from "../src/app.ts";
import { runAppCommand } from "../src/cli/applications.ts";
import { runKeysCommand } from "../src/cli/keys.ts";
import { pool } from "../src/db/tenant-db.ts";
import { testConfig } from "./helpers.ts";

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
