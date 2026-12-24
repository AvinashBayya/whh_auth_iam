// Stage 3, build item 4: the library behind the service (docs/api/stage-3-contract.md sections 2.1,
// 2.2, 2.7, 2.10, 2.12 and 4). Real PostgreSQL; the library itself, nothing mocked.
import { test, after } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import path from "node:path";
import { Writable } from "node:stream";
import { fileURLToPath } from "node:url";
import { loadConfig, type AppConfig } from "../../../packages/core/src/config.ts";
import { buildApp } from "../src/app.ts";
import { runAppCommand } from "../src/cli/applications.ts";
import { runKeysCommand } from "../src/cli/keys.ts";
import { pool } from "../src/db/tenant-db.ts";
import { makeTestEnv, type OAuthError } from "./helpers.ts";
import { LIBRARY_ROUTES, STAGE3_ROUTES } from "./stage3-routes.ts";

const ROOT = path.join(path.dirname(fileURLToPath(import.meta.url)), "..", "..", "..");
const appUrl = new URL(process.env.DATABASE_URL ?? "postgres://iam_app:iam_app_dev@127.0.0.1:5433/iam_test");
const ownerUrl = new URL(process.env.IAM_TEST_OWNER_URL ?? `postgres://iam_owner:iam_owner_dev@127.0.0.1:${appUrl.port}/postgres`);
ownerUrl.pathname = appUrl.pathname;
// One set of master keys for every configuration of this file: the keys sealed by the operator
// commands must open in each app.
const ENV = makeTestEnv({ MIGRATION_DATABASE_URL: ownerUrl.toString() });
const configWith = (over: Record<string, string> = {}): AppConfig => loadConfig({ ...ENV, ...over });
const cfg = configWith();
const ISSUER = cfg.origins.app;
const HOST = { host: new URL(ISSUER).host };

type App = Awaited<ReturnType<typeof buildApp>>;
type Res = Awaited<ReturnType<App["inject"]>>;
const apps: App[] = [];
async function startApp(config: AppConfig = cfg, logStream?: NodeJS.WritableStream): Promise<App> {
  const app = await buildApp({ config, ...(logStream ? { logStream } : {}) });
  apps.push(app);
  return app;
}
after(async () => {
  for (const app of apps) await app.close();
  await pool.end();
});

const WEB = { key: "wiring-web", redirect: "https://wiring.example.test/cb" };
const PUB = { key: "wiring-spa", redirect: "http://localhost:4200/cb", origin: "http://localhost:4200" };
let webSecret = "";
const CHALLENGE = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
const authUrl = (over: Record<string, string> = {}) => `/oidc/auth?${new URLSearchParams({
  client_id: WEB.key, redirect_uri: WEB.redirect, response_type: "code", scope: "openid",
  code_challenge: CHALLENGE, code_challenge_method: "S256", state: "wiring-state-value", nonce: "wiring-nonce-value", ...over,
})}`;
const basic = (id: string, secret: string) => `Basic ${Buffer.from(`${id}:${secret}`).toString("base64")}`;
const form = { "content-type": "application/x-www-form-urlencoded" };
/** The service's own response headers (section 4). */
function serviceHeaders(res: Res, what: string): void {
  assert.equal(res.headers["cache-control"], "no-store", `${what}: Cache-Control`);
  assert.equal(res.headers["x-content-type-options"], "nosniff", `${what}: X-Content-Type-Options`);
  assert.ok(res.headers["referrer-policy"], `${what}: Referrer-Policy`);
}

// ---------- before any key exists ----------

test("without an active signing key every library address answers 503, and the server refuses to start", async () => {
  const app = await startApp();
  assert.equal(app.oidcReady, false);
  for (const route of LIBRARY_ROUTES) {
    const [method, pattern] = route.split(" ") as ["GET" | "POST" | "OPTIONS", string];
    const res = await app.inject({ method, url: pattern.replace(":uid", "abc"), headers: HOST });
    assert.equal(res.statusCode, 503, route);
    assert.equal(res.json<OAuthError>().error, "temporarily_unavailable", route);
    serviceHeaders(res, route);
  }

  const env = Object.fromEntries(Object.entries({ ...ENV, PATH: process.env.PATH, SystemRoot: process.env.SystemRoot })
    .filter((e): e is [string, string] => typeof e[1] === "string"));
  const run = spawnSync(process.execPath, [path.join(ROOT, "apps", "api", "src", "server.ts")], { env, encoding: "utf8", timeout: 60_000 });
  assert.equal(run.status, 1, run.stderr);
  assert.match(run.stderr, /No active signing key\. Run "iam keys init" \(first installation\) or "iam keys rotate"\./);
  assert.doesNotMatch(run.stdout, /listening/);
});

// ---------- with keys ----------

// The keys are made only now, after the test above has seen the database without any.
let A: App;
test("set-up: keys and two applications", async () => {
  await runKeysCommand(["init"], cfg);
  const lines = await runAppCommand(["create", "--key", WEB.key, "--name", "Wiring", "--type", "web", "--redirect-uri", WEB.redirect], cfg);
  webSecret = /: ([A-Za-z0-9_-]{43})$/.exec(lines.find((l) => /secret/i.test(l)) ?? "")?.[1] ?? "";
  assert.ok(webSecret);
  await runAppCommand(["create", "--key", PUB.key, "--name", "Wiring app", "--type", "public", "--redirect-uri", PUB.redirect], cfg);
  A = await startApp();
  assert.equal(A.oidcReady, true);
});

test("A-1: forwarded headers from an untrusted peer are ignored; from a listed proxy they are believed; the issuer never changes", async () => {
  const forged = { ...HOST, "x-forwarded-proto": "https", "x-forwarded-host": "evil.example", "x-forwarded-for": "203.0.113.9" };
  const d = (await A.inject({ method: "GET", url: "/.well-known/openid-configuration", headers: forged })).json<Record<string, string>>();
  assert.equal(d.issuer, ISSUER);
  assert.equal(d.token_endpoint, `${ISSUER}/oidc/token`, "the forged scheme and host were not used");
  assert.equal(d.authorization_endpoint, `${ISSUER}/oidc/auth`);
  // The library's cookies are not marked Secure on a plain http connection, whatever the headers say.
  const plain = await A.inject({ method: "GET", url: authUrl(), headers: forged });
  assert.equal(plain.statusCode, 303);
  for (const c of [plain.headers["set-cookie"]].flat()) assert.doesNotMatch(String(c), /;\s*secure/i);

  // Positive control: with the connecting peer listed in TRUSTED_PROXIES, the same headers are the
  // scheme and host the library builds its addresses from. The issuer is still the setting.
  const behindProxy = await startApp(configWith({ TRUSTED_PROXIES: "127.0.0.1" }));
  const proxied = { "x-forwarded-proto": "https", "x-forwarded-host": "id.example.test", host: "10.0.0.5:3000" };
  const p = (await behindProxy.inject({ method: "GET", url: "/.well-known/openid-configuration", headers: proxied })).json<Record<string, string>>();
  assert.equal(p.issuer, ISSUER);
  assert.equal(p.token_endpoint, "https://id.example.test/oidc/token");
  const secure = await behindProxy.inject({ method: "GET", url: authUrl(), headers: proxied });
  assert.equal(secure.statusCode, 303);
  const cookies = [secure.headers["set-cookie"]].flat().map(String);
  assert.ok(cookies.length > 0);
  for (const c of cookies) assert.match(c, /;\s*secure/i, `${c.split("=")[0]} is Secure over https`);
});

test("the library's cookies: its names, HttpOnly, SameSite=Lax, signed", async () => {
  const res = await A.inject({ method: "GET", url: authUrl(), headers: HOST });
  assert.equal(res.statusCode, 303);
  const cookies = [res.headers["set-cookie"]].flat().map(String);
  const names = cookies.map((c) => c.split("=")[0]).sort();
  assert.deepEqual(names, ["_interaction", "_interaction.sig", "_interaction_resume", "_interaction_resume.sig"]);
  for (const c of cookies) {
    assert.match(c, /;\s*httponly/i, c.split("=")[0]);
    assert.match(c, /;\s*samesite=lax/i, c.split("=")[0]);
  }
});

test("every library address answers with the service's headers; the library's pages with the page headers", async () => {
  for (const route of STAGE3_ROUTES) {
    const [method, pattern] = route.split(" ") as ["GET" | "POST" | "OPTIONS", string];
    const res = await A.inject({ method, url: pattern.replace(":uid", "abc"), headers: { ...HOST, ...(method === "POST" ? form : {}) }, ...(method === "POST" ? { payload: "" } : {}) });
    assert.notEqual(res.statusCode, 503, route);
    serviceHeaders(res, route);
  }
  // The error page (an unknown client).
  const page = await A.inject({ method: "GET", url: authUrl({ client_id: "no-such-app" }), headers: HOST });
  assert.equal(page.statusCode, 400);
  assert.equal(page.headers["content-security-policy"], "default-src 'none'; style-src 'self'; img-src 'self'; base-uri 'none'; frame-ancestors 'none'");
  assert.equal(page.headers["referrer-policy"], "same-origin");
  assert.equal(page.headers["cache-control"], "no-store");
  assert.doesNotMatch(page.body, /<script|https?:\/\//i, "no script and no outside resource");
});

test("A-3: requests to the library are logged with their path only, never the query string", async () => {
  let captured = "";
  const sink = new Writable({ write(chunk, _enc, done) { captured += String(chunk); done(); } });
  const app = await startApp(cfg, sink);
  await app.inject({ method: "GET", url: authUrl(), headers: HOST });
  await app.inject({ method: "GET", url: authUrl({ client_id: "no-such-app" }), headers: HOST });
  await app.inject({ method: "POST", url: "/oidc/token?client_id=wiring-web&code=code-in-query", headers: { ...HOST, ...form }, payload: "grant_type=authorization_code&code=code-in-body" });
  const lines = captured.split("\n").filter(Boolean).map((l) => JSON.parse(l) as { msg?: string; req?: { url?: string } });
  const urls = lines.filter((l) => l.msg === "incoming request").map((l) => l.req?.url);
  assert.deepEqual(urls, ["/oidc/auth", "/oidc/auth", "/oidc/token"]);
  for (const secret of ["wiring-state-value", "wiring-nonce-value", CHALLENGE, "code-in-query", "code-in-body", "?"]) {
    assert.ok(!captured.includes(secret), `the log does not contain ${secret}`);
  }
});

test("a body over 16 KB is refused before the library reads it", async () => {
  const res = await A.inject({ method: "POST", url: "/oidc/token", headers: { ...HOST, ...form, authorization: basic(WEB.key, webSecret) }, payload: `grant_type=refresh_token&refresh_token=${"x".repeat(17 * 1024)}` });
  assert.equal(res.statusCode, 413);
  serviceHeaders(res, "413");
});

test("2.10: authorization limits per address only: 429, Retry-After, the plain page; a product's id is no limit (Stage 4a, F2)", async () => {
  // An application of its own, so that no earlier request of this file counts towards its limit.
  await runAppCommand(["create", "--key", "limits-spa", "--name", "Limits", "--type", "public", "--redirect-uri", "http://localhost:4300/cb"], cfg);
  const app = await startApp(configWith({ RL_OIDC_AUTHORIZE_PER_IP_PER_MIN: "2" }));
  const mine = authUrl({ client_id: "limits-spa", redirect_uri: "http://localhost:4300/cb" });
  const from = (ip: string, url = mine) => app.inject({ method: "GET", url, headers: HOST, remoteAddress: ip });
  assert.equal((await from("198.51.100.1")).statusCode, 303);
  assert.equal((await from("198.51.100.1")).statusCode, 303);
  const over = await from("198.51.100.1");
  assert.equal(over.statusCode, 429);
  assert.equal(over.headers["retry-after"], "60");
  assert.equal(over.headers.location, undefined, "the browser is not sent back to the product");
  assert.match(over.body, /<title>Too many requests<\/title>/);
  assert.equal(over.headers["cache-control"], "no-store");
  // Another address is not affected by the first one's limit...
  assert.equal((await from("198.51.100.2")).statusCode, 303);
  // ...and no address counts towards a limit of the product: an authorization request proves no
  // product (Stage 4a, F2), so from further addresses it goes on.
  assert.equal((await from("198.51.100.3")).statusCode, 303);
  assert.equal((await from("198.51.100.5")).statusCode, 303, "no per-product limit");
  // Another client is not affected.
  assert.equal((await from("198.51.100.4", authUrl({ client_id: PUB.key, redirect_uri: PUB.redirect }))).statusCode, 303);
});

test("2.10: token limits per address and per product, which counts only requests that authenticated as it; failed client authentication per address, refused before the library", async () => {
  const app = await startApp(configWith({ RL_OIDC_TOKEN_PER_IP_PER_MIN: "3", RL_OIDC_TOKEN_PER_CLIENT_PER_MIN: "5", RL_OIDC_CLIENT_AUTH_FAILS_PER_IP: "2" }));
  const token = (ip: string, auth: string | undefined, body = "grant_type=authorization_code&code=unknown&redirect_uri=x&code_verifier=" + "v".repeat(43)) =>
    app.inject({ method: "POST", url: "/oidc/token", headers: { ...HOST, ...form, ...(auth ? { authorization: auth } : {}) }, payload: body, remoteAddress: ip });
  const tooMany = (res: Res, retryAfter: string) => {
    assert.equal(res.statusCode, 429, res.body);
    assert.deepEqual(res.json(), { error: "rate_limited", error_description: "Too many requests." });
    assert.equal(res.headers["retry-after"], retryAfter);
  };

  const pubBody = `grant_type=authorization_code&code=unknown&redirect_uri=x&code_verifier=${"v".repeat(43)}&client_id=${PUB.key}`;

  // Failed client authentication (2 per address in 15 minutes), counted when the library answers
  // 401: an unknown client...
  for (let i = 0; i < 2; i++) assert.equal((await token("192.0.2.6", basic("nobody", "wrong"))).statusCode, 401);
  // ...and from then on that address is refused before the library sees the request, even with
  // the right secret.
  tooMany(await token("192.0.2.6", basic(WEB.key, webSecret)), "900");
  // A wrong secret of a real client counts the same way; another address was not affected.
  assert.equal((await token("192.0.2.7", basic(WEB.key, "wrong-secret"))).statusCode, 401);
  assert.equal((await token("192.0.2.7", basic(WEB.key, "wrong-secret"))).statusCode, 401);
  tooMany(await token("192.0.2.7", basic(WEB.key, "wrong-secret")), "900");
  // A 400 from the library is not a failed authentication: three of them pass the limit of 2.
  for (let i = 0; i < 3; i++) assert.equal((await token("192.0.2.9", undefined, pubBody)).json<OAuthError>().error, "invalid_grant");

  // Per address (3): the fourth request from .9 is refused, whatever the client.
  tooMany(await token("192.0.2.9", undefined, pubBody), "60");
  tooMany(await token("192.0.2.9", basic(WEB.key, webSecret)), "60");

  // Per product (5): only requests that authenticated as the product count (Stage 4a, F2). The
  // wrong secrets from .7 did not, and the requests refused before the library were not counted.
  // Five that authenticate, then 429 for it alone.
  for (const ip of ["192.0.2.2", "192.0.2.3", "192.0.2.4", "192.0.2.8", "192.0.2.10"]) {
    assert.equal((await token(ip, basic(WEB.key, webSecret))).json<OAuthError>().error, "invalid_grant");
  }
  tooMany(await token("192.0.2.11", basic(WEB.key, webSecret)), "60");
  // A public application never authenticates: it has no product limit, only its senders' addresses.
  assert.equal((await token("192.0.2.5", undefined, pubBody)).json<OAuthError>().error, "invalid_grant");
});

test("section 4, CORS: discovery and keys for any origin; token and userinfo only for a public application's own origin; never the service's CORS", async () => {
  // Any origin: the library names the requesting origin.
  for (const url of ["/.well-known/openid-configuration", "/oidc/jwks"]) {
    const res = await A.inject({ method: "GET", url, headers: { ...HOST, origin: "https://anyone.example" } });
    assert.equal(res.headers["access-control-allow-origin"], "https://anyone.example", url);
    assert.equal(res.headers["access-control-allow-credentials"], undefined, url);
  }
  const fromOrigin = (origin: string, clientId: string) => A.inject({
    method: "POST", url: "/oidc/token", headers: { ...HOST, ...form, origin },
    payload: `grant_type=authorization_code&code=unknown&redirect_uri=${encodeURIComponent(PUB.redirect)}&code_verifier=${"v".repeat(43)}&client_id=${clientId}`,
  });
  const own = await fromOrigin(PUB.origin, PUB.key);
  assert.equal(own.statusCode, 400);
  assert.equal(own.headers["access-control-allow-origin"], PUB.origin);
  const other = await fromOrigin("https://evil.example", PUB.key);
  assert.equal(other.headers["access-control-allow-origin"], undefined);
  // The service's own web origin gets nothing from the service's CORS hook on the library's addresses.
  const web = await fromOrigin(cfg.origins.web, PUB.key);
  assert.equal(web.headers["access-control-allow-origin"], undefined);
  assert.equal(web.headers["access-control-allow-credentials"], undefined);
  // A web application never answers a browser.
  const webApp = await A.inject({ method: "POST", url: "/oidc/token", headers: { ...HOST, ...form, origin: "https://wiring.example.test", authorization: basic(WEB.key, webSecret) }, payload: "grant_type=authorization_code&code=unknown" });
  assert.equal(webApp.headers["access-control-allow-origin"], undefined);
  // The preflight of userinfo (it is sent with an Authorization header).
  const pre = await A.inject({ method: "OPTIONS", url: "/oidc/userinfo", headers: { ...HOST, origin: PUB.origin, "access-control-request-method": "GET", "access-control-request-headers": "authorization" } });
  assert.equal(pre.statusCode, 204, pre.body);
  serviceHeaders(pre, "preflight");
});
