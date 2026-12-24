// Stage 3 acceptance tests that need the service on a real port: the demo product
// (examples/demo-product) signs in through it with openid-client, which talks to the service over
// HTTP as any product does. Test 2, the owner's Phase 1 decision on offline_access, and test 24.
//
// The service listens on a free port of 127.0.0.1, which is also its issuer; the demo product on
// another. The "browser" is plain HTTP with one cookie jar: both are on 127.0.0.1, and cookies do
// not depend on the port. No JavaScript is needed: the pages have none.
import { test, after, before } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { request, type IncomingHttpHeaders } from "node:http";
import { createServer, type AddressInfo } from "node:net";
import { fileURLToPath } from "node:url";
import pg from "pg";
import type { AppConfig } from "../../../packages/core/src/config.ts";
import { startDemo } from "../../../examples/demo-product/server.ts";
import { runAppCommand } from "../src/cli/applications.ts";
import { runKeysCommand } from "../src/cli/keys.ts";
import { buildApp } from "../src/app.ts";
import { pool } from "../src/db/tenant-db.ts";
import { createDummyHash, loadBlocklist } from "../src/security/passwords.ts";
import { createOrg, loginSession, makeTestEnv, must, testConfig, whoAmI, type Org } from "./helpers.ts";
import { closeApps, makeApp, sess, type Shared } from "./stage2.helpers.ts";
import { Browser, Jar, readIdToken, tokensFor, type Client } from "./stage3.browser.ts";

const appUrl = new URL(process.env.DATABASE_URL ?? "postgres://iam_app:iam_app_dev@127.0.0.1:5433/iam_test");
const ownerUrl = new URL(process.env.IAM_TEST_OWNER_URL ?? `postgres://iam_owner:iam_owner_dev@127.0.0.1:${appUrl.port}/postgres`);
ownerUrl.pathname = appUrl.pathname;
const owner = new pg.Client({ connectionString: ownerUrl.toString() });

async function freePort(): Promise<number> {
  const s = createServer();
  await new Promise<void>((resolve) => s.listen(0, "127.0.0.1", resolve));
  const { port } = s.address() as AddressInfo;
  await new Promise<void>((resolve) => s.close(() => { resolve(); }));
  return port;
}

// ---------- a browser over HTTP ----------

type HttpRes = { status: number; headers: IncomingHttpHeaders; body: string; url: string };
const ACCEPT = "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8";

class HttpBrowser {
  readonly jar = new Jar();
  /** Every answer, in order: what a person would have seen go by. */
  readonly seen: HttpRes[] = [];
  send(method: "GET" | "POST", url: string, form?: Record<string, string>): Promise<HttpRes> {
    const u = new URL(url);
    const body = form ? new URLSearchParams(form).toString() : undefined;
    const headers: Record<string, string | number> = { accept: ACCEPT, cookie: this.jar.header(u.pathname) };
    // A form posted from a page goes to that page's own address here, so its origin is the target's.
    if (body !== undefined) Object.assign(headers, { "content-type": "application/x-www-form-urlencoded", origin: u.origin, "content-length": Buffer.byteLength(body) });
    return new Promise<HttpRes>((resolve, reject) => {
      const req = request(u, { method, headers }, (m) => {
        let data = "";
        m.setEncoding("utf8");
        m.on("data", (d: string) => { data += d; });
        m.on("end", () => {
          const res = { status: m.statusCode ?? 0, headers: m.headers, body: data, url: u.href };
          this.jar.take(res as never);
          this.seen.push(res);
          resolve(res);
        });
      });
      req.on("error", reject);
      if (body !== undefined) req.write(body);
      req.end();
    });
  }
  /** A request, then every redirect followed, as a browser does. */
  async go(method: "GET" | "POST", url: string, form?: Record<string, string>): Promise<HttpRes> {
    let res = await this.send(method, url, form);
    for (let i = 0; i < 20 && [301, 302, 303, 307, 308].includes(res.status); i++) {
      res = await this.send("GET", new URL(String(res.headers.location), res.url).href);
    }
    return res;
  }
}

const title = (res: HttpRes): string => /<title>([^<]*)<\/title>/.exec(res.body)?.[1] ?? "";
const unescapeHtml = (s: string): string =>
  s.replace(/&quot;/g, '"').replace(/&#39;/g, "'").replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&amp;/g, "&");
const field = (res: HttpRes, name: string): string => {
  const m = new RegExp(`name="${name}" value="([^"]*)"`).exec(res.body);
  assert.ok(m, `${name} in ${res.body}`);
  return unescapeHtml(m[1]);
};
const shown = (res: HttpRes, id: string): string => {
  const m = new RegExp(`id="${id}">([^<]*)<`).exec(res.body);
  assert.ok(m, `${id} in ${res.body}`);
  return unescapeHtml(m[1]);
};
const claimsOf = (res: HttpRes): Record<string, unknown> => {
  const m = /<pre id="claims">([\s\S]*?)<\/pre>/.exec(res.body);
  assert.ok(m, res.body);
  return JSON.parse(unescapeHtml(m[1])) as Record<string, unknown>;
};
/** The service's pages a person saw on the way (answers with a page, not redirects). */
const pagesOf = (b: HttpBrowser, issuer: string, from: number): string[] =>
  b.seen.slice(from).filter((r) => r.url.startsWith(`${issuer}/`) && r.status === 200).map(title);

// ---------- the service, the demo product and an organisation ----------

let S: number; // the service's port
let ISSUER: string;
let cfg: AppConfig;
let env: Record<string, string>;
let shared: Shared;
let service: Awaited<ReturnType<typeof makeApp>> | undefined;
let demo: Awaited<ReturnType<typeof startDemo>> | undefined;
let demoUrl: string;
let secret: string;
let org: Org;
const DEMO = "demo-product";
const PASSWORD = "lantern-orchard-ferry-52";

/** The service on its port. A restart reads the signing keys again, as a restarted server does. */
async function startService(): Promise<void> {
  if (service) await service.app.close();
  service = await makeApp(shared, env);
  await service.app.listen({ port: S, host: "127.0.0.1" });
}

before(async () => {
  await owner.connect();
  S = await freePort();
  ISSUER = `http://127.0.0.1:${String(S)}`;
  env = { APP_ORIGIN: ISSUER, PORT: String(S), MIGRATION_DATABASE_URL: ownerUrl.toString() };
  cfg = testConfig(env);
  shared = { blocklist: loadBlocklist(), dummyHash: await createDummyHash(cfg.argon2) };
  await runKeysCommand(["init"], cfg);
  await startService();

  // The operator registers the product with its two addresses, then starts it with its secret.
  const D = await freePort();
  demoUrl = `http://127.0.0.1:${String(D)}`;
  const lines = await runAppCommand(["create", "--key", DEMO, "--name", "Demo product", "--type", "web",
    "--redirect-uri", `${demoUrl}/callback`, "--post-logout-uri", `${demoUrl}/signed-out`], cfg);
  secret = /: ([A-Za-z0-9_-]{43})$/.exec(lines.find((l) => /secret/i.test(l)) ?? "")?.[1] ?? "";
  assert.ok(secret, "the secret was printed once");
  for (const role of ["viewer", "editor"]) await runAppCommand(["role", "add", "--app", DEMO, "--role", role], cfg);
  demo = await startDemo({ issuer: ISSUER, clientId: DEMO, clientSecret: secret, baseUrl: demoUrl, port: D });

  // An organisation that has the product, whose owner holds the role "viewer" in it, given
  // through the tenant API as an organisation's administrator gives it.
  org = await createOrg(must(service).app, must(service).sent, { slug: "demo-org", password: PASSWORD, mfaRequired: false });
  await runAppCommand(["enable", "--slug", org.slug, "--app", DEMO], cfg);
  await setRoles(["viewer"]);
});

after(async () => {
  await demo?.close();
  await closeApps();
  await owner.end();
  await pool.end();
});

async function setRoles(roles: string[]): Promise<void> {
  const s = await loginSession(must(service).app, org.slug, org.ownerEmail, PASSWORD);
  const appId = (await owner.query<{ id: string }>("SELECT id FROM applications WHERE key = $1", [DEMO])).rows[0].id;
  const res = await must(service).app.inject({
    method: "PUT", url: `/users/${s.userId}/applications/${appId}/roles`, headers: sess(s), payload: { roles, current_password: PASSWORD },
  });
  assert.equal(res.statusCode, 200, res.body);
}

/** A sign-in through the demo product on the service's pages; the demo's page afterwards. */
async function signIn(b: HttpBrowser, path = "/login"): Promise<{ page: HttpRes; authorize: URL }> {
  const start = await b.send("GET", `${demoUrl}${path}`);
  assert.equal(start.status, 303);
  const authorize = new URL(String(start.headers.location));
  const login = await b.go("GET", authorize.href);
  assert.equal(title(login), "Sign in", login.body);
  const uid = /\/interaction\/([A-Za-z0-9_-]+)$/.exec(new URL(login.url).pathname)?.[1];
  assert.ok(uid, login.url);
  const page = await b.go("POST", `${ISSUER}/interaction/${uid}/login`, {
    csrf: field(login, "csrf"), org: org.slug, email: org.ownerEmail, password: PASSWORD,
  });
  return { page, authorize };
}

// ---------- the tests ----------

test("2. the demo product completes the code flow; signature, issuer, audience, expiry and nonce validate; the claims are as specified", async () => {
  const b = new HttpBrowser();
  const { page, authorize } = await signIn(b);

  // What the product asked for: the code flow with PKCE (S256), a state and a nonce.
  assert.equal(authorize.origin + authorize.pathname, `${ISSUER}/oidc/auth`);
  for (const p of ["state", "nonce", "code_challenge"]) assert.ok(authorize.searchParams.get(p), p);
  assert.deepEqual([authorize.searchParams.get("response_type"), authorize.searchParams.get("code_challenge_method"), authorize.searchParams.get("scope")],
    ["code", "S256", "openid"]);

  // Signed in. The product shows what the ID token says, after the library has checked it.
  assert.equal(page.url, `${demoUrl}/`);
  assert.equal(title(page), "Signed in", page.body);
  const c = claimsOf(page);
  const me = await whoAmI(must(service).app, must(b.jar.get(cfg.session.cookieName)));
  assert.equal(c.iss, ISSUER);
  assert.equal(c.aud, DEMO);
  assert.equal(c.nonce, authorize.searchParams.get("nonce"));
  assert.equal(typeof c.exp, "number");
  assert.equal(typeof c.iat, "number");
  assert.equal((c.exp as number) - (c.iat as number), 600, "the ID token lives 10 minutes");
  assert.equal(c.sub, me.userId);
  assert.equal(c.org_id, org.tenantId);
  assert.equal(c.org_slug, org.slug);
  assert.deepEqual(c.roles, ["viewer"]);
  assert.deepEqual(c.amr, ["pwd"]);
  assert.equal(c.acr, "urn:whh:acr:pwd");
  assert.equal(c.sid, me.sessionId, "the service session");
  assert.equal(typeof c.auth_time, "number");
  // Exactly these: no email without the email scope, and no at_hash, which the library puts only
  // in ID tokens sent from the authorization endpoint (off here; contract section 2.5).
  assert.deepEqual(Object.keys(c).sort(), ["acr", "amr", "aud", "auth_time", "exp", "iat", "iss", "nonce", "org_id", "org_slug", "roles", "sid", "sub"]);
  assert.deepEqual([shown(page, "sub"), shown(page, "org_slug"), shown(page, "roles"), shown(page, "amr"), shown(page, "acr"), shown(page, "refresh_token")],
    [me.userId, org.slug, "viewer", "pwd", "urn:whh:acr:pwd", "no"]);
  assert.doesNotMatch(page.body, /eyJ[A-Za-z0-9_-]+\.eyJ/, "no token in the page");
  assert.deepEqual(b.jar.get("demo_session")?.length, 43, "the browser holds only the product's opaque session");

  // The library refuses what it should. A response whose ID token signature was changed on the
  // way, a product whose clock is past the ID token's expiry, and a callback it did not start.
  const tamperedFetch = async (url: string, init: RequestInit): Promise<Response> => {
    const r = await fetch(url, init);
    if (!url.endsWith("/oidc/token")) return r;
    const body = await r.json() as Record<string, unknown>;
    const t = String(body.id_token);
    body.id_token = `${t.slice(0, -2)}${t.endsWith("AA") ? "BB" : "AA"}`;
    return new Response(JSON.stringify(body), { status: r.status, headers: { "content-type": "application/json" } });
  };
  const variants = [
    { name: "signature", opts: { fetch: tamperedFetch as typeof fetch }, error: /^OAUTH_INVALID_RESPONSE: .*\(JWT signature verification failed\)$/ },
    { name: "expiry", opts: { clockSkewSeconds: 3600 }, error: /^OAUTH_JWT_TIMESTAMP_CHECK_FAILED: .*\bexp\b/ },
  ];
  for (const v of variants) {
    const port = await freePort();
    // The same registered product, at another address: register it for this check.
    await runAppCommand(["update", "--app", DEMO, "--redirect-uri", `${demoUrl}/callback`, "--redirect-uri", `http://127.0.0.1:${String(port)}/callback`,
      "--post-logout-uri", `${demoUrl}/signed-out`], cfg);
    const other = await startDemo({ issuer: ISSUER, clientId: DEMO, clientSecret: secret, baseUrl: `http://127.0.0.1:${String(port)}`, port, ...v.opts });
    try {
      const ob = new HttpBrowser();
      const start = await ob.send("GET", `http://127.0.0.1:${String(port)}/login`);
      const login = await ob.go("GET", String(start.headers.location));
      const uid = must(/\/interaction\/([A-Za-z0-9_-]+)$/.exec(new URL(login.url).pathname))[1];
      const refused = await ob.go("POST", `${ISSUER}/interaction/${uid}/login`, { csrf: field(login, "csrf"), org: org.slug, email: org.ownerEmail, password: PASSWORD });
      assert.equal(refused.status, 400, v.name);
      assert.equal(title(refused), "Sign-in failed", v.name);
      assert.match(shown(refused, "error"), v.error, v.name);
    } finally {
      await other.close();
    }
  }
  await runAppCommand(["update", "--app", DEMO, "--redirect-uri", `${demoUrl}/callback`, "--post-logout-uri", `${demoUrl}/signed-out`], cfg);
  const stray = await b.go("GET", `${demoUrl}/callback?code=x&state=not-started-here&iss=${encodeURIComponent(ISSUER)}`);
  assert.equal(stray.status, 400);
  assert.equal(title(stray), "Sign-in failed");
});

test("offline_access (the owner's Phase 1 decision): with prompt=consent a first-party product gets a refresh token and no consent page", async () => {
  const b = new HttpBrowser();
  const before = b.seen.length;
  const { page, authorize } = await signIn(b, "/login?offline=1");
  assert.equal(authorize.searchParams.get("scope"), "openid offline_access");
  assert.equal(authorize.searchParams.get("prompt"), "consent");
  assert.equal(title(page), "Signed in");
  assert.equal(shown(page, "refresh_token"), "yes", "a refresh token was issued");
  assert.deepEqual(pagesOf(b, ISSUER, before), ["Sign in"], "the sign-in page only: no consent page");

  // Signed in already: the same request goes through with no page at all.
  const again = b.seen.length;
  const sso = await b.go("GET", `${demoUrl}/login?offline=1`);
  assert.equal(title(sso), "Signed in");
  assert.equal(shown(sso, "refresh_token"), "yes");
  assert.deepEqual(pagesOf(b, ISSUER, again), [], "no page of the service");
});

test("the demo product refreshes (new roles show) and signs out (the service's sign-in ends too)", async () => {
  const b = new HttpBrowser();
  const { page } = await signIn(b, "/login?offline=1");
  assert.deepEqual(claimsOf(page).roles, ["viewer"]);

  // The administrator gives another role; a refresh carries it.
  await setRoles(["editor", "viewer"]);
  const refreshed = await b.go("POST", `${demoUrl}/refresh`, { csrf: field(page, "csrf") });
  assert.equal(title(refreshed), "Signed in");
  assert.deepEqual(claimsOf(refreshed).roles, ["editor", "viewer"]);
  assert.equal(shown(refreshed, "roles"), "editor viewer");
  // A refresh without the page's form token is refused.
  assert.equal((await b.go("POST", `${demoUrl}/refresh`, { csrf: "forged" })).status, 403);

  // Sign out: the product forgets its tokens and sends the browser to the service, which asks,
  // then ends its own sign-in and sends the browser back.
  const ask = await b.go("POST", `${demoUrl}/logout`, { csrf: field(refreshed, "csrf") });
  assert.equal(new URL(ask.url).origin, ISSUER);
  assert.equal(title(ask), "Sign out");
  assert.match(ask.body, /Sign out of Demo product\?/);
  const sid = must(b.jar.get(cfg.session.cookieName));
  const done = await b.go("POST", `${ISSUER}/oidc/session/end/confirm`, { xsrf: field(ask, "xsrf"), logout: "yes" });
  assert.equal(done.url.split("?")[0], `${demoUrl}/signed-out`);
  assert.equal(title(done), "Signed out");
  assert.match(done.body, /You are signed out\./, "the state came back");
  assert.equal((await must(service).app.inject({ method: "GET", url: "/me", headers: { cookie: `${cfg.session.cookieName}=${sid}` } })).statusCode, 401);
  assert.equal(title(await b.go("GET", `${demoUrl}/`)), "Demo product", "signed out of the product");
  // Signing in again needs the password again.
  const next = await b.send("GET", `${demoUrl}/login`);
  assert.equal(title(await b.go("GET", String(next.headers.location))), "Sign in");

  await setRoles(["viewer"]); // as the other tests expect
});

test("24. after iam keys rotate, new tokens use the new key, old tokens still verify until they expire, and the rotation is audited; the server refuses to start without an active key", async () => {
  const keys = async () => (await owner.query<{ kid: string; state: string }>(
    "SELECT kid, state FROM signing_keys ORDER BY CASE state WHEN 'active' THEN 0 WHEN 'next' THEN 1 ELSE 2 END, created_at")).rows;
  const client: Client = { key: DEMO, redirect: `${demoUrl}/callback`, secret };
  const who = { org: org.slug, email: org.ownerEmail, password: PASSWORD };

  // Before: an ID token from the active key, and a product signed in with a refresh token.
  const [active, next] = await keys();
  const old = await tokensFor(must(service).app, ISSUER, client, await new Browser(must(service).app, ISSUER).signIn(client, who));
  assert.equal((await readIdToken(must(service).app, ISSUER, old.id_token)).kid, active.kid);
  const b = new HttpBrowser();
  const { page } = await signIn(b, "/login?offline=1");
  assert.equal(shown(page, "refresh_token"), "yes");

  // Rotate, audited in the operator chain, and restart the service.
  const printed = await runKeysCommand(["rotate"], cfg);
  assert.match(printed.join("\n"), /Restart every running instance/);
  const rotated = (await owner.query<{ action: string; outcome: string; metadata: Record<string, unknown> }>(
    "SELECT action, outcome, metadata FROM platform_audit_events ORDER BY chain_seq DESC LIMIT 1")).rows[0];
  assert.deepEqual([rotated.action, rotated.outcome, rotated.metadata.old, rotated.metadata.new], ["platform.key.rotate", "success", active.kid, next.kid]);
  await startService();

  // New tokens use the new key; the old ID token still verifies against the published keys.
  const fresh = await tokensFor(must(service).app, ISSUER, client, await new Browser(must(service).app, ISSUER).signIn(client, who));
  assert.equal((await readIdToken(must(service).app, ISSUER, fresh.id_token)).kid, next.kid);
  assert.equal((await readIdToken(must(service).app, ISSUER, old.id_token)).kid, active.kid, "the old token still verifies");
  // The product's refresh token from before the rotation still works, and the product validates
  // the new ID token, signed with the new key.
  const refreshed = await b.go("POST", `${demoUrl}/refresh`, { csrf: field(page, "csrf") });
  assert.equal(title(refreshed), "Signed in", refreshed.body);
  // A new sign-in through the product, after the restart, validates too.
  const nb = new HttpBrowser();
  assert.equal(title((await signIn(nb)).page), "Signed in");

  // The retired key is published for 24 hours, long after the old ID token (10 minutes) has
  // expired. Past that (the stored time moved, not waited for), a restarted service no longer
  // publishes it.
  await owner.query("UPDATE signing_keys SET published_until = now() - interval '1 second' WHERE state = 'retired'");
  await startService();
  const jwks = (await must(service).app.inject({ method: "GET", url: "/oidc/jwks", headers: { host: new URL(ISSUER).host } })).json<{ keys: Array<{ kid: string }> }>();
  assert.ok(!jwks.keys.some((k) => k.kid === active.kid));

  // No active key: the protocol answers 503, and the server refuses to start. (Put back afterwards.)
  const now = await keys();
  await owner.query("UPDATE signing_keys SET state = 'retired', retired_at = now(), published_until = now() + interval '1 day' WHERE state = 'active'");
  try {
    const keyless = await buildApp({ config: cfg });
    try {
      assert.equal(keyless.oidcReady, false);
      assert.equal((await keyless.inject({ method: "GET", url: "/oidc/jwks", headers: { host: new URL(ISSUER).host } })).statusCode, 503);
    } finally {
      await keyless.close();
    }
    const spawnEnv = Object.fromEntries(Object.entries({ ...makeTestEnv(env), PATH: process.env.PATH, SystemRoot: process.env.SystemRoot })
      .filter((e): e is [string, string] => typeof e[1] === "string"));
    const run = spawnSync(process.execPath, [fileURLToPath(new URL("../src/server.ts", import.meta.url))],
      { env: spawnEnv, encoding: "utf8", timeout: 60_000 });
    assert.equal(run.status, 1, run.stderr);
    assert.match(run.stderr, /No active signing key/);
  } finally {
    await owner.query("UPDATE signing_keys SET state = 'active', retired_at = NULL, published_until = NULL WHERE kid = $1", [now[0].kid]);
  }
});
