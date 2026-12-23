// Stage 4a, Phase 0: fixes F1 to F4 of the Stage 3 review (docs/stage-4a-prompt.md), each test
// built from the reviewer's proof. F5 is in stage4a.fixes.test.ts. Real PostgreSQL, the real
// sign-in library, nothing mocked.
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { runAppCommand } from "../src/cli/applications.ts";
import { runKeysCommand } from "../src/cli/keys.ts";
import { pool } from "../src/db/tenant-db.ts";
import { createDummyHash, loadBlocklist } from "../src/security/passwords.ts";
import { addressBucket, sha256Hex } from "../src/http/guards.ts";
import { createOrg, login, loginSession, setMfaRequired, testConfig, whoAmI, ORIGIN, type Org, type SentMail } from "./helpers.ts";
import { auditOf, capturedLogs, closeApps, freshCode, makeApp, orgWithEnrolledOwner, rows, userIdByEmail } from "./stage2.helpers.ts";
import {
  basic, Browser, codeOf, csrfOf, readIdToken, titleOf, tokenRequest, tokensFor, userinfo, VERIFIER, type Client, type Person, type Tokens,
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

/** The organisation has the application, and its owner the application's viewer role. */
async function grantApp(org: Org, key: string): Promise<void> {
  await runAppCommand(["enable", "--slug", org.slug, "--app", key], cfg);
  const userId = await userIdByEmail(org.tenantId, org.ownerEmail);
  await rows(org.tenantId,
    `INSERT INTO user_application_roles (tenant_id, user_id, application_id, role_key)
     SELECT $1, $2, id, 'viewer' FROM applications WHERE key = $3`, [org.tenantId, userId, key]);
}
const grantWeb = (org: Org): Promise<void> => grantApp(org, WEB.key);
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

const grantPub = (org: Org): Promise<void> => grantApp(org, PUB.key);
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

// ---------- F2: a product's limits cannot be used to block its users ----------

/** An application of its own, with the viewer role: no other test counts towards its limits. */
async function product(key: string, type: "web" | "public", redirect: string): Promise<Client> {
  const lines = await runAppCommand(["create", "--key", key, "--name", key, "--type", type, "--redirect-uri", redirect], cfg);
  await runAppCommand(["role", "add", "--app", key, "--role", "viewer"], cfg);
  const secret = /: ([A-Za-z0-9_-]{43})$/.exec(lines.find((l) => /secret/i.test(l)) ?? "")?.[1];
  assert.equal(secret !== undefined, type === "web", "a web application has a secret, a public one none");
  return secret === undefined ? { key, redirect } : { key, redirect, secret };
}
/** The service with other limits (section 2.10). */
const appWith = async (env: Record<string, string>): Promise<App> =>
  (await makeApp({ blocklist: loadBlocklist(), dummyHash: await createDummyHash(cfg.argon2) }, { ...OWNER, ...env })).app;
/** The service as one address reaches it. */
const from = (app: App, remoteAddress: string) =>
  ({ inject: (o: Record<string, unknown>) => app.inject({ ...o, remoteAddress } as never) }) as never;
const HOST = { host: new URL(ISSUER).host };
const hitsOf = async (bucket: string): Promise<number> =>
  (await pool.query<{ hits: number }>("SELECT hits FROM rate_limits WHERE bucket_key = $1", [bucket])).rows.at(0)?.hits ?? 0;
/** HTTP Basic with a secret as given, not encoded: the library refuses it before it looks the product up. */
const malformed = (key: string, secret: string): string => `Basic ${Buffer.from(`${key}:${secret}`).toString("base64")}`;

test("F2: requests with a product's public id and no valid secret, from many addresses, do not stop that product's real sign-ins or refreshes", async () => {
  const shop = await product("f2-web", "web", "https://f2.example.test/cb");
  const spa = await product("f2-spa", "public", "http://localhost:4200/cb");
  const org = await createOrg(P, sentP, { slug: "fx-flood", mfaRequired: false });
  for (const c of [shop, spa]) await grantApp(org, c.key);
  // A product limit of 4 a minute, and roomy limits per address: only the products' limits matter
  // here. The old per-product authorization limit is still set, as an operator may have left it:
  // the service names it at startup, and does not read it.
  const mark = capturedLogs().length;
  const L = await appWith({
    RL_OIDC_TOKEN_PER_CLIENT_PER_MIN: "4", RL_OIDC_AUTHORIZE_PER_CLIENT_PER_MIN: "2",
    RL_OIDC_AUTHORIZE_PER_IP_PER_MIN: "6000", RL_OIDC_TOKEN_PER_IP_PER_MIN: "60000", RL_OIDC_CLIENT_AUTH_FAILS_PER_IP: "1000",
  });
  const warned = capturedLogs().slice(mark).split("\n").filter(Boolean)
    .map((l) => JSON.parse(l) as { event?: string; level?: number; msg?: string }).filter((l) => l.event === "config.warning");
  assert.deepEqual(warned.map((l) => [l.level, l.msg?.split(" ", 1)[0]]), [[40, "RL_OIDC_AUTHORIZE_PER_CLIENT_PER_MIN"]], "named once, at warn level");
  const urls = new Browser(L as never, ISSUER);
  const noCode = { grant_type: "authorization_code", code: "no-such-code", code_verifier: VERIFIER };
  const answers: number[] = [];
  for (let i = 1; i <= 12; i++) {
    const ip = `198.18.${i}.7`;
    for (const c of [shop, spa]) answers.push((await L.inject({ method: "GET", url: urls.authUrl(c, OFFLINE), headers: HOST, remoteAddress: ip })).statusCode);
    const as = from(L, ip);
    const form = { ...noCode, redirect_uri: shop.redirect };
    answers.push((await tokenRequest(as, ISSUER, shop, form, basic(shop.key, "not-the-secret"))).statusCode);
    answers.push((await tokenRequest(as, ISSUER, shop, form, malformed(shop.key, "%zz"))).statusCode);
    answers.push((await tokenRequest(as, ISSUER, { key: shop.key, redirect: shop.redirect }, form)).statusCode);
    answers.push((await tokenRequest(as, ISSUER, spa, { ...noCode, redirect_uri: spa.redirect })).statusCode);
  }

  // The person signs in to both products, and each product refreshes.
  const shopTokens = await tokensFor(L as never, ISSUER, shop, await new Browser(L as never, ISSUER).signIn(shop, who(org), OFFLINE));
  const shopRefresh = await tokenRequest(L as never, ISSUER, shop, { grant_type: "refresh_token", refresh_token: shopTokens.refresh_token! });
  assert.equal(shopRefresh.statusCode, 200, shopRefresh.body);
  const spaTokens = await tokensFor(L as never, ISSUER, spa, await new Browser(L as never, ISSUER).signIn(spa, who(org), OFFLINE));
  assert.ok(spaTokens.refresh_token, "the public product has a refresh token");
  const spaRefresh = await tokenRequest(L as never, ISSUER, spa, { grant_type: "refresh_token", refresh_token: spaTokens.refresh_token });
  assert.equal(spaRefresh.statusCode, 200, spaRefresh.body);

  // The flood had the library's own answers, never a limit's: the interaction page, a wrong or
  // malformed secret, an unknown code.
  assert.deepEqual([...new Set(answers)].sort(), [303, 400, 401]);
});

test("F2: a product's limit counts only requests that authenticated as it, and holds for them; a failed authentication, a malformed secret included, counts against the address and in the product's own failure count, which refuses nothing", async () => {
  const lim = await product("f2-lim", "web", "https://f2-lim.example.test/cb");
  const L = await appWith({ RL_OIDC_TOKEN_PER_CLIENT_PER_MIN: "3", RL_OIDC_CLIENT_AUTH_FAILS_PER_IP: "2" });
  const form = { grant_type: "authorization_code", code: "no-such-code", redirect_uri: lim.redirect, code_verifier: VERIFIER };
  const send = (ip: string, auth?: string) => tokenRequest(from(L, ip), ISSUER, lim, form, auth);

  // A malformed secret (badly encoded, then empty), twice from one address: the library refuses it...
  for (const secret of ["%zz", ""]) {
    const res = await send("192.0.2.150", malformed(lim.key, secret));
    assert.equal(res.statusCode, 400, res.body);
    assert.equal(res.json().error, "invalid_request");
  }
  // ...and both are failed authentications: that address is refused for the window, with the
  // right secret too.
  const refused = await send("192.0.2.150");
  assert.equal(refused.statusCode, 429, refused.body);
  assert.equal(refused.headers["retry-after"], "900");
  // Wrong secrets from five other addresses, one each.
  for (let i = 151; i <= 155; i++) assert.equal((await send(`192.0.2.${i}`, basic(lim.key, "not-the-secret"))).statusCode, 401);
  // All seven are in the product's own failure count; none is in its limit.
  assert.equal(await hitsOf(`oidc:client_auth_fail:client:${sha256Hex(lim.key)}`), 7);
  assert.equal(await hitsOf(`oidc:token:client:${sha256Hex(lim.key)}`), 0);

  // That count refuses nothing. The limit counts the requests that authenticated as the product,
  // and refuses the fourth, from any address.
  for (let i = 156; i <= 158; i++) assert.equal((await send(`192.0.2.${i}`)).json().error, "invalid_grant");
  const fourth = await send("192.0.2.159");
  assert.equal(fourth.statusCode, 429, fourth.body);
  assert.equal(fourth.headers["retry-after"], "60");
  assert.equal(fourth.json().error, "rate_limited");
  assert.equal(await hitsOf(`oidc:token:client:${sha256Hex(lim.key)}`), 3);
});

test("F2: every per-address limit groups IPv6 addresses by their /64, however written; an IPv4-mapped address is its IPv4 address", async () => {
  const L = await appWith({ RL_OIDC_AUTHORIZE_PER_IP_PER_MIN: "2", RL_LOGIN_PER_IP_PER_MIN: "2" });
  const url = new Browser(L as never, ISSUER).authUrl(pub());
  const authorize = async (ip: string) => (await L.inject({ method: "GET", url, headers: HOST, remoteAddress: ip })).statusCode;
  assert.equal(await authorize("2001:db8:f2:64::1"), 303);
  assert.equal(await authorize("2001:0DB8:00F2:0064:FFFF:0:0:2"), 303, "the same /64, written in full");
  assert.equal(await authorize("2001:db8:f2:64:1:2:3:4"), 429, "the third from that /64");
  assert.equal(await authorize("2001:db8:f2:65::1"), 303, "the next /64 has its own count");
  assert.equal(await authorize("::ffff:198.18.64.1"), 303);
  assert.equal(await authorize("198.18.64.1"), 303, "the same IPv4 address, written as IPv4");
  assert.equal(await authorize("::ffff:c612:4001"), 429, "the same IPv4 address again, in hexadecimal");
  assert.equal(await authorize("198.18.64.2"), 303, "another IPv4 address");

  // The sign-in functions' own limits (stage 1: sign-in per address) group addresses the same way.
  const signIn = async (ip: string) => (await login(from(L, ip), "fx-nowhere", "nobody@example.test", "not-the-password")).statusCode;
  assert.equal(await signIn("2001:db8:f2:66::1"), 401);
  assert.equal(await signIn("2001:db8:f2:66:abcd::2"), 401);
  assert.equal(await signIn("2001:db8:f2:66:ffff:ffff:ffff:ffff"), 429, "the third from that /64");
  assert.equal(await signIn("2001:db8:f2:67::1"), 401, "the next /64 has its own count");

  // The forms the tests above do not send. A zone index names an interface, not a host; a dotted
  // quad may end any IPv6 address; anything that is not an address counts as written, and no
  // address as "unknown", as before F2.
  assert.equal(addressBucket("fe80::1%eth0"), addressBucket("fe80:0:0:0:ffff::2"));
  assert.equal(addressBucket("2001:db8:f2:68:0:0:198.18.64.1"), addressBucket("2001:db8:f2:68::1"));
  assert.equal(addressBucket("::198.18.64.1"), addressBucket("::1"), "IPv4-compatible is not IPv4-mapped");
  assert.notEqual(addressBucket("::198.18.64.1"), addressBucket("198.18.64.1"));
  for (const odd of ["1::2::3", "::ffff:300.1.1.1", "1:2:3:4:5:6:7:8:9", "1:2:3:4:5:6:7", "1:2:3:4::5:6:7:8", "g::1", "a:b", "-"]) {
    assert.equal(addressBucket(odd), sha256Hex(odd), odd);
  }
  for (const none of [null, undefined, ""]) assert.equal(addressBucket(none), sha256Hex("unknown"));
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
