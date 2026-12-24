// Stage 3, build item 5: the sign-in pages (docs/api/stage-3-contract.md section 5), real
// PostgreSQL, nothing mocked. A browser is played by a cookie jar that keeps each cookie's path:
// the library's interaction cookies are scoped to /interaction/{uid} and /oidc/auth/{uid}.
//
// Every user here has the application enabled for the organisation and a role key in it, so the
// entitlement and role checks of build item 6 find nothing to refuse.
import { test, after, before } from "node:test";
import assert from "node:assert/strict";
import { runAppCommand } from "../src/cli/applications.ts";
import { runKeysCommand } from "../src/cli/keys.ts";
import { pool } from "../src/db/tenant-db.ts";
import { createDummyHash, loadBlocklist } from "../src/security/passwords.ts";
import { cookieFrom, createOrg, login as loginJson, loginSession, must, ORIGIN, testConfig, type App, type MeBody, type Org, type SentMail } from "./helpers.ts";
import {
  auditOf, closeApps, countAudit, freshCode, hasAudit, makeApp, orgWithEnrolledOwner, rows, userIdByEmail, wrongCode,
  type Person, type Res, type Shared,
} from "./stage2.helpers.ts";

const appUrl = new URL(process.env.DATABASE_URL ?? "postgres://iam_app:iam_app_dev@127.0.0.1:5433/iam_test");
const ownerUrl = new URL(process.env.IAM_TEST_OWNER_URL ?? `postgres://iam_owner:iam_owner_dev@127.0.0.1:${appUrl.port}/postgres`);
ownerUrl.pathname = appUrl.pathname;
const OWNER_ENV = { MIGRATION_DATABASE_URL: ownerUrl.toString() };
const cfg = testConfig(OWNER_ENV);
const ISSUER = cfg.origins.app;
const HOST = { host: new URL(ISSUER).host };
const PAGE_CSP = "default-src 'none'; style-src 'self'; img-src 'self'; base-uri 'none'; frame-ancestors 'none'";
const LOGIN_FAILED = "The organisation, email or password is not right.";
const CODE_FAILED = "That code did not work.";

const WEB = { key: "pages-web", name: "Shop <web> & co", redirect: "https://shop.example.test/cb" };
const TWO = { key: "pages-two", name: "Books", redirect: "https://books.example.test/cb" };
const STRICT = { key: "pages-strict", name: "Payroll", redirect: "https://payroll.example.test/cb" };
type AppDef = typeof WEB;

let shared: Shared;
let NOKEY: App;
let A: App;
let sent: SentMail[];
let acme: Org; // no second factor required
let beta: Org; // the organisation requires a second factor (the default)
let gamma: { org: Org; owner: Person }; // the owner has an authenticator app

async function grantAll(org: Org, email: string): Promise<void> {
  const userId = await userIdByEmail(org.tenantId, email);
  for (const a of [WEB, TWO, STRICT]) {
    await rows(org.tenantId,
      `INSERT INTO user_application_roles (tenant_id, user_id, application_id, role_key)
       SELECT $1, $2, id, 'member' FROM applications WHERE key = $3`, [org.tenantId, userId, a.key]);
  }
}

before(async () => {
  shared = { blocklist: loadBlocklist(), dummyHash: await createDummyHash(cfg.argon2) };
  ({ app: NOKEY } = await makeApp(shared, OWNER_ENV)); // built before there is a signing key
  await runKeysCommand(["init"], cfg);
  for (const a of [WEB, TWO, STRICT]) {
    await runAppCommand(["create", "--key", a.key, "--name", a.name, "--type", "web", "--redirect-uri", a.redirect,
      ...(a === STRICT ? ["--require-mfa"] : [])], cfg);
    await runAppCommand(["role", "add", "--app", a.key, "--role", "member"], cfg);
  }
  ({ app: A, sent } = await makeApp(shared, OWNER_ENV));
  acme = await createOrg(A, sent, { slug: "pg-acme", mfaRequired: false });
  beta = await createOrg(A, sent, { slug: "pg-beta" });
  gamma = await orgWithEnrolledOwner(A, sent, "pg-gamma", { mfaRequired: false });
  for (const org of [acme, beta, gamma.org]) {
    for (const a of [WEB, TWO, STRICT]) await runAppCommand(["enable", "--slug", org.slug, "--app", a.key], cfg);
    await grantAll(org, org.ownerEmail);
  }
});
after(async () => {
  await closeApps();
  await pool.end();
});

// ---------- a browser ----------

class Jar {
  private readonly cookies = new Map<string, { name: string; value: string; path: string }>();
  take(res: Res): void {
    const sc = res.headers["set-cookie"];
    for (const line of Array.isArray(sc) ? sc : sc ? [sc] : []) {
      const [pair, ...attrs] = line.split(";").map((s) => s.trim());
      const name = pair.slice(0, pair.indexOf("="));
      const value = pair.slice(pair.indexOf("=") + 1);
      let path = "/";
      let gone = value === "";
      for (const a of attrs) {
        const [k, v = ""] = a.split("=");
        const key = k.toLowerCase();
        if (key === "path") path = v;
        if (key === "max-age" && Number(v) <= 0) gone = true;
        if (key === "expires" && Date.parse(v) <= Date.now()) gone = true;
      }
      if (gone) this.cookies.delete(`${name} ${path}`);
      else this.cookies.set(`${name} ${path}`, { name, value, path });
    }
  }
  set(name: string, value: string): void { this.cookies.set(`${name} /`, { name, value, path: "/" }); }
  get(name: string): string | undefined { return [...this.cookies.values()].find((c) => c.name === name)?.value; }
  /** The cookies a browser sends to `path`, or only those scoped to `onlyPath` when given. */
  header(path: string): string {
    return [...this.cookies.values()]
      .filter((c) => c.path === "/" || path === c.path || path.startsWith(`${c.path}/`))
      .map((c) => `${c.name}=${c.value}`).join("; ");
  }
  scopedTo(path: string): string {
    return [...this.cookies.values()].filter((c) => c.path === path).map((c) => `${c.name}=${c.value}`).join("; ");
  }
}

const local = (location: unknown): string => {
  const u = new URL(String(location), ISSUER);
  assert.equal(u.origin, ISSUER, `stays on the service: ${String(location)}`);
  return u.pathname + u.search;
};
async function get(app: App, jar: Jar, url: string): Promise<Res> {
  const res = await app.inject({ method: "GET", url, headers: { ...HOST, cookie: jar.header(new URL(url, ISSUER).pathname) } });
  jar.take(res);
  return res;
}
async function post(app: App, jar: Jar, url: string, form: Record<string, string>, headers: Record<string, string> = {}): Promise<Res> {
  const res = await app.inject({
    method: "POST", url,
    headers: { ...HOST, origin: ISSUER, "content-type": "application/x-www-form-urlencoded", cookie: jar.header(url), ...headers },
    payload: new URLSearchParams(form).toString(),
  });
  jar.take(res);
  return res;
}

const CHALLENGE = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"; // RFC 7636 appendix B
const authUrl = (a: AppDef, over: Record<string, string> = {}): string => `/oidc/auth?${new URLSearchParams({
  client_id: a.key, redirect_uri: a.redirect, response_type: "code", scope: "openid", code_challenge: CHALLENGE,
  code_challenge_method: "S256", state: "state-1", nonce: "nonce-1", ...over,
})}`;

/** Starts an authorization that needs the pages: the library sends the browser to /interaction/{uid}. */
async function startInteraction(app: App, jar: Jar, a: AppDef, over: Record<string, string> = {}): Promise<{ uid: string; page: Res }> {
  const res = await get(app, jar, authUrl(a, over));
  assert.equal(res.statusCode, 303, res.body);
  const m = /^\/interaction\/([A-Za-z0-9_-]+)$/.exec(local(res.headers.location));
  assert.ok(m, `sent to the pages: ${String(res.headers.location)}`);
  return { uid: m[1], page: await get(app, jar, `/interaction/${m[1]}`) };
}
const csrfOf = (res: Res): string => {
  const m = /<input type="hidden" name="csrf" value="([^"]+)">/.exec(res.body);
  assert.ok(m, `the page has a form: ${res.body}`);
  return m[1];
};
const titleOf = (res: Res): string => /<title>([^<]*)<\/title>/.exec(res.body)?.[1] ?? "";

/** Section 5.1: every page. */
function isPage(res: Res, status: number, title: string): void {
  assert.equal(res.statusCode, status, res.body);
  assert.match(String(res.headers["content-type"]), /^text\/html; charset=utf-8/);
  assert.equal(res.headers["content-security-policy"], PAGE_CSP);
  assert.equal(res.headers["cache-control"], "no-store");
  assert.equal(res.headers["x-content-type-options"], "nosniff");
  assert.equal(res.headers["referrer-policy"], "same-origin");
  assert.equal(titleOf(res), title);
  assert.doesNotMatch(res.body, /<script|javascript:|\son[a-z]+=/i);
  assert.match(res.body, /<link rel="stylesheet" href="\/signin\/style.css">/);
  assert.equal((res.body.match(/(?:href|src)="/g) ?? []).length, 1, "the stylesheet is the only resource");
}

/** The interaction is finished: to the library's own address, then to the application with a code. */
async function finishedWithCode(app: App, jar: Jar, res: Res, a: AppDef, uid?: string): Promise<URLSearchParams> {
  assert.equal(res.statusCode, 303, res.body);
  const resume = local(res.headers.location);
  if (uid) assert.equal(resume, `/oidc/auth/${uid}`);
  return codeFrom(await get(app, jar, resume), a);
}
function codeFrom(res: Res, a: AppDef): URLSearchParams {
  assert.equal(res.statusCode, 303, res.body);
  const location = String(res.headers.location);
  assert.ok(location.startsWith(`${a.redirect}?`), `back to the application: ${location}`);
  const p = new URLSearchParams(location.slice(a.redirect.length + 1));
  assert.ok(p.get("code"), location);
  assert.equal(p.get("state"), "state-1");
  assert.equal(p.get("iss"), ISSUER);
  return p;
}
function errorTo(res: Res, a: AppDef, error: string): void {
  assert.equal(res.statusCode, 303, res.body);
  const location = String(res.headers.location);
  assert.ok(location.startsWith(`${a.redirect}?`), location);
  const p = new URLSearchParams(location.slice(a.redirect.length + 1));
  assert.equal(p.get("error"), error, location);
  assert.equal(p.get("code"), null);
}

/** A whole sign-in on the pages with a password only. */
async function signIn(app: App, jar: Jar, a: AppDef, org: Org, over: Record<string, string> = {}): Promise<URLSearchParams> {
  const { uid, page } = await startInteraction(app, jar, a, over);
  isPage(page, 200, "Sign in");
  const res = await post(app, jar, `/interaction/${uid}/login`, { csrf: csrfOf(page), org: org.slug, email: org.ownerEmail, password: org.ownerPassword });
  return finishedWithCode(app, jar, res, a, uid);
}

// ---------- the tests ----------

test("pages: the sign-in page; a wrong password is the generic failure; a sign-in ends with a code (sections 5.1 to 5.3)", async () => {
  const jar = new Jar();
  const { uid, page } = await startInteraction(A, jar, WEB, { org: acme.slug });
  isPage(page, 200, "Sign in");
  assert.match(page.body, /<p>to continue to Shop &lt;web&gt; &amp; co<\/p>/, "the application's name, escaped");
  assert.match(page.body, /<input type="text" id="org" name="org" value="pg-acme"/, "pre-filled from the org parameter");
  assert.match(page.body, new RegExp(`<form method="post" action="/interaction/${uid}/login">`));
  const csrf = csrfOf(page);

  const css = await A.inject({ method: "GET", url: "/signin/style.css", headers: HOST });
  assert.equal(css.statusCode, 200);
  assert.match(String(css.headers["content-type"]), /^text\/css/);
  assert.match(css.body, /^body\{/);

  // Every failure is the one sentence, the email kept (escaped), no session.
  const before = await auditOf(acme.tenantId);
  for (const form of [
    { org: acme.slug, email: acme.ownerEmail, password: "not-the-password-at-all" },
    { org: "pg-nobody", email: acme.ownerEmail, password: acme.ownerPassword },
    { org: acme.slug, email: "nobody@pg-acme.test", password: acme.ownerPassword },
    { org: acme.slug, email: "not an email", password: acme.ownerPassword },
  ]) {
    const res = await post(A, jar, `/interaction/${uid}/login`, { csrf, ...form });
    isPage(res, 401, "Sign in");
    assert.match(res.body, new RegExp(`<p class="error">${LOGIN_FAILED}</p>`));
    assert.equal(jar.get("sid"), undefined);
  }
  const quoted = await post(A, jar, `/interaction/${uid}/login`, { csrf, org: acme.slug, email: `"><b>x@y.test`, password: "x" });
  isPage(quoted, 401, "Sign in");
  assert.match(quoted.body, /value="&quot;&gt;&lt;b&gt;x@y.test"/);
  // Audit: as POST /t/{slug}/auth/login (rule 19).
  const failures = countAudit(await auditOf(acme.tenantId), "auth.login.failure", "failure") - countAudit(before, "auth.login.failure", "failure");
  assert.equal(failures, 2, "the wrong password and the unknown email of this organisation");

  const res = await post(A, jar, `/interaction/${uid}/login`, { csrf, org: acme.slug, email: acme.ownerEmail, password: acme.ownerPassword });
  assert.equal(res.headers["cache-control"], "no-store");
  assert.equal(res.headers["content-security-policy"], PAGE_CSP);
  assert.ok(jar.get("sid"), "the service session cookie is set");
  await finishedWithCode(A, jar, res, WEB, uid);
  assert.ok(hasAudit(await auditOf(acme.tenantId), "auth.login.success", "success"));

  // The org parameter is shown escaped, wherever it comes from.
  const evil = await startInteraction(A, new Jar(), WEB, { org: `"><script>alert(1)</script>` });
  isPage(evil.page, 200, "Sign in");
  assert.match(evil.page.body, /value="&quot;&gt;&lt;script&gt;alert\(1\)&lt;\/script&gt;"/);
});

test("pages: single sign-on, for another application, the same one again, and from the service's own sign-in (sections 2.4, 5.2)", async () => {
  const jar = new Jar();
  await signIn(A, jar, WEB, acme);
  const sid = jar.get("sid");

  // Another application: first use, so the library asks for consent; the grant is given with no page.
  const two = await get(A, jar, authUrl(TWO));
  assert.equal(two.statusCode, 303);
  const interaction = local(two.headers.location);
  assert.match(interaction, /^\/interaction\//);
  await finishedWithCode(A, jar, await get(A, jar, interaction), TWO);
  // The same application again: no interaction at all.
  codeFrom(await get(A, jar, authUrl(TWO)), TWO);
  codeFrom(await get(A, jar, authUrl(WEB)), WEB);
  assert.equal(jar.get("sid"), sid, "no new service session");

  // Signed in to the service with the JSON route, never to a product: no page either.
  const browser = new Jar();
  browser.set("sid", (await loginSession(A, acme.slug, acme.ownerEmail, acme.ownerPassword)).cookie);
  const first = await get(A, browser, authUrl(WEB));
  await finishedWithCode(A, browser, await get(A, browser, local(first.headers.location)), WEB);
});

test("pages: prompt=login and an exceeded max_age ignore the existing session; a new sign-in makes a new service session (section 2.4)", async () => {
  const jar = new Jar();
  await signIn(A, jar, WEB, acme);
  const sid = jar.get("sid");
  // prompt=login: the sign-in page, although the session is usable.
  await signIn(A, jar, WEB, acme, { prompt: "login" });
  assert.notEqual(jar.get("sid"), sid, "a new service session");

  // max_age, measured on the service session's sign-in. That sign-in is made two hours old.
  const browser = new Jar();
  const s = await loginSession(A, acme.slug, acme.ownerEmail, acme.ownerPassword);
  browser.set("sid", s.cookie);
  await rows(acme.tenantId, "UPDATE sessions SET auth_time = auth_time - interval '2 hours' WHERE id = $1", [s.sessionId]);
  const young = await startInteraction(A, browser, WEB, { max_age: "86400" });
  await finishedWithCode(A, browser, young.page, WEB, young.uid);
  const old = await startInteraction(A, browser, WEB, { max_age: "3600" });
  isPage(old.page, 200, "Sign in");
  assert.equal(browser.get("sid"), s.cookie);
  const res = await post(A, browser, `/interaction/${old.uid}/login`,
    { csrf: csrfOf(old.page), org: acme.slug, email: acme.ownerEmail, password: acme.ownerPassword });
  await finishedWithCode(A, browser, res, WEB, old.uid);
  assert.notEqual(browser.get("sid"), s.cookie);
});

test("pages: the second-factor page; a wrong code; a right code ends with a code (section 5.4)", async () => {
  const { org, owner } = gamma;
  const jar = new Jar();
  const { uid, page } = await startInteraction(A, jar, WEB);
  const csrf = csrfOf(page);
  const res = await post(A, jar, `/interaction/${uid}/login`, { csrf, org: org.slug, email: owner.email, password: owner.password });
  isPage(res, 200, "Second factor");
  assert.equal(jar.get("sid"), undefined, "no session before the second factor");
  assert.ok(jar.get("mfa"), "the challenge cookie");
  assert.match(res.body, /<input type="hidden" name="org" value="pg-gamma">/);
  assert.match(res.body, new RegExp(`action="/interaction/${uid}/mfa"`));

  const tries: Array<Record<string, string>> = [{ code: wrongCode(owner.secret) }, { recovery_code: "AAAA-BBBB-CCCC" }, {}, { code: "1", recovery_code: "2" }];
  for (const form of tries) {
    const wrong = await post(A, jar, `/interaction/${uid}/mfa`, { csrf, org: org.slug, ...form });
    isPage(wrong, 401, "Second factor");
    assert.match(wrong.body, new RegExp(`<p class="error">${CODE_FAILED}</p>`));
  }
  const signedIn = countAudit(await auditOf(org.tenantId), "auth.login.success", "success");
  const ok = await post(A, jar, `/interaction/${uid}/mfa`, { csrf, org: org.slug, code: freshCode(owner.secret) });
  assert.ok(jar.get("sid"));
  assert.equal(jar.get("mfa"), undefined, "the challenge cookie is cleared");
  await finishedWithCode(A, jar, ok, WEB, uid);
  // Audit: as POST /t/{slug}/auth/mfa/verify (rule 19).
  const audit = await auditOf(org.tenantId);
  assert.equal(countAudit(audit, "auth.login.success", "success"), signedIn + 1);
  assert.ok(hasAudit(audit, "auth.mfa.verify", "failure"));
});

test("pages: enrollment; the secret and its QR code; the recovery codes once; Continue ends with a code (section 5.5)", async () => {
  const jar = new Jar();
  const { uid, page } = await startInteraction(A, jar, WEB);
  const csrf = csrfOf(page);
  const signed = await post(A, jar, `/interaction/${uid}/login`, { csrf, org: beta.slug, email: beta.ownerEmail, password: beta.ownerPassword });
  isPage(signed, 200, "Set up a second factor");
  assert.ok(jar.get("sid"), "the enroll_only session cookie is set");
  assert.doesNotMatch(signed.body, /name="password"/, "the password was checked a moment ago");

  const start = await post(A, jar, `/interaction/${uid}/enroll/start`, { csrf });
  assert.equal(start.statusCode, 200, start.body);
  assert.equal(start.headers["content-security-policy"], PAGE_CSP);
  assert.doesNotMatch(start.body, /<script|javascript:/i);
  const secret = /<p class="secret">([A-Z2-7]+)<\/p>/.exec(start.body)?.[1];
  assert.ok(secret, "the secret as text");
  const svg = /<div class="qr">(<svg[\s\S]*?<\/svg>)<\/div>/.exec(start.body)?.[1];
  assert.ok(svg, "the QR code, inline");
  assert.doesNotMatch(svg, /href|<image|<script|<foreignObject|url\(/i, "shapes only");

  const wrong = await post(A, jar, `/interaction/${uid}/enroll/confirm`, { csrf, code: wrongCode(secret) });
  isPage(wrong, 401, "Set up a second factor");
  assert.match(wrong.body, new RegExp(`<p class="error">${CODE_FAILED}</p>`));
  assert.doesNotMatch(wrong.body, new RegExp(secret), "the secret is shown once, at the start");

  const enrollSid = jar.get("sid");
  const confirmed = await post(A, jar, `/interaction/${uid}/enroll/confirm`, { csrf, code: freshCode(secret) });
  isPage(confirmed, 200, "Your recovery codes");
  assert.equal((confirmed.body.match(/<li>[^<]+<\/li>/g) ?? []).length, 10);
  assert.notEqual(jar.get("sid"), enrollSid, "confirming replaces the session (stage 2)");

  const done = await post(A, jar, `/interaction/${uid}/continue`, { csrf });
  await finishedWithCode(A, jar, done, WEB, uid);
  const audit = await auditOf(beta.tenantId);
  assert.ok(hasAudit(audit, "mfa.totp.start", "success"));
  assert.ok(hasAudit(audit, "mfa.totp.confirm", "success"));
  assert.ok(hasAudit(audit, "mfa.totp.confirm", "failure"));
});

test("pages: a second factor wanted by the application or by acr_values takes a user without one to enrollment (section 2.6)", async () => {
  for (const [a, over] of [[STRICT, {}], [WEB, { acr_values: "urn:whh:acr:mfa" }]] as const) {
    const org = await createOrg(A, sent, { slug: `pg-want-${a === STRICT ? "app" : "acr"}`, mfaRequired: false });
    for (const x of [WEB, TWO, STRICT]) await runAppCommand(["enable", "--slug", org.slug, "--app", x.key], cfg);
    await grantAll(org, org.ownerEmail);
    const jar = new Jar();
    // Signed in to another application with a password only.
    await signIn(A, jar, TWO, org);
    // prompt=none cannot show the enrollment page.
    errorTo(await get(A, jar, authUrl(a, { ...over, prompt: "none" })), a, "interaction_required");

    const { uid, page } = await startInteraction(A, jar, a, over);
    isPage(page, 200, "Set up a second factor");
    const csrf = csrfOf(page);
    const start = await post(A, jar, `/interaction/${uid}/enroll/start`, { csrf });
    const secret = /<p class="secret">([A-Z2-7]+)<\/p>/.exec(start.body)?.[1];
    assert.ok(secret, start.body);
    isPage(await post(A, jar, `/interaction/${uid}/enroll/confirm`, { csrf, code: freshCode(secret) }), 200, "Your recovery codes");
    // Confirming replaced the session that the sign-in to the other application belonged to, so
    // that sign-in has ended (section 2.4) and this interaction with it. Continue makes the same
    // request again, which goes through with the new session, without a page.
    // Still only for this browser: its interaction cookie, an allowed Origin and the page's token.
    isPage(await post(A, jar, `/interaction/${uid}/continue`, { csrf }, { cookie: jar.header("/") }), 400, "Sign-in error");
    isPage(await post(A, jar, `/interaction/${uid}/continue`, { csrf }, { origin: "https://evil.example" }), 403, "Sign-in error");
    isPage(await post(A, jar, `/interaction/${uid}/continue`, { csrf: "x" }), 403, "Sign-in error");
    const cont = await post(A, jar, `/interaction/${uid}/continue`, { csrf });
    assert.equal(cont.statusCode, 303, cont.body);
    const again = local(cont.headers.location);
    const sorted = (u: string) => [...new URL(u, ISSUER).searchParams].sort();
    assert.equal(new URL(again, ISSUER).pathname, "/oidc/auth");
    assert.deepEqual(sorted(again), sorted(authUrl(a, over)), "the same request");
    const restarted = await get(A, jar, again);
    assert.equal(restarted.statusCode, 303, restarted.body);
    await finishedWithCode(A, jar, await get(A, jar, local(restarted.headers.location)), a);
    // The other application's grant ended with the old session: it signs in again, without a page.
    const two = await get(A, jar, authUrl(TWO));
    await finishedWithCode(A, jar, await get(A, jar, local(two.headers.location)), TWO);
  }
});

test("pages: the enrollment page asks for the password when this session's check is older than 10 minutes (section 5.5)", async () => {
  const org = await createOrg(A, sent, { slug: "pg-stale" });
  for (const x of [WEB, TWO, STRICT]) await runAppCommand(["enable", "--slug", org.slug, "--app", x.key], cfg);
  await grantAll(org, org.ownerEmail);
  // Signed in to the service with the JSON route: an enroll_only session (the organisation requires
  // a second factor). Its password check is then made eleven minutes old.
  const login = await loginJson(A, org.slug, org.ownerEmail, org.ownerPassword);
  assert.equal(login.statusCode, 200, login.body);
  const sid = cookieFrom(login.headers["set-cookie"], "sid");
  assert.ok(sid, login.body);
  await rows(org.tenantId,
    "UPDATE sessions SET password_verified_at = password_verified_at - interval '11 minutes' WHERE tenant_id = $1 AND user_id = $2",
    [org.tenantId, await userIdByEmail(org.tenantId, org.ownerEmail)]);

  const jar = new Jar();
  jar.set("sid", sid);
  const { uid, page } = await startInteraction(A, jar, WEB);
  isPage(page, 200, "Set up a second factor");
  assert.match(page.body, /<input type="password" id="password" name="password"/);
  const csrf = csrfOf(page);
  const missing = await post(A, jar, `/interaction/${uid}/enroll/start`, { csrf });
  isPage(missing, 403, "Set up a second factor");
  const wrongPw = await post(A, jar, `/interaction/${uid}/enroll/start`, { csrf, password: "not-the-password-at-all" });
  isPage(wrongPw, 401, "Set up a second factor");
  const ok = await post(A, jar, `/interaction/${uid}/enroll/start`, { csrf, password: org.ownerPassword });
  assert.match(ok.body, /<p class="secret">[A-Z2-7]+<\/p>/);
});

test("pages: every post needs the interaction cookie of its uid, an allowed Origin and the page's token (section 5.1, A-6)", async () => {
  const jar = new Jar();
  const { uid, page } = await startInteraction(A, jar, WEB);
  const csrf = csrfOf(page);
  const other = await startInteraction(A, jar, WEB);
  const good = { csrf, org: acme.slug, email: acme.ownerEmail, password: acme.ownerPassword };
  const before = (await auditOf(acme.tenantId)).length;

  // No interaction cookie, or the cookie of another interaction: the sign-in has expired.
  for (const cookie of ["", jar.scopedTo(`/interaction/${other.uid}`)]) {
    const res = await post(A, jar, `/interaction/${uid}/login`, good, { cookie });
    isPage(res, 400, "Sign-in error");
    assert.match(res.body, /This sign-in has expired/);
  }
  const unknown = await get(A, new Jar(), "/interaction/no-such-interaction");
  isPage(unknown, 400, "Sign-in error");

  // The Origin of stage 1 section 2.6.
  for (const origin of ["https://evil.example", ""]) {
    const res = await post(A, jar, `/interaction/${uid}/login`, good, { origin });
    isPage(res, 403, "Sign-in error");
  }
  // The token of this page: missing, of another interaction, or altered.
  const altered = `${csrf.slice(0, -1)}${csrf.endsWith("A") ? "B" : "A"}`;
  for (const token of ["", csrfOf(other.page), altered]) {
    const res = await post(A, jar, `/interaction/${uid}/login`, { ...good, csrf: token });
    isPage(res, 403, "Sign-in error");
  }
  // JSON is not taken on the pages, and the body limit is the service's.
  const json = await A.inject({ method: "POST", url: `/interaction/${uid}/login`,
    headers: { ...HOST, origin: ISSUER, "content-type": "application/json", cookie: jar.header(`/interaction/${uid}/login`) }, payload: JSON.stringify(good) });
  isPage(json, 415, "Sign-in error");
  const big = await post(A, jar, `/interaction/${uid}/login`, { ...good, filler: "x".repeat(17 * 1024) });
  isPage(big, 413, "Sign-in error");

  assert.equal(jar.get("sid"), undefined, "none of them signed in");
  assert.equal((await auditOf(acme.tenantId)).length, before, "and none reached the password check");
  // The same form, as it should be, works.
  await finishedWithCode(A, jar, await post(A, jar, `/interaction/${uid}/login`, good), WEB, uid);
});

test("pages: no usable session, a lock, or a service logout: the sign-in page, and login_required with prompt=none (section 2.4)", async () => {
  // No session at all.
  errorTo(await get(A, new Jar(), authUrl(WEB, { prompt: "none" })), WEB, "login_required");

  const jar = new Jar();
  await signIn(A, jar, WEB, acme);
  codeFrom(await get(A, jar, authUrl(WEB, { prompt: "none" })), WEB);

  // A lock (condition 5): the sign-in page with the generic failure.
  const userId = await userIdByEmail(acme.tenantId, acme.ownerEmail);
  await rows(acme.tenantId, "UPDATE users SET locked_until = now() + interval '1 hour' WHERE id = $1", [userId]);
  errorTo(await get(A, jar, authUrl(WEB, { prompt: "none" })), WEB, "login_required");
  const locked = await startInteraction(A, jar, WEB);
  isPage(locked.page, 401, "Sign in");
  assert.match(locked.page.body, new RegExp(`<p class="error">${LOGIN_FAILED}</p>`));
  await rows(acme.tenantId, "UPDATE users SET locked_until = NULL, failed_login_count = 0 WHERE id = $1", [userId]);
  codeFrom(await get(A, jar, authUrl(WEB, { prompt: "none" })), WEB);

  // Signing out of the service ends single sign-on.
  const sid = must(jar.get("sid"));
  const me = await A.inject({ method: "GET", url: "/me", headers: { cookie: `sid=${sid}` } });
  const out = await A.inject({ method: "POST", url: "/auth/logout",
    headers: { origin: ORIGIN, cookie: `sid=${sid}`, "x-csrf-token": me.json<MeBody>().csrf_token } });
  assert.equal(out.statusCode, 204, out.body);
  errorTo(await get(A, jar, authUrl(WEB, { prompt: "none" })), WEB, "login_required");
  const after = await startInteraction(A, jar, WEB);
  isPage(after.page, 200, "Sign in");
});

test("pages: without a signing key the pages answer 503 (section 2.7)", async () => {
  const res = await NOKEY.inject({ method: "GET", url: "/interaction/anything", headers: HOST });
  isPage(res, 503, "Sign-in error");
  const css = await NOKEY.inject({ method: "GET", url: "/signin/style.css", headers: HOST });
  assert.equal(css.statusCode, 200);
});
