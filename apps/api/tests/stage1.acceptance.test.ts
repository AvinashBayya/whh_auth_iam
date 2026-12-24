// Stage 1 acceptance tests (all 23 items from docs/api/stage-1-contract.md section 8).
// Runs against a real PostgreSQL as runtime role iam_app. No database mocks.
import { after, before, test } from "node:test";
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { PassThrough } from "node:stream";
import { loadConfig, type AppConfig } from "../../../packages/core/src/config.ts";
import { buildApp } from "../src/app.ts";
import { runBootstrap } from "../src/cli/bootstrap.ts";
import { pool, withTenant } from "../src/db/tenant-db.ts";
import type { Mailer } from "../src/email/mailer.ts";
import { createDummyHash, loadBlocklist } from "../src/security/passwords.ts";
import { must, type ApiError, type MeBody } from "./helpers.ts";

type SentMail =
  | { kind: "verify"; to: string; slug: string; token: string }
  | { kind: "invite"; to: string; slug: string; orgName: string; role: string; token: string };

function makeTestEnv(overrides: Record<string, string | undefined> = {}): Record<string, string | undefined> {
  const key = () => randomBytes(32).toString("base64");
  const dbUrl = process.env.DATABASE_URL ?? "postgres://iam_app:iam_app_dev@127.0.0.1:5433/iam_test";
  return {
    NODE_ENV: "test",
    DEPLOYMENT_MODE: "hosted",
    PORT: "3000",
    APP_ORIGIN: "http://localhost:3000",
    WEB_ORIGIN: "http://localhost:5173",
    CORS_ALLOWED_ORIGINS: "http://localhost:5173",
    DATABASE_URL: dbUrl,
    MIGRATION_DATABASE_URL: dbUrl.replace("iam_app", "iam_owner"),
    TEST_DATABASE_URL: dbUrl.replace("iam_app", "iam_owner"),
    MASTER_KEY_V1: key(),
    ACTIVE_KEY_VERSION: "1",
    RECOVERY_PEPPER: key(),
    CSRF_SECRET: key(),
    ARGON2_M: "19456",
    ARGON2_T: "2",
    ARGON2_P: "1",
    EMAIL_PROVIDER: "console",
    EMAIL_FROM: "no-reply@localhost",
    TENANT_QUOTA_USERS: "3",
    RL_SIGNUP_PER_IP_PER_HOUR: "20",
    RL_LOGIN_PER_IP_PER_MIN: "20",
    RL_INVITES_PER_TENANT_PER_HOUR: "20",
    ...overrides,
  };
}

function makeMemoryMailer(): { mailer: Mailer; sent: SentMail[] } {
  const sent: SentMail[] = [];
  const mailer: Mailer = {
    sendVerification(to, slug, token) {
      sent.push({ kind: "verify", to, slug, token });
      return Promise.resolve();
    },
    sendInvitation(to, slug, orgName, role, token) {
      sent.push({ kind: "invite", to, slug, orgName, role, token });
      return Promise.resolve();
    },
  };
  return { mailer, sent };
}

function extractSessionCookie(setCookieHeader: string | string[] | undefined, cookieName = "sid"): string {
  const headers = Array.isArray(setCookieHeader) ? setCookieHeader : setCookieHeader ? [setCookieHeader] : [];
  for (const h of headers) {
    const first = h.split(";")[0];
    const [k, v] = first.split("=");
    if (k === cookieName && v) return v;
  }
  throw new Error(`Missing ${cookieName} in Set-Cookie: ${JSON.stringify(setCookieHeader)}`);
}

const ORIGIN = "http://localhost:5173";
const STRONG_PW = "correct-horse-battery-staple-99";
const ALT_PW = "another-long-passphrase-for-user-42";

let baseConfig: AppConfig;
let blocklist: ReadonlySet<string>;
let dummyHash: string;
const createdTenants: Array<{ id: string; slug: string; name: string }> = [];

async function createApp(overrides: Record<string, string | undefined> = {}) {
  const cfg = Object.keys(overrides).length ? loadConfig(makeTestEnv(overrides)) : baseConfig;
  const { mailer, sent } = makeMemoryMailer();
  const app = await buildApp({ config: cfg, mailer, blocklist, dummyHash });
  return { app, cfg, sent };
}

async function signupVerifyAndLogin(
  app: Awaited<ReturnType<typeof buildApp>>,
  sent: SentMail[],
  opts: { slug: string; orgName?: string; email?: string; password?: string; mfaRequired?: boolean; ip?: string },
) {
  const orgName = opts.orgName ?? `Org ${opts.slug}`;
  const email = opts.email ?? `owner@${opts.slug}.test`;
  const password = opts.password ?? STRONG_PW;
  const ip = opts.ip ?? "198.51.100.1";

  const sRes = await app.inject({
    method: "POST",
    url: "/signup",
    remoteAddress: ip,
    headers: { origin: ORIGIN, "content-type": "application/json" },
    payload: { org_name: orgName, slug: opts.slug, email },
  });
  assert.equal(sRes.statusCode, 202, sRes.body);
  const vMail = sent.findLast((m) => m.kind === "verify" && m.slug === opts.slug);
  assert.ok(vMail, "verification email should be sent");

  const vRes = await app.inject({
    method: "POST",
    url: `/t/${opts.slug}/signup/verify`,
    remoteAddress: ip,
    headers: { origin: ORIGIN, "content-type": "application/json" },
    payload: { token: vMail.token, password },
  });
  assert.equal(vRes.statusCode, 200, vRes.body);

  const tenantRow = (await pool.query<{ id: string }>("SELECT id FROM tenants WHERE slug = $1", [opts.slug])).rows[0];
  createdTenants.push({ id: tenantRow.id, slug: opts.slug, name: orgName });

  if (opts.mfaRequired === false) {
    await withTenant(tenantRow.id, (db) =>
      db.query("UPDATE tenant_policies SET mfa_required = false WHERE tenant_id = $1", [tenantRow.id]),
    );
  }

  const lRes = await app.inject({
    method: "POST",
    url: `/t/${opts.slug}/auth/login`,
    remoteAddress: ip,
    headers: { origin: ORIGIN, "content-type": "application/json" },
    payload: { email, password },
  });
  assert.equal(lRes.statusCode, 200, lRes.body);
  const cookie = extractSessionCookie(lRes.headers["set-cookie"]);
  const meRes = await app.inject({
    method: "GET",
    url: "/me",
    headers: { cookie: `sid=${cookie}` },
  });
  assert.equal(meRes.statusCode, 200);
  const me = meRes.json<MeBody>();
  return { tenantId: tenantRow.id, slug: opts.slug, email, cookie, csrf: me.csrf_token, userId: me.user.id, sessionId: me.session.id };
}

before(async () => {
  baseConfig = loadConfig(makeTestEnv());
  blocklist = loadBlocklist();
  dummyHash = await createDummyHash(baseConfig.argon2);
});

after(async () => {
  await pool.end();
});

// Must run before any other test inserts into `tenants` so empty-DB bootstrap can be tested cleanly.
test("5. local mode: POST /signup is 404, iam bootstrap works once and refuses a second org", async () => {
  const { app, sent, cfg } = await createApp({ DEPLOYMENT_MODE: "local" });
  try {
    const signupRes = await app.inject({
      method: "POST",
      url: "/signup",
      headers: { origin: ORIGIN, "content-type": "application/json" },
      payload: { org_name: "Local Org", slug: "local-org", email: "owner@local.test" },
    });
    assert.equal(signupRes.statusCode, 404);

    const hostedVerify = await app.inject({
      method: "POST",
      url: "/t/local-org/signup/verify",
      headers: { origin: ORIGIN, "content-type": "application/json" },
      payload: { token: "abc", password: STRONG_PW },
    });
    assert.equal(hostedVerify.statusCode, 404);

    const boot = await runBootstrap(
      { orgName: "Local Org", slug: "local-org", email: "owner@local.test" },
      cfg.origins.web,
    );
    createdTenants.push({ id: boot.tenantId, slug: "local-org", name: "Local Org" });

    const token = boot.setupLink.split("#token=")[1];
    assert.ok(token);

    const setupVerify = await app.inject({
      method: "POST",
      url: "/t/local-org/setup/verify",
      headers: { origin: ORIGIN, "content-type": "application/json" },
      payload: { token, password: STRONG_PW },
    });
    assert.equal(setupVerify.statusCode, 200);
    assert.equal(setupVerify.json<{ status: string }>().status, "verified");

    const loginRes = await app.inject({
      method: "POST",
      url: "/t/local-org/auth/login",
      headers: { origin: ORIGIN, "content-type": "application/json" },
      payload: { email: "owner@local.test", password: STRONG_PW },
    });
    assert.equal(loginRes.statusCode, 200);
    assert.equal(sent.length, 0);

    await assert.rejects(
      runBootstrap({ orgName: "Second Org", slug: "second-org", email: "a@b.test" }, cfg.origins.web),
      /already exists/,
    );
  } finally {
    await app.close();
  }
});

test("1. signup, verify, then login succeeds end to end (and health endpoints work)", async () => {
  const { app, sent } = await createApp();
  try {
    const hz = await app.inject({ method: "GET", url: "/healthz" });
    assert.equal(hz.statusCode, 200);
    assert.deepEqual(hz.json(), { status: "ok" });

    const rz = await app.inject({ method: "GET", url: "/readyz" });
    assert.equal(rz.statusCode, 200);
    assert.deepEqual(rz.json(), { status: "ready" });

    const ctx = await signupVerifyAndLogin(app, sent, { slug: "acme-1", orgName: "Acme One", mfaRequired: false });
    const me = await app.inject({ method: "GET", url: "/me", headers: { cookie: `sid=${ctx.cookie}` } });
    assert.equal(me.statusCode, 200);
    assert.equal(me.json<MeBody>().tenant.slug, "acme-1");
    assert.equal(me.json<MeBody>().user.email, "owner@acme-1.test");
    assert.equal(me.json<MeBody>().session.scope, "full");
  } finally {
    await app.close();
  }
});

test("2. verification and invitation tokens work once; second use is invalid_token", async () => {
  const { app, sent } = await createApp();
  try {
    const slug = "once-org";
    await app.inject({
      method: "POST",
      url: "/signup",
      headers: { origin: ORIGIN, "content-type": "application/json" },
      payload: { org_name: "Once Org", slug, email: "owner@once.test" },
    });
    const vToken = must(sent.findLast((m) => m.kind === "verify" && m.slug === slug)).token;
    const tId = (await pool.query<{ id: string }>("SELECT id FROM tenants WHERE slug = $1", [slug])).rows[0].id;
    createdTenants.push({ id: tId, slug, name: "Once Org" });

    const v1 = await app.inject({
      method: "POST",
      url: `/t/${slug}/signup/verify`,
      headers: { origin: ORIGIN, "content-type": "application/json" },
      payload: { token: vToken, password: STRONG_PW },
    });
    assert.equal(v1.statusCode, 200);

    const v2 = await app.inject({
      method: "POST",
      url: `/t/${slug}/signup/verify`,
      headers: { origin: ORIGIN, "content-type": "application/json" },
      payload: { token: vToken, password: STRONG_PW },
    });
    assert.equal(v2.statusCode, 400);
    assert.equal(v2.json<ApiError>().error.code, "invalid_token");

    await withTenant(tId, (db) => db.query("UPDATE tenant_policies SET mfa_required = false WHERE tenant_id = $1", [tId]));
    const lRes = await app.inject({
      method: "POST",
      url: `/t/${slug}/auth/login`,
      headers: { origin: ORIGIN, "content-type": "application/json" },
      payload: { email: "owner@once.test", password: STRONG_PW },
    });
    const cookie = extractSessionCookie(lRes.headers["set-cookie"]);
    const csrf = (await app.inject({ method: "GET", url: "/me", headers: { cookie: `sid=${cookie}` } })).json<MeBody>().csrf_token;

    const invRes = await app.inject({
      method: "POST",
      url: "/invitations",
      headers: { origin: ORIGIN, cookie: `sid=${cookie}`, "x-csrf-token": csrf, "content-type": "application/json" },
      payload: { email: "colleague@once.test", role: "member" },
    });
    assert.equal(invRes.statusCode, 201);
    const invToken = must(sent.findLast((m) => m.kind === "invite" && m.slug === slug)).token;

    const a1 = await app.inject({
      method: "POST",
      url: `/t/${slug}/invitations/accept`,
      headers: { origin: ORIGIN, "content-type": "application/json" },
      payload: { token: invToken, password: ALT_PW },
    });
    assert.equal(a1.statusCode, 200);

    const a2 = await app.inject({
      method: "POST",
      url: `/t/${slug}/invitations/accept`,
      headers: { origin: ORIGIN, "content-type": "application/json" },
      payload: { token: invToken, password: ALT_PW },
    });
    assert.equal(a2.statusCode, 400);
    assert.equal(a2.json<ApiError>().error.code, "invalid_token");
  } finally {
    await app.close();
  }
});

test("3. an expired token is invalid_token", async () => {
  const { app, sent } = await createApp();
  try {
    const slug = "exp-org";
    await app.inject({
      method: "POST",
      url: "/signup",
      headers: { origin: ORIGIN, "content-type": "application/json" },
      payload: { org_name: "Exp Org", slug, email: "owner@exp.test" },
    });
    const vToken = must(sent.findLast((m) => m.kind === "verify" && m.slug === slug)).token;
    const tId = (await pool.query<{ id: string }>("SELECT id FROM tenants WHERE slug = $1", [slug])).rows[0].id;
    createdTenants.push({ id: tId, slug, name: "Exp Org" });

    await withTenant(tId, (db) =>
      db.query("UPDATE email_verification_tokens SET expires_at = now() - interval '1 minute' WHERE tenant_id = $1", [tId]),
    );
    const res = await app.inject({
      method: "POST",
      url: `/t/${slug}/signup/verify`,
      headers: { origin: ORIGIN, "content-type": "application/json" },
      payload: { token: vToken, password: STRONG_PW },
    });
    assert.equal(res.statusCode, 400);
    assert.equal(res.json<ApiError>().error.code, "invalid_token");
  } finally {
    await app.close();
  }
});

test("4. taken slug is 409 slug_taken; reserved slug is 400 invalid_request", async () => {
  const { app } = await createApp();
  try {
    const r1 = await app.inject({
      method: "POST",
      url: "/signup",
      headers: { origin: ORIGIN, "content-type": "application/json" },
      payload: { org_name: "Taken Org", slug: "taken-org", email: "o@taken.test" },
    });
    assert.equal(r1.statusCode, 202);
    const tId = (await pool.query<{ id: string }>("SELECT id FROM tenants WHERE slug = 'taken-org'")).rows[0].id;
    createdTenants.push({ id: tId, slug: "taken-org", name: "Taken Org" });

    const r2 = await app.inject({
      method: "POST",
      url: "/signup",
      headers: { origin: ORIGIN, "content-type": "application/json" },
      payload: { org_name: "Taken Org 2", slug: "taken-org", email: "o2@taken.test" },
    });
    assert.equal(r2.statusCode, 409);
    assert.equal(r2.json<ApiError>().error.code, "slug_taken");

    for (const reserved of ["www", "api", "admin", "signup"]) {
      const r3 = await app.inject({
        method: "POST",
        url: "/signup",
        headers: { origin: ORIGIN, "content-type": "application/json" },
        payload: { org_name: "Reserved", slug: reserved, email: "o@res.test" },
      });
      assert.equal(r3.statusCode, 400);
      assert.equal(r3.json<ApiError>().error.code, "invalid_request");
    }
  } finally {
    await app.close();
  }
});

test("6. inviting existing member is 409; re-inviting replaces token and invalidates old token", async () => {
  const { app, sent } = await createApp();
  try {
    const owner = await signupVerifyAndLogin(app, sent, { slug: "reinv-org", mfaRequired: false });

    const dup = await app.inject({
      method: "POST",
      url: "/invitations",
      headers: { origin: ORIGIN, cookie: `sid=${owner.cookie}`, "x-csrf-token": owner.csrf, "content-type": "application/json" },
      payload: { email: owner.email, role: "member" },
    });
    assert.equal(dup.statusCode, 409);
    assert.equal(dup.json<ApiError>().error.code, "already_member");

    const inv1 = await app.inject({
      method: "POST",
      url: "/invitations",
      headers: { origin: ORIGIN, cookie: `sid=${owner.cookie}`, "x-csrf-token": owner.csrf, "content-type": "application/json" },
      payload: { email: "col@reinv.test", role: "member" },
    });
    assert.equal(inv1.statusCode, 201);
    const tok1 = must(sent.findLast((m) => m.kind === "invite" && m.to === "col@reinv.test")).token;

    const inv2 = await app.inject({
      method: "POST",
      url: "/invitations",
      headers: { origin: ORIGIN, cookie: `sid=${owner.cookie}`, "x-csrf-token": owner.csrf, "content-type": "application/json" },
      payload: { email: "col@reinv.test", role: "admin" },
    });
    assert.equal(inv2.statusCode, 201);
    const tok2 = must(sent.findLast((m) => m.kind === "invite" && m.to === "col@reinv.test")).token;
    assert.notEqual(tok1, tok2);

    const oldAccept = await app.inject({
      method: "POST",
      url: `/t/${owner.slug}/invitations/accept`,
      headers: { origin: ORIGIN, "content-type": "application/json" },
      payload: { token: tok1, password: ALT_PW },
    });
    assert.equal(oldAccept.statusCode, 400);
    assert.equal(oldAccept.json<ApiError>().error.code, "invalid_token");

    const newAccept = await app.inject({
      method: "POST",
      url: `/t/${owner.slug}/invitations/accept`,
      headers: { origin: ORIGIN, "content-type": "application/json" },
      payload: { token: tok2, password: ALT_PW },
    });
    assert.equal(newAccept.statusCode, 200);
  } finally {
    await app.close();
  }
});

test("7. user quota is enforced across active users plus pending invitations", async () => {
  const { app, sent } = await createApp({ TENANT_QUOTA_USERS: "2" });
  try {
    const owner = await signupVerifyAndLogin(app, sent, { slug: "quota-org", mfaRequired: false });

    const inv1 = await app.inject({
      method: "POST",
      url: "/invitations",
      headers: { origin: ORIGIN, cookie: `sid=${owner.cookie}`, "x-csrf-token": owner.csrf, "content-type": "application/json" },
      payload: { email: "u2@quota.test", role: "member" },
    });
    assert.equal(inv1.statusCode, 201);

    const inv2 = await app.inject({
      method: "POST",
      url: "/invitations",
      headers: { origin: ORIGIN, cookie: `sid=${owner.cookie}`, "x-csrf-token": owner.csrf, "content-type": "application/json" },
      payload: { email: "u3@quota.test", role: "member" },
    });
    assert.equal(inv2.statusCode, 403);
    assert.equal(inv2.json<ApiError>().error.code, "quota_exceeded");
  } finally {
    await app.close();
  }
});

test("8. member cannot invite (403 forbidden); enroll_only cannot invite (403 mfa_enrollment_required)", async () => {
  const { app, sent } = await createApp();
  try {
    // enroll_only owner (default mfa_required = true)
    const enrollOwner = await signupVerifyAndLogin(app, sent, { slug: "scope-org", mfaRequired: true });
    const resEnroll = await app.inject({
      method: "POST",
      url: "/invitations",
      headers: { origin: ORIGIN, cookie: `sid=${enrollOwner.cookie}`, "x-csrf-token": enrollOwner.csrf, "content-type": "application/json" },
      payload: { email: "x@scope.test", role: "member" },
    });
    assert.equal(resEnroll.statusCode, 403);
    assert.equal(resEnroll.json<ApiError>().error.code, "mfa_enrollment_required");

    // enable full scope by setting mfa_required = false, invite a member, log in as member
    await withTenant(enrollOwner.tenantId, (db) =>
      db.query("UPDATE tenant_policies SET mfa_required = false WHERE tenant_id = $1", [enrollOwner.tenantId]),
    );
    const fullLogin = await app.inject({
      method: "POST",
      url: `/t/${enrollOwner.slug}/auth/login`,
      headers: { origin: ORIGIN, "content-type": "application/json" },
      payload: { email: enrollOwner.email, password: STRONG_PW },
    });
    const fullCookie = extractSessionCookie(fullLogin.headers["set-cookie"]);
    const fullCsrf = (await app.inject({ method: "GET", url: "/me", headers: { cookie: `sid=${fullCookie}` } })).json<MeBody>().csrf_token;

    await app.inject({
      method: "POST",
      url: "/invitations",
      headers: { origin: ORIGIN, cookie: `sid=${fullCookie}`, "x-csrf-token": fullCsrf, "content-type": "application/json" },
      payload: { email: "member@scope.test", role: "member" },
    });
    const tok = must(sent.findLast((m) => m.kind === "invite" && m.to === "member@scope.test")).token;
    await app.inject({
      method: "POST",
      url: `/t/${enrollOwner.slug}/invitations/accept`,
      headers: { origin: ORIGIN, "content-type": "application/json" },
      payload: { token: tok, password: ALT_PW },
    });
    const mLogin = await app.inject({
      method: "POST",
      url: `/t/${enrollOwner.slug}/auth/login`,
      headers: { origin: ORIGIN, "content-type": "application/json" },
      payload: { email: "member@scope.test", password: ALT_PW },
    });
    const mCookie = extractSessionCookie(mLogin.headers["set-cookie"]);
    const mCsrf = (await app.inject({ method: "GET", url: "/me", headers: { cookie: `sid=${mCookie}` } })).json<MeBody>().csrf_token;

    const mInv = await app.inject({
      method: "POST",
      url: "/invitations",
      headers: { origin: ORIGIN, cookie: `sid=${mCookie}`, "x-csrf-token": mCsrf, "content-type": "application/json" },
      payload: { email: "y@scope.test", role: "member" },
    });
    assert.equal(mInv.statusCode, 403);
    assert.equal(mInv.json<ApiError>().error.code, "forbidden");
  } finally {
    await app.close();
  }
});

test("9. unknown org, unknown email, wrong password, locked account, disabled account return identical status, body, headers and timing class", async () => {
  const { app, sent } = await createApp({ RL_LOGIN_PER_IP_PER_MIN: "100" });
  try {
    const owner = await signupVerifyAndLogin(app, sent, { slug: "unif-org", mfaRequired: false });

    // Create a locked user and a disabled user
    for (const [email, mode] of [["locked@unif.test", "locked"], ["disabled@unif.test", "disabled"]] as const) {
      await app.inject({
        method: "POST",
        url: "/invitations",
        headers: { origin: ORIGIN, cookie: `sid=${owner.cookie}`, "x-csrf-token": owner.csrf, "content-type": "application/json" },
        payload: { email, role: "member" },
      });
      const tok = must(sent.findLast((m) => m.kind === "invite" && m.to === email)).token;
      await app.inject({
        method: "POST",
        url: `/t/${owner.slug}/invitations/accept`,
        headers: { origin: ORIGIN, "content-type": "application/json" },
        payload: { token: tok, password: ALT_PW },
      });
      await withTenant(owner.tenantId, (db) => {
        if (mode === "locked") {
          return db.query("UPDATE users SET locked_until = now() + interval '10 minutes' WHERE tenant_id = $1 AND email = $2", [owner.tenantId, email]);
        }
        return db.query("UPDATE users SET status = 'disabled' WHERE tenant_id = $1 AND email = $2", [owner.tenantId, email]);
      });
    }

    const cases = [
      { url: "/t/does-not-exist/auth/login", email: "x@y.test", password: STRONG_PW },
      { url: `/t/${owner.slug}/auth/login`, email: "nobody@unif.test", password: STRONG_PW },
      { url: `/t/${owner.slug}/auth/login`, email: owner.email, password: "wrong-password-12345" },
      { url: `/t/${owner.slug}/auth/login`, email: "locked@unif.test", password: ALT_PW },
      { url: `/t/${owner.slug}/auth/login`, email: "disabled@unif.test", password: ALT_PW },
    ];

    const results = [];
    for (const c of cases) {
      const t0 = performance.now();
      const res = await app.inject({
        method: "POST",
        url: c.url,
        remoteAddress: "203.0.113.50",
        headers: { origin: ORIGIN, "content-type": "application/json" },
        payload: { email: c.email, password: c.password },
      });
      const elapsedMs = performance.now() - t0;
      const headers = { ...res.headers };
      delete headers.date;
      results.push({ status: res.statusCode, body: res.body, headers, elapsedMs });
    }

    for (const r of results) {
      assert.equal(r.status, 401);
      assert.equal(r.body, results[0].body);
      assert.deepEqual(r.headers, results[0].headers);
      // Argon2id verification takes multiple ms (never sub-millisecond short-circuit).
      assert.ok(r.elapsedMs >= 3, `expected Argon2id timing, got ${String(r.elapsedMs)}ms`);
    }
  } finally {
    await app.close();
  }
});

test("10. five failures lock the account; correct password fails until lock ends", async () => {
  const { app, sent } = await createApp({ RL_LOGIN_PER_IP_PER_MIN: "100" });
  try {
    const owner = await signupVerifyAndLogin(app, sent, { slug: "lock-org", mfaRequired: false });

    for (let i = 0; i < 5; i++) {
      const bad = await app.inject({
        method: "POST",
        url: `/t/${owner.slug}/auth/login`,
        remoteAddress: "203.0.113.60",
        headers: { origin: ORIGIN, "content-type": "application/json" },
        payload: { email: owner.email, password: "wrong-password-99999" },
      });
      assert.equal(bad.statusCode, 401);
    }

    const whileLocked = await app.inject({
      method: "POST",
      url: `/t/${owner.slug}/auth/login`,
      remoteAddress: "203.0.113.60",
      headers: { origin: ORIGIN, "content-type": "application/json" },
      payload: { email: owner.email, password: STRONG_PW },
    });
    assert.equal(whileLocked.statusCode, 401);

    await withTenant(owner.tenantId, (db) =>
      db.query("UPDATE users SET locked_until = now() - interval '1 second' WHERE id = $1", [owner.userId]),
    );
    const afterLock = await app.inject({
      method: "POST",
      url: `/t/${owner.slug}/auth/login`,
      remoteAddress: "203.0.113.60",
      headers: { origin: ORIGIN, "content-type": "application/json" },
      payload: { email: owner.email, password: STRONG_PW },
    });
    assert.equal(afterLock.statusCode, 200);
  } finally {
    await app.close();
  }
});

test("11. per-IP limit answers 429 with Retry-After", async () => {
  const { app } = await createApp({ RL_LOGIN_PER_IP_PER_MIN: "3" });
  try {
    for (let i = 0; i < 3; i++) {
      const r = await app.inject({
        method: "POST",
        url: "/t/nonexistent-ip-test/auth/login",
        remoteAddress: "203.0.113.77",
        headers: { origin: ORIGIN, "content-type": "application/json" },
        payload: { email: "a@b.test", password: STRONG_PW },
      });
      assert.equal(r.statusCode, 401);
    }
    const blocked = await app.inject({
      method: "POST",
      url: "/t/nonexistent-ip-test/auth/login",
      remoteAddress: "203.0.113.77",
      headers: { origin: ORIGIN, "content-type": "application/json" },
      payload: { email: "a@b.test", password: STRONG_PW },
    });
    assert.equal(blocked.statusCode, 429);
    assert.equal(blocked.json<ApiError>().error.code, "rate_limited");
    assert.ok(Number(blocked.headers["retry-after"]) >= 1);
  } finally {
    await app.close();
  }
});

test("12. login creates a new session token; presented cookie before login is never reused", async () => {
  const { app, sent } = await createApp();
  try {
    const first = await signupVerifyAndLogin(app, sent, { slug: "fix-org", mfaRequired: false });
    const l2 = await app.inject({
      method: "POST",
      url: `/t/${first.slug}/auth/login`,
      headers: { origin: ORIGIN, cookie: `sid=${first.cookie}`, "content-type": "application/json" },
      payload: { email: first.email, password: STRONG_PW },
    });
    assert.equal(l2.statusCode, 200);
    const secondCookie = extractSessionCookie(l2.headers["set-cookie"]);
    assert.notEqual(secondCookie, first.cookie);
  } finally {
    await app.close();
  }
});

test("13. mfa_required = true gives enroll_only; false gives full", async () => {
  const { app, sent } = await createApp();
  try {
    const enroll = await signupVerifyAndLogin(app, sent, { slug: "pol-true", mfaRequired: true });
    const me1 = await app.inject({ method: "GET", url: "/me", headers: { cookie: `sid=${enroll.cookie}` } });
    assert.equal(me1.json<MeBody>().session.scope, "enroll_only");

    const full = await signupVerifyAndLogin(app, sent, { slug: "pol-false", mfaRequired: false });
    const me2 = await app.inject({ method: "GET", url: "/me", headers: { cookie: `sid=${full.cookie}` } });
    assert.equal(me2.json<MeBody>().session.scope, "full");
  } finally {
    await app.close();
  }
});

test("14. logout revokes server-side: old cookie gets 401 unauthenticated", async () => {
  const { app, sent } = await createApp();
  try {
    const owner = await signupVerifyAndLogin(app, sent, { slug: "logout-org", mfaRequired: false });
    const out = await app.inject({
      method: "POST",
      url: "/auth/logout",
      headers: { origin: ORIGIN, cookie: `sid=${owner.cookie}`, "x-csrf-token": owner.csrf },
    });
    assert.equal(out.statusCode, 204);
    assert.ok(String(out.headers["set-cookie"]).includes("Max-Age=0"));

    const afterOut = await app.inject({
      method: "GET",
      url: "/me",
      headers: { cookie: `sid=${owner.cookie}` },
    });
    assert.equal(afterOut.statusCode, 401);
    assert.equal(afterOut.json<ApiError>().error.code, "unauthenticated");
  } finally {
    await app.close();
  }
});

test("15. idle and absolute expiry end the session; activity extends idle but never absolute", async () => {
  const { app, sent } = await createApp();
  try {
    const owner = await signupVerifyAndLogin(app, sent, { slug: "exp-sess-org", mfaRequired: false });

    // Simulate >60s since last_seen_at and tight absolute_expires_at (10 min ahead)
    await withTenant(owner.tenantId, (db) =>
      db.query(
        `UPDATE sessions
            SET last_seen_at = now() - interval '2 minutes',
                idle_expires_at = now() + interval '5 minutes',
                absolute_expires_at = now() + interval '10 minutes'
          WHERE id = $1`,
        [owner.sessionId],
      ),
    );
    const beforeRefresh = await withTenant(owner.tenantId, async (db) =>
      (await db.query<{ idle_expires_at: Date; absolute_expires_at: Date }>(
        "SELECT idle_expires_at, absolute_expires_at FROM sessions WHERE id = $1",
        [owner.sessionId],
      )).rows[0],
    );

    const me = await app.inject({ method: "GET", url: "/me", headers: { cookie: `sid=${owner.cookie}` } });
    assert.equal(me.statusCode, 200);
    const afterIdle = new Date(me.json<MeBody>().session.idle_expires_at).getTime();
    const afterAbs = new Date(me.json<MeBody>().session.absolute_expires_at).getTime();
    assert.ok(afterIdle > beforeRefresh.idle_expires_at.getTime(), "idle expiry should slide forward");
    assert.equal(afterAbs, beforeRefresh.absolute_expires_at.getTime(), "absolute expiry must never move");
    assert.ok(afterIdle <= afterAbs, "idle expiry must cap at absolute expiry");

    // Idle expired
    await withTenant(owner.tenantId, (db) =>
      db.query("UPDATE sessions SET idle_expires_at = now() - interval '1 second' WHERE id = $1", [owner.sessionId]),
    );
    const idleExp = await app.inject({ method: "GET", url: "/me", headers: { cookie: `sid=${owner.cookie}` } });
    assert.equal(idleExp.statusCode, 401);

    // Restore idle, expire absolute
    await withTenant(owner.tenantId, (db) =>
      db.query(
        "UPDATE sessions SET idle_expires_at = now() + interval '1 hour', absolute_expires_at = now() - interval '1 second' WHERE id = $1",
        [owner.sessionId],
      ),
    );
    const absExp = await app.inject({ method: "GET", url: "/me", headers: { cookie: `sid=${owner.cookie}` } });
    assert.equal(absExp.statusCode, 401);
  } finally {
    await app.close();
  }
});

test("16. user can revoke own session and gets 404 for anyone else's", async () => {
  const { app, sent } = await createApp();
  try {
    const owner = await signupVerifyAndLogin(app, sent, { slug: "sess-rev-org", mfaRequired: false });
    const l2 = await app.inject({
      method: "POST",
      url: `/t/${owner.slug}/auth/login`,
      headers: { origin: ORIGIN, "content-type": "application/json" },
      payload: { email: owner.email, password: STRONG_PW },
    });
    const secondCookie = extractSessionCookie(l2.headers["set-cookie"]);
    const list = await app.inject({ method: "GET", url: "/me/sessions", headers: { cookie: `sid=${owner.cookie}` } });
    assert.equal(list.statusCode, 200);
    assert.equal(list.json<{ sessions: Array<{ id: string; current: boolean }> }>().sessions.length, 2);
    const otherSession = must(list.json<{ sessions: Array<{ id: string; current: boolean }> }>().sessions.find((s) => !s.current));

    const revOwn = await app.inject({
      method: "DELETE",
      url: `/me/sessions/${otherSession.id}`,
      headers: { origin: ORIGIN, cookie: `sid=${owner.cookie}`, "x-csrf-token": owner.csrf },
    });
    assert.equal(revOwn.statusCode, 204);

    const useRevoked = await app.inject({ method: "GET", url: "/me", headers: { cookie: `sid=${secondCookie}` } });
    assert.equal(useRevoked.statusCode, 401);

    // Invite a second user in same tenant; owner cannot revoke second user's session via /me/sessions/:id
    await app.inject({
      method: "POST",
      url: "/invitations",
      headers: { origin: ORIGIN, cookie: `sid=${owner.cookie}`, "x-csrf-token": owner.csrf, "content-type": "application/json" },
      payload: { email: "u2@sessrev.test", role: "member" },
    });
    const tok = must(sent.findLast((m) => m.kind === "invite" && m.to === "u2@sessrev.test")).token;
    await app.inject({
      method: "POST",
      url: `/t/${owner.slug}/invitations/accept`,
      headers: { origin: ORIGIN, "content-type": "application/json" },
      payload: { token: tok, password: ALT_PW },
    });
    const u2Login = await app.inject({
      method: "POST",
      url: `/t/${owner.slug}/auth/login`,
      headers: { origin: ORIGIN, "content-type": "application/json" },
      payload: { email: "u2@sessrev.test", password: ALT_PW },
    });
    const u2Cookie = extractSessionCookie(u2Login.headers["set-cookie"]);
    const u2SessionId = (await app.inject({ method: "GET", url: "/me", headers: { cookie: `sid=${u2Cookie}` } })).json<MeBody>().session.id;

    const revOther = await app.inject({
      method: "DELETE",
      url: `/me/sessions/${u2SessionId}`,
      headers: { origin: ORIGIN, cookie: `sid=${owner.cookie}`, "x-csrf-token": owner.csrf },
    });
    assert.equal(revOther.statusCode, 404);
  } finally {
    await app.close();
  }
});

test("17. cookie attributes are asserted: HttpOnly, Secure, SameSite=Lax, Path=/, no Domain", async () => {
  const { app, sent } = await createApp();
  try {
    const owner = await signupVerifyAndLogin(app, sent, { slug: "cookie-org", mfaRequired: false });
    const lRes = await app.inject({
      method: "POST",
      url: `/t/${owner.slug}/auth/login`,
      headers: { origin: ORIGIN, "content-type": "application/json" },
      payload: { email: owner.email, password: STRONG_PW },
    });
    const raw = String(lRes.headers["set-cookie"]);
    assert.match(raw, /HttpOnly/i);
    assert.match(raw, /Secure/i);
    assert.match(raw, /SameSite=Lax/i);
    assert.match(raw, /Path=\//i);
    assert.doesNotMatch(raw, /Domain=/i);
  } finally {
    await app.close();
  }
});

test("18. state-changing request without valid Origin or X-CSRF-Token is 403 csrf_failed", async () => {
  const { app, sent } = await createApp();
  try {
    const owner = await signupVerifyAndLogin(app, sent, { slug: "csrf-org", mfaRequired: false });

    const badOrigin = await app.inject({
      method: "POST",
      url: "/invitations",
      headers: { origin: "https://evil.example", cookie: `sid=${owner.cookie}`, "x-csrf-token": owner.csrf, "content-type": "application/json" },
      payload: { email: "x@csrf.test", role: "member" },
    });
    assert.equal(badOrigin.statusCode, 403);
    assert.equal(badOrigin.json<ApiError>().error.code, "csrf_failed");

    const noCsrf = await app.inject({
      method: "POST",
      url: "/invitations",
      headers: { origin: ORIGIN, cookie: `sid=${owner.cookie}`, "content-type": "application/json" },
      payload: { email: "x@csrf.test", role: "member" },
    });
    assert.equal(noCsrf.statusCode, 403);
    assert.equal(noCsrf.json<ApiError>().error.code, "csrf_failed");

    const badCsrfLogout = await app.inject({
      method: "POST",
      url: "/auth/logout",
      headers: { origin: ORIGIN, cookie: `sid=${owner.cookie}`, "x-csrf-token": "wrong" },
    });
    assert.equal(badCsrfLogout.statusCode, 403);
    assert.equal(badCsrfLogout.json<ApiError>().error.code, "csrf_failed");
  } finally {
    await app.close();
  }
});

test("19. cross-tenant access returns 404 across authenticated endpoints and leaves target data unchanged", async () => {
  const { app, sent } = await createApp();
  try {
    const a = await signupVerifyAndLogin(app, sent, { slug: "iso-a", mfaRequired: false });
    const b = await signupVerifyAndLogin(app, sent, { slug: "iso-b", mfaRequired: false });

    const bInvRes = await app.inject({
      method: "POST",
      url: "/invitations",
      headers: { origin: ORIGIN, cookie: `sid=${b.cookie}`, "x-csrf-token": b.csrf, "content-type": "application/json" },
      payload: { email: "col@isob.test", role: "member" },
    });
    assert.equal(bInvRes.statusCode, 201);
    const bInvId = bInvRes.json<{ invitation: { id: string } }>().invitation.id;

    const delSession = await app.inject({
      method: "DELETE",
      url: `/me/sessions/${b.sessionId}`,
      headers: { origin: ORIGIN, cookie: `sid=${a.cookie}`, "x-csrf-token": a.csrf },
    });
    assert.equal(delSession.statusCode, 404);

    const delInvite = await app.inject({
      method: "DELETE",
      url: `/invitations/${bInvId}`,
      headers: { origin: ORIGIN, cookie: `sid=${a.cookie}`, "x-csrf-token": a.csrf },
    });
    assert.equal(delInvite.statusCode, 404);

    const usersCursor = await app.inject({
      method: "GET",
      url: `/users?after=${b.userId}`,
      headers: { cookie: `sid=${a.cookie}` },
    });
    assert.equal(usersCursor.statusCode, 404);

    const bInvsAfter = await app.inject({ method: "GET", url: "/invitations", headers: { cookie: `sid=${b.cookie}` } });
    assert.equal(bInvsAfter.json<{ invitations: unknown[] }>().invitations.length, 1);
    const bMeAfter = await app.inject({ method: "GET", url: "/me", headers: { cookie: `sid=${b.cookie}` } });
    assert.equal(bMeAfter.statusCode, 200);
  } finally {
    await app.close();
  }
});

test("20. tenant_id or slug in body, query string, or header does not change target organisation", async () => {
  const { app, sent } = await createApp();
  try {
    const a = await signupVerifyAndLogin(app, sent, { slug: "forged-a", mfaRequired: false });
    const b = await signupVerifyAndLogin(app, sent, { slug: "forged-b", mfaRequired: false });

    // Body with forged tenant_id is refused with 400 invalid_request
    const bodyForged = await app.inject({
      method: "POST",
      url: "/invitations",
      headers: {
        origin: ORIGIN,
        cookie: `sid=${a.cookie}`,
        "x-csrf-token": a.csrf,
        "x-tenant-id": b.tenantId,
        "content-type": "application/json",
      },
      payload: { email: "x@forged.test", role: "member", tenant_id: b.tenantId },
    });
    assert.equal(bodyForged.statusCode, 400);
    assert.equal(bodyForged.json<ApiError>().error.code, "invalid_request");

    // Query string + header forged tenant_id on GET /users and GET /me stay scoped to A
    const usersRes = await app.inject({
      method: "GET",
      url: `/users?tenant_id=${b.tenantId}&slug=${b.slug}`,
      headers: { cookie: `sid=${a.cookie}`, "x-tenant-id": b.tenantId },
    });
    assert.equal(usersRes.statusCode, 200);
    assert.deepEqual(
      usersRes.json<{ users: Array<{ email: string }> }>().users.map((u) => u.email),
      [a.email],
    );
  } finally {
    await app.close();
  }
});

test("21 & 22. every endpoint writes expected audit events, failures survive rollback, and audit_verify_chain() returns NULL", async () => {
  const { app, sent } = await createApp({ RL_LOGIN_PER_IP_PER_MIN: "100" });
  try {
    const owner = await signupVerifyAndLogin(app, sent, { slug: "audit-org", mfaRequired: false });

    // Trigger signup.verify failure with already-used token
    const vToken = must(sent.findLast((m) => m.kind === "verify" && m.slug === owner.slug)).token;
    const reuseRes = await app.inject({
      method: "POST",
      url: `/t/${owner.slug}/signup/verify`,
      headers: { origin: ORIGIN, "content-type": "application/json" },
      payload: { token: vToken, password: STRONG_PW },
    });
    assert.equal(reuseRes.statusCode, 400);

    // Invite + cancel invitation
    const inv = await app.inject({
      method: "POST",
      url: "/invitations",
      headers: { origin: ORIGIN, cookie: `sid=${owner.cookie}`, "x-csrf-token": owner.csrf, "content-type": "application/json" },
      payload: { email: "cancel@audit.test", role: "auditor" },
    });
    const invId = inv.json<{ invitation: { id: string } }>().invitation.id;
    await app.inject({
      method: "DELETE",
      url: `/invitations/${invId}`,
      headers: { origin: ORIGIN, cookie: `sid=${owner.cookie}`, "x-csrf-token": owner.csrf },
    });

    // Trigger 5 failed logins (auth.login.failure + auth.lockout)
    for (let i = 0; i < 5; i++) {
      await app.inject({
        method: "POST",
        url: `/t/${owner.slug}/auth/login`,
        remoteAddress: "203.0.113.99",
        headers: { origin: ORIGIN, "content-type": "application/json" },
        payload: { email: owner.email, password: "wrong-password-123456" },
      });
    }

    // Logout
    await app.inject({
      method: "POST",
      url: "/auth/logout",
      headers: { origin: ORIGIN, cookie: `sid=${owner.cookie}`, "x-csrf-token": owner.csrf },
    });

    const actions = await withTenant(owner.tenantId, async (db) => {
      const broken = (await db.query<{ broken: number | null }>("SELECT audit_verify_chain() AS broken")).rows[0].broken;
      assert.equal(broken, null, "audit chain must verify cleanly");
      const rows = await db.query<{ action: string }>(
        "SELECT action FROM audit_events WHERE tenant_id = $1 ORDER BY chain_seq",
        [owner.tenantId],
      );
      return rows.rows.map((r) => r.action);
    });

    for (const expected of [
      "tenant.created",
      "user.activated",
      "auth.login.success",
      "signup.verify",
      "user.invited",
      "user.invitation.cancelled",
      "auth.login.failure",
      "auth.lockout",
      "auth.logout",
    ]) {
      assert.ok(actions.includes(expected), `missing audit event ${expected}; got ${actions.join(", ")}`);
    }
  } finally {
    await app.close();
  }
});

test("23. log scan finds no password, token, or cookie value", async () => {
  const chunks: string[] = [];
  const origWrite = process.stdout.write.bind(process.stdout);
  const logStream = new PassThrough();
  logStream.on("data", (d) => chunks.push(String(d)));

  // Also test console mailer in non-development test mode and capture stdout
  const cfg = loadConfig(makeTestEnv());
  const { mailer, sent } = makeMemoryMailer();
  const app = await buildApp({ config: cfg, mailer, blocklist, dummyHash });

  const capturedStdout: string[] = [];
  process.stdout.write = ((chunk: unknown, ...rest: unknown[]) => {
    capturedStdout.push(String(chunk));
    return origWrite(chunk as string, ...(rest as []));
  });

  try {
    const sentinelPw = "super-unique-sentinel-passphrase-7741";
    const ctx = await signupVerifyAndLogin(app, sent, {
      slug: "logscan-org",
      password: sentinelPw,
      mfaRequired: false,
    });
    const vToken = must(sent.findLast((m) => m.kind === "verify" && m.slug === "logscan-org")).token;

    await app.inject({
      method: "POST",
      url: "/invitations",
      headers: { origin: ORIGIN, cookie: `sid=${ctx.cookie}`, "x-csrf-token": ctx.csrf, "content-type": "application/json" },
      payload: { email: "scan@logscan.test", role: "member" },
    });
    const invToken = must(sent.findLast((m) => m.kind === "invite" && m.to === "scan@logscan.test")).token;

    await app.inject({
      method: "POST",
      url: "/auth/logout",
      headers: { origin: ORIGIN, cookie: `sid=${ctx.cookie}`, "x-csrf-token": ctx.csrf },
    });

    const combined = chunks.join("") + capturedStdout.join("");
    for (const secret of [sentinelPw, ctx.cookie, vToken, invToken]) {
      assert.equal(combined.includes(secret), false, "secret leaked in logs");
    }
  } finally {
    process.stdout.write = origWrite;
    logStream.end();
    await app.close();
  }
});

test("transport & password policy edge cases: 413, 415, weak_password rules, pagination", async () => {
  const { app, sent } = await createApp();
  try {
    const badMedia = await app.inject({
      method: "POST",
      url: "/signup",
      headers: { origin: ORIGIN, "content-type": "text/plain" },
      payload: "plain text",
    });
    assert.equal(badMedia.statusCode, 415);

    const tooBig = await app.inject({
      method: "POST",
      url: "/signup",
      headers: { origin: ORIGIN, "content-type": "application/json" },
      payload: JSON.stringify({ org_name: "A".repeat(20_000), slug: "big-org", email: "a@b.test" }),
    });
    assert.equal(tooBig.statusCode, 413);

    // Password policy checks on verify
    await app.inject({
      method: "POST",
      url: "/signup",
      headers: { origin: ORIGIN, "content-type": "application/json" },
      payload: { org_name: "Acme Policy", slug: "polcheck", email: "alice@polcheck.test" },
    });
    const tok = must(sent.findLast((m) => m.kind === "verify" && m.slug === "polcheck")).token;
    const tId = (await pool.query<{ id: string }>("SELECT id FROM tenants WHERE slug = 'polcheck'")).rows[0].id;
    createdTenants.push({ id: tId, slug: "polcheck", name: "Acme Policy" });

    for (const badPw of [
      "too-short-pw",
      "1q2w3e4r5t6y7u8i9o0p", // NCSC 100k blocklist >= 15 chars
      "contains-alice-secret-phrase", // contains email local part
      "contains-polcheck-secret-phrase", // contains slug
      "contains-acme policy-phrase", // contains org name
    ]) {
      const r = await app.inject({
        method: "POST",
        url: "/t/polcheck/signup/verify",
        headers: { origin: ORIGIN, "content-type": "application/json" },
        payload: { token: tok, password: badPw },
      });
      assert.equal(r.statusCode, 400, `expected 400 for ${badPw}`);
      assert.equal(r.json<ApiError>().error.code, "weak_password");
    }

    // Token was not consumed by weak_password attempts
    const ok = await app.inject({
      method: "POST",
      url: "/t/polcheck/signup/verify",
      headers: { origin: ORIGIN, "content-type": "application/json" },
      payload: { token: tok, password: STRONG_PW },
    });
    assert.equal(ok.statusCode, 200);

    // Unknown body field is 400 invalid_request; GET /users keyset pagination works
    const unknownField = await app.inject({
      method: "POST",
      url: "/signup",
      headers: { origin: ORIGIN, "content-type": "application/json" },
      payload: { org_name: "Extra", slug: "extra-org", email: "a@extra.test", extra: true },
    });
    assert.equal(unknownField.statusCode, 400);
    assert.equal(unknownField.json<ApiError>().error.code, "invalid_request");

    await withTenant(tId, (db) => db.query("UPDATE tenant_policies SET mfa_required = false WHERE tenant_id = $1", [tId]));
    const l = await app.inject({
      method: "POST",
      url: "/t/polcheck/auth/login",
      headers: { origin: ORIGIN, "content-type": "application/json" },
      payload: { email: "alice@polcheck.test", password: STRONG_PW },
    });
    const cookie = extractSessionCookie(l.headers["set-cookie"]);
    const csrf = (await app.inject({ method: "GET", url: "/me", headers: { cookie: `sid=${cookie}` } })).json<MeBody>().csrf_token;
    await app.inject({
      method: "POST",
      url: "/invitations",
      headers: { origin: ORIGIN, cookie: `sid=${cookie}`, "x-csrf-token": csrf, "content-type": "application/json" },
      payload: { email: "bob@polcheck.test", role: "auditor" },
    });
    const invTok = must(sent.findLast((m) => m.kind === "invite" && m.to === "bob@polcheck.test")).token;
    await app.inject({
      method: "POST",
      url: "/t/polcheck/invitations/accept",
      headers: { origin: ORIGIN, "content-type": "application/json" },
      payload: { token: invTok, password: ALT_PW },
    });

    const p1 = await app.inject({ method: "GET", url: "/users?limit=1", headers: { cookie: `sid=${cookie}` } });
    assert.equal(p1.statusCode, 200);
    type UsersPage = { users: Array<{ id: string }>; next_after: string | null };
    assert.equal(p1.json<UsersPage>().users.length, 1);
    assert.ok(p1.json<UsersPage>().next_after);
    const p2 = await app.inject({
      method: "GET",
      url: `/users?limit=1&after=${String(p1.json<UsersPage>().next_after)}`,
      headers: { cookie: `sid=${cookie}` },
    });
    assert.equal(p2.statusCode, 200);
    assert.equal(p2.json<UsersPage>().users.length, 1);
    assert.equal(p2.json<UsersPage>().next_after, null);
    assert.notEqual(must(p1.json<UsersPage>().users[0]).id, must(p2.json<UsersPage>().users[0]).id);
  } finally {
    await app.close();
  }
});
