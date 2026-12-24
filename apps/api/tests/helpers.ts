// Shared helpers for the acceptance tests added from Stage 2 onwards. Not a test file: the runner
// (scripts/db-test.mjs) only picks up *.test.ts.
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { loadConfig, type AppConfig } from "../../../packages/core/src/config.ts";
import { buildApp, type BuildAppOptions } from "../src/app.ts";
import { pool, withTenant } from "../src/db/tenant-db.ts";
import type { Mailer } from "../src/email/mailer.ts";

export const ORIGIN = "http://localhost:5173";
export const STRONG_PW = "correct-horse-battery-staple-99";
export const ALT_PW = "another-long-passphrase-for-user-42";
export const THIRD_PW = "a-third-rather-long-passphrase-7";

export type App = Awaited<ReturnType<typeof buildApp>>;

/** The service's error answer (stage 1 contract, errors), as the tests read it. */
export type ApiError = { error: { code: string; fields?: Record<string, unknown> } };
/** The sign-in library's error answer (RFC 6749 section 5.2), as the tests read it. */
export type OAuthError = { error: string; error_description?: string };
/** GET /me (stage 1 contract), as the tests read it. */
export type MeBody = {
  user: { id: string; email: string; role: string; status: string };
  tenant: { id: string; slug: string; name: string };
  session: {
    id: string; scope: string; auth_time: string; idle_expires_at: string; absolute_expires_at: string;
    mfa_verified_at: string | null;
  };
  csrf_token: string;
};
/** Stage 2 answers (stage 2 contract), as the tests read them. */
export type TotpStart = { secret: string; otpauth_uri: string; expires_at: string };
export type MfaStatus = { totp: { enrolled: boolean; confirmed_at: string | null; pending: boolean }; recovery_codes_remaining: number };
export type RecoveryCodes = { recovery_codes: string[] };
/** A sign-in, enrollment or password change that made a session. */
export type SessionAnswer = {
  status: string; session: { scope: string; idle_expires_at: string; absolute_expires_at: string }; recovery_codes_remaining?: number;
};

/**
 * A value the test cannot go on without. Missing, it fails the test with an assertion error where
 * a non-null assertion (`!`) would have failed it with a TypeError (Stage 4a, test-file lint).
 */
export function must<T>(value: T | null | undefined): T {
  assert.ok(value !== undefined && value !== null, "a value the test needs is missing");
  return value;
}

// One set of keys per test process, so an app rebuilt with different settings can still read rows
// written by an earlier app in the same test.
const key = () => randomBytes(32).toString("base64");
const PROCESS_KEYS = { MASTER_KEY_V1: key(), RECOVERY_PEPPER: key(), CSRF_SECRET: key() };

export function makeTestEnv(overrides: Record<string, string | undefined> = {}): Record<string, string | undefined> {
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
    ...PROCESS_KEYS,
    ACTIVE_KEY_VERSION: "1",
    ARGON2_M: "19456",
    ARGON2_T: "2",
    ARGON2_P: "1",
    EMAIL_PROVIDER: "console",
    EMAIL_FROM: "no-reply@localhost",
    TENANT_QUOTA_USERS: "50",
    RL_SIGNUP_PER_IP_PER_HOUR: "100",
    RL_LOGIN_PER_IP_PER_MIN: "600",
    RL_INVITES_PER_TENANT_PER_HOUR: "500",
    ...overrides,
  };
}

export const testConfig = (overrides: Record<string, string | undefined> = {}): AppConfig =>
  loadConfig(makeTestEnv(overrides));

/** Every email the app sends, with whatever one-time link token it carried. */
export type SentMail = { kind: string; to: string; slug?: string; token?: string; [k: string]: unknown };

export function makeMemoryMailer(): { mailer: Mailer; sent: SentMail[] } {
  const sent: SentMail[] = [];
  const mailer = new Proxy({}, {
    get(_t, prop: string | symbol) {
      if (typeof prop !== "string" || !prop.startsWith("send")) return undefined;
      return (...args: unknown[]) => { sent.push(recordMail(prop, args)); return Promise.resolve(); };
    },
  }) as Mailer;
  return { mailer, sent };
}

function recordMail(method: string, args: unknown[]): SentMail {
  const [to, slug] = args as [string, string];
  switch (method) {
    case "sendVerification": return { kind: "verify", to, slug, token: args[2] as string };
    case "sendInvitation": return { kind: "invite", to, slug, orgName: args[2], role: args[3], token: args[4] as string };
    case "sendPasswordReset": return { kind: "password_reset", to, slug, token: args[2] as string };
    default: return { kind: method.replace(/^send/, "").replace(/[A-Z]/g, (c, i) => (i ? "_" : "") + c.toLowerCase()), to, slug, args: args.slice(2) };
  }
}

export function cookieFrom(setCookie: string | string[] | undefined, name: string): string | undefined {
  const headers = Array.isArray(setCookie) ? setCookie : setCookie ? [setCookie] : [];
  for (const h of headers) {
    const first = h.split(";")[0];
    const idx = first.indexOf("=");
    if (first.slice(0, idx) === name) return first.slice(idx + 1);
  }
  return undefined;
}

export function rawSetCookie(setCookie: string | string[] | undefined, name: string): string | undefined {
  const headers = Array.isArray(setCookie) ? setCookie : setCookie ? [setCookie] : [];
  return headers.find((h) => h.startsWith(`${name}=`));
}

export const json = { origin: ORIGIN, "content-type": "application/json" } as const;

export type Signed = { cookie: string; csrf: string; userId: string; sessionId: string; scope: string };

export async function whoAmI(app: App, cookie: string): Promise<Signed> {
  const me = await app.inject({ method: "GET", url: "/me", headers: { cookie: `sid=${cookie}` } });
  assert.equal(me.statusCode, 200, me.body);
  const b = me.json<MeBody>();
  return { cookie, csrf: b.csrf_token, userId: b.user.id, sessionId: b.session.id, scope: b.session.scope };
}

export const authed = (s: { cookie: string; csrf: string }) =>
  ({ origin: ORIGIN, "content-type": "application/json", cookie: `sid=${s.cookie}`, "x-csrf-token": s.csrf });

export type Org = { tenantId: string; slug: string; name: string; ownerEmail: string; ownerPassword: string };

/** Hosted signup + email verification. The owner has a password and no session yet. */
export async function createOrg(
  app: App, sent: SentMail[],
  opts: { slug: string; orgName?: string; email?: string; password?: string; mfaRequired?: boolean },
): Promise<Org> {
  const name = opts.orgName ?? `Org ${opts.slug}`;
  const ownerEmail = opts.email ?? `owner@${opts.slug}.test`;
  const ownerPassword = opts.password ?? STRONG_PW;
  const s = await app.inject({ method: "POST", url: "/signup", headers: json, payload: { org_name: name, slug: opts.slug, email: ownerEmail } });
  assert.equal(s.statusCode, 202, s.body);
  const mail = sent.findLast((m) => m.kind === "verify" && m.slug === opts.slug);
  assert.ok(mail?.token, "verification email should be sent");
  const v = await app.inject({ method: "POST", url: `/t/${opts.slug}/signup/verify`, headers: json, payload: { token: mail.token, password: ownerPassword } });
  assert.equal(v.statusCode, 200, v.body);
  const tenantId = (await pool.query<{ id: string }>("SELECT id FROM tenants WHERE slug = $1", [opts.slug])).rows[0].id;
  if (opts.mfaRequired === false) await setMfaRequired(tenantId, false);
  return { tenantId, slug: opts.slug, name, ownerEmail, ownerPassword };
}

export const setMfaRequired = (tenantId: string, required: boolean) =>
  withTenant(tenantId, (db) => db.query("UPDATE tenant_policies SET mfa_required = $2 WHERE tenant_id = $1", [tenantId, required]));

export async function login(app: App, slug: string, email: string, password: string, extraHeaders: Record<string, string> = {}) {
  return app.inject({ method: "POST", url: `/t/${slug}/auth/login`, headers: { ...json, ...extraHeaders }, payload: { email, password } });
}

/** Password login that is expected to produce a session straight away (no confirmed second factor). */
export async function loginSession(app: App, slug: string, email: string, password: string): Promise<Signed> {
  const res = await login(app, slug, email, password);
  assert.equal(res.statusCode, 200, res.body);
  assert.equal(res.json<{ status: string }>().status, "authenticated", res.body);
  const cookie = cookieFrom(res.headers["set-cookie"], "sid");
  assert.ok(cookie, "session cookie expected");
  return whoAmI(app, cookie);
}

/** Invite a colleague and accept the invitation. The inviter needs a full session. */
export async function addUser(app: App, sent: SentMail[], inviter: Signed, slug: string, email: string, role: string, password = ALT_PW) {
  const inv = await app.inject({ method: "POST", url: "/invitations", headers: authed(inviter), payload: { email, role } });
  assert.equal(inv.statusCode, 201, inv.body);
  const tok = sent.findLast((m) => m.kind === "invite" && m.to === email)?.token;
  assert.ok(tok);
  const acc = await app.inject({ method: "POST", url: `/t/${slug}/invitations/accept`, headers: json, payload: { token: tok, password } });
  assert.equal(acc.statusCode, 200, acc.body);
}

export async function build(opts: Partial<BuildAppOptions> & { env?: Record<string, string | undefined> } = {}) {
  const { env, ...rest } = opts;
  const config = rest.config ?? testConfig(env);
  const { mailer, sent } = makeMemoryMailer();
  const app = await buildApp({ mailer, ...rest, config });
  return { app, config, sent };
}
