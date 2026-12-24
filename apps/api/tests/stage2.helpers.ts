// Helpers for the stage 2 acceptance tests. Not a test file.
//
// Three things live here so that no test has to remember them:
//  - the clock every app in the run reads. It is frozen and moved only by advance(); nothing sleeps;
//  - a record of every secret that crosses the API in either direction, for the scan in test 27;
//  - the request log of every app, at trace level, for the same scan.
import assert from "node:assert/strict";
import { Writable } from "node:stream";
import type { LightMyRequestResponse } from "fastify";
import type { PoolClient } from "pg";
import { base32Decode } from "../../../packages/core/src/base32.ts";
import { totpAt } from "../../../packages/core/src/totp.ts";
import { pool, withTenant } from "../src/db/tenant-db.ts";
import {
  ALT_PW, addUser, build, cookieFrom, createOrg, json, login, loginSession, ORIGIN, whoAmI,
  type ApiError, type App, type Org, type RecoveryCodes, type SentMail, type Signed, type TotpStart,
} from "./helpers.ts";

export type Res = LightMyRequestResponse;

// ---------- time ----------

let nowMs = Date.now();
export const clock = (): Date => new Date(nowMs);
export const advance = (seconds: number): void => { nowMs += seconds * 1000; };
export const nowIso = (): string => new Date(nowMs).toISOString();
export const nowMillis = (): number => nowMs;

// ---------- everything that must never be logged or audited ----------

export const seen = {
  passwords: new Set<string>(),
  totpSecrets: new Set<string>(),
  codes: new Set<string>(),
  recoveryCodes: new Set<string>(),
  tokens: new Set<string>(),
  cookies: new Set<string>(),
};

function noteRequest(payload: unknown): void {
  if (!payload || typeof payload !== "object") return;
  const p = payload as Record<string, unknown>;
  for (const k of ["password", "current_password", "new_password"]) if (typeof p[k] === "string") seen.passwords.add(p[k]);
  if (typeof p.code === "string") seen.codes.add(p.code);
  if (typeof p.recovery_code === "string") seen.recoveryCodes.add(p.recovery_code);
  if (typeof p.token === "string") seen.tokens.add(p.token);
}

function noteResponse(res: Res): void {
  const sc = res.headers["set-cookie"];
  for (const h of Array.isArray(sc) ? sc : sc ? [sc] : []) {
    const first = h.split(";")[0];
    const value = first.slice(first.indexOf("=") + 1);
    if (value.length > 0) seen.cookies.add(value);
  }
  let parsed: unknown;
  try { parsed = JSON.parse(res.body); } catch { return; }
  if (!parsed || typeof parsed !== "object") return;
  const body = parsed as Record<string, unknown>;
  if (typeof body.secret === "string") seen.totpSecrets.add(body.secret);
  if (typeof body.csrf_token === "string") seen.tokens.add(body.csrf_token);
  if (Array.isArray(body.recovery_codes)) for (const c of body.recovery_codes) seen.recoveryCodes.add(String(c));
}

// ---------- apps ----------

const logChunks: string[] = [];
const logStream = new Writable({ write(chunk, _enc, cb) { logChunks.push(String(chunk)); cb(); } });
export const capturedLogs = (): string => logChunks.join("");

let requests = 0;
/** How many requests went through the apps made by makeApp(), to check the log capture is complete. */
export const requestCount = (): number => requests;
/** Every request made through an app from makeApp(): what was asked and how it was answered. */
export const answered: Array<{ method: string; url: string; status: number }> = [];

const apps: App[] = [];
export const allSent: SentMail[][] = [];

// Limits high enough that a test trips one only when it means to. Tests about a limit build
// their own app with that limit at (or near) its default.
const ROOMY: Record<string, string> = {
  RL_LOGIN_FAILS_PER_ACCOUNT: "20",
  RL_MFA_PER_ACCOUNT: "100",
  RL_MFA_PER_IP_PER_MIN: "600",
  RL_RESET_PER_IP_PER_HOUR: "1000",
  RL_RESET_PER_EMAIL_PER_HOUR: "20",
};

export type Shared = { blocklist: ReadonlySet<string>; dummyHash: string };

export async function makeApp(shared: Shared, env: Record<string, string | undefined> = {}) {
  const built = await build({ env: { ...ROOMY, ...env }, clock, logStream, ...shared });
  const app = built.app;
  // Record every request and response that goes through app.inject(), including the ones made
  // by the shared helpers.
  const orig = app.inject.bind(app) as unknown as (o: Record<string, unknown>) => Promise<Res>;
  (app as unknown as { inject: unknown }).inject = async (o: Record<string, unknown>) => {
    noteRequest(o.payload);
    requests++;
    const res = await orig(o);
    noteResponse(res);
    answered.push({ method: ((o.method as string | undefined) ?? "GET").toUpperCase(), url: String(o.url), status: res.statusCode });
    // Stage 1 audit, L-5: every response says it must not be stored, whatever it is. Checked on
    // every request of every test that uses makeApp().
    assert.equal(res.headers["cache-control"], "no-store",
      `${String(o.method)} ${String(o.url)} was answered ${String(res.statusCode)} without Cache-Control: no-store`);
    return res;
  };
  apps.push(app);
  allSent.push(built.sent);
  return built;
}

export async function closeApps(): Promise<void> {
  for (const a of apps) await a.close();
}

// ---------- one-time codes, as an authenticator app would show them ----------

/** The code shown `offset` time steps away from the server's current step. */
export const codeFor = (secret: string, offset = 0): string =>
  totpAt(base32Decode(secret), Math.floor(nowMs / 1000) + offset * 30);

/** Move to the next time step and return its code. A step is accepted once, so every use needs a new one. */
export const freshCode = (secret: string): string => { advance(30); return codeFor(secret); };

/** A well-formed code that is wrong for every step near the server's current one. */
export function wrongCode(secret: string): string {
  const valid = new Set([-3, -2, -1, 0, 1, 2, 3].map((o) => codeFor(secret, o)));
  for (let n = 1; ; n++) {
    const c = String((Number(codeFor(secret)) + n * 7919) % 1_000_000).padStart(6, "0");
    if (!valid.has(c)) return c;
  }
}

// ---------- requests ----------

/** Headers of a signed-in, state-changing request. Leave the content type out when there is no body. */
export function sess(s: { cookie: string; csrf: string }, body = true): Record<string, string> {
  const h: Record<string, string> = { origin: ORIGIN, cookie: `sid=${s.cookie}`, "x-csrf-token": s.csrf };
  if (body) h["content-type"] = "application/json";
  return h;
}

export function expectError(res: Res, status: number, code: string): void {
  assert.equal(res.statusCode, status, res.body);
  assert.equal(res.json<ApiError>().error.code, code, res.body);
}

export type Enrolled = { secret: string; recoveryCodes: string[]; session: Signed };

/** Start and confirm an enrollment on a signed-in session. Returns the secret, the codes and the rotated session. */
export async function enroll(app: App, s: Signed): Promise<Enrolled> {
  const start = await app.inject({ method: "POST", url: "/me/mfa/totp/start", headers: sess(s, false) });
  assert.equal(start.statusCode, 200, start.body);
  const secret = start.json<TotpStart>().secret;
  const confirm = await app.inject({ method: "POST", url: "/me/mfa/totp/confirm", headers: sess(s), payload: { code: freshCode(secret) } });
  assert.equal(confirm.statusCode, 200, confirm.body);
  const cookie = cookieFrom(confirm.headers["set-cookie"], "sid");
  assert.ok(cookie, "confirm must set a new session cookie");
  return { secret, recoveryCodes: confirm.json<RecoveryCodes>().recovery_codes, session: await whoAmI(app, cookie) };
}

/** The password step for an account that has a second factor: no session, a challenge cookie. */
export async function passwordStep(app: App, slug: string, email: string, password: string): Promise<string> {
  const res = await login(app, slug, email, password);
  assert.equal(res.statusCode, 200, res.body);
  assert.deepEqual(res.json(), { status: "mfa_required" });
  assert.equal(cookieFrom(res.headers["set-cookie"], "sid"), undefined, "no session before the second factor");
  const ch = cookieFrom(res.headers["set-cookie"], "mfa");
  assert.ok(ch, "challenge cookie expected");
  return ch;
}

export function verify(
  app: App, slug: string, challenge: string | null, payload: Record<string, unknown>, remoteAddress?: string,
): Promise<Res> {
  const headers: Record<string, string> = challenge ? { ...json, cookie: `mfa=${challenge}` } : { ...json };
  return app.inject({ method: "POST", url: `/t/${slug}/auth/mfa/verify`, headers, payload, ...(remoteAddress ? { remoteAddress } : {}) });
}

/** A complete login with password and a fresh one-time code. */
export async function mfaLogin(app: App, slug: string, email: string, password: string, secret: string): Promise<Signed> {
  const ch = await passwordStep(app, slug, email, password);
  const res = await verify(app, slug, ch, { code: freshCode(secret) });
  assert.equal(res.statusCode, 200, res.body);
  const cookie = cookieFrom(res.headers["set-cookie"], "sid");
  assert.ok(cookie);
  return whoAmI(app, cookie);
}

export const stepUp = (app: App, s: Signed, code: string): Promise<Res> =>
  app.inject({ method: "POST", url: "/auth/step-up", headers: sess(s), payload: { code } });

export type Person = Enrolled & { email: string; password: string; userId: string };

/** A new organisation whose owner has set up an authenticator app. */
export async function orgWithEnrolledOwner(
  app: App, sent: SentMail[], slug: string, opts: { mfaRequired?: boolean; orgName?: string } = {},
): Promise<{ org: Org; owner: Person }> {
  const org = await createOrg(app, sent, { slug, ...opts });
  const first = await loginSession(app, slug, org.ownerEmail, org.ownerPassword);
  const e = await enroll(app, first);
  return { org, owner: { ...e, email: org.ownerEmail, password: org.ownerPassword, userId: e.session.userId } };
}

/** Invite a colleague, accept, and (unless told not to) set up their authenticator app. */
export async function colleague(
  app: App, sent: SentMail[], inviter: Signed, org: Org, email: string, role: string, password = ALT_PW,
): Promise<Person> {
  await addUser(app, sent, inviter, org.slug, email, role, password);
  const first = await loginSession(app, org.slug, email, password);
  const e = await enroll(app, first);
  return { ...e, email, password, userId: e.session.userId };
}

// ---------- database ----------

export async function rows<T extends Record<string, unknown> = Record<string, unknown>>(
  tenantId: string, sql: string, params: unknown[] = [],
): Promise<T[]> {
  return withTenant(tenantId, async (db) => (await db.query(sql, params)).rows as T[]);
}

export type AuditRow = {
  action: string; outcome: string; metadata: Record<string, unknown>; actor_user_id: string | null;
  resource_type: string; resource_id: string | null;
};

export const auditOf = (tenantId: string): Promise<AuditRow[]> =>
  rows<AuditRow>(tenantId,
    `SELECT action, outcome, metadata, actor_user_id, resource_type, resource_id
       FROM audit_events WHERE tenant_id = $1 ORDER BY chain_seq`, [tenantId]);

export function hasAudit(list: AuditRow[], action: string, outcome: "success" | "failure", meta: Record<string, unknown> = {}): boolean {
  return list.some((r) => r.action === action && r.outcome === outcome
    && Object.entries(meta).every(([k, v]) => r.metadata[k] === v));
}

export const countAudit = (list: AuditRow[], action: string, outcome: string, reason?: string): number =>
  list.filter((r) => r.action === action && r.outcome === outcome && (reason === undefined || r.metadata.reason === reason)).length;

export async function userRow(tenantId: string, userId: string) {
  return (await rows<{
    status: string; role: string; failed_login_count: number; locked_until: Date | null; last_login_at: Date | null;
    auth_attempts: number; password_hash: string | null;
  }>(tenantId,
    `SELECT status, role, failed_login_count, locked_until, last_login_at, auth_attempts, password_hash
       FROM users WHERE tenant_id = $1 AND id = $2`, [tenantId, userId]))[0];
}

export async function userIdByEmail(tenantId: string, email: string): Promise<string> {
  const r = await rows<{ id: string }>(tenantId, "SELECT id FROM users WHERE tenant_id = $1 AND email = $2", [tenantId, email]);
  assert.ok(r[0], `no user ${email}`);
  return r[0].id;
}

/** Everything that makes up a user's second factor and sign-in state, for before/after comparisons. */
export async function factorSnapshot(tenantId: string, userId: string) {
  const p = [tenantId, userId];
  const [enr, pend, codes, sessions, user] = await Promise.all([
    rows(tenantId, "SELECT id, encode(secret_ciphertext, 'hex') AS ct, key_version, last_used_step, confirmed_at FROM mfa_enrollments WHERE tenant_id = $1 AND user_id = $2", p),
    rows(tenantId, "SELECT id FROM mfa_pending_enrollments WHERE tenant_id = $1 AND user_id = $2", p),
    rows(tenantId, "SELECT id, used_at FROM recovery_codes WHERE tenant_id = $1 AND user_id = $2 ORDER BY id", p),
    rows(tenantId, "SELECT id, revoked_at, revoked_reason FROM sessions WHERE tenant_id = $1 AND user_id = $2 ORDER BY id", p),
    rows(tenantId, "SELECT password_hash, status, role, failed_login_count, locked_until FROM users WHERE tenant_id = $1 AND id = $2", p),
  ]);
  return { enr, pend, codes, sessions, user };
}

export const isAlive = async (app: App, cookie: string): Promise<boolean> =>
  (await app.inject({ method: "GET", url: "/me", headers: { cookie: `sid=${cookie}` } })).statusCode === 200;

// ---------- overlapping requests ----------
//
// Tests about two requests whose steps interleave make the interleaving happen on purpose. They
// stop one request at one database statement, run or start the other, then let the first one go.
// Nothing sleeps and nothing depends on timing.

type Send = (...args: unknown[]) => Promise<unknown>;

/**
 * Put `onStatement` in front of every statement issued inside a withTenant()/withAuth()
 * transaction from now until restore(). It is given the statement text, a function that sends
 * that statement, and the connection's own query function. Whatever it returns or throws is what
 * the code that issued the statement gets. pool.query() (one statement, no transaction) is not
 * watched. One tap at a time.
 */
export function tapTransactions(
  onStatement: (text: string, run: () => Promise<unknown>, send: Send) => Promise<unknown>,
): { restore(): void } {
  const connect = pool.connect.bind(pool) as unknown as (cb?: unknown) => Promise<PoolClient>;
  const watched = new Set<PoolClient>();
  let on = true;
  (pool as unknown as { connect: unknown }).connect = (cb?: unknown) => {
    if (cb) return connect(cb);
    return connect().then((client) => {
      if (!on || watched.has(client)) return client;
      const send = client.query.bind(client) as unknown as Send;
      watched.add(client);
      (client as unknown as { query: unknown }).query = (...args: unknown[]) => {
        const text = typeof args[0] === "string" ? args[0] : "";
        return on ? onStatement(text, () => send(...args), send) : send(...args);
      };
      return client;
    });
  };
  return {
    restore(): void {
      on = false;
      delete (pool as unknown as { connect?: unknown }).connect;
      for (const c of watched) delete (c as unknown as { query?: unknown }).query;
    },
  };
}

/**
 * Stop the next transaction statement whose text matches `match` (and for which `when` is true)
 * just before it is sent, and keep the request that issued it waiting there until release().
 */
export function holdStatement(match: RegExp, when: () => Promise<boolean> = () => Promise.resolve(true)) {
  let armed = true;
  let asking = false; // true while `when` runs its own queries, so they are not watched themselves
  let open!: () => void;
  const opened = new Promise<void>((resolve) => { open = resolve; });
  let hit!: () => void;
  const reached = new Promise<void>((resolve) => { hit = resolve; });
  const tap = tapTransactions(async (text, run) => {
    if (armed && !asking && match.test(text)) {
      asking = true;
      let stop: boolean;
      try { stop = await when(); } finally { asking = false; }
      // eslint-disable-next-line @typescript-eslint/no-unnecessary-condition -- another statement can disarm it while `when` runs
      if (stop && armed) {
        armed = false;
        hit();
        await opened;
      }
    }
    return run();
  });
  return {
    /** Resolves when `request` is waiting at the held statement. Fails if it finishes without getting there. */
    reachedBy(request: Promise<Res>): Promise<void> {
      return Promise.race([
        reached,
        request.then((res) => { throw new Error(`the request finished (${String(res.statusCode)}) without reaching the held statement`); }),
      ]);
    },
    release(): void {
      armed = false;
      tap.restore();
      open();
    },
  };
}

/**
 * Make the next `times` transaction statements that match fail the way a deadlock victim fails.
 * The statement is not sent; in its place PostgreSQL is asked to raise an error with SQLSTATE
 * 40P01 (deadlock_detected), so the error object and the aborted transaction are the real thing.
 */
export function failAsDeadlockVictim(match: RegExp, times: number) {
  let left = times;
  let injected = 0;
  const tap = tapTransactions(async (text, run, send) => {
    if (left > 0 && match.test(text)) {
      left--;
      injected++;
      return send("DO $$ BEGIN RAISE EXCEPTION 'deadlock detected (raised by the test)' USING ERRCODE = '40P01'; END $$");
    }
    return run();
  });
  return { injected: (): number => injected, restore: (): void => { tap.restore(); } };
}

/**
 * "blocked" as soon as any session in this test's database is waiting for a lock; "done" if
 * `request` finishes first. Asks PostgreSQL in a loop; does not sleep.
 */
export async function blockedOrDone(request: Promise<unknown>): Promise<"blocked" | "done"> {
  let done = false;
  const mark = () => { done = true; };
  void request.then(mark, mark);
  for (;;) {
    // eslint-disable-next-line @typescript-eslint/no-unnecessary-condition -- set by the request's callback, which TypeScript does not follow
    if (done) return "done";
    const r = await pool.query(
      "SELECT 1 FROM pg_stat_activity WHERE datname = current_database() AND wait_event_type = 'Lock' LIMIT 1");
    if (r.rowCount) return "blocked";
    await new Promise<void>((resolve) => setImmediate(resolve));
  }
}
