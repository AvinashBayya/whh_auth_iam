// Regression tests for the findings fixed during the Stage 1 audit (docs/STAGE-1-AUDIT.md).
// Real PostgreSQL, runtime role iam_app, no database mocks.
import { after, before, test } from "node:test";
import assert from "node:assert/strict";
import { pool, withTenant } from "../src/db/tenant-db.ts";
import { createDummyHash, loadBlocklist } from "../src/security/passwords.ts";
import { authed, build, createOrg, login, loginSession, testConfig } from "./helpers.ts";

let blocklist: ReadonlySet<string>;
let dummyHash: string;

before(async () => {
  blocklist = loadBlocklist();
  dummyHash = await createDummyHash(testConfig().argon2);
});
after(async () => { await pool.end(); });

// H-1. POST /invitations took a second pooled connection (the rate-limit hit) while still holding
// its request transaction. With as many concurrent requests as the pool has connections, every
// request held one connection and waited for another: the whole service stopped answering.
test("H-1: more concurrent POST /invitations than pool connections all complete", { timeout: 60_000 }, async () => {
  const { app, sent } = await build({ blocklist, dummyHash });
  try {
    const org = await createOrg(app, sent, { slug: "pool-org", mfaRequired: false });
    const owner = await loginSession(app, org.slug, org.ownerEmail, org.ownerPassword);
    const n = pool.options.max * 3;
    const all = Promise.all(Array.from({ length: n }, (_, i) =>
      app.inject({ method: "POST", url: "/invitations", headers: authed(owner), payload: { email: `u${String(i)}@pool.test`, role: "member" } })));
    let timer: NodeJS.Timeout | undefined;
    const timedOut = new Promise<"timeout">((resolve) => { timer = setTimeout(() => { resolve("timeout"); }, 20_000); });
    const res = await Promise.race([all, timedOut]);
    clearTimeout(timer);
    if (res === "timeout") {
      // The pool is exhausted for good; nothing else in this process can finish.
      console.error("H-1 regression: connection pool deadlock in POST /invitations");
      setTimeout(() => process.exit(1), 50);
      assert.fail("connection pool deadlock");
    }
    assert.deepEqual([...new Set(res.map((r) => r.statusCode))], [201]);
    const ready = await app.inject({ method: "GET", url: "/readyz" });
    assert.equal(ready.statusCode, 200);
  } finally {
    await app.close();
  }
});

// H-2. The lockout was "read locked_until, verify, then count". Concurrent guesses all read
// "not locked" before any failure was counted: a burst of 40 wrong passwords was verified 40 times.
test("H-2: a burst of concurrent wrong passwords is verified at most RL_LOGIN_FAILS_PER_ACCOUNT times", async () => {
  const { app, sent, config } = await build({ blocklist, dummyHash });
  try {
    const org = await createOrg(app, sent, { slug: "burst-org", mfaRequired: false });
    const max = config.rateLimits.loginFailsPerAccount;
    const res = await Promise.all(Array.from({ length: 40 }, (_, i) =>
      login(app, org.slug, org.ownerEmail, `wrong-password-${String(i)}-000000`)));
    // every answer is the same generic failure
    assert.deepEqual([...new Set(res.map((r) => `${String(r.statusCode)} ${r.body}`))].length, 1);
    assert.equal(res[0].statusCode, 401);

    const reasons = await withTenant(org.tenantId, async (db) => (await db.query<{ reason: string; n: number }>(
      `SELECT metadata->>'reason' AS reason, count(*)::int AS n FROM audit_events
        WHERE action = 'auth.login.failure' GROUP BY 1`)).rows);
    const count = (reason: string) => reasons.find((r) => r.reason === reason)?.n ?? 0;
    assert.equal(count("bad_password"), max, "only the reserved attempts may reach password verification");
    assert.equal(count("locked"), 40 - max);

    const locked = await withTenant(org.tenantId, async (db) => (await db.query<{ locked: boolean; n: number }>(
      `SELECT locked_until > now() AS locked,
              (SELECT count(*)::int FROM audit_events WHERE action = 'auth.lockout') AS n
         FROM users WHERE email = $1`, [org.ownerEmail])).rows[0]);
    assert.equal(locked.locked, true);
    assert.equal(locked.n, 1, "exactly one lockout event");
    assert.equal((await login(app, org.slug, org.ownerEmail, org.ownerPassword)).statusCode, 401, "locked: the right password fails too");
  } finally {
    await app.close();
  }
});

// M-1. Contract 2.9: "A successful login resets the counters." It did not reset the per-account
// window, so 4 failures, a success and 1 more failure locked the account.
test("M-1: a successful login resets the failure count", async () => {
  const { app, sent, config } = await build({ blocklist, dummyHash });
  try {
    const org = await createOrg(app, sent, { slug: "reset-count-org", mfaRequired: false });
    const max = config.rateLimits.loginFailsPerAccount;
    for (let round = 0; round < 3; round++) {
      for (let i = 0; i < max - 1; i++) {
        assert.equal((await login(app, org.slug, org.ownerEmail, "wrong-password-000000")).statusCode, 401);
      }
      assert.equal((await login(app, org.slug, org.ownerEmail, org.ownerPassword)).statusCode, 200, `round ${String(round)}`);
    }
  } finally {
    await app.close();
  }
});

// The lock length doubles with each repeat lock and is driven by the injected clock.
test("H-2: repeat lockouts double, and the lock ends when the injected clock passes it", async () => {
  let now = Date.now();
  const { app, sent, config } = await build({ blocklist, dummyHash, clock: () => new Date(now) });
  try {
    const org = await createOrg(app, sent, { slug: "double-org", mfaRequired: false });
    const max = config.rateLimits.loginFailsPerAccount;
    const lockSeconds = async () => withTenant(org.tenantId, async (db) => (await db.query<{ s: number }>(
      `SELECT (metadata->>'lock_seconds')::int AS s FROM audit_events WHERE action = 'auth.lockout' ORDER BY chain_seq`)).rows.map((r) => r.s));

    for (let i = 0; i < max; i++) await login(app, org.slug, org.ownerEmail, "wrong-password-000000");
    assert.deepEqual(await lockSeconds(), [900]);
    now += 899_000;
    assert.equal((await login(app, org.slug, org.ownerEmail, org.ownerPassword)).statusCode, 401, "still locked at 14:59");
    now += 2_000;
    for (let i = 0; i < max; i++) await login(app, org.slug, org.ownerEmail, "wrong-password-000000");
    assert.deepEqual(await lockSeconds(), [900, 1800]);
    now += 1_801_000;
    assert.equal((await login(app, org.slug, org.ownerEmail, org.ownerPassword)).statusCode, 200);
  } finally {
    await app.close();
  }
});
