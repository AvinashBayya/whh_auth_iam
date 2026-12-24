// Runs against a real PostgreSQL with the migration applied (see scripts/test-db.sh).
// DATABASE_URL is the runtime role iam_app; there are no mocks.
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { randomBytes, randomUUID } from "node:crypto";
import type { PoolClient } from "pg";
import { pool, withTenant, recordAudit, auditInTx, rateLimitHit } from "../src/db/tenant-db.ts";
import { withAuth, hashToken, UNAUTHENTICATED, can } from "../src/db/auth-context.ts";

type Tenant = { id: string; userId: string; token: string };

async function makeTenant(label: string): Promise<Tenant> {
  const id = randomUUID(), userId = randomUUID(), token = randomBytes(32).toString("base64url");
  const slug = `${label}-${randomBytes(4).toString("hex")}`;
  await pool.query("INSERT INTO tenants (id, slug, name, status) VALUES ($1, $2, $3, 'active')", [id, slug, label]);
  await withTenant(id, async (db) => {
    await db.query("INSERT INTO tenant_policies (tenant_id) VALUES ($1)", [id]);
    await db.query("INSERT INTO users (id, tenant_id, email, role, status) VALUES ($1, $2, $3, 'owner', 'active')",
      [userId, id, `owner@${slug}.test`]);
    await db.query(`INSERT INTO sessions (tenant_id, user_id, token_hash, idle_expires_at, absolute_expires_at)
      VALUES ($1, $2, $3, now() + interval '1 hour', now() + interval '1 day')`, [id, userId, hashToken(token)]);
    await db.query(`INSERT INTO mfa_enrollments (tenant_id, user_id, secret_ciphertext, secret_nonce, key_version, confirmed_at)
      VALUES ($1, $2, '\\x00', '\\x00', 1, now())`, [id, userId]);
  });
  return { id, userId, token };
}

const count = (db: PoolClient, sql: string, params: unknown[] = []) =>
  db.query<{ n: string }>(sql, params).then((r) => Number(r.rows[0].n));

let A: Tenant, B: Tenant;
before(async () => { A = await makeTenant("ta"); B = await makeTenant("tb"); });
after(async () => { await pool.end(); });

test("the runtime role is not a superuser and cannot bypass row level security", async () => {
  const r = await pool.query<{ u: string; rolsuper: boolean; rolbypassrls: boolean }>("SELECT current_user AS u, rolsuper, rolbypassrls FROM pg_roles WHERE rolname = current_user");
  assert.equal(r.rows[0].u, "iam_app");
  assert.equal(r.rows[0].rolsuper, false);
  assert.equal(r.rows[0].rolbypassrls, false);
});

test("without a tenant context nothing is visible, including sessions", async () => {
  for (const t of ["users", "sessions", "mfa_challenges", "mfa_enrollments", "audit_events", "tenant_policies"]) {
    const r = await pool.query<{ n: string }>(`SELECT count(*) AS n FROM ${t}`);
    assert.equal(Number(r.rows[0].n), 0, `${t} leaked rows with no tenant context`);
  }
});

test("a tenant transaction sees its own rows and none of another tenant's", async () => {
  await withTenant(A.id, async (db) => {
    assert.equal(await count(db, "SELECT count(*) AS n FROM users"), 1);
    assert.equal(await count(db, "SELECT count(*) AS n FROM users WHERE tenant_id = $1", [B.id]), 0);
    assert.equal(await count(db, "SELECT count(*) AS n FROM sessions WHERE tenant_id = $1", [B.id]), 0);
    const upd = await db.query("UPDATE users SET role = 'member' WHERE id = $1", [B.userId]);
    assert.equal(upd.rowCount, 0);
  });
});

test("the tenant context does not leak to the next user of a pooled connection", async () => {
  await withTenant(A.id, async (db) => { await db.query("SELECT 1"); });
  for (let i = 0; i < 20; i++) {
    const r = await pool.query<{ n: string }>("SELECT count(*) AS n FROM users");
    assert.equal(Number(r.rows[0].n), 0);
  }
});

test("withTenant rolls back everything when the handler throws", async () => {
  const email = `rollback-${randomUUID()}@a.test`;
  await assert.rejects(withTenant(A.id, async (db) => {
    await db.query("INSERT INTO users (tenant_id, email, role) VALUES ($1, $2, 'member')", [A.id, email]);
    throw new Error("boom");
  }), /boom/);
  await withTenant(A.id, async (db) => {
    assert.equal(await count(db, "SELECT count(*) AS n FROM users WHERE email = $1", [email]), 0);
  });
});

test("a failure audit event survives the rollback of the request that failed", async () => {
  const marker = randomUUID();
  await assert.rejects(withTenant(A.id, async (db) => {
    // a success event written inside the request is rolled back with it...
    await auditInTx(db, A.id, { action: "session.revoked", resourceType: "test", outcome: "success", metadata: { marker } });
    throw new Error("request failed");
  }, {
    // ...while the failure event is written afterwards and kept
    auditOnFailure: () => ({ action: "auth.login.failure", resourceType: "test", outcome: "failure", metadata: { marker } }),
  }), /request failed/);
  await withTenant(A.id, async (db) => {
    const q = "SELECT count(*) AS n FROM audit_events WHERE action = $1 AND metadata->>'marker' = $2";
    assert.equal(await count(db, q, ["session.revoked", marker]), 0);
    assert.equal(await count(db, q, ["auth.login.failure", marker]), 1);
    assert.equal((await db.query<{ broken: string | null }>("SELECT audit_verify_chain() AS broken")).rows[0].broken, null);
  });
});

test("the audit chain stays one unbroken line under 16 concurrent writers across two tenants", async () => {
  const perTenant = 240;
  const before = await Promise.all([A, B].map((t) =>
    withTenant(t.id, (db) => count(db, "SELECT count(*) AS n FROM audit_events"))));
  const jobs: (() => Promise<void>)[] = [];
  for (let i = 0; i < perTenant; i++) for (const t of [A, B])
    jobs.push(() => recordAudit(t.id, { action: "auth.logout", resourceType: "test", outcome: "success", metadata: { i } }));
  let next = 0;
  await Promise.all(Array.from({ length: 16 }, async () => { while (next < jobs.length) await jobs[next++](); }));

  for (const [i, t] of [A, B].entries()) {
    await withTenant(t.id, async (db) => {
      const total = await count(db, "SELECT count(*) AS n FROM audit_events");
      assert.equal(total, before[i] + perTenant);
      assert.equal(await count(db, `SELECT count(*) AS n FROM (SELECT prev_hash FROM audit_events
        WHERE prev_hash IS NOT NULL GROUP BY prev_hash HAVING count(*) > 1) forks`), 0, "two events share a predecessor");
      assert.equal(await count(db, "SELECT max(chain_seq) AS n FROM audit_events"), total, "chain_seq has gaps");
      assert.equal((await db.query<{ broken: string | null }>("SELECT audit_verify_chain() AS broken")).rows[0].broken, null);
      // and the same chain verifies when read from another time zone
      await db.query("SET LOCAL TimeZone = 'Asia/Kolkata'");
      assert.equal((await db.query<{ broken: string | null }>("SELECT audit_verify_chain() AS broken")).rows[0].broken, null);
    });
  }
});

test("the same one-time code submitted 16 times at once is accepted exactly once", async () => {
  const step = 60_000_000;
  const attempt = () => withTenant(A.id, async (db) => {
    const r = await db.query(`UPDATE mfa_enrollments SET last_used_step = $1
      WHERE tenant_id = $2 AND user_id = $3 AND confirmed_at IS NOT NULL
        AND (last_used_step IS NULL OR last_used_step < $1) RETURNING id`, [step, A.id, A.userId]);
    return r.rowCount === 1;
  });
  const results = await Promise.all(Array.from({ length: 16 }, attempt));
  assert.equal(results.filter(Boolean).length, 1);
  assert.equal(await attempt(), false, "a replay of the same step was accepted");
});

test("withAuth accepts a live session and gives the handler a tenant-scoped connection", async () => {
  const out = await withAuth(A.token, async (ctx, db) => {
    assert.equal(ctx.tenantId, A.id);
    assert.equal(ctx.userId, A.userId);
    assert.equal(ctx.role, "owner");
    assert.equal(ctx.scope, "full");
    return count(db, "SELECT count(*) AS n FROM users");
  });
  assert.equal(out, 1);
});

test("withAuth rejects missing, unknown, revoked and expired sessions", async () => {
  const never = () => Promise.reject(new Error("handler must not run"));
  assert.equal(await withAuth(undefined, never), UNAUTHENTICATED);
  assert.equal(await withAuth("not-a-real-token", never), UNAUTHENTICATED);

  const t = await makeTenant("tc");
  await withTenant(t.id, (db) => db.query("UPDATE sessions SET revoked_at = now() WHERE token_hash = $1", [hashToken(t.token)]));
  assert.equal(await withAuth(t.token, never), UNAUTHENTICATED);

  const e = await makeTenant("td");
  await withTenant(e.id, (db) => db.query("UPDATE sessions SET idle_expires_at = now() - interval '1 second' WHERE token_hash = $1", [hashToken(e.token)]));
  assert.equal(await withAuth(e.token, never), UNAUTHENTICATED);
});

test("withAuth rejects a disabled user and a suspended organisation", async () => {
  const never = () => Promise.reject(new Error("handler must not run"));
  const d = await makeTenant("te");
  await withTenant(d.id, (db) => db.query("UPDATE users SET status = 'disabled' WHERE id = $1", [d.userId]));
  assert.equal(await withAuth(d.token, never), UNAUTHENTICATED);

  const s = await makeTenant("tf");
  await pool.query("UPDATE tenants SET status = 'suspended' WHERE id = $1", [s.id]);
  assert.equal(await withAuth(s.token, never), UNAUTHENTICATED);
});

test("rate-limit hits are counted even when the request that caused them rolls back", async () => {
  const key = `test:${randomUUID()}`;
  for (let i = 0; i < 3; i++) {
    await assert.rejects(withTenant(A.id, async () => {
      assert.equal(await rateLimitHit(key, 60, 3), true);
      throw new Error("failed login");
    }));
  }
  assert.equal(await rateLimitHit(key, 60, 3), false, "the fourth hit should be over the limit");
});

test("the role map denies by default", () => {
  assert.equal(can("owner", "tenant:manage"), true);
  assert.equal(can("admin", "tenant:manage"), false);
  assert.equal(can("member", "user:read"), false);
  assert.equal(can("auditor", "audit:read"), true);
  assert.equal(can("auditor", "user:update"), false);
});
