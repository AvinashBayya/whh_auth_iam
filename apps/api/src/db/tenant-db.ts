// Database access rules for the whole service. TESTED by apps/api/tests/db.integration.test.ts.
//
// 1. The tenant id always comes from a trusted server-side source (the session row or the slug in
//    the path), never from a request body, query string or token claim.
// 2. set_config(..., true) is transaction-local, so it is safe behind a transaction-mode pooler.
//    Never use session-level SET or set_config(..., false).
// 3. Things that must survive a failed request (failure audit events, rate-limit counts) are
//    written in their OWN transaction, after the request transaction has ended.
// 4. An audit insert locks the tenant's chain head until its transaction ends. So inside a request
//    transaction the audit insert is the LAST statement before COMMIT, and nothing may open a
//    second connection that writes audit events while the first is still open.
// 5. More generally: never take a second pooled connection (pool.query, rateLimitHit, recordAudit,
//    another withTenant) while a withTenant()/withAuth() transaction is open. Enough concurrent
//    requests doing that hold every connection while waiting for one more, and nothing ever
//    finishes. Do the first piece of work, let its transaction end, then do the next.
// 6. One lock order for every transaction (docs/api/stage-2-contract.md section 2.12):
//      the organisation's policy row -> an invitation row -> ONE user row -> rows that belong to
//      that user -> session rows -> the organisation row -> the audit chain head (always last).
//    A user row is locked with FOR NO KEY UPDATE, never FOR UPDATE, so that inserting a row that
//    refers to the user does not wait for it. A transaction that changes anything about a
//    user's sign-in state takes that user's row lock FIRST. Transactions that follow this cannot
//    deadlock each other. If PostgreSQL ends one as a deadlock victim anyway, withTenant() runs
//    it once more; a second time is answered 503 (http/errors.ts), never 500.
import pg from "pg";
import type { PoolClient } from "pg";
import type { OrganisationAction } from "../audit/catalogue.ts";

export const pool = new pg.Pool({
  connectionString: process.env.DATABASE_URL, // the iam_app role only
  max: Number(process.env.DB_POOL_MAX ?? 10),
  // If rule 5 is ever broken, waiting requests fail after 10 s instead of hanging forever.
  connectionTimeoutMillis: 10_000,
});

export type AuditEvent = {
  actorUserId?: string | null;
  /** A name from the audit catalogue (audit/catalogue.ts) that is written to an organisation's chain. */
  action: OrganisationAction;
  resourceType: string;
  resourceId?: string | null;
  outcome: "success" | "failure";
  ip?: string | null;
  userAgent?: string | null;
  metadata?: Record<string, unknown>; // never secrets, codes, tokens or passwords
};

const AUDIT_SQL = `INSERT INTO audit_events
  (tenant_id, actor_user_id, action, resource_type, resource_id, outcome, ip, user_agent, metadata)
  VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`;

const auditParams = (tenantId: string, e: AuditEvent) => [
  tenantId, e.actorUserId ?? null, e.action, e.resourceType, e.resourceId ?? null, e.outcome,
  e.ip ?? null, e.userAgent ?? null, JSON.stringify(e.metadata ?? {}),
];

/** Write an audit event inside an open tenant transaction. Call it last, just before the commit. */
export async function auditInTx(db: PoolClient, tenantId: string, event: AuditEvent): Promise<void> {
  await db.query(AUDIT_SQL, auditParams(tenantId, event));
}

/** SQLSTATE 40P01: PostgreSQL ended this transaction to break a deadlock. Nothing it did was kept. */
const isDeadlock = (err: unknown): boolean => (err as { code?: unknown } | null)?.code === "40P01";

/**
 * Run `fn` in one transaction scoped to `tenantId`. Commits on success, rolls back on error.
 * `auditOnFailure` returns the event to record when `fn` throws; it is written in its own
 * transaction AFTER the rollback, so the record of the failure is kept. If that write fails too,
 * the original error is still the one thrown, and `onAuditError` is told (pass the request's
 * logger through auditWriteFailed() in http/guards.ts) so that the loss is on record somewhere.
 *
 * If PostgreSQL ends the transaction as a deadlock victim, everything is rolled back and `fn` is
 * run ONCE more in a new transaction. `fn` must therefore do nothing outside the database that
 * cannot be repeated (it must not send email, for example). A second deadlock is thrown to the
 * caller; the error handler answers it 503 with Retry-After.
 */
export async function withTenant<T>(
  tenantId: string,
  fn: (db: PoolClient) => Promise<T>,
  opts: {
    auditOnFailure?: (err: unknown) => AuditEvent | null;
    onAuditError?: (event: AuditEvent, err: unknown) => void;
  } = {},
): Promise<T> {
  const db = await pool.connect();
  let failure: unknown;
  try {
    for (let run = 1; ; run++) {
      try {
        await db.query("BEGIN");
        await db.query("SELECT set_config('app.tenant_id', $1, true)", [tenantId]);
        const out = await fn(db);
        await db.query("COMMIT");
        return out;
      } catch (err) {
        await db.query("ROLLBACK").catch(() => {});
        if (run === 1 && isDeadlock(err)) continue;
        failure = err;
        throw err;
      }
    }
  } finally {
    db.release();
    if (failure !== undefined && opts.auditOnFailure) {
      const event = opts.auditOnFailure(failure);
      // Never let a logging problem hide the original error, and never lose it silently either.
      if (event) await recordAudit(tenantId, event).catch((err: unknown) => opts.onAuditError?.(event, err));
    }
  }
}

/** Write one audit event in its own committed transaction. Not for use inside withTenant(). */
export async function recordAudit(tenantId: string, event: AuditEvent): Promise<void> {
  const db = await pool.connect();
  try {
    await db.query("BEGIN");
    // If rule 4 above is ever broken this fails after 5 s instead of hanging forever.
    await db.query("SET LOCAL lock_timeout = '5s'");
    await db.query("SELECT set_config('app.tenant_id', $1, true)", [tenantId]);
    await db.query(AUDIT_SQL, auditParams(tenantId, event));
    await db.query("COMMIT");
  } catch (err) {
    await db.query("ROLLBACK").catch(() => {});
    throw err;
  } finally {
    db.release();
  }
}

/**
 * Count one hit against a rate-limit bucket, in its own committed statement, and say whether the
 * caller is still within the limit. Bucket keys must contain hashes, never raw emails.
 */
export async function rateLimitHit(bucketKey: string, windowSeconds: number, max: number): Promise<boolean> {
  const r = await pool.query<{ ok: boolean | null }>("SELECT rate_limit_hit($1, $2, $3) AS ok", [bucketKey, windowSeconds, max]);
  return r.rows[0].ok === true;
}

/**
 * Whether a bucket has already reached `max` hits in its current window, without counting a hit.
 * For a limit on failures that refuses a request before it is tried (stage 3 contract section
 * 2.10, failed client authentication); the failures themselves are counted with rateLimitHit().
 */
export async function rateLimitReached(bucketKey: string, windowSeconds: number, max: number): Promise<boolean> {
  const r = await pool.query<{ reached: boolean }>(
    "SELECT EXISTS (SELECT 1 FROM rate_limits WHERE bucket_key = $1 AND window_start + make_interval(secs => $2) > now() AND hits >= $3) AS reached",
    [bucketKey, windowSeconds, max]);
  return r.rows[0].reached;
}

export type TenantSummary = {
  id: string;
  slug: string;
  name: string;
  status: "pending" | "active" | "suspended" | "deleted";
};

/** Resolve an organisation from the /t/{slug} path before a tenant context exists. */
export async function findTenantBySlug(slug: string): Promise<TenantSummary | null> {
  const r = await pool.query<TenantSummary>(
    "SELECT id, slug, name, status FROM tenants WHERE slug = $1",
    [slug],
  );
  return r.rows.at(0) ?? null;
}

/** Used by local-mode CLI bootstrap to ensure at most one organisation exists. */
export async function hasAnyTenant(): Promise<boolean> {
  const r = await pool.query<{ exists: boolean }>("SELECT EXISTS (SELECT 1 FROM tenants) AS exists");
  return r.rows.at(0)?.exists === true;
}

/**
 * A connection as the database OWNER role, for the stage 3 operator commands only (cli/operator.ts):
 * applications, signing keys and prune change tables the runtime role may only read
 * (docs/api/stage-3-contract.md section 3.4). Not pooled; the caller ends it. Never used by the
 * server.
 */
export async function connectAsOwner(connectionString: string): Promise<pg.Client> {
  const client = new pg.Client({ connectionString });
  await client.connect();
  return client;
}

/** Database readiness probe for GET /readyz. */
export async function isDbReady(): Promise<boolean> {
  try {
    await pool.query("SELECT 1");
    return true;
  } catch {
    return false;
  }
}
