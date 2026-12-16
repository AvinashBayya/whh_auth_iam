// Account lockout shared by every factor (password, one-time code, recovery code).
//
// The order is always: reserve -> verify -> success | failure. The reservation is one UPDATE
// that takes the user's row lock, so "is the account locked?" and "count this attempt" cannot
// be separated by a concurrent request. Each function below runs in its OWN committed
// transaction, so a failed request still counts (rule 4). Never call them from inside another
// open transaction (tenant-db.ts rule 5).
import type { PoolClient } from "pg";
import type { AppConfig } from "../../../../packages/core/src/config.ts";
import { withTenant } from "../db/tenant-db.ts";

const BASE_LOCK_SECONDS = 900;
const MAX_LOCK_SECONDS = 86400;

type Limits = Pick<AppConfig["rateLimits"], "loginFailsPerAccount" | "loginWindowSeconds">;

/**
 * Reserve one sign-in attempt. FALSE means the account is locked, or already has as many
 * unresolved attempts in this window as the limit allows: answer with the generic failure and
 * verify nothing.
 */
export async function reserveAuthAttempt(tenantId: string, userId: string, limits: Limits, now: Date): Promise<boolean> {
  return withTenant(tenantId, async (db) => {
    // A single-table guarded UPDATE: a concurrent caller blocks on the row, then re-checks the
    // WHERE clause and recomputes SET against the committed row.
    const expired = `(auth_attempts_window_start IS NULL
                      OR auth_attempts_window_start + make_interval(secs => $4::int) <= $3::timestamptz)`;
    const r = await db.query(
      `UPDATE users
          SET auth_attempts = CASE WHEN ${expired} THEN 1 ELSE auth_attempts + 1 END,
              auth_attempts_window_start = CASE WHEN ${expired} THEN $3::timestamptz ELSE auth_attempts_window_start END
        WHERE id = $1 AND tenant_id = $2
          AND (locked_until IS NULL OR locked_until <= $3::timestamptz)
          AND (${expired} OR auth_attempts < $5::int)
       RETURNING id`,
      [userId, tenantId, now, limits.loginWindowSeconds, limits.loginFailsPerAccount],
    );
    return r.rowCount === 1;
  });
}

/**
 * Give a reservation back: the factor was correct but the sign-in is not complete yet (password
 * accepted, second factor still to come). It never clears failures counted by other attempts,
 * so knowing the password is not a way to reset the count between code guesses.
 * Runs inside the caller's transaction; if that rolls back the reservation simply stays counted.
 */
export async function releaseAuthAttemptInTx(db: PoolClient, tenantId: string, userId: string): Promise<void> {
  await db.query(
    "UPDATE users SET auth_attempts = GREATEST(auth_attempts - 1, 0) WHERE id = $1 AND tenant_id = $2",
    [userId, tenantId],
  );
}

/**
 * Count a failed attempt. The failure that brings the window to the limit locks the account:
 * 15 minutes, doubling with each repeat lock up to 24 hours, until a successful login.
 * Returns the lock length when a lock was applied.
 */
export async function recordAuthFailure(tenantId: string, userId: string, limits: Limits, now: Date): Promise<{ lockedSeconds: number | null }> {
  return withTenant(tenantId, async (db) => {
    const cur = (await db.query<{ failed_login_count: number; auth_attempts: number }>(
      "SELECT failed_login_count, auth_attempts FROM users WHERE id = $1 AND tenant_id = $2 FOR NO KEY UPDATE",
      [userId, tenantId],
    )).rows[0];
    if (!cur) return { lockedSeconds: null };
    const fails = cur.failed_login_count + 1;
    const lock = cur.auth_attempts >= limits.loginFailsPerAccount;
    const lockedSeconds = lock
      ? Math.min(BASE_LOCK_SECONDS * 2 ** Math.max(0, Math.floor((fails - 1) / limits.loginFailsPerAccount)), MAX_LOCK_SECONDS)
      : null;
    await db.query(
      `UPDATE users
          SET failed_login_count = $3,
              locked_until = CASE WHEN $4::int IS NULL THEN locked_until ELSE $5::timestamptz + make_interval(secs => $4::int) END,
              auth_attempts = CASE WHEN $4::int IS NULL THEN auth_attempts ELSE 0 END,
              auth_attempts_window_start = CASE WHEN $4::int IS NULL THEN auth_attempts_window_start ELSE NULL END,
              updated_at = now()
        WHERE id = $1 AND tenant_id = $2`,
      [userId, tenantId, fails, lockedSeconds, now],
    );
    return { lockedSeconds };
  });
}

/** Inside the success transaction of a completed sign-in: forget every counted failure. */
export async function clearAuthFailuresInTx(db: PoolClient, tenantId: string, userId: string): Promise<void> {
  await db.query(
    `UPDATE users
        SET failed_login_count = 0, locked_until = NULL, auth_attempts = 0,
            auth_attempts_window_start = NULL, updated_at = now()
      WHERE id = $1 AND tenant_id = $2`,
    [userId, tenantId],
  );
}
