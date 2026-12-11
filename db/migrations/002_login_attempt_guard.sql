-- 002_login_attempt_guard.sql
-- Stage 1 audit, finding H-2 (docs/STAGE-1-AUDIT.md). Requires 001_init.sql.
--
-- The account lockout was "read locked_until, verify the password, then count the failure".
-- Concurrent guesses all read "not locked" before any of them was counted, so one burst could
-- try far more than RL_LOGIN_FAILS_PER_ACCOUNT passwords.
--
-- The fix is to reserve an attempt BEFORE verifying anything, in one statement that takes the
-- user's row lock (apps/api/src/security/lockout.ts):
--
--   UPDATE users SET auth_attempts = auth_attempts + 1 ...
--    WHERE id = $1 AND tenant_id = $2 AND not locked AND auth_attempts < max   RETURNING ...
--
-- Zero rows means "locked, or already as many unresolved attempts as the limit allows": the
-- caller answers with its generic failure and verifies nothing. A full success sets
-- auth_attempts back to 0; the failure that reaches the limit sets locked_until and starts a new
-- count. The second factor (stage 2) reserves through the same statement, so password and code
-- failures share one lockout.
--
-- failed_login_count keeps its meaning: failures since the last successful login. It only
-- decides how long the next lock lasts (doubling).

ALTER TABLE users
  ADD COLUMN auth_attempts              INTEGER NOT NULL DEFAULT 0 CHECK (auth_attempts >= 0),
  ADD COLUMN auth_attempts_window_start TIMESTAMPTZ;

COMMENT ON COLUMN users.auth_attempts IS
  'Unresolved sign-in attempts (password or second factor) in the current window. Reserved before verification; reset on full success or when a lock is applied.';
COMMENT ON COLUMN users.auth_attempts_window_start IS
  'Start of the window auth_attempts is counted in. NULL = no attempts counted.';
