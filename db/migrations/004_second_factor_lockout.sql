-- 004_second_factor_lockout.sql
-- Stage 2 review, finding 2 (docs/STAGE-2-REPORT.md). Requires 001 to 003.
--
-- The account lockout of 002 counts attempts in a 15-minute window. Someone who knows a user's
-- password could therefore guess one-time codes without end, a few per window, and never be
-- locked. Second-factor failures are now also counted across windows and across challenges:
--
--   second_factor_failures      second-factor failures in a row, since the last completed
--                               sign-in. A submitted code is compared, and counted if it is
--                               wrong, inside the same committed transaction that reserves the
--                               attempt and holds this row's lock
--                               (apps/api/src/security/lockout.ts), so codes sent at the same
--                               moment are compared one after another and the limit cannot be
--                               overrun. A completed sign-in or step-up sets it back to 0. A
--                               correct password on its own does not.
--   password_reset_required_at  set by the failure that brings that count to 10. Whoever is
--                               guessing got the password right ten times over, so the password
--                               is treated as compromised: it is refused everywhere, and no
--                               second factor is checked, until the user completes a password
--                               reset by email. Only that reset clears this column.
--
-- These are two more columns of the lockout state that 002 put on this row, written only by
-- lockout.ts. Wrong passwords are deliberately NOT counted here: anyone can send wrong passwords
-- for any email address, and that must not be a way to force a user to reset theirs.

ALTER TABLE users
  ADD COLUMN second_factor_failures     INTEGER NOT NULL DEFAULT 0 CHECK (second_factor_failures >= 0),
  ADD COLUMN password_reset_required_at TIMESTAMPTZ;

COMMENT ON COLUMN users.second_factor_failures IS
  'Second-factor failures in a row since the last completed sign-in. Counted under the row lock in the transaction that compares the code; reset by a completed sign-in, step-up or password reset.';
COMMENT ON COLUMN users.password_reset_required_at IS
  'Set when second_factor_failures reaches the limit: the password is treated as compromised. Cleared only by a completed password reset by email.';
