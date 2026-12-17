-- 008_third_review.sql
-- Third independent review of stage 2 (docs/STAGE-2-REPORT.md, R3-2 and R3-3). Requires 001 to 007.
--
--   users.second_factor_blocks              how many times the password has been blocked (ten
--                                           wrong second factors after a correct password) since
--                                           the last completed second-factor sign-in. The first
--                                           reset leaves 3 attempts, the second 1; from the third
--                                           block on, a link that was emailed on request no longer
--                                           lifts the block. Set back to 0 only by a completed
--                                           second-factor sign-in. Written only by
--                                           apps/api/src/security/lockout.ts.
--   users.password_known_notice_claimed_at  set while the "someone has your password" email is
--                                           being sent, so that requests at the same moment send
--                                           one email. password_known_notice_at (007) is now
--                                           written only after the email was sent successfully.
--   password_reset_tokens.issued_by         who caused the link to exist:
--                                             email     the user asked for it (forgot-password)
--                                             admin     an owner or admin unlocked the account
--                                             operator  iam recover-owner, iam unlock-user or the
--                                                       hosted runbook
--                                           Only the last two lift a third block.
--
-- No row is rewritten: for an account that is blocked when this runs the history starts here,
-- with the count 0, and its reset leaves 3 attempts as before (lockout.ts).

ALTER TABLE users
  ADD COLUMN second_factor_blocks INTEGER NOT NULL DEFAULT 0 CHECK (second_factor_blocks >= 0),
  ADD COLUMN password_known_notice_claimed_at TIMESTAMPTZ;

ALTER TABLE password_reset_tokens
  ADD COLUMN issued_by TEXT NOT NULL DEFAULT 'email' CHECK (issued_by IN ('email', 'admin', 'operator'));

COMMENT ON COLUMN users.second_factor_blocks IS
  'Blocks of the password since the last completed second-factor sign-in. From the third on, an emailed link does not lift the block.';
COMMENT ON COLUMN users.password_known_notice_claimed_at IS
  'Set while the "someone has your password" email is being sent. Cleared when the send ends, either way.';
COMMENT ON COLUMN password_reset_tokens.issued_by IS
  'email: the user asked. admin: an owner or admin unlocked the account. operator: a command or the hosted runbook.';
