-- 006_owner_recovery_enrollment.sql
-- Stage 2 review, finding 8 (docs/STAGE-2-REPORT.md). Requires 001 to 005.
--
-- `iam recover-owner` removed the owner's second factor and printed a one-time link, but left the
-- old password valid. Whoever knew that password could log in before the owner used the link and
-- set up their own authenticator. The command now also clears the password (password_hash is set
-- to NULL, which no password matches), so only the link can set a new one.
--
-- The link "sets a new password and then forces enrollment". Where the organisation's policy
-- requires a second factor that already follows. Where it does not, this column makes it so for
-- the one recovered account:
--
--   mfa_enrollment_required_at   set by `iam recover-owner`. While it is set and the account has
--                                no confirmed second factor, every session of the account can
--                                only enroll, whatever the organisation's policy says. Cleared
--                                when an enrollment is confirmed. NULL for everyone else.
--
-- It can only add a requirement. Nothing reads it to skip one.

ALTER TABLE users ADD COLUMN mfa_enrollment_required_at TIMESTAMPTZ;

COMMENT ON COLUMN users.mfa_enrollment_required_at IS
  'Set by owner recovery: this account must set up a second factor before it can do anything else, even if the organisation does not require one. Cleared when an enrollment is confirmed.';
