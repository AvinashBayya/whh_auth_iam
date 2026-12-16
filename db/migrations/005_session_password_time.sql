-- 005_session_password_time.sql
-- Stage 2 review, finding 4 (docs/STAGE-2-REPORT.md). Requires 001 to 004.
--
-- A first enrollment of a second factor needed only the session. A stolen session cookie on an
-- account with no second factor could therefore set up the thief's own authenticator, which then
-- passed every step-up check. A first enrollment now needs the account's password to have been
-- verified ON THAT SESSION within the last 10 minutes; otherwise the password is asked for again.
--
--   password_verified_at   when the account's password was last verified on this session: at the
--                          password login that created it, when the password was changed on it,
--                          or when it was given again for an enrollment. Carried over when the
--                          session is rotated. NULL means "not known": the session was created
--                          before this column existed, or its login was completed with a second
--                          factor. NULL is never fresh.
--
-- The time comes from the application's clock (injectable in tests), like mfa_verified_at.
-- auth_time cannot serve: it is the database's clock, and it says when the login happened, not
-- when the password was last checked.

ALTER TABLE sessions ADD COLUMN password_verified_at TIMESTAMPTZ;

COMMENT ON COLUMN sessions.password_verified_at IS
  'When the password was last verified on this session (application clock). NULL = not known, never fresh. Needed within 10 minutes for a first second-factor enrollment.';
