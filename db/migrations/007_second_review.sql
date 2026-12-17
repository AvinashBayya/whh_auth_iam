-- 007_second_review.sql
-- Second independent review of stage 2 (docs/STAGE-2-REPORT.md, R2-2 and R2-3). Requires 001 to 006.
--
--   users.password_known_notice_at  when the user was last told "someone entered your password
--                                   and then got the second step wrong". Written only by
--                                   apps/api/src/security/lockout.ts, in the transaction that
--                                   counts the wrong code, so that at most one such email is
--                                   sent per account per 24 hours.
--   sessions.step_up_failures       wrong step-up codes on this session. The fifth revokes the
--                                   session. Never set back: a right code in between does not
--                                   give a stolen session a new allowance.

ALTER TABLE users
  ADD COLUMN password_known_notice_at TIMESTAMPTZ;

ALTER TABLE sessions
  ADD COLUMN step_up_failures INTEGER NOT NULL DEFAULT 0 CHECK (step_up_failures >= 0);

COMMENT ON COLUMN users.password_known_notice_at IS
  'When the user was last emailed that a wrong second-factor code followed a correct password. At most one such email per 24 hours.';
COMMENT ON COLUMN sessions.step_up_failures IS
  'Wrong step-up codes on this session. The fifth revokes it. Never reset.';
