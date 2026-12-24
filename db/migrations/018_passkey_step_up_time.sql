-- 018_passkey_step_up_time.sql
-- Stage 4a, P-5 (docs/api/stage-4a-contract.md section 5.1, decision 136). Requires 017.
--
-- When this session was last confirmed by step-up with a passkey; NULL when it never was.
-- mfa_verified_at says when any second factor was checked, at sign-in or at step-up. While a
-- password is blocked only step-up with a passkey may confirm its removal, so the two are apart.
ALTER TABLE sessions ADD COLUMN passkey_step_up_at TIMESTAMPTZ;
