-- 003_stage2_mfa.sql
-- Stage 2: second factor. Requires 001_init.sql and 002_login_attempt_guard.sql.
--
-- A TOTP secret that has been generated but not yet confirmed lives here, apart from
-- mfa_enrollments. Login and step-up read mfa_enrollments only, so a pending secret can never be
-- used to sign in, and replacing an enrollment leaves the confirmed secret untouched until the
-- new one is confirmed (the swap is one transaction in POST /me/mfa/totp/confirm).
--
-- The ciphertext is sealed with a different purpose in its authenticated data
-- ("mfa-totp-pending") than a confirmed secret ("mfa-totp"), so a row copied from this table
-- into mfa_enrollments does not decrypt.

CREATE TABLE mfa_pending_enrollments (
  id                UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id         UUID NOT NULL,
  user_id           UUID NOT NULL,
  type              TEXT NOT NULL DEFAULT 'totp' CHECK (type = 'totp'),
  secret_ciphertext BYTEA NOT NULL,                         -- AES-256-GCM (ciphertext||tag)
  secret_nonce      BYTEA NOT NULL,                         -- 12 bytes, unique per encryption
  key_version       INTEGER NOT NULL,
  expires_at        TIMESTAMPTZ NOT NULL,                   -- confirm before this, or start again
  created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, user_id, type),                        -- starting again replaces the row
  FOREIGN KEY (tenant_id, user_id) REFERENCES users(tenant_id, id) ON DELETE CASCADE
);

ALTER TABLE mfa_pending_enrollments ENABLE ROW LEVEL SECURITY;
ALTER TABLE mfa_pending_enrollments FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON mfa_pending_enrollments FOR ALL
  USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);

REVOKE ALL ON mfa_pending_enrollments FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE, DELETE ON mfa_pending_enrollments TO iam_app;

-- Stage 2 looks these up by user: "consume this user's open challenges", "delete this user's
-- unused reset tokens".
CREATE INDEX mfa_challenges_user ON mfa_challenges (tenant_id, user_id) WHERE consumed_at IS NULL;
CREATE INDEX password_reset_tokens_user ON password_reset_tokens (tenant_id, user_id) WHERE used_at IS NULL;
