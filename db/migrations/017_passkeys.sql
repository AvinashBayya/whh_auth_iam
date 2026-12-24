-- 017_passkeys.sql
-- Stage 4a: passkeys (docs/api/stage-4a-contract.md section 9). Requires 001, 005, 015.
--
-- webauthn_credentials was created in 001 and has never been written, so columns can be added
-- without a default and its unique rule replaced.

ALTER TABLE webauthn_credentials
  ADD COLUMN backup_eligible BOOLEAN NOT NULL,              -- may be copied between devices by its provider
  ADD COLUMN backup_state    BOOLEAN NOT NULL,              -- has been
  ADD COLUMN aaguid          UUID,                          -- the authenticator's model; NULL when it does not say
  ADD COLUMN user_verified   BOOLEAN NOT NULL,              -- the authenticator checked its user at registration
  ADD COLUMN disabled_at     TIMESTAMPTZ,                   -- refused everywhere since then (its sign count went back)
  ALTER COLUMN name SET NOT NULL,
  ADD CONSTRAINT webauthn_credentials_name_length CHECK (char_length(name) BETWEEN 1 AND 64),
  -- A credential id is unique within an organisation only, so that registering one says nothing
  -- about any other organisation (audit B-4).
  DROP CONSTRAINT webauthn_credentials_credential_id_key,
  ADD CONSTRAINT webauthn_credentials_credential_id_key UNIQUE (tenant_id, credential_id);
CREATE INDEX webauthn_credentials_user ON webauthn_credentials (tenant_id, user_id);

-- The passkeys used on a session, at sign-in and at step-up (contract section 2.4).
ALTER TABLE sessions ADD COLUMN passkey_ids UUID[] NOT NULL DEFAULT '{}';

-- Targets for the composite foreign keys below.
ALTER TABLE sessions       ADD UNIQUE (tenant_id, id);
ALTER TABLE mfa_challenges ADD UNIQUE (tenant_id, id);
ALTER TABLE invitations    ADD UNIQUE (tenant_id, id);

-- One row per WebAuthn exchange (contract section 2.6): 32 random bytes, five minutes, used for one
-- verification at most, and tied to what the browser already proves. It goes with what it is tied to.
CREATE TABLE webauthn_challenges (
  id                 UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id          UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  purpose            TEXT NOT NULL CHECK (purpose IN ('register','step_up','second_factor','passwordless','invitation')),
  challenge          BYTEA NOT NULL CHECK (octet_length(challenge) = 32),
  user_id            UUID,
  session_id         UUID,                                  -- register, step_up
  login_challenge_id UUID,                                  -- second_factor: the sign-in's mfa_challenges row
  interaction_hash   BYTEA,                                 -- passwordless: SHA-256 of the sign-in's interaction
  invitation_id      UUID,                                  -- invitation
  new_user_id        UUID,                                  -- invitation: the id the new account will have
  expires_at         TIMESTAMPTZ NOT NULL,                  -- the service's clock
  used_at            TIMESTAMPTZ,
  created_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
  -- Each purpose has exactly its own columns.
  CONSTRAINT webauthn_challenges_purpose_columns CHECK (
       (purpose IN ('register','step_up') AND num_nonnulls(user_id, session_id) = 2
                                          AND num_nonnulls(login_challenge_id, interaction_hash, invitation_id, new_user_id) = 0)
    OR (purpose = 'second_factor'         AND num_nonnulls(user_id, login_challenge_id) = 2
                                          AND num_nonnulls(session_id, interaction_hash, invitation_id, new_user_id) = 0)
    OR (purpose = 'passwordless'          AND interaction_hash IS NOT NULL
                                          AND num_nonnulls(user_id, session_id, login_challenge_id, invitation_id, new_user_id) = 0)
    OR (purpose = 'invitation'            AND num_nonnulls(invitation_id, new_user_id) = 2
                                          AND num_nonnulls(user_id, session_id, login_challenge_id, interaction_hash) = 0)),
  FOREIGN KEY (tenant_id, user_id)            REFERENCES users(tenant_id, id)          ON DELETE CASCADE,
  FOREIGN KEY (tenant_id, session_id)         REFERENCES sessions(tenant_id, id)       ON DELETE CASCADE,
  FOREIGN KEY (tenant_id, login_challenge_id) REFERENCES mfa_challenges(tenant_id, id) ON DELETE CASCADE,
  FOREIGN KEY (tenant_id, invitation_id)      REFERENCES invitations(tenant_id, id)    ON DELETE CASCADE
);
CREATE INDEX webauthn_challenges_user            ON webauthn_challenges (tenant_id, user_id)            WHERE user_id IS NOT NULL;
CREATE INDEX webauthn_challenges_session         ON webauthn_challenges (tenant_id, session_id)         WHERE session_id IS NOT NULL;
CREATE INDEX webauthn_challenges_login_challenge ON webauthn_challenges (tenant_id, login_challenge_id) WHERE login_challenge_id IS NOT NULL;
CREATE INDEX webauthn_challenges_interaction     ON webauthn_challenges (tenant_id, interaction_hash)   WHERE interaction_hash IS NOT NULL;
CREATE INDEX webauthn_challenges_invitation      ON webauthn_challenges (tenant_id, invitation_id)      WHERE invitation_id IS NOT NULL;

ALTER TABLE webauthn_challenges ENABLE ROW LEVEL SECURITY;
ALTER TABLE webauthn_challenges FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON webauthn_challenges FOR ALL
  USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);
REVOKE ALL ON webauthn_challenges FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE, DELETE ON webauthn_challenges TO iam_app;

-- "Does this user have a second factor?" (contract section 2.3). The one answer, for every place that
-- asks: a confirmed authenticator app or any passkey, a disabled one included, so that disabling a
-- passkey never turns its account into one without a second factor. It runs with the caller's
-- rights, so it sees what the caller's organisation context allows and nothing else.
CREATE FUNCTION user_has_second_factor(p_tenant UUID, p_user UUID) RETURNS BOOLEAN
LANGUAGE sql STABLE AS $$
  SELECT EXISTS (SELECT 1 FROM public.mfa_enrollments
                  WHERE tenant_id = p_tenant AND user_id = p_user AND confirmed_at IS NOT NULL)
      OR EXISTS (SELECT 1 FROM public.webauthn_credentials
                  WHERE tenant_id = p_tenant AND user_id = p_user);
$$;
REVOKE ALL ON FUNCTION user_has_second_factor(UUID, UUID) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION user_has_second_factor(UUID, UUID) TO iam_app;

-- As in 015, with user_has_second_factor() in place of its own look at the authenticator app
-- (audit B-1): a user whose only second factor is a passkey is treated as one who has one.
CREATE OR REPLACE FUNCTION oidc_service_session_usable(p_session_id UUID) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, public AS $$
DECLARE s public.sessions%ROWTYPE; prev TEXT; ok BOOLEAN;
BEGIN
  IF p_session_id IS NULL THEN RETURN FALSE; END IF;
  SELECT * INTO s FROM public.sessions WHERE id = p_session_id;
  IF NOT FOUND OR s.revoked_at IS NOT NULL OR s.idle_expires_at <= now() OR s.absolute_expires_at <= now()
     OR s.scope <> 'full' THEN
    RETURN FALSE;
  END IF;
  prev := current_setting('app.tenant_id', true);
  PERFORM set_config('app.tenant_id', s.tenant_id::text, true);
  SELECT EXISTS (
    SELECT 1 FROM public.tenants t JOIN public.users u ON u.tenant_id = t.id
     WHERE t.id = s.tenant_id AND t.status = 'active'
       AND u.id = s.user_id AND u.status = 'active' AND u.password_reset_required_at IS NULL
       AND CASE WHEN public.user_has_second_factor(u.tenant_id, u.id)
                -- The user has a second factor: the session must have been signed in with it.
                THEN s.mfa_verified_at IS NOT NULL
                -- The user has none: it must not be required of them.
                ELSE NOT COALESCE((SELECT p.mfa_required FROM public.tenant_policies p WHERE p.tenant_id = u.tenant_id), TRUE)
                     AND u.mfa_enrollment_required_at IS NULL
           END
  ) INTO ok;
  PERFORM set_config('app.tenant_id', coalesce(prev, ''), true);
  RETURN ok;
END $$;
