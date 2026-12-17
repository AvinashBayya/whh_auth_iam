-- 011_oidc_records.sql
-- Stage 3: the OpenID Connect library's records, stored through our adapter
-- (apps/api/src/oidc/adapter.ts; docs/api/stage-3-contract.md section 2.8). Requires 001 to 010.
--
--   kind        the library's model: Session, Interaction, Grant, AuthorizationCode,
--               AccessToken, RefreshToken
--   id_hash     SHA-256 of the record's own identifier (the code, the token, the cookie value,
--               the interaction id). The identifier itself is never stored.
--   uid_hash    SHA-256 of a library session's uid (its secondary key).
--   grant_hash  SHA-256 of the grant a code or token belongs to.
--   session_id  the SERVICE session (sessions.id) a library session or grant belongs to. Codes and
--               tokens take theirs from their grant.
--   tenant_id, user_id  for every record tied to a user.
--
-- A record is LIVE when it has not expired and:
--   Session        has no user yet, or belongs to a service session that is usable for products;
--   Interaction    always (expiry only);
--   Grant          belongs to a service session that is usable for products;
--   codes, tokens  their grant is live. A token saved after its grant was revoked is not live.
-- "Usable for products" (contract section 2.4, conditions 1 to 4): not revoked, not past its idle
-- or absolute expiry, scope 'full', a second-factor check if the user has a second factor, user
-- active and password not blocked, organisation active.
--
-- Row level security: enabled AND forced, with the standard tenant policy, so the table is walled
-- like every other tenant table (db/tests/rls_isolation.sql, structural check). The runtime role
-- has NO privilege on the table: every access goes through the SECURITY DEFINER functions below,
-- which run as the migration owner. Most lookups happen before an organisation is known (by
-- code, token or cookie) and records made before sign-in have no organisation, so a second
-- policy, for the migration owner only, lets those functions see every row.

CREATE TABLE oidc_records (
  kind        TEXT NOT NULL CHECK (kind IN ('Session', 'Interaction', 'Grant', 'AuthorizationCode', 'AccessToken', 'RefreshToken')),
  id_hash     BYTEA NOT NULL CHECK (octet_length(id_hash) = 32),
  uid_hash    BYTEA CHECK (octet_length(uid_hash) = 32),
  grant_hash  BYTEA CHECK (octet_length(grant_hash) = 32),
  tenant_id   UUID REFERENCES tenants(id) ON DELETE CASCADE,
  user_id     UUID,
  session_id  UUID REFERENCES sessions(id) ON DELETE CASCADE,
  payload     JSONB NOT NULL,
  expires_at  TIMESTAMPTZ NOT NULL,
  consumed_at TIMESTAMPTZ,
  created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (kind, id_hash),
  FOREIGN KEY (tenant_id, user_id) REFERENCES users(tenant_id, id) ON DELETE CASCADE,
  CHECK ((tenant_id IS NULL) = (user_id IS NULL))
);
CREATE UNIQUE INDEX oidc_records_uid ON oidc_records (uid_hash) WHERE uid_hash IS NOT NULL;
CREATE INDEX oidc_records_grant ON oidc_records (grant_hash) WHERE grant_hash IS NOT NULL;
CREATE INDEX oidc_records_session ON oidc_records (session_id) WHERE session_id IS NOT NULL;
CREATE INDEX oidc_records_expiry ON oidc_records (expires_at);            -- iam prune (decision A-4)

ALTER TABLE oidc_records ENABLE ROW LEVEL SECURITY;
ALTER TABLE oidc_records FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON oidc_records FOR ALL
  USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);
DO $$ BEGIN
  EXECUTE format('CREATE POLICY definer_functions ON oidc_records FOR ALL TO %I USING (true) WITH CHECK (true)', current_user);
END $$;
REVOKE ALL ON oidc_records FROM PUBLIC;

-- Is this service session usable for products? Reads users and mfa_enrollments, which are forced
-- tables, under the session's own organisation, and puts the caller's setting back afterwards.
CREATE FUNCTION oidc_service_session_usable(p_session_id UUID) RETURNS BOOLEAN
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
       AND (s.mfa_verified_at IS NOT NULL OR NOT EXISTS (
             SELECT 1 FROM public.mfa_enrollments m
              WHERE m.tenant_id = u.tenant_id AND m.user_id = u.id AND m.confirmed_at IS NOT NULL))
  ) INTO ok;
  PERFORM set_config('app.tenant_id', coalesce(prev, ''), true);
  RETURN ok;
END $$;

-- Is this record live (see the header)?
CREATE FUNCTION oidc_record_live(r public.oidc_records) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, public AS $$
DECLARE g public.oidc_records%ROWTYPE;
BEGIN
  IF r.expires_at <= now() THEN RETURN FALSE; END IF;
  IF r.kind = 'Interaction' THEN RETURN TRUE; END IF;
  IF r.kind = 'Session' THEN
    RETURN (r.payload->>'accountId') IS NULL OR public.oidc_service_session_usable(r.session_id);
  END IF;
  IF r.kind = 'Grant' THEN RETURN public.oidc_service_session_usable(r.session_id); END IF;
  -- A code or a token: its grant must be live.
  SELECT * INTO g FROM public.oidc_records WHERE kind = 'Grant' AND id_hash = r.grant_hash;
  IF NOT FOUND OR g.expires_at <= now() THEN RETURN FALSE; END IF;
  RETURN public.oidc_service_session_usable(g.session_id);
END $$;

-- Store a record. For a code or a token, the organisation, user and service session come from
-- its grant. For a library session or a grant they are given by the caller (the service session
-- the request was made with), and a re-save without one keeps the earlier link.
CREATE FUNCTION oidc_record_upsert(p_kind TEXT, p_id_hash BYTEA, p_payload JSONB, p_expires_in INTEGER,
  p_uid_hash BYTEA, p_grant_hash BYTEA, p_session_id UUID) RETURNS VOID
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, public AS $$
DECLARE v_session UUID; v_tenant UUID; v_user UUID; s public.sessions%ROWTYPE;
BEGIN
  IF p_kind IN ('AuthorizationCode', 'AccessToken', 'RefreshToken') THEN
    SELECT session_id, tenant_id, user_id INTO v_session, v_tenant, v_user
      FROM public.oidc_records WHERE kind = 'Grant' AND id_hash = p_grant_hash;
  ELSIF p_kind IN ('Session', 'Grant') AND p_session_id IS NOT NULL THEN
    SELECT * INTO s FROM public.sessions WHERE id = p_session_id;
    -- Linked only to a session of the user the record is about.
    IF FOUND AND s.user_id::text = (p_payload->>'accountId') THEN
      v_session := s.id; v_tenant := s.tenant_id; v_user := s.user_id;
    END IF;
  END IF;
  INSERT INTO public.oidc_records AS r (kind, id_hash, uid_hash, grant_hash, tenant_id, user_id, session_id, payload, expires_at)
  VALUES (p_kind, p_id_hash, p_uid_hash, p_grant_hash, v_tenant, v_user, v_session, p_payload,
          now() + make_interval(secs => p_expires_in))
  ON CONFLICT (kind, id_hash) DO UPDATE SET
    uid_hash   = EXCLUDED.uid_hash,
    grant_hash = EXCLUDED.grant_hash,
    payload    = EXCLUDED.payload,
    expires_at = EXCLUDED.expires_at,
    session_id = CASE WHEN EXCLUDED.session_id IS NOT NULL THEN EXCLUDED.session_id ELSE r.session_id END,
    tenant_id  = CASE WHEN EXCLUDED.session_id IS NOT NULL THEN EXCLUDED.tenant_id ELSE r.tenant_id END,
    user_id    = CASE WHEN EXCLUDED.session_id IS NOT NULL THEN EXCLUDED.user_id ELSE r.user_id END;
END $$;

-- Live records only. A consumed record is returned, marked: the library needs it to detect a
-- second use and revoke what the first use produced.
CREATE FUNCTION oidc_record_find(p_kind TEXT, p_id_hash BYTEA)
RETURNS TABLE (payload JSONB, consumed BOOLEAN)
LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, public AS $$
  SELECT r.payload, r.consumed_at IS NOT NULL
    FROM public.oidc_records r
   WHERE r.kind = p_kind AND r.id_hash = p_id_hash AND public.oidc_record_live(r);
$$;

CREATE FUNCTION oidc_record_find_by_uid(p_uid_hash BYTEA)
RETURNS TABLE (payload JSONB, consumed BOOLEAN)
LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, public AS $$
  SELECT r.payload, r.consumed_at IS NOT NULL
    FROM public.oidc_records r
   WHERE r.kind = 'Session' AND r.uid_hash = p_uid_hash AND public.oidc_record_live(r);
$$;

-- One guarded statement. TRUE for the one caller that consumed it; FALSE for everyone else.
CREATE FUNCTION oidc_record_consume(p_kind TEXT, p_id_hash BYTEA) RETURNS BOOLEAN
LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, public AS $$
  WITH done AS (
    UPDATE public.oidc_records SET consumed_at = now()
     WHERE kind = p_kind AND id_hash = p_id_hash AND consumed_at IS NULL
    RETURNING 1)
  SELECT EXISTS (SELECT 1 FROM done);
$$;

CREATE FUNCTION oidc_record_destroy(p_kind TEXT, p_id_hash BYTEA) RETURNS VOID
LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, public AS $$
  DELETE FROM public.oidc_records WHERE kind = p_kind AND id_hash = p_id_hash;
$$;

-- A grant and everything issued from it.
CREATE FUNCTION oidc_record_revoke_grant(p_grant_hash BYTEA) RETURNS VOID
LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, public AS $$
  DELETE FROM public.oidc_records
   WHERE grant_hash = p_grant_hash OR (kind = 'Grant' AND id_hash = p_grant_hash);
$$;

-- The organisation a grant belongs to, for audit. NULL when it is not live.
CREATE FUNCTION oidc_grant_owner(p_grant_hash BYTEA)
RETURNS TABLE (tenant_id UUID, user_id UUID, session_id UUID)
LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, public AS $$
  SELECT r.tenant_id, r.user_id, r.session_id FROM public.oidc_records r
   WHERE r.kind = 'Grant' AND r.id_hash = p_grant_hash;
$$;

REVOKE ALL ON FUNCTION oidc_service_session_usable(UUID), oidc_record_live(oidc_records),
  oidc_record_upsert(TEXT, BYTEA, JSONB, INTEGER, BYTEA, BYTEA, UUID), oidc_record_find(TEXT, BYTEA),
  oidc_record_find_by_uid(BYTEA), oidc_record_consume(TEXT, BYTEA), oidc_record_destroy(TEXT, BYTEA),
  oidc_record_revoke_grant(BYTEA), oidc_grant_owner(BYTEA) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION
  oidc_record_upsert(TEXT, BYTEA, JSONB, INTEGER, BYTEA, BYTEA, UUID), oidc_record_find(TEXT, BYTEA),
  oidc_record_find_by_uid(BYTEA), oidc_record_consume(TEXT, BYTEA), oidc_record_destroy(TEXT, BYTEA),
  oidc_record_revoke_grant(BYTEA), oidc_grant_owner(BYTEA) TO iam_app;
