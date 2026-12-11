-- 001_init.sql
-- STATUS: TESTED on PostgreSQL 16 (as superuser and as a non-superuser owner). Requires PostgreSQL 16+.
-- Run as the migration/owner role (MIGRATION_DATABASE_URL). The application never uses that role.
--
-- MODEL: shared database, shared schema, TENANT-SCOPED USERS (email unique per tenant).
-- Every tenant-owned table carries tenant_id, uses composite FKs so a child row can never point at
-- another tenant's parent, and has row level security driven by the transaction-local setting
-- app.tenant_id.
--
-- RLS exceptions (documented, asserted in db/tests/rls_isolation.sql):
--   tenants, rate_limits      global, no tenant data beyond the tenant's own row / opaque bucket keys
--   sessions, mfa_challenges  RLS ENABLED but not FORCED: the runtime role is walled in like any
--                             other tenant table; only the owner-run lookup functions
--                             auth_session_lookup() / auth_challenge_lookup() can find a row by
--                             token hash before a tenant context exists
--   audit_chain_heads         no privileges for the runtime role at all; written only by the
--                             audit trigger

CREATE EXTENSION IF NOT EXISTS pgcrypto;
CREATE EXTENSION IF NOT EXISTS citext;

DO $$ BEGIN
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'iam_app') THEN
    -- Runtime role. Set its password outside this file. MUST NOT be superuser or BYPASSRLS.
    CREATE ROLE iam_app LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE;
  END IF;
END $$;

-- The owner must be able to SET ROLE iam_app so the isolation tests can run on managed databases
-- where the owner is not a superuser. If iam_app was created by someone else, an administrator has
-- to run this GRANT once; the migration says so instead of failing.
DO $$ BEGIN
  EXECUTE format('GRANT iam_app TO %I WITH SET TRUE', current_user);
EXCEPTION WHEN insufficient_privilege THEN
  RAISE WARNING 'Could not grant iam_app to %. Ask a database administrator to run: GRANT iam_app TO % WITH SET TRUE;', current_user, current_user;
END $$;

-- ---------- global tables (no RLS) ----------
CREATE TABLE tenants (
  id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  slug        CITEXT NOT NULL UNIQUE CHECK (slug ~ '^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$'),
  name        TEXT NOT NULL,
  plan        TEXT NOT NULL DEFAULT 'free',
  -- pending: signed up, owner has not verified email yet. Only 'active' tenants can log in.
  status      TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','active','suspended','deleted')),
  created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
  deleted_at  TIMESTAMPTZ
);

CREATE TABLE rate_limits (
  bucket_key   TEXT PRIMARY KEY,           -- e.g. 'login:ip:<hash>' or 'login:acct:<tenant>:<email-hash>'; never raw emails
  window_start TIMESTAMPTZ NOT NULL,
  hits         INTEGER NOT NULL DEFAULT 0
);

-- Fixed-window counter. Returns TRUE while the caller is within the limit, FALSE once over it.
-- Call it in its OWN committed transaction (see apps/api/src/db/tenant-db.ts: rateLimitHit), never
-- inside a request transaction that may roll back, or failed attempts would not be counted.
CREATE FUNCTION rate_limit_hit(p_key TEXT, p_window_seconds INTEGER, p_max INTEGER) RETURNS BOOLEAN
LANGUAGE sql AS $$
  INSERT INTO rate_limits AS r (bucket_key, window_start, hits) VALUES (p_key, now(), 1)
  ON CONFLICT (bucket_key) DO UPDATE SET
    window_start = CASE WHEN r.window_start + make_interval(secs => p_window_seconds) <= now() THEN now() ELSE r.window_start END,
    hits         = CASE WHEN r.window_start + make_interval(secs => p_window_seconds) <= now() THEN 1 ELSE r.hits + 1 END
  RETURNING r.hits <= p_max;
$$;

-- ---------- tenant-owned tables ----------
CREATE TABLE tenant_policies (
  tenant_id               UUID PRIMARY KEY REFERENCES tenants(id) ON DELETE CASCADE,
  mfa_required            BOOLEAN NOT NULL DEFAULT TRUE,
  session_idle_seconds    INTEGER NOT NULL DEFAULT 3600   CHECK (session_idle_seconds BETWEEN 300 AND 86400),
  session_absolute_seconds INTEGER NOT NULL DEFAULT 86400 CHECK (session_absolute_seconds BETWEEN 900 AND 2592000),
  updated_at              TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE users (
  id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id           UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  email               CITEXT NOT NULL,
  email_verified_at   TIMESTAMPTZ,
  password_hash       TEXT,                                 -- Argon2id PHC string; NULL until set
  role                TEXT NOT NULL CHECK (role IN ('owner','admin','member','auditor')),
  status              TEXT NOT NULL DEFAULT 'invited' CHECK (status IN ('invited','active','disabled')),
  failed_login_count  INTEGER NOT NULL DEFAULT 0,
  locked_until        TIMESTAMPTZ,
  last_login_at       TIMESTAMPTZ,
  created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, email),
  UNIQUE (tenant_id, id)                                    -- target for composite FKs
);

CREATE TABLE mfa_enrollments (
  id                UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id         UUID NOT NULL,
  user_id           UUID NOT NULL,
  type              TEXT NOT NULL DEFAULT 'totp' CHECK (type = 'totp'),
  secret_ciphertext BYTEA NOT NULL,                         -- AES-256-GCM (ciphertext||tag)
  secret_nonce      BYTEA NOT NULL,                         -- 12 bytes, unique per encryption
  key_version       INTEGER NOT NULL,
  algorithm         TEXT NOT NULL DEFAULT 'SHA1' CHECK (algorithm IN ('SHA1','SHA256','SHA512')),
  digits            SMALLINT NOT NULL DEFAULT 6 CHECK (digits IN (6,8)),
  period            INTEGER NOT NULL DEFAULT 30 CHECK (period IN (30,60)),
  confirmed_at      TIMESTAMPTZ,                            -- NULL = pending; unusable for login
  last_used_step    BIGINT,                                 -- replay protection
  created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, user_id, type),
  FOREIGN KEY (tenant_id, user_id) REFERENCES users(tenant_id, id) ON DELETE CASCADE
);

CREATE TABLE recovery_codes (
  id         UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id  UUID NOT NULL,
  user_id    UUID NOT NULL,
  batch_id   UUID NOT NULL,
  code_hmac  BYTEA NOT NULL,                                -- HMAC-SHA256(pepper, normalized code)
  used_at    TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  FOREIGN KEY (tenant_id, user_id) REFERENCES users(tenant_id, id) ON DELETE CASCADE
);
CREATE INDEX recovery_codes_user ON recovery_codes (tenant_id, user_id) WHERE used_at IS NULL;

CREATE TABLE webauthn_credentials (                         -- passkeys (after launch); table created now
  id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id     UUID NOT NULL,
  user_id       UUID NOT NULL,
  credential_id BYTEA NOT NULL UNIQUE,
  public_key    BYTEA NOT NULL,
  sign_count    BIGINT NOT NULL DEFAULT 0,
  transports    TEXT[],
  name          TEXT,
  created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
  last_used_at  TIMESTAMPTZ,
  FOREIGN KEY (tenant_id, user_id) REFERENCES users(tenant_id, id) ON DELETE CASCADE
);

CREATE TABLE invitations (
  id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id   UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  email       CITEXT NOT NULL,
  role        TEXT NOT NULL CHECK (role IN ('admin','member','auditor')),   -- owner cannot be invited
  token_hash  BYTEA NOT NULL UNIQUE,
  invited_by  UUID,
  expires_at  TIMESTAMPTZ NOT NULL,
  accepted_at TIMESTAMPTZ,
  created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
-- At most one pending invitation per email in a tenant; re-inviting replaces it.
CREATE UNIQUE INDEX invitations_one_pending ON invitations (tenant_id, email) WHERE accepted_at IS NULL;

-- Emailed to a new tenant's owner at signup. Redeeming it verifies the email and sets the password.
CREATE TABLE email_verification_tokens (
  id         UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id  UUID NOT NULL,
  user_id    UUID NOT NULL,
  token_hash BYTEA NOT NULL UNIQUE,
  expires_at TIMESTAMPTZ NOT NULL,
  used_at    TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  FOREIGN KEY (tenant_id, user_id) REFERENCES users(tenant_id, id) ON DELETE CASCADE
);

CREATE TABLE password_reset_tokens (
  id         UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id  UUID NOT NULL,
  user_id    UUID NOT NULL,
  token_hash BYTEA NOT NULL UNIQUE,
  expires_at TIMESTAMPTZ NOT NULL,
  used_at    TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  FOREIGN KEY (tenant_id, user_id) REFERENCES users(tenant_id, id) ON DELETE CASCADE
);

CREATE TABLE oidc_clients (                                  -- product sign-in stage
  id                 UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id          UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  client_id          TEXT NOT NULL UNIQUE,
  client_secret_hash TEXT,                                   -- NULL for public clients
  name               TEXT NOT NULL,
  redirect_uris      TEXT[] NOT NULL,
  created_at         TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE sessions (
  id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id           UUID NOT NULL,
  user_id             UUID NOT NULL,
  token_hash          BYTEA NOT NULL UNIQUE,                 -- SHA-256 of the raw cookie token
  -- full: normal session. enroll_only: MFA is required but not set up yet; only enrollment,
  -- /me and logout are allowed.
  scope               TEXT NOT NULL DEFAULT 'full' CHECK (scope IN ('full','enroll_only')),
  created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
  auth_time           TIMESTAMPTZ NOT NULL DEFAULT now(),
  mfa_verified_at     TIMESTAMPTZ,
  last_seen_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
  idle_expires_at     TIMESTAMPTZ NOT NULL,
  absolute_expires_at TIMESTAMPTZ NOT NULL,
  revoked_at          TIMESTAMPTZ,
  revoked_reason      TEXT,
  auth_methods        TEXT[] NOT NULL DEFAULT '{}',          -- e.g. {pwd,otp}
  parent_session_id   UUID,
  ip                  INET,
  user_agent          TEXT,
  FOREIGN KEY (tenant_id, user_id) REFERENCES users(tenant_id, id) ON DELETE CASCADE
);
CREATE INDEX sessions_user ON sessions (tenant_id, user_id) WHERE revoked_at IS NULL;

CREATE TABLE mfa_challenges (
  id           UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id    UUID NOT NULL,
  user_id      UUID NOT NULL,
  token_hash   BYTEA NOT NULL UNIQUE,
  purpose      TEXT NOT NULL CHECK (purpose IN ('login','step_up')),
  expires_at   TIMESTAMPTZ NOT NULL,
  attempts     INTEGER NOT NULL DEFAULT 0,
  max_attempts INTEGER NOT NULL DEFAULT 5,
  consumed_at  TIMESTAMPTZ,
  ip           INET,
  created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
  FOREIGN KEY (tenant_id, user_id) REFERENCES users(tenant_id, id) ON DELETE CASCADE
);

-- Pre-context lookups. The request arrives with only a cookie; the tenant is not known yet.
-- These run with the owner's rights (the owner is not subject to the non-forced RLS on these two
-- tables) and return at most the single live row matching a 256-bit token hash.
CREATE FUNCTION auth_session_lookup(p_token_hash BYTEA)
RETURNS TABLE (id UUID, tenant_id UUID, user_id UUID, scope TEXT, auth_time TIMESTAMPTZ,
               mfa_verified_at TIMESTAMPTZ, idle_expires_at TIMESTAMPTZ, absolute_expires_at TIMESTAMPTZ)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, public AS $$
  SELECT s.id, s.tenant_id, s.user_id, s.scope, s.auth_time, s.mfa_verified_at, s.idle_expires_at, s.absolute_expires_at
    FROM public.sessions s
   WHERE s.token_hash = p_token_hash AND s.revoked_at IS NULL
     AND s.idle_expires_at > now() AND s.absolute_expires_at > now();
$$;

CREATE FUNCTION auth_challenge_lookup(p_token_hash BYTEA)
RETURNS TABLE (id UUID, tenant_id UUID, user_id UUID, purpose TEXT, attempts INTEGER, max_attempts INTEGER)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, public AS $$
  SELECT c.id, c.tenant_id, c.user_id, c.purpose, c.attempts, c.max_attempts
    FROM public.mfa_challenges c
   WHERE c.token_hash = p_token_hash AND c.consumed_at IS NULL
     AND c.expires_at > now() AND c.attempts < c.max_attempts;
$$;

-- ---------- audit log: append-only + hash chain per tenant ----------
CREATE TABLE audit_events (
  seq           BIGINT GENERATED ALWAYS AS IDENTITY,          -- global insert order; may have gaps
  id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id     UUID NOT NULL REFERENCES tenants(id),        -- no cascade: audit outlives deletes
  chain_seq     BIGINT NOT NULL,                             -- position in this tenant's chain: 1,2,3… no gaps
  actor_user_id UUID,
  action        TEXT NOT NULL,
  resource_type TEXT NOT NULL,
  resource_id   UUID,
  outcome       TEXT NOT NULL CHECK (outcome IN ('success','failure')),
  ip            INET,
  user_agent    TEXT,
  metadata      JSONB NOT NULL DEFAULT '{}',                  -- NEVER secrets, codes, tokens, passwords
  created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
  prev_hash     BYTEA,
  hash          BYTEA NOT NULL,
  UNIQUE (tenant_id, chain_seq)
);

-- One row per tenant: where its chain currently ends. The audit trigger locks this row, so two
-- concurrent inserts for the same tenant can never claim the same predecessor.
CREATE TABLE audit_chain_heads (
  tenant_id UUID PRIMARY KEY REFERENCES tenants(id),
  last_seq  BIGINT NOT NULL,
  last_hash BYTEA NOT NULL
);

-- The bytes that are hashed. One definition, used by both the trigger and the verifier.
-- Timestamps are hashed as integer microseconds since the epoch, so the result does not depend on
-- the session time zone or date style. A JSON array keeps NULL fields in their positions.
CREATE FUNCTION audit_event_digest(p_prev BYTEA, p_tenant UUID, p_chain_seq BIGINT, p_actor UUID,
  p_action TEXT, p_resource_type TEXT, p_resource_id UUID, p_outcome TEXT, p_metadata JSONB, p_created TIMESTAMPTZ)
RETURNS BYTEA LANGUAGE sql STABLE SET search_path = pg_catalog, public AS $$
  SELECT public.digest(
    coalesce(p_prev, ''::bytea) || convert_to(jsonb_build_array(
      p_tenant, p_chain_seq, p_actor, p_action, p_resource_type, p_resource_id, p_outcome, p_metadata,
      (extract(epoch FROM p_created) * 1000000)::bigint)::text, 'UTF8'),
    'sha256');
$$;

CREATE FUNCTION audit_events_chain() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
DECLARE head public.audit_chain_heads%ROWTYPE;
BEGIN
  -- Take (or create) and lock this tenant's chain head. Held until the inserting transaction ends.
  INSERT INTO public.audit_chain_heads AS h (tenant_id, last_seq, last_hash)
    VALUES (NEW.tenant_id, 0, ''::bytea)
    ON CONFLICT (tenant_id) DO UPDATE SET last_seq = h.last_seq
    RETURNING * INTO head;

  NEW.created_at := clock_timestamp();                       -- the caller cannot back-date an event
  NEW.chain_seq  := head.last_seq + 1;
  NEW.prev_hash  := CASE WHEN head.last_seq = 0 THEN NULL ELSE head.last_hash END;
  NEW.hash := public.audit_event_digest(NEW.prev_hash, NEW.tenant_id, NEW.chain_seq, NEW.actor_user_id,
    NEW.action, NEW.resource_type, NEW.resource_id, NEW.outcome, NEW.metadata, NEW.created_at);

  UPDATE public.audit_chain_heads SET last_seq = NEW.chain_seq, last_hash = NEW.hash
   WHERE tenant_id = NEW.tenant_id;
  RETURN NEW;
END $$;
CREATE TRIGGER audit_events_chain_trg BEFORE INSERT ON audit_events
  FOR EACH ROW EXECUTE FUNCTION audit_events_chain();

CREATE FUNCTION audit_events_reject_mutation() RETURNS trigger AS $$
BEGIN RAISE EXCEPTION 'audit_events is append-only'; END $$ LANGUAGE plpgsql;
CREATE TRIGGER audit_no_update_delete BEFORE UPDATE OR DELETE ON audit_events
  FOR EACH ROW EXECUTE FUNCTION audit_events_reject_mutation();
CREATE TRIGGER audit_no_truncate BEFORE TRUNCATE ON audit_events
  FOR EACH STATEMENT EXECUTE FUNCTION audit_events_reject_mutation();

-- Walks the current tenant's chain (runs under the caller's RLS, so set app.tenant_id first).
-- Returns NULL when the chain is intact, otherwise the chain_seq of the first broken event.
CREATE FUNCTION audit_verify_chain() RETURNS BIGINT LANGUAGE plpgsql STABLE AS $$
DECLARE r RECORD; expected_prev BYTEA := NULL; expected_seq BIGINT := 1;
BEGIN
  FOR r IN SELECT * FROM audit_events ORDER BY chain_seq LOOP
    IF r.chain_seq <> expected_seq
       OR r.prev_hash IS DISTINCT FROM expected_prev
       OR r.hash IS DISTINCT FROM audit_event_digest(r.prev_hash, r.tenant_id, r.chain_seq, r.actor_user_id,
            r.action, r.resource_type, r.resource_id, r.outcome, r.metadata, r.created_at) THEN
      RETURN r.chain_seq;
    END IF;
    expected_prev := r.hash;
    expected_seq := expected_seq + 1;
  END LOOP;
  RETURN NULL;
END $$;

-- ---------- row level security ----------
-- Tenant context is set per TRANSACTION:  SELECT set_config('app.tenant_id', $1, true);
-- Missing/empty setting => NULL => zero rows (fail closed).
DO $$
DECLARE t TEXT;
BEGIN
  FOREACH t IN ARRAY ARRAY['tenant_policies','users','mfa_enrollments','recovery_codes',
                           'webauthn_credentials','invitations','email_verification_tokens',
                           'password_reset_tokens','oidc_clients','sessions','mfa_challenges']
  LOOP
    EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
    IF t NOT IN ('sessions','mfa_challenges') THEN
      EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', t);
    END IF;
    EXECUTE format($f$CREATE POLICY tenant_isolation ON %I FOR ALL
      USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
      WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)$f$, t);
  END LOOP;
END $$;

ALTER TABLE audit_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit_events FORCE ROW LEVEL SECURITY;
CREATE POLICY audit_select ON audit_events FOR SELECT
  USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);
CREATE POLICY audit_insert ON audit_events FOR INSERT
  WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);

-- ---------- privileges ----------
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM PUBLIC;
REVOKE ALL ON FUNCTION auth_session_lookup(BYTEA), auth_challenge_lookup(BYTEA), audit_events_chain() FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO iam_app;
GRANT SELECT, INSERT, UPDATE ON tenants TO iam_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON
  rate_limits, tenant_policies, users, mfa_enrollments, recovery_codes, webauthn_credentials,
  invitations, email_verification_tokens, password_reset_tokens, oidc_clients, sessions, mfa_challenges TO iam_app;
GRANT SELECT, INSERT ON audit_events TO iam_app;   -- no UPDATE/DELETE, ever
GRANT EXECUTE ON FUNCTION auth_session_lookup(BYTEA), auth_challenge_lookup(BYTEA) TO iam_app;
-- audit_chain_heads: deliberately NO grants to iam_app.
