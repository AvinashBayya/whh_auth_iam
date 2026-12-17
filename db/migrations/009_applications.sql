-- 009_applications.sql
-- Stage 3: products (applications) that sign their users in through this service, the
-- organisations allowed to use them, their role names and each user's roles in them
-- (docs/api/stage-3-contract.md sections 3 and 6). Requires 001 to 008.
--
--   applications               platform-wide; one row per product. owner_tenant_id is reserved
--                              for organisation-owned applications and must stay NULL for now.
--   application_redirect_uris  exact addresses: kind 'login' (redirect_uri) or 'post_logout'.
--   application_secrets        the secret of a 'web' application, sealed (secret-box sealFor,
--                              purpose 'application-secret', bound to the application id).
--   application_roles          the role keys an application declares. Names only.
--   application_entitlements   which organisation may use which application. Tenant data.
--   user_application_roles     which role keys a user holds in an application. Tenant data.
--
-- The runtime role (iam_app) may READ the first five tables and nothing more: creating or
-- changing an application, an address, a secret, a role key or an entitlement is for the
-- operator commands, which connect as the owner role (contract section 3.4; proved by
-- db/tests/operator_only.sql). It may read, add and delete its own organisation's role
-- assignments.

CREATE TABLE applications (
  id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  key             TEXT NOT NULL UNIQUE CHECK (key ~ '^[a-z][a-z0-9-]{2,62}$'),   -- the OAuth client_id
  name            TEXT NOT NULL CHECK (char_length(name) BETWEEN 1 AND 100),
  type            TEXT NOT NULL CHECK (type IN ('web', 'public')),
  require_mfa     BOOLEAN NOT NULL DEFAULT FALSE,
  status          TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled')),
  owner_tenant_id UUID REFERENCES tenants(id) CHECK (owner_tenant_id IS NULL),   -- later: organisation-owned
  created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE application_redirect_uris (
  application_id UUID NOT NULL REFERENCES applications(id) ON DELETE CASCADE,
  kind           TEXT NOT NULL CHECK (kind IN ('login', 'post_logout')),
  uri            TEXT NOT NULL CHECK (char_length(uri) BETWEEN 1 AND 2000),
  PRIMARY KEY (application_id, kind, uri)
);

CREATE TABLE application_secrets (
  application_id    UUID PRIMARY KEY REFERENCES applications(id) ON DELETE CASCADE,
  secret_ciphertext BYTEA NOT NULL,                          -- AES-256-GCM (ciphertext||tag)
  secret_nonce      BYTEA NOT NULL,
  key_version       INTEGER NOT NULL,
  created_at        TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE application_roles (
  application_id UUID NOT NULL REFERENCES applications(id) ON DELETE CASCADE,
  role_key       TEXT NOT NULL CHECK (role_key ~ '^[a-z][a-z0-9_-]{0,62}$'),
  created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (application_id, role_key)
);

CREATE TABLE application_entitlements (
  tenant_id      UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  application_id UUID NOT NULL REFERENCES applications(id) ON DELETE CASCADE,
  enabled_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, application_id)
);

-- An assignment exists only while the organisation has the application and the application has
-- the role key: revoking the one or removing the other removes the assignments (decision 86).
CREATE TABLE user_application_roles (
  tenant_id      UUID NOT NULL,
  user_id        UUID NOT NULL,
  application_id UUID NOT NULL,
  role_key       TEXT NOT NULL,
  granted_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
  granted_by     UUID,
  PRIMARY KEY (tenant_id, user_id, application_id, role_key),
  FOREIGN KEY (tenant_id, user_id) REFERENCES users(tenant_id, id) ON DELETE CASCADE,
  FOREIGN KEY (tenant_id, application_id) REFERENCES application_entitlements(tenant_id, application_id) ON DELETE CASCADE,
  FOREIGN KEY (application_id, role_key) REFERENCES application_roles(application_id, role_key) ON DELETE CASCADE
);
CREATE INDEX user_application_roles_app ON user_application_roles (application_id, role_key);

-- The two tenant tables: the standard policy, enabled and forced (001_init.sql).
DO $$
DECLARE t TEXT;
BEGIN
  FOREACH t IN ARRAY ARRAY['application_entitlements', 'user_application_roles'] LOOP
    EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
    EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', t);
    EXECUTE format($f$CREATE POLICY tenant_isolation ON %I FOR ALL
      USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
      WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)$f$, t);
  END LOOP;
END $$;

REVOKE ALL ON applications, application_redirect_uris, application_secrets, application_roles,
  application_entitlements, user_application_roles FROM PUBLIC;
GRANT SELECT ON applications, application_redirect_uris, application_secrets, application_roles,
  application_entitlements TO iam_app;
GRANT SELECT, INSERT, DELETE ON user_application_roles TO iam_app;
