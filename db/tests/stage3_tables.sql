-- stage3_tables.sql — the stage 3 tables (docs/api/stage-3-contract.md sections 2.4, 2.8 and 10).
--   T: the two new tenant tables are walled like the others (no context: nothing; organisation A
--      never sees, writes or deletes B's rows), and an assignment cannot outlive its entitlement
--      or its role key.
--   K: the token table: identifiers stored hashed, organisation and user taken from the grant,
--      lookups return live rows only, consume is single-use, a revoked grant takes its tokens
--      with it, a token saved after the revocation does not work.
-- Run as the migration owner (SET ROLE iam_app for the runtime role's view). Rolled back at the end.
BEGIN;

INSERT INTO tenants (id, slug, name, status) VALUES
  ('aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa', 'tenant-a', 'A', 'active'),
  ('bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb', 'tenant-b', 'B', 'active');
INSERT INTO applications (id, key, name, type) VALUES
  ('e0000000-0000-0000-0000-000000000001', 'crm', 'CRM', 'web'),
  ('e0000000-0000-0000-0000-000000000002', 'wiki', 'Wiki', 'public');
INSERT INTO application_roles (application_id, role_key) VALUES
  ('e0000000-0000-0000-0000-000000000001', 'staff'),
  ('e0000000-0000-0000-0000-000000000001', 'partner'),
  ('e0000000-0000-0000-0000-000000000002', 'reader');

SELECT set_config('app.tenant_id', 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa', true);
-- The organisation does not require a second factor (a missing row means it does, as in withAuth()).
INSERT INTO tenant_policies (tenant_id, mfa_required) VALUES ('aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa', false);
INSERT INTO users (id, tenant_id, email, role, status) VALUES
  ('a1a1a1a1-0000-0000-0000-000000000001', 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa', 'alice@a.test', 'owner', 'active'),
  ('a1a1a1a1-0000-0000-0000-000000000002', 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa', 'amy@a.test', 'member', 'active');
INSERT INTO application_entitlements (tenant_id, application_id) VALUES
  ('aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa', 'e0000000-0000-0000-0000-000000000001');
INSERT INTO user_application_roles (tenant_id, user_id, application_id, role_key) VALUES
  ('aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa', 'a1a1a1a1-0000-0000-0000-000000000001', 'e0000000-0000-0000-0000-000000000001', 'staff'),
  ('aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa', 'a1a1a1a1-0000-0000-0000-000000000002', 'e0000000-0000-0000-0000-000000000001', 'partner');
INSERT INTO sessions (id, tenant_id, user_id, token_hash, idle_expires_at, absolute_expires_at) VALUES
  ('5e550000-0000-0000-0000-0000000000a1', 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa', 'a1a1a1a1-0000-0000-0000-000000000001', '\xa1', now() + interval '1 hour', now() + interval '1 day'),
  ('5e550000-0000-0000-0000-0000000000a2', 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa', 'a1a1a1a1-0000-0000-0000-000000000002', '\xa2', now() + interval '1 hour', now() + interval '1 day');

SELECT set_config('app.tenant_id', 'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb', true);
INSERT INTO tenant_policies (tenant_id, mfa_required) VALUES ('bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb', false);
INSERT INTO users (id, tenant_id, email, role, status) VALUES
  ('b1b1b1b1-0000-0000-0000-000000000001', 'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb', 'bob@b.test', 'owner', 'active');
INSERT INTO application_entitlements (tenant_id, application_id) VALUES
  ('bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb', 'e0000000-0000-0000-0000-000000000001'),
  ('bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb', 'e0000000-0000-0000-0000-000000000002');
INSERT INTO user_application_roles (tenant_id, user_id, application_id, role_key) VALUES
  ('bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb', 'b1b1b1b1-0000-0000-0000-000000000001', 'e0000000-0000-0000-0000-000000000001', 'staff'),
  ('bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb', 'b1b1b1b1-0000-0000-0000-000000000001', 'e0000000-0000-0000-0000-000000000002', 'reader');
INSERT INTO sessions (id, tenant_id, user_id, token_hash, idle_expires_at, absolute_expires_at) VALUES
  ('5e550000-0000-0000-0000-0000000000b1', 'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb', 'b1b1b1b1-0000-0000-0000-000000000001', '\xb1', now() + interval '1 hour', now() + interval '1 day');

-- T0. the new tenant tables are enabled and forced, and so is the token table
DO $$
DECLARE bad TEXT;
BEGIN
  SELECT string_agg(relname, ', ') INTO bad FROM pg_class
   WHERE relnamespace = 'public'::regnamespace
     AND relname IN ('application_entitlements', 'user_application_roles', 'oidc_records')
     AND NOT (relrowsecurity AND relforcerowsecurity);
  IF bad IS NOT NULL THEN RAISE EXCEPTION 'T0 failed: not enabled and forced: %', bad; END IF;
END $$;

SET LOCAL ROLE iam_app;
DO $$
DECLARE n INT;
BEGIN
  -- T1. no context: nothing
  PERFORM set_config('app.tenant_id', '', true);
  SELECT count(*) INTO n FROM application_entitlements;  IF n <> 0 THEN RAISE EXCEPTION 'T1 failed: % entitlements with no context', n; END IF;
  SELECT count(*) INTO n FROM user_application_roles;    IF n <> 0 THEN RAISE EXCEPTION 'T1b failed: % assignments with no context', n; END IF;

  -- T2. A sees only A
  PERFORM set_config('app.tenant_id', 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa', true);
  SELECT count(*) INTO n FROM application_entitlements;  IF n <> 1 THEN RAISE EXCEPTION 'T2 failed: A sees % entitlements', n; END IF;
  SELECT count(*) INTO n FROM user_application_roles;    IF n <> 2 THEN RAISE EXCEPTION 'T2b failed: A sees % assignments', n; END IF;
  SELECT count(*) INTO n FROM user_application_roles WHERE tenant_id = 'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb';
  IF n <> 0 THEN RAISE EXCEPTION 'T2c failed: cross-organisation SELECT leaked'; END IF;

  -- T3. A cannot delete B's assignments, nor write one into B
  DELETE FROM user_application_roles WHERE tenant_id = 'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb';
  GET DIAGNOSTICS n = ROW_COUNT;  IF n <> 0 THEN RAISE EXCEPTION 'T3 failed: cross-organisation DELETE'; END IF;
  BEGIN
    INSERT INTO user_application_roles (tenant_id, user_id, application_id, role_key) VALUES
      ('bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb', 'b1b1b1b1-0000-0000-0000-000000000001', 'e0000000-0000-0000-0000-000000000001', 'partner');
    RAISE EXCEPTION 'T3b failed: cross-organisation INSERT';
  EXCEPTION WHEN insufficient_privilege THEN NULL;           -- new row violates row-level security policy
  END;

  -- T4. no assignment for an application the organisation does not have, or a key it does not declare
  BEGIN
    INSERT INTO user_application_roles (tenant_id, user_id, application_id, role_key) VALUES
      ('aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa', 'a1a1a1a1-0000-0000-0000-000000000001', 'e0000000-0000-0000-0000-000000000002', 'reader');
    RAISE EXCEPTION 'T4 failed: assignment without an entitlement';
  EXCEPTION WHEN foreign_key_violation THEN NULL;
  END;
  BEGIN
    INSERT INTO user_application_roles (tenant_id, user_id, application_id, role_key) VALUES
      ('aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa', 'a1a1a1a1-0000-0000-0000-000000000001', 'e0000000-0000-0000-0000-000000000001', 'superuser');
    RAISE EXCEPTION 'T4b failed: assignment of an undeclared key';
  EXCEPTION WHEN foreign_key_violation THEN NULL;
  END;
  -- …nor for another organisation's user, even with the organisation's own id
  BEGIN
    INSERT INTO user_application_roles (tenant_id, user_id, application_id, role_key) VALUES
      ('aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa', 'b1b1b1b1-0000-0000-0000-000000000001', 'e0000000-0000-0000-0000-000000000001', 'staff');
    RAISE EXCEPTION 'T4c failed: assignment for a user of another organisation';
  EXCEPTION WHEN foreign_key_violation THEN NULL;
  END;
END $$;
RESET ROLE;

-- T5. what the operator commands rely on: removing a role key removes its assignments in every
-- organisation; revoking an entitlement removes that organisation's assignments for it only.
DELETE FROM application_roles WHERE application_id = 'e0000000-0000-0000-0000-000000000001' AND role_key = 'staff';
SELECT set_config('app.tenant_id', 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa', true);
DO $$ DECLARE n INT; BEGIN
  SELECT count(*) INTO n FROM user_application_roles WHERE role_key = 'staff';
  IF n <> 0 THEN RAISE EXCEPTION 'T5 failed: A kept % staff assignments', n; END IF;
END $$;
SELECT set_config('app.tenant_id', 'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb', true);
DO $$ DECLARE n INT; BEGIN
  SELECT count(*) INTO n FROM user_application_roles WHERE role_key = 'staff';
  IF n <> 0 THEN RAISE EXCEPTION 'T5b failed: B kept % staff assignments', n; END IF;
  DELETE FROM application_entitlements WHERE application_id = 'e0000000-0000-0000-0000-000000000002';
  SELECT count(*) INTO n FROM user_application_roles WHERE application_id = 'e0000000-0000-0000-0000-000000000002';
  IF n <> 0 THEN RAISE EXCEPTION 'T5c failed: B kept % wiki assignments after the revocation', n; END IF;
END $$;
SELECT set_config('app.tenant_id', 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa', true);
DO $$ DECLARE n INT; BEGIN
  SELECT count(*) INTO n FROM user_application_roles;
  IF n <> 1 THEN RAISE EXCEPTION 'T5d failed: A has % assignments, expected its partner one', n; END IF;
END $$;
SELECT set_config('app.tenant_id', '', true);

-- K. the token table, through its functions, as the runtime role
SET LOCAL ROLE iam_app;
DO $$
DECLARE n INT; ok BOOLEAN; consumed BOOLEAN; p JSONB;
  g1 BYTEA := sha256('grant-1'); g2 BYTEA := sha256('grant-2'); g3 BYTEA := sha256('grant-3');
BEGIN
  -- a library session before sign-in: no user, found until it expires
  PERFORM oidc_record_upsert('Session', sha256('sess-0'), '{"uid":"u0"}', 600, sha256('u0'), NULL, NULL);
  SELECT count(*) INTO n FROM oidc_record_find_by_uid(sha256('u0'));
  IF n <> 1 THEN RAISE EXCEPTION 'K1 failed: an anonymous library session is not found by uid'; END IF;
  PERFORM oidc_record_upsert('Interaction', sha256('int-0'), '{}', 600, NULL, NULL, NULL);
  SELECT count(*) INTO n FROM oidc_record_find('Interaction', sha256('int-0'));
  IF n <> 1 THEN RAISE EXCEPTION 'K1b failed: an interaction is not found'; END IF;
  PERFORM oidc_record_upsert('Interaction', sha256('int-x'), '{}', -5, NULL, NULL, NULL);
  SELECT count(*) INTO n FROM oidc_record_find('Interaction', sha256('int-x'));
  IF n <> 0 THEN RAISE EXCEPTION 'K1c failed: an expired record is found'; END IF;

  -- a grant made with alice's service session; its tokens take their owner from it
  PERFORM oidc_record_upsert('Grant', g1, '{"accountId":"a1a1a1a1-0000-0000-0000-000000000001"}', 3600, NULL, NULL,
                             '5e550000-0000-0000-0000-0000000000a1');
  PERFORM oidc_record_upsert('AccessToken', sha256('at-1'), '{"accountId":"a1a1a1a1-0000-0000-0000-000000000001"}', 600, NULL, g1, NULL);
  PERFORM oidc_record_upsert('RefreshToken', sha256('rt-1'), '{"accountId":"a1a1a1a1-0000-0000-0000-000000000001"}', 3600, NULL, g1, NULL);
  PERFORM oidc_record_upsert('AuthorizationCode', sha256('code-1'), '{"accountId":"a1a1a1a1-0000-0000-0000-000000000001"}', 60, NULL, g1, NULL);
  SELECT count(*) INTO n FROM oidc_record_find('AccessToken', sha256('at-1'));
  IF n <> 1 THEN RAISE EXCEPTION 'K2 failed: a token of a live grant is not found'; END IF;
  SELECT * INTO p, consumed FROM oidc_record_find('RefreshToken', sha256('rt-1'));
  IF consumed THEN RAISE EXCEPTION 'K2b failed: a new refresh token is marked consumed'; END IF;

  -- consume: exactly once
  SELECT oidc_record_consume('AuthorizationCode', sha256('code-1')) INTO ok;
  IF NOT ok THEN RAISE EXCEPTION 'K3 failed: the first consume did not win'; END IF;
  SELECT oidc_record_consume('AuthorizationCode', sha256('code-1')) INTO ok;
  IF ok THEN RAISE EXCEPTION 'K3b failed: a second consume won'; END IF;
  SELECT f.consumed INTO consumed FROM oidc_record_find('AuthorizationCode', sha256('code-1')) f;
  IF consumed IS DISTINCT FROM TRUE THEN RAISE EXCEPTION 'K3c failed: a consumed code is not returned marked'; END IF;
  SELECT oidc_record_consume('AuthorizationCode', sha256('no-such-code')) INTO ok;
  IF ok THEN RAISE EXCEPTION 'K3d failed: consuming an unknown code won'; END IF;

  -- a grant linked to another user's session is not linked, and so not live
  PERFORM oidc_record_upsert('Grant', g2, '{"accountId":"a1a1a1a1-0000-0000-0000-000000000001"}', 3600, NULL, NULL,
                             '5e550000-0000-0000-0000-0000000000a2');
  SELECT count(*) INTO n FROM oidc_record_find('Grant', g2);
  IF n <> 0 THEN RAISE EXCEPTION 'K4 failed: a grant was linked to another user''s session'; END IF;

  -- revoking a grant takes its tokens with it; a token saved afterwards is not live
  PERFORM oidc_record_upsert('Grant', g3, '{"accountId":"a1a1a1a1-0000-0000-0000-000000000002"}', 3600, NULL, NULL,
                             '5e550000-0000-0000-0000-0000000000a2');
  PERFORM oidc_record_upsert('AccessToken', sha256('at-3'), '{}', 600, NULL, g3, NULL);
  PERFORM oidc_record_revoke_grant(g3);
  SELECT count(*) INTO n FROM oidc_record_find('AccessToken', sha256('at-3'));
  IF n <> 0 THEN RAISE EXCEPTION 'K5 failed: a token of a revoked grant is found'; END IF;
  PERFORM oidc_record_upsert('RefreshToken', sha256('rt-3'), '{}', 3600, NULL, g3, NULL);
  SELECT count(*) INTO n FROM oidc_record_find('RefreshToken', sha256('rt-3'));
  IF n <> 0 THEN RAISE EXCEPTION 'K5b failed: a token saved after its grant was revoked is found'; END IF;

  -- destroy
  PERFORM oidc_record_destroy('Interaction', sha256('int-0'));
  SELECT count(*) INTO n FROM oidc_record_find('Interaction', sha256('int-0'));
  IF n <> 0 THEN RAISE EXCEPTION 'K6 failed: a destroyed record is found'; END IF;
END $$;
RESET ROLE;

-- K7. stored rows: identifiers hashed, organisation and user copied from the grant
DO $$ DECLARE r RECORD; n INT; BEGIN
  SELECT * INTO r FROM oidc_records WHERE kind = 'AccessToken' AND id_hash = sha256('at-1');
  IF r.tenant_id IS DISTINCT FROM 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa'::uuid
     OR r.user_id IS DISTINCT FROM 'a1a1a1a1-0000-0000-0000-000000000001'::uuid
     OR r.session_id IS DISTINCT FROM '5e550000-0000-0000-0000-0000000000a1'::uuid THEN
    RAISE EXCEPTION 'K7 failed: the token did not take its owner from its grant: % % %', r.tenant_id, r.user_id, r.session_id;
  END IF;
  SELECT count(*) INTO n FROM oidc_records WHERE payload::text LIKE '%at-1%' OR payload::text LIKE '%code-1%';
  IF n <> 0 THEN RAISE EXCEPTION 'K7b failed: an identifier is stored in a payload'; END IF;
END $$;

-- K8. every way a service session stops being usable for products ends its records at once
CREATE TEMP TABLE k8 (label TEXT, setup TEXT, undo TEXT) ON COMMIT DROP;
INSERT INTO k8 VALUES
  ('revoked',          $$UPDATE sessions SET revoked_at = now() WHERE id = '5e550000-0000-0000-0000-0000000000a1'$$,
                       $$UPDATE sessions SET revoked_at = NULL WHERE id = '5e550000-0000-0000-0000-0000000000a1'$$),
  ('idle expired',     $$UPDATE sessions SET idle_expires_at = now() - interval '1 second' WHERE id = '5e550000-0000-0000-0000-0000000000a1'$$,
                       $$UPDATE sessions SET idle_expires_at = now() + interval '1 hour' WHERE id = '5e550000-0000-0000-0000-0000000000a1'$$),
  ('absolute expired', $$UPDATE sessions SET absolute_expires_at = now() - interval '1 second' WHERE id = '5e550000-0000-0000-0000-0000000000a1'$$,
                       $$UPDATE sessions SET absolute_expires_at = now() + interval '1 day' WHERE id = '5e550000-0000-0000-0000-0000000000a1'$$),
  ('enroll_only',      $$UPDATE sessions SET scope = 'enroll_only' WHERE id = '5e550000-0000-0000-0000-0000000000a1'$$,
                       $$UPDATE sessions SET scope = 'full' WHERE id = '5e550000-0000-0000-0000-0000000000a1'$$),
  ('user disabled',    $$UPDATE users SET status = 'disabled' WHERE id = 'a1a1a1a1-0000-0000-0000-000000000001'$$,
                       $$UPDATE users SET status = 'active' WHERE id = 'a1a1a1a1-0000-0000-0000-000000000001'$$),
  ('password blocked', $$UPDATE users SET password_reset_required_at = now() WHERE id = 'a1a1a1a1-0000-0000-0000-000000000001'$$,
                       $$UPDATE users SET password_reset_required_at = NULL WHERE id = 'a1a1a1a1-0000-0000-0000-000000000001'$$),
  ('org suspended',    $$UPDATE tenants SET status = 'suspended' WHERE id = 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa'$$,
                       $$UPDATE tenants SET status = 'active' WHERE id = 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa'$$),
  ('second factor required, none held',
                       $$UPDATE tenant_policies SET mfa_required = true WHERE tenant_id = 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa'$$,
                       $$UPDATE tenant_policies SET mfa_required = false WHERE tenant_id = 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa'$$),
  ('second factor enrolled, no check',
                       $$INSERT INTO mfa_enrollments (tenant_id, user_id, secret_ciphertext, secret_nonce, key_version, confirmed_at)
                         VALUES ('aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa', 'a1a1a1a1-0000-0000-0000-000000000001', '\x00', '\x00', 1, now())$$,
                       $$UPDATE sessions SET mfa_verified_at = now() WHERE id = '5e550000-0000-0000-0000-0000000000a1'$$);
DO $$
DECLARE c RECORD; n INT; live_before INT;
BEGIN
  PERFORM set_config('app.tenant_id', 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa', true);
  FOR c IN SELECT * FROM k8 LOOP
    SELECT count(*) INTO live_before FROM oidc_records r
     WHERE r.kind IN ('Grant', 'AccessToken', 'RefreshToken') AND (r.id_hash = sha256('grant-1') OR r.grant_hash = sha256('grant-1'))
       AND oidc_record_live(r);
    IF live_before <> 3 THEN RAISE EXCEPTION 'K8 failed before "%": % live records, expected 3', c.label, live_before; END IF;
    EXECUTE c.setup;
    SELECT count(*) INTO n FROM oidc_records r
     WHERE (r.id_hash = sha256('grant-1') OR r.grant_hash = sha256('grant-1')) AND oidc_record_live(r);
    IF n <> 0 THEN RAISE EXCEPTION 'K8 failed: "%" left % records live', c.label, n; END IF;
    EXECUTE c.undo;
  END LOOP;
  -- a library session tied to a user follows the service session too
  PERFORM oidc_record_upsert('Session', sha256('sess-1'), '{"uid":"u1","accountId":"a1a1a1a1-0000-0000-0000-000000000001"}',
                             600, sha256('u1'), NULL, '5e550000-0000-0000-0000-0000000000a1');
  SELECT count(*) INTO n FROM oidc_record_find_by_uid(sha256('u1'));
  IF n <> 1 THEN RAISE EXCEPTION 'K9 failed: a signed-in library session is not found'; END IF;
  UPDATE sessions SET revoked_at = now() WHERE id = '5e550000-0000-0000-0000-0000000000a1';
  SELECT count(*) INTO n FROM oidc_record_find_by_uid(sha256('u1'));
  IF n <> 0 THEN RAISE EXCEPTION 'K9b failed: a library session outlived its service session'; END IF;
  IF current_setting('app.tenant_id', true) <> 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa' THEN
    RAISE EXCEPTION 'K10 failed: the liveness check did not put the caller''s organisation back';
  END IF;
  RAISE NOTICE 'ALL STAGE 3 TABLE TESTS PASSED';
END $$;

ROLLBACK;
