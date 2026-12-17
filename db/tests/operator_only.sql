-- operator_only.sql — stage 3 acceptance test 19 (docs/api/stage-3-contract.md sections 3.4 and 10).
-- As the runtime role iam_app: every attempt to create, change or delete an application, an
-- address, a secret, a role key, an entitlement or a signing key fails; so does any direct access
-- to the token table and to the operator chain. What the service needs to read stays readable.
-- Run as the migration owner; everything is rolled back.
BEGIN;

INSERT INTO tenants (id, slug, name, status) VALUES
  ('dddddddd-dddd-dddd-dddd-dddddddddddd', 'tenant-d', 'D', 'active');
INSERT INTO applications (id, key, name, type) VALUES
  ('d0000000-0000-0000-0000-00000000000a', 'demo-app', 'Demo', 'web');
INSERT INTO application_redirect_uris (application_id, kind, uri) VALUES
  ('d0000000-0000-0000-0000-00000000000a', 'login', 'https://demo.test/cb');
INSERT INTO application_secrets (application_id, secret_ciphertext, secret_nonce, key_version) VALUES
  ('d0000000-0000-0000-0000-00000000000a', '\x00', '\x00', 1);
INSERT INTO application_roles (application_id, role_key) VALUES
  ('d0000000-0000-0000-0000-00000000000a', 'staff');
SELECT set_config('app.tenant_id', 'dddddddd-dddd-dddd-dddd-dddddddddddd', true);
INSERT INTO application_entitlements (tenant_id, application_id) VALUES
  ('dddddddd-dddd-dddd-dddd-dddddddddddd', 'd0000000-0000-0000-0000-00000000000a');
INSERT INTO signing_keys (id, kid, public_jwk, private_ciphertext, private_nonce, key_version, state, activated_at) VALUES
  ('d0000000-0000-0000-0000-0000000000cc', 'kid-aaaaaaaaaaaaaaaa', '{}', '\x00', '\x00', 1, 'active', now());
INSERT INTO platform_audit_events (action, resource_type, outcome) VALUES ('test.event', 'test', 'success');

SET LOCAL ROLE iam_app;

DO $$
DECLARE
  stmt TEXT; n INT;
  refused TEXT[] := ARRAY[
    -- applications and what belongs to them
    $s$INSERT INTO applications (key, name, type) VALUES ('evil-app', 'Evil', 'public')$s$,
    $s$UPDATE applications SET status = 'active', require_mfa = false$s$,
    $s$DELETE FROM applications$s$,
    $s$TRUNCATE applications CASCADE$s$,
    $s$INSERT INTO application_redirect_uris (application_id, kind, uri) VALUES ('d0000000-0000-0000-0000-00000000000a', 'login', 'https://evil.test/cb')$s$,
    $s$UPDATE application_redirect_uris SET uri = 'https://evil.test/cb'$s$,
    $s$DELETE FROM application_redirect_uris$s$,
    $s$INSERT INTO application_secrets (application_id, secret_ciphertext, secret_nonce, key_version) VALUES (gen_random_uuid(), '\x01', '\x01', 1)$s$,
    $s$UPDATE application_secrets SET secret_ciphertext = '\x01'$s$,
    $s$DELETE FROM application_secrets$s$,
    $s$INSERT INTO application_roles (application_id, role_key) VALUES ('d0000000-0000-0000-0000-00000000000a', 'admin')$s$,
    $s$UPDATE application_roles SET role_key = 'admin'$s$,
    $s$DELETE FROM application_roles$s$,
    $s$INSERT INTO application_entitlements (tenant_id, application_id) VALUES ('dddddddd-dddd-dddd-dddd-dddddddddddd', 'd0000000-0000-0000-0000-00000000000a')$s$,
    $s$UPDATE application_entitlements SET enabled_at = now()$s$,
    $s$DELETE FROM application_entitlements$s$,
    $s$UPDATE user_application_roles SET role_key = 'staff'$s$,
    -- signing keys
    $s$INSERT INTO signing_keys (id, kid, public_jwk, private_ciphertext, private_nonce, key_version, state) VALUES (gen_random_uuid(), 'kid-bbbbbbbbbbbbbbbb', '{}', '\x00', '\x00', 1, 'next')$s$,
    $s$UPDATE signing_keys SET state = 'retired'$s$,
    $s$DELETE FROM signing_keys$s$,
    $s$TRUNCATE signing_keys$s$,
    -- the token table: functions only
    $s$SELECT count(*) FROM oidc_records$s$,
    $s$INSERT INTO oidc_records (kind, id_hash, payload, expires_at) VALUES ('Interaction', sha256('\x01'), '{}', now() + interval '1 hour')$s$,
    $s$UPDATE oidc_records SET consumed_at = NULL$s$,
    $s$DELETE FROM oidc_records$s$,
    $s$SELECT oidc_service_session_usable(gen_random_uuid())$s$,
    -- the operator chain
    $s$SELECT count(*) FROM platform_audit_events$s$,
    $s$INSERT INTO platform_audit_events (action, resource_type, outcome) VALUES ('forged', 'test', 'success')$s$,
    $s$UPDATE platform_audit_events SET action = 'tampered'$s$,
    $s$DELETE FROM platform_audit_events$s$,
    $s$TRUNCATE platform_audit_events$s$,
    $s$SELECT count(*) FROM platform_audit_chain_head$s$,
    $s$UPDATE platform_audit_chain_head SET last_seq = 0$s$,
    $s$SELECT platform_audit_verify_chain()$s$
  ];
BEGIN
  FOREACH stmt IN ARRAY refused LOOP
    BEGIN
      EXECUTE stmt;
      RAISE EXCEPTION 'O1 failed: the runtime role was allowed: %', stmt;
    EXCEPTION WHEN insufficient_privilege THEN NULL;
    END;
  END LOOP;

  -- What the service needs: it can read the application tables and the keys…
  SELECT count(*) INTO n FROM applications;               IF n <> 1 THEN RAISE EXCEPTION 'O2 failed: applications %', n; END IF;
  SELECT count(*) INTO n FROM application_redirect_uris;  IF n <> 1 THEN RAISE EXCEPTION 'O2 failed: redirect uris %', n; END IF;
  SELECT count(*) INTO n FROM application_secrets;        IF n <> 1 THEN RAISE EXCEPTION 'O2 failed: secrets %', n; END IF;
  SELECT count(*) INTO n FROM application_roles;          IF n <> 1 THEN RAISE EXCEPTION 'O2 failed: roles %', n; END IF;
  SELECT count(*) INTO n FROM application_entitlements;   IF n <> 1 THEN RAISE EXCEPTION 'O2 failed: entitlements %', n; END IF;
  SELECT count(*) INTO n FROM signing_keys;               IF n <> 1 THEN RAISE EXCEPTION 'O2 failed: keys %', n; END IF;
  -- …and the token table only through its functions.
  PERFORM oidc_record_upsert('Interaction', sha256('\x02'), '{}'::jsonb, 600, NULL, NULL, NULL);
  SELECT count(*) INTO n FROM oidc_record_find('Interaction', sha256('\x02'));
  IF n <> 1 THEN RAISE EXCEPTION 'O3 failed: the runtime role cannot use the token functions'; END IF;

  RAISE NOTICE 'ALL OPERATOR-ONLY TESTS PASSED';
END $$;

ROLLBACK;
