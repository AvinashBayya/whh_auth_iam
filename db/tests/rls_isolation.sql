-- rls_isolation.sql — run after 001_init.sql. Any failed assertion raises and aborts.
-- Run as the migration owner (needs SET ROLE iam_app, which the migration grants).
-- Everything happens in one transaction that is rolled back.
BEGIN;

INSERT INTO tenants (id, slug, name, status) VALUES
  ('aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa','tenant-a','A','active'),
  ('bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb','tenant-b','B','active');

SELECT set_config('app.tenant_id','aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa', true);
INSERT INTO users (id, tenant_id, email, role, status) VALUES
  ('a1a1a1a1-0000-0000-0000-000000000001','aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa','alice@a.test','owner','active');
INSERT INTO sessions (tenant_id, user_id, token_hash, idle_expires_at, absolute_expires_at) VALUES
  ('aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa','a1a1a1a1-0000-0000-0000-000000000001','\xa1', now() + interval '1 hour', now() + interval '1 day'),
  ('aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa','a1a1a1a1-0000-0000-0000-000000000001','\xa2', now() - interval '1 minute', now() + interval '1 day');
SELECT set_config('app.tenant_id','bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb', true);
INSERT INTO users (id, tenant_id, email, role, status) VALUES
  ('b1b1b1b1-0000-0000-0000-000000000001','bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb','bob@b.test','owner','active');
INSERT INTO sessions (tenant_id, user_id, token_hash, idle_expires_at, absolute_expires_at) VALUES
  ('bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb','b1b1b1b1-0000-0000-0000-000000000001','\xb1', now() + interval '1 hour', now() + interval '1 day');

-- 0. structural: every table with a tenant_id column is walled, apart from the documented exception
DO $$
DECLARE bad TEXT;
BEGIN
  SELECT string_agg(c.relname, ', ') INTO bad
    FROM pg_class c JOIN pg_attribute a ON a.attrelid = c.oid AND a.attname = 'tenant_id' AND NOT a.attisdropped
   WHERE c.relkind = 'r' AND c.relnamespace = 'public'::regnamespace
     AND c.relname <> 'audit_chain_heads'
     AND NOT (c.relrowsecurity AND (c.relforcerowsecurity OR c.relname IN ('sessions','mfa_challenges')));
  IF bad IS NOT NULL THEN RAISE EXCEPTION 'T0 failed: tenant tables without required RLS: %', bad; END IF;
END $$;

SET LOCAL ROLE iam_app;

DO $$
DECLARE n INT; ok BOOLEAN; t TEXT;
BEGIN
  -- 1. fail closed: no tenant context => zero rows, on every walled table
  PERFORM set_config('app.tenant_id','', true);
  FOREACH t IN ARRAY ARRAY['tenant_policies','users','mfa_enrollments','recovery_codes','webauthn_credentials',
                           'invitations','email_verification_tokens','password_reset_tokens','oidc_clients',
                           'sessions','mfa_challenges','audit_events','mfa_pending_enrollments'] LOOP
    EXECUTE format('SELECT count(*) FROM %I', t) INTO n;
    IF n <> 0 THEN RAISE EXCEPTION 'T1 failed: % rows visible in % with no context', n, t; END IF;
  END LOOP;

  -- 2. tenant A sees only A
  PERFORM set_config('app.tenant_id','aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa', true);
  SELECT count(*) INTO n FROM users;                       IF n <> 1 THEN RAISE EXCEPTION 'T2 failed: saw % users', n; END IF;
  SELECT count(*) INTO n FROM users WHERE tenant_id = 'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb';
  IF n <> 0 THEN RAISE EXCEPTION 'T2b failed: cross-tenant SELECT leaked'; END IF;
  SELECT count(*) INTO n FROM sessions;                    IF n <> 2 THEN RAISE EXCEPTION 'T2c failed: saw % sessions, expected own 2', n; END IF;

  -- 3. cross-tenant UPDATE/DELETE affect zero rows
  UPDATE users SET role='member' WHERE id='b1b1b1b1-0000-0000-0000-000000000001';
  GET DIAGNOSTICS n = ROW_COUNT;                           IF n <> 0 THEN RAISE EXCEPTION 'T3 failed: cross-tenant UPDATE'; END IF;
  DELETE FROM users WHERE id='b1b1b1b1-0000-0000-0000-000000000001';
  GET DIAGNOSTICS n = ROW_COUNT;                           IF n <> 0 THEN RAISE EXCEPTION 'T3b failed: cross-tenant DELETE'; END IF;
  UPDATE sessions SET revoked_at = now() WHERE token_hash = '\xb1';
  GET DIAGNOSTICS n = ROW_COUNT;                           IF n <> 0 THEN RAISE EXCEPTION 'T3c failed: cross-tenant session revoke'; END IF;

  -- 4. cross-tenant INSERT is rejected by WITH CHECK
  ok := FALSE;
  BEGIN
    INSERT INTO users (tenant_id, email, role, status) VALUES ('bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb','evil@a.test','owner','active');
  EXCEPTION WHEN insufficient_privilege THEN ok := TRUE; END;
  IF NOT ok THEN RAISE EXCEPTION 'T4 failed: cross-tenant INSERT allowed'; END IF;

  -- 5. composite FK blocks a child row that pairs tenant A with tenant B's user
  ok := FALSE;
  BEGIN
    INSERT INTO recovery_codes (tenant_id, user_id, batch_id, code_hmac)
    VALUES ('aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa','b1b1b1b1-0000-0000-0000-000000000001', gen_random_uuid(), '\x00');
  EXCEPTION WHEN foreign_key_violation THEN ok := TRUE; END;
  IF NOT ok THEN RAISE EXCEPTION 'T5 failed: composite FK did not block cross-tenant child'; END IF;

  -- 5b. stage 2 table mfa_pending_enrollments: own rows only, no cross-tenant write, composite FK
  INSERT INTO mfa_pending_enrollments (tenant_id, user_id, secret_ciphertext, secret_nonce, key_version, expires_at)
  VALUES ('aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa','a1a1a1a1-0000-0000-0000-000000000001', '\x01', '\x02', 1, now() + interval '15 minutes');
  PERFORM set_config('app.tenant_id','bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb', true);
  SELECT count(*) INTO n FROM mfa_pending_enrollments;
  IF n <> 0 THEN RAISE EXCEPTION 'T5b failed: tenant B sees % pending enrollments of tenant A', n; END IF;
  UPDATE mfa_pending_enrollments SET expires_at = now() + interval '1 day';
  GET DIAGNOSTICS n = ROW_COUNT;                           IF n <> 0 THEN RAISE EXCEPTION 'T5c failed: cross-tenant UPDATE of a pending enrollment'; END IF;
  DELETE FROM mfa_pending_enrollments;
  GET DIAGNOSTICS n = ROW_COUNT;                           IF n <> 0 THEN RAISE EXCEPTION 'T5d failed: cross-tenant DELETE of a pending enrollment'; END IF;
  ok := FALSE;
  BEGIN
    INSERT INTO mfa_pending_enrollments (tenant_id, user_id, secret_ciphertext, secret_nonce, key_version, expires_at)
    VALUES ('aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa','a1a1a1a1-0000-0000-0000-000000000001', '\x01', '\x02', 1, now());
  EXCEPTION WHEN insufficient_privilege THEN ok := TRUE; END;
  IF NOT ok THEN RAISE EXCEPTION 'T5e failed: cross-tenant INSERT of a pending enrollment allowed'; END IF;
  ok := FALSE;
  BEGIN
    INSERT INTO mfa_pending_enrollments (tenant_id, user_id, secret_ciphertext, secret_nonce, key_version, expires_at)
    VALUES ('bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb','a1a1a1a1-0000-0000-0000-000000000001', '\x01', '\x02', 1, now());
  EXCEPTION WHEN foreign_key_violation THEN ok := TRUE; END;
  IF NOT ok THEN RAISE EXCEPTION 'T5f failed: composite FK did not block a pending enrollment for another tenant''s user'; END IF;
  PERFORM set_config('app.tenant_id','aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa', true);
  SELECT count(*) INTO n FROM mfa_pending_enrollments;
  IF n <> 1 THEN RAISE EXCEPTION 'T5g failed: tenant A sees % of its own pending enrollments, expected 1', n; END IF;

  -- 6. audit log: insert works, chain links and verifies, update/delete blocked, head table unreachable
  INSERT INTO audit_events (tenant_id, action, resource_type, outcome) VALUES ('aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa','test.one','test','success');
  INSERT INTO audit_events (tenant_id, action, resource_type, outcome) VALUES ('aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa','test.two','test','success');
  SELECT count(*) INTO n FROM audit_events e2 JOIN audit_events e1 ON e2.prev_hash = e1.hash
   WHERE e2.action='test.two' AND e1.action='test.one' AND e1.chain_seq = 1 AND e2.chain_seq = 2 AND e1.prev_hash IS NULL;
  IF n <> 1 THEN RAISE EXCEPTION 'T6 failed: audit hash chain not linked'; END IF;
  IF audit_verify_chain() IS NOT NULL THEN RAISE EXCEPTION 'T6a failed: fresh chain does not verify'; END IF;
  ok := FALSE;
  BEGIN UPDATE audit_events SET action='tampered'; EXCEPTION WHEN OTHERS THEN ok := TRUE; END;
  IF NOT ok THEN RAISE EXCEPTION 'T6b failed: audit UPDATE allowed'; END IF;
  ok := FALSE;
  BEGIN DELETE FROM audit_events; EXCEPTION WHEN OTHERS THEN ok := TRUE; END;
  IF NOT ok THEN RAISE EXCEPTION 'T6c failed: audit DELETE allowed'; END IF;
  ok := FALSE;
  BEGIN PERFORM 1 FROM audit_chain_heads; EXCEPTION WHEN insufficient_privilege THEN ok := TRUE; END;
  IF NOT ok THEN RAISE EXCEPTION 'T6d failed: runtime role can read audit_chain_heads'; END IF;
  ok := FALSE;
  BEGIN
    INSERT INTO audit_events (tenant_id, action, resource_type, outcome) VALUES ('bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb','x','t','success');
  EXCEPTION WHEN insufficient_privilege THEN ok := TRUE; END;
  IF NOT ok THEN RAISE EXCEPTION 'T6e failed: cross-tenant audit INSERT allowed'; END IF;

  -- 7. the audit hash does not depend on the session time zone
  PERFORM set_config('TimeZone','Asia/Kolkata', true);
  IF audit_verify_chain() IS NOT NULL THEN RAISE EXCEPTION 'T7 failed: chain does not verify under Asia/Kolkata'; END IF;
  PERFORM set_config('TimeZone','America/Los_Angeles', true);
  IF audit_verify_chain() IS NOT NULL THEN RAISE EXCEPTION 'T7b failed: chain does not verify under America/Los_Angeles'; END IF;
  PERFORM set_config('TimeZone','UTC', true);

  -- 8. pre-context lookups: only by exact token hash, only live rows, across tenants, with no context
  PERFORM set_config('app.tenant_id','', true);
  SELECT count(*) INTO n FROM auth_session_lookup('\xa1');
  IF n <> 1 THEN RAISE EXCEPTION 'T8 failed: live session not found by token hash'; END IF;
  SELECT count(*) INTO n FROM auth_session_lookup('\xb1') WHERE tenant_id = 'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb';
  IF n <> 1 THEN RAISE EXCEPTION 'T8b failed: tenant B session not found by token hash'; END IF;
  SELECT count(*) INTO n FROM auth_session_lookup('\xa2');
  IF n <> 0 THEN RAISE EXCEPTION 'T8c failed: expired session returned'; END IF;
  SELECT count(*) INTO n FROM auth_session_lookup('\xff');
  IF n <> 0 THEN RAISE EXCEPTION 'T8d failed: unknown token returned a row'; END IF;

  -- 9. rate limiter: allows up to the limit, then refuses
  IF NOT rate_limit_hit('test:bucket', 60, 2) THEN RAISE EXCEPTION 'T9 failed: first hit refused'; END IF;
  IF NOT rate_limit_hit('test:bucket', 60, 2) THEN RAISE EXCEPTION 'T9b failed: second hit refused'; END IF;
  IF rate_limit_hit('test:bucket', 60, 2) THEN RAISE EXCEPTION 'T9c failed: third hit allowed'; END IF;
  UPDATE rate_limits SET window_start = now() - interval '2 minutes' WHERE bucket_key = 'test:bucket';
  IF NOT rate_limit_hit('test:bucket', 60, 2) THEN RAISE EXCEPTION 'T9d failed: window did not reset'; END IF;

  -- 10. runtime role must not bypass RLS
  IF (SELECT rolbypassrls OR rolsuper FROM pg_roles WHERE rolname = 'iam_app') THEN
    RAISE EXCEPTION 'T10 failed: iam_app can bypass RLS';
  END IF;

  RAISE NOTICE 'ALL RLS ISOLATION TESTS PASSED';
END $$;

ROLLBACK;
