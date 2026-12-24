-- stage4a_tables.sql — what migration 017 makes and changes (docs/api/stage-4a-contract.md section 9).
--   P: passkeys are walled like every tenant table; a credential id is unique within an
--      organisation, and only there (audit B-4).
--   C: the challenge table: walled, forced, one set of columns per purpose, and a challenge never
--      outlives its session, login challenge or invitation.
--   F: user_has_second_factor(): an app or any passkey, a disabled one included; blind to another
--      organisation; used by oidc_service_session_usable() (audit B-1).
-- Run as the migration owner (SET ROLE iam_app for the runtime role's view). Rolled back at the end.
BEGIN;

INSERT INTO tenants (id, slug, name, status) VALUES
  ('aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa', 'tenant-a', 'A', 'active'),
  ('bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb', 'tenant-b', 'B', 'active');

SELECT set_config('app.tenant_id', 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa', true);
INSERT INTO tenant_policies (tenant_id, mfa_required) VALUES ('aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa', false);
INSERT INTO users (id, tenant_id, email, role, status) VALUES
  ('a1a1a1a1-0000-0000-0000-000000000001', 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa', 'alice@a.test', 'owner', 'active'),
  ('a1a1a1a1-0000-0000-0000-000000000002', 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa', 'amy@a.test', 'member', 'active');
INSERT INTO sessions (id, tenant_id, user_id, token_hash, idle_expires_at, absolute_expires_at) VALUES
  ('5e550000-0000-0000-0000-0000000000a1', 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa', 'a1a1a1a1-0000-0000-0000-000000000001', '\xa1', now() + interval '1 hour', now() + interval '1 day');
INSERT INTO mfa_challenges (id, tenant_id, user_id, token_hash, purpose, expires_at) VALUES
  ('c4a11e00-0000-0000-0000-0000000000a1', 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa', 'a1a1a1a1-0000-0000-0000-000000000001', '\xa1', 'login', now() + interval '5 minutes');
INSERT INTO invitations (id, tenant_id, email, role, token_hash, expires_at) VALUES
  ('10700000-0000-0000-0000-0000000000a1', 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa', 'new@a.test', 'member', '\xa1', now() + interval '1 day');

SELECT set_config('app.tenant_id', 'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb', true);
INSERT INTO tenant_policies (tenant_id, mfa_required) VALUES ('bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb', false);
INSERT INTO users (id, tenant_id, email, role, status) VALUES
  ('b1b1b1b1-0000-0000-0000-000000000001', 'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb', 'bob@b.test', 'owner', 'active');
INSERT INTO sessions (id, tenant_id, user_id, token_hash, idle_expires_at, absolute_expires_at) VALUES
  ('5e550000-0000-0000-0000-0000000000b1', 'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb', 'b1b1b1b1-0000-0000-0000-000000000001', '\xb1', now() + interval '1 hour', now() + interval '1 day');
INSERT INTO webauthn_credentials (tenant_id, user_id, credential_id, public_key, name, backup_eligible, backup_state, user_verified) VALUES
  ('bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb', 'b1b1b1b1-0000-0000-0000-000000000001', '\x01', '\x02', 'Bob''s', false, false, true);
INSERT INTO webauthn_challenges (tenant_id, purpose, challenge, user_id, session_id, expires_at) VALUES
  ('bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb', 'register', sha256('b'), 'b1b1b1b1-0000-0000-0000-000000000001', '5e550000-0000-0000-0000-0000000000b1', now() + interval '5 minutes');

SET LOCAL ROLE iam_app;
DO $$
DECLARE n INT; t TEXT;
BEGIN
  -- P1, C1. no context: nothing
  PERFORM set_config('app.tenant_id', '', true);
  FOREACH t IN ARRAY ARRAY['webauthn_credentials', 'webauthn_challenges'] LOOP
    EXECUTE format('SELECT count(*) FROM %I', t) INTO n;
    IF n <> 0 THEN RAISE EXCEPTION 'P1 failed: % rows of % with no context', n, t; END IF;
  END LOOP;

  -- P2, C2. A neither sees, changes nor deletes B's rows, nor writes one into B
  PERFORM set_config('app.tenant_id', 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa', true);
  FOREACH t IN ARRAY ARRAY['webauthn_credentials', 'webauthn_challenges'] LOOP
    EXECUTE format('SELECT count(*) FROM %I', t) INTO n;
    IF n <> 0 THEN RAISE EXCEPTION 'P2 failed: A sees % rows of %', n, t; END IF;
    EXECUTE format('DELETE FROM %I WHERE tenant_id = %L', t, 'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb');
    GET DIAGNOSTICS n = ROW_COUNT;
    IF n <> 0 THEN RAISE EXCEPTION 'P2b failed: A deleted % rows of B from %', n, t; END IF;
  END LOOP;
  UPDATE webauthn_credentials SET public_key = '\x03' WHERE credential_id = '\x01';
  GET DIAGNOSTICS n = ROW_COUNT;  IF n <> 0 THEN RAISE EXCEPTION 'P2c failed: cross-organisation UPDATE of a passkey'; END IF;
  UPDATE webauthn_challenges SET used_at = NULL WHERE challenge = sha256('b');
  GET DIAGNOSTICS n = ROW_COUNT;  IF n <> 0 THEN RAISE EXCEPTION 'C2 failed: cross-organisation UPDATE of a challenge'; END IF;
  BEGIN
    INSERT INTO webauthn_credentials (tenant_id, user_id, credential_id, public_key, name, backup_eligible, backup_state, user_verified) VALUES
      ('bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb', 'b1b1b1b1-0000-0000-0000-000000000001', '\x09', '\x02', 'x', false, false, true);
    RAISE EXCEPTION 'P2d failed: cross-organisation INSERT of a passkey';
  EXCEPTION WHEN insufficient_privilege THEN NULL;           -- new row violates row-level security policy
  END;
  BEGIN
    INSERT INTO webauthn_challenges (tenant_id, purpose, challenge, interaction_hash, expires_at) VALUES
      ('bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb', 'passwordless', sha256('x'), sha256('u'), now());
    RAISE EXCEPTION 'C2b failed: cross-organisation INSERT of a challenge';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;

  -- P3, C3. …and no row pairs A with B's user or B's session, even with A's own id
  BEGIN
    INSERT INTO webauthn_credentials (tenant_id, user_id, credential_id, public_key, name, backup_eligible, backup_state, user_verified) VALUES
      ('aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa', 'b1b1b1b1-0000-0000-0000-000000000001', '\x09', '\x02', 'x', false, false, true);
    RAISE EXCEPTION 'P3 failed: a passkey for a user of another organisation';
  EXCEPTION WHEN foreign_key_violation THEN NULL;
  END;
  BEGIN
    INSERT INTO webauthn_challenges (tenant_id, purpose, challenge, user_id, session_id, expires_at) VALUES
      ('aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa', 'register', sha256('x'), 'a1a1a1a1-0000-0000-0000-000000000001', '5e550000-0000-0000-0000-0000000000b1', now());
    RAISE EXCEPTION 'C3 failed: a challenge on a session of another organisation';
  EXCEPTION WHEN foreign_key_violation THEN NULL;
  END;

  -- P4. the credential id B holds is free in A (B-4: nothing about B is learned), and not twice in A
  INSERT INTO webauthn_credentials (id, tenant_id, user_id, credential_id, public_key, name, backup_eligible, backup_state, user_verified) VALUES
    ('9a550000-0000-0000-0000-0000000000a1', 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa', 'a1a1a1a1-0000-0000-0000-000000000001', '\x01', '\x02', 'Alice''s', true, true, true);
  BEGIN
    INSERT INTO webauthn_credentials (tenant_id, user_id, credential_id, public_key, name, backup_eligible, backup_state, user_verified) VALUES
      ('aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa', 'a1a1a1a1-0000-0000-0000-000000000002', '\x01', '\x02', 'x', false, false, true);
    RAISE EXCEPTION 'P4 failed: one credential id twice in an organisation';
  EXCEPTION WHEN unique_violation THEN NULL;
  END;

  -- P5. a name is always there, 1 to 64 characters; the flags are always there
  BEGIN
    UPDATE webauthn_credentials SET name = '' WHERE id = '9a550000-0000-0000-0000-0000000000a1';
    RAISE EXCEPTION 'P5 failed: an empty name';
  EXCEPTION WHEN check_violation THEN NULL;
  END;
  BEGIN
    UPDATE webauthn_credentials SET name = repeat('x', 65) WHERE id = '9a550000-0000-0000-0000-0000000000a1';
    RAISE EXCEPTION 'P5b failed: a name of 65 characters';
  EXCEPTION WHEN check_violation THEN NULL;
  END;
  BEGIN
    UPDATE webauthn_credentials SET user_verified = NULL WHERE id = '9a550000-0000-0000-0000-0000000000a1';
    RAISE EXCEPTION 'P5c failed: no user-verified flag';
  EXCEPTION WHEN not_null_violation THEN NULL;
  END;

  -- C4. each purpose has exactly its own columns
  INSERT INTO webauthn_challenges (tenant_id, purpose, challenge, user_id, session_id, expires_at) VALUES
    ('aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa', 'register', sha256('a-register'), 'a1a1a1a1-0000-0000-0000-000000000001', '5e550000-0000-0000-0000-0000000000a1', now()),
    ('aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa', 'step_up', sha256('a-step-up'), 'a1a1a1a1-0000-0000-0000-000000000001', '5e550000-0000-0000-0000-0000000000a1', now());
  INSERT INTO webauthn_challenges (tenant_id, purpose, challenge, user_id, login_challenge_id, expires_at) VALUES
    ('aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa', 'second_factor', sha256('a-second'), 'a1a1a1a1-0000-0000-0000-000000000001', 'c4a11e00-0000-0000-0000-0000000000a1', now());
  INSERT INTO webauthn_challenges (tenant_id, purpose, challenge, interaction_hash, expires_at) VALUES
    ('aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa', 'passwordless', sha256('a-alone'), sha256('uid'), now());
  INSERT INTO webauthn_challenges (tenant_id, purpose, challenge, invitation_id, new_user_id, expires_at) VALUES
    ('aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa', 'invitation', sha256('a-invitation'), '10700000-0000-0000-0000-0000000000a1', gen_random_uuid(), now());
  FOREACH t IN ARRAY ARRAY[
    -- a registration tied to no session; a sign-in without a password that names a user; a second
    -- factor tied to a session; an invitation without the new account's id; an unknown purpose
    $q$('register', 'a1a1a1a1-0000-0000-0000-000000000001', NULL, NULL, NULL, NULL, NULL)$q$,
    $q$('passwordless', 'a1a1a1a1-0000-0000-0000-000000000001', NULL, NULL, sha256('uid'), NULL, NULL)$q$,
    $q$('second_factor', 'a1a1a1a1-0000-0000-0000-000000000001', '5e550000-0000-0000-0000-0000000000a1', NULL, NULL, NULL, NULL)$q$,
    $q$('invitation', NULL, NULL, NULL, NULL, '10700000-0000-0000-0000-0000000000a1', NULL)$q$,
    $q$('anything', NULL, NULL, NULL, NULL, NULL, NULL)$q$] LOOP
    BEGIN
      EXECUTE format($q$INSERT INTO webauthn_challenges (tenant_id, challenge, expires_at, purpose, user_id, session_id, login_challenge_id, interaction_hash, invitation_id, new_user_id)
        SELECT 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa', sha256('x'), now(), p, u::uuid, s::uuid, l::uuid, h::bytea, i::uuid, nu::uuid
          FROM (VALUES %s) AS v (p, u, s, l, h, i, nu)$q$, t);
      RAISE EXCEPTION 'C4 failed: accepted %', t;
    EXCEPTION WHEN check_violation THEN NULL;
    END;
  END LOOP;
  -- …and a challenge is 32 bytes
  BEGIN
    INSERT INTO webauthn_challenges (tenant_id, purpose, challenge, interaction_hash, expires_at) VALUES
      ('aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa', 'passwordless', '\x00', sha256('uid'), now());
    RAISE EXCEPTION 'C4b failed: a challenge of 1 byte';
  EXCEPTION WHEN check_violation THEN NULL;
  END;
END $$;
RESET ROLE;

-- C5. a challenge goes with its session, its login challenge and its invitation. Every count names
-- the organisation: a superuser owner sees past row level security.
SELECT set_config('app.tenant_id', 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa', true);
DO $$ DECLARE n INT; a CONSTANT UUID := 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa'; BEGIN
  SELECT count(*) INTO n FROM webauthn_challenges WHERE tenant_id = a; IF n <> 5 THEN RAISE EXCEPTION 'C5 failed: % challenges, expected 5', n; END IF;
  DELETE FROM mfa_challenges WHERE id = 'c4a11e00-0000-0000-0000-0000000000a1';
  SELECT count(*) INTO n FROM webauthn_challenges WHERE tenant_id = a AND purpose = 'second_factor';
  IF n <> 0 THEN RAISE EXCEPTION 'C5b failed: a challenge outlived its login challenge'; END IF;
  DELETE FROM sessions WHERE id = '5e550000-0000-0000-0000-0000000000a1';
  SELECT count(*) INTO n FROM webauthn_challenges WHERE tenant_id = a AND purpose IN ('register', 'step_up');
  IF n <> 0 THEN RAISE EXCEPTION 'C5c failed: a challenge outlived its session'; END IF;
  DELETE FROM invitations WHERE id = '10700000-0000-0000-0000-0000000000a1';
  SELECT count(*) INTO n FROM webauthn_challenges WHERE tenant_id = a AND purpose = 'invitation';
  IF n <> 0 THEN RAISE EXCEPTION 'C5d failed: a challenge outlived its invitation'; END IF;
  SELECT count(*) INTO n FROM webauthn_challenges WHERE tenant_id = a; IF n <> 1 THEN RAISE EXCEPTION 'C5e failed: % challenges, expected the password-less one', n; END IF;
END $$;

-- F1. what counts as a second factor, asked as the runtime role
SET LOCAL ROLE iam_app;
DO $$
DECLARE
  a CONSTANT UUID := 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa';
  b CONSTANT UUID := 'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb';
  alice CONSTANT UUID := 'a1a1a1a1-0000-0000-0000-000000000001';
  amy CONSTANT UUID := 'a1a1a1a1-0000-0000-0000-000000000002';
  bob CONSTANT UUID := 'b1b1b1b1-0000-0000-0000-000000000001';
BEGIN
  PERFORM set_config('app.tenant_id', a::text, true);
  IF NOT user_has_second_factor(a, alice) THEN RAISE EXCEPTION 'F1 failed: a passkey does not count'; END IF;
  UPDATE webauthn_credentials SET disabled_at = now() WHERE tenant_id = a AND user_id = alice;
  IF NOT user_has_second_factor(a, alice) THEN RAISE EXCEPTION 'F1b failed: a disabled passkey does not count'; END IF;
  IF user_has_second_factor(a, amy) IS DISTINCT FROM FALSE THEN RAISE EXCEPTION 'F1c failed: a second factor from nothing'; END IF;
  INSERT INTO mfa_enrollments (tenant_id, user_id, secret_ciphertext, secret_nonce, key_version) VALUES (a, amy, '\x00', '\x00', 1);
  IF user_has_second_factor(a, amy) THEN RAISE EXCEPTION 'F1d failed: an unconfirmed app counts'; END IF;
  UPDATE mfa_enrollments SET confirmed_at = now() WHERE tenant_id = a AND user_id = amy;
  IF NOT user_has_second_factor(a, amy) THEN RAISE EXCEPTION 'F1e failed: a confirmed app does not count'; END IF;
  -- Bob has a passkey in B: A's context does not see it, nor does a wrong pair of ids in B's
  IF user_has_second_factor(b, bob) THEN RAISE EXCEPTION 'F1f failed: another organisation''s passkey is seen'; END IF;
  PERFORM set_config('app.tenant_id', b::text, true);
  IF NOT user_has_second_factor(b, bob) THEN RAISE EXCEPTION 'F1g failed: Bob''s passkey does not count in B'; END IF;
  IF user_has_second_factor(b, alice) OR user_has_second_factor(a, bob) THEN RAISE EXCEPTION 'F1h failed: a factor counts for the wrong pair'; END IF;
END $$;
RESET ROLE;

-- F2 (B-1). A service session of a user whose only factor is a passkey is usable for products
-- only when it was signed in with a second factor, as for a user with an app.
DO $$ DECLARE s CONSTANT UUID := '5e550000-0000-0000-0000-0000000000b1'; BEGIN
  PERFORM set_config('app.tenant_id', 'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb', true);
  IF oidc_service_session_usable(s) THEN RAISE EXCEPTION 'F2 failed: no check, but usable'; END IF;
  UPDATE sessions SET mfa_verified_at = now() WHERE id = s;
  IF NOT oidc_service_session_usable(s) THEN RAISE EXCEPTION 'F2b failed: checked with the passkey, but not usable'; END IF;
  UPDATE tenant_policies SET mfa_required = true WHERE tenant_id = 'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb';
  IF NOT oidc_service_session_usable(s) THEN RAISE EXCEPTION 'F2c failed: a passkey does not satisfy the policy'; END IF;
  -- S. sessions record the passkeys they used, none to begin with
  IF (SELECT passkey_ids FROM sessions WHERE id = s) IS DISTINCT FROM '{}'::uuid[] THEN RAISE EXCEPTION 'S1 failed: passkey_ids does not start empty'; END IF;
  RAISE NOTICE 'ALL STAGE 4A TABLE TESTS PASSED';
END $$;

ROLLBACK;
