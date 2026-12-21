-- 012_platform_audit.sql
-- Stage 3: the operator chain (docs/api/stage-3-contract.md section 2.12). Requires 001 to 011.
--
-- Operator actions that belong to no organisation (applications, signing keys, prune) are audited
-- here, in one tamper-evident chain of their own. Organisation chains (audit_events) are not
-- changed. Same columns as audit_events minus the organisation, the actor, the address and the
-- user agent. The hash is the same function, audit_event_digest(), called with the nil UUID in
-- place of the organisation and no actor, so one verifier algorithm covers both kinds of chain.
--
-- Written only by the operator commands, which connect as the owner role. The runtime role has no
-- privilege on these tables (proved by db/tests/operator_only.sql).

CREATE TABLE platform_audit_events (
  seq           BIGINT GENERATED ALWAYS AS IDENTITY,
  id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  chain_seq     BIGINT NOT NULL UNIQUE,                      -- 1,2,3… no gaps
  action        TEXT NOT NULL,
  resource_type TEXT NOT NULL,
  resource_id   UUID,
  outcome       TEXT NOT NULL CHECK (outcome IN ('success', 'failure')),
  metadata      JSONB NOT NULL DEFAULT '{}',                  -- NEVER secrets, keys, tokens
  created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
  prev_hash     BYTEA,
  hash          BYTEA NOT NULL
);

-- One row: where the chain currently ends. The insert trigger locks it, so two operator commands
-- at the same moment can never claim the same predecessor.
CREATE TABLE platform_audit_chain_head (
  id        BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK (id),
  last_seq  BIGINT NOT NULL,
  last_hash BYTEA NOT NULL
);

CREATE FUNCTION platform_audit_events_chain() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
DECLARE head public.platform_audit_chain_head%ROWTYPE;
BEGIN
  INSERT INTO public.platform_audit_chain_head AS h (id, last_seq, last_hash)
    VALUES (TRUE, 0, ''::bytea)
    ON CONFLICT (id) DO UPDATE SET last_seq = h.last_seq
    RETURNING * INTO head;

  NEW.created_at := clock_timestamp();                       -- the caller cannot back-date an event
  NEW.chain_seq  := head.last_seq + 1;
  NEW.prev_hash  := CASE WHEN head.last_seq = 0 THEN NULL ELSE head.last_hash END;
  NEW.hash := public.audit_event_digest(NEW.prev_hash, '00000000-0000-0000-0000-000000000000'::uuid,
    NEW.chain_seq, NULL, NEW.action, NEW.resource_type, NEW.resource_id, NEW.outcome, NEW.metadata,
    NEW.created_at);

  UPDATE public.platform_audit_chain_head SET last_seq = NEW.chain_seq, last_hash = NEW.hash WHERE id;
  RETURN NEW;
END $$;
CREATE TRIGGER platform_audit_events_chain_trg BEFORE INSERT ON platform_audit_events
  FOR EACH ROW EXECUTE FUNCTION platform_audit_events_chain();

CREATE FUNCTION platform_audit_events_reject_mutation() RETURNS trigger AS $$
BEGIN RAISE EXCEPTION 'platform_audit_events is append-only'; END $$ LANGUAGE plpgsql;
CREATE TRIGGER platform_audit_no_update_delete BEFORE UPDATE OR DELETE ON platform_audit_events
  FOR EACH ROW EXECUTE FUNCTION platform_audit_events_reject_mutation();
CREATE TRIGGER platform_audit_no_truncate BEFORE TRUNCATE ON platform_audit_events
  FOR EACH STATEMENT EXECUTE FUNCTION platform_audit_events_reject_mutation();

-- NULL when the chain is intact, otherwise the chain_seq of the first broken event.
CREATE FUNCTION platform_audit_verify_chain() RETURNS BIGINT LANGUAGE plpgsql STABLE
SET search_path = pg_catalog, public AS $$
DECLARE r RECORD; expected_prev BYTEA := NULL; expected_seq BIGINT := 1;
BEGIN
  FOR r IN SELECT * FROM public.platform_audit_events ORDER BY chain_seq LOOP
    IF r.chain_seq <> expected_seq
       OR r.prev_hash IS DISTINCT FROM expected_prev
       OR r.hash IS DISTINCT FROM public.audit_event_digest(r.prev_hash,
            '00000000-0000-0000-0000-000000000000'::uuid, r.chain_seq, NULL, r.action,
            r.resource_type, r.resource_id, r.outcome, r.metadata, r.created_at) THEN
      RETURN r.chain_seq;
    END IF;
    expected_prev := r.hash;
    expected_seq := expected_seq + 1;
  END LOOP;
  RETURN NULL;
END $$;

REVOKE ALL ON platform_audit_events, platform_audit_chain_head FROM PUBLIC;
REVOKE ALL ON FUNCTION platform_audit_events_chain(), platform_audit_verify_chain() FROM PUBLIC;
