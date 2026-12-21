-- platform_audit_tamper.sql — the operator chain (docs/api/stage-3-contract.md sections 2.12 and
-- 10): platform_audit_verify_chain() finds an edited, a deleted and a reordered row; UPDATE,
-- DELETE and TRUNCATE are refused; the hash is audit_event_digest() with the nil UUID, the same
-- function as the organisation chains. Run as the migration owner, who may switch the guard
-- trigger off: exactly the privileged tampering the chain exists to expose. Rolled back at the end.
BEGIN;

INSERT INTO platform_audit_events (action, resource_type, outcome, metadata)
  SELECT 'test.event.' || g, 'test', 'success', jsonb_build_object('n', g) FROM generate_series(1, 5) g;

DO $$
DECLARE r RECORD; n INT;
BEGIN
  IF platform_audit_verify_chain() IS NOT NULL THEN RAISE EXCEPTION 'P1 failed: untouched chain does not verify'; END IF;
  SELECT count(*) INTO n FROM platform_audit_events WHERE chain_seq BETWEEN 1 AND 5;
  IF n <> 5 THEN RAISE EXCEPTION 'P1b failed: chain_seq is not 1..5'; END IF;
  SELECT * INTO r FROM platform_audit_events WHERE chain_seq = 1;
  IF r.prev_hash IS NOT NULL THEN RAISE EXCEPTION 'P1c failed: the first event has a predecessor'; END IF;
  IF r.hash <> audit_event_digest(NULL, '00000000-0000-0000-0000-000000000000'::uuid, 1, NULL, r.action,
       r.resource_type, r.resource_id, r.outcome, r.metadata, r.created_at) THEN
    RAISE EXCEPTION 'P1d failed: the hash is not audit_event_digest() with the nil UUID';
  END IF;

  -- append-only
  BEGIN
    UPDATE platform_audit_events SET action = 'x' WHERE chain_seq = 1;
    RAISE EXCEPTION 'P2 failed: UPDATE allowed';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM NOT LIKE '%append-only%' THEN RAISE; END IF;
  END;
  BEGIN
    DELETE FROM platform_audit_events WHERE chain_seq = 1;
    RAISE EXCEPTION 'P2b failed: DELETE allowed';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM NOT LIKE '%append-only%' THEN RAISE; END IF;
  END;
  BEGIN
    TRUNCATE platform_audit_events;
    RAISE EXCEPTION 'P2c failed: TRUNCATE allowed';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM NOT LIKE '%append-only%' THEN RAISE; END IF;
  END;
END $$;

-- an edited row
ALTER TABLE platform_audit_events DISABLE TRIGGER platform_audit_no_update_delete;
UPDATE platform_audit_events SET metadata = '{"n": 99}' WHERE chain_seq = 3;
ALTER TABLE platform_audit_events ENABLE TRIGGER platform_audit_no_update_delete;
DO $$
DECLARE broken BIGINT := platform_audit_verify_chain();
BEGIN
  IF broken IS DISTINCT FROM 3 THEN RAISE EXCEPTION 'P3 failed: expected the break at 3, got %', broken; END IF;
END $$;

-- a removed row (after putting row 3 back)
ALTER TABLE platform_audit_events DISABLE TRIGGER platform_audit_no_update_delete;
UPDATE platform_audit_events SET metadata = '{"n": 3}' WHERE chain_seq = 3;
DO $$ BEGIN
  IF platform_audit_verify_chain() IS NOT NULL THEN RAISE EXCEPTION 'P4a failed: restored chain does not verify'; END IF;
END $$;
DELETE FROM platform_audit_events WHERE chain_seq = 4;
ALTER TABLE platform_audit_events ENABLE TRIGGER platform_audit_no_update_delete;
DO $$
DECLARE broken BIGINT := platform_audit_verify_chain();
BEGIN
  IF broken IS DISTINCT FROM 5 THEN RAISE EXCEPTION 'P4 failed: expected the break at 5 after removing 4, got %', broken; END IF;
END $$;

-- two rows swapped: their positions exchanged, everything else kept
ALTER TABLE platform_audit_events DISABLE TRIGGER platform_audit_no_update_delete;
DELETE FROM platform_audit_events;
ALTER TABLE platform_audit_events ENABLE TRIGGER platform_audit_no_update_delete;
UPDATE platform_audit_chain_head SET last_seq = 0, last_hash = ''::bytea;
INSERT INTO platform_audit_events (action, resource_type, outcome)
  SELECT 'test.event.' || g, 'test', 'success' FROM generate_series(1, 5) g;
ALTER TABLE platform_audit_events DISABLE TRIGGER platform_audit_no_update_delete;
UPDATE platform_audit_events SET chain_seq = -2 WHERE chain_seq = 2;
UPDATE platform_audit_events SET chain_seq = 2 WHERE chain_seq = 3;
UPDATE platform_audit_events SET chain_seq = 3 WHERE chain_seq = -2;
ALTER TABLE platform_audit_events ENABLE TRIGGER platform_audit_no_update_delete;
DO $$
DECLARE broken BIGINT := platform_audit_verify_chain();
BEGIN
  IF broken IS DISTINCT FROM 2 THEN RAISE EXCEPTION 'P5 failed: expected the break at 2 after swapping 2 and 3, got %', broken; END IF;
  RAISE NOTICE 'ALL PLATFORM AUDIT TAMPER TESTS PASSED';
END $$;

ROLLBACK;
