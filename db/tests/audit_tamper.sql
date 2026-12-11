-- audit_tamper.sql — proves audit_verify_chain() catches an edited row.
-- Run as the migration owner. The owner of a table can switch off its guard trigger and its forced
-- row level security, which is exactly the kind of privileged tampering the hash chain exists to
-- expose. Everything, including those switches, is rolled back at the end.
BEGIN;

INSERT INTO tenants (id, slug, name, status) VALUES
  ('cccccccc-cccc-cccc-cccc-cccccccccccc','tenant-c','C','active');
SELECT set_config('app.tenant_id','cccccccc-cccc-cccc-cccc-cccccccccccc', true);

SET LOCAL ROLE iam_app;
INSERT INTO audit_events (tenant_id, action, resource_type, outcome)
  SELECT 'cccccccc-cccc-cccc-cccc-cccccccccccc', 'test.event.' || g, 'test', 'success' FROM generate_series(1, 5) g;
DO $$ BEGIN
  IF audit_verify_chain() IS NOT NULL THEN RAISE EXCEPTION 'A1 failed: untouched chain does not verify'; END IF;
END $$;
RESET ROLE;

-- privileged tampering: switch the guards off, edit event 3, switch them back on
ALTER TABLE audit_events DISABLE TRIGGER audit_no_update_delete;
ALTER TABLE audit_events NO FORCE ROW LEVEL SECURITY;
UPDATE audit_events SET action = 'tampered' WHERE chain_seq = 3;
ALTER TABLE audit_events FORCE ROW LEVEL SECURITY;
ALTER TABLE audit_events ENABLE TRIGGER audit_no_update_delete;

SET LOCAL ROLE iam_app;
DO $$
DECLARE broken BIGINT := audit_verify_chain();
BEGIN
  IF broken IS DISTINCT FROM 3 THEN RAISE EXCEPTION 'A2 failed: expected the break at 3, got %', broken; END IF;
END $$;
RESET ROLE;

-- deleting an event is caught as well (the next event no longer follows its predecessor)
ALTER TABLE audit_events DISABLE TRIGGER audit_no_update_delete;
ALTER TABLE audit_events NO FORCE ROW LEVEL SECURITY;
UPDATE audit_events SET action = 'test.event.3' WHERE chain_seq = 3;
DELETE FROM audit_events WHERE chain_seq = 4;
ALTER TABLE audit_events FORCE ROW LEVEL SECURITY;
ALTER TABLE audit_events ENABLE TRIGGER audit_no_update_delete;

SET LOCAL ROLE iam_app;
DO $$
DECLARE broken BIGINT := audit_verify_chain();
BEGIN
  IF broken IS DISTINCT FROM 5 THEN RAISE EXCEPTION 'A3 failed: expected the break at 5 after deleting 4, got %', broken; END IF;
  RAISE NOTICE 'ALL AUDIT TAMPER TESTS PASSED';
END $$;

ROLLBACK;
