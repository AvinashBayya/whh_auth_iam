-- 016_replaced_session.sql
-- Stage 4a, F1 (Stage 3 review F1, contract section 16 G-6). Requires 011.
--
-- (a) When the sign-in pages make a new service session in a browser that holds one, the held one
--     is ended in the same transaction (apps/api/src/db/sessions.ts, endReplacedSession()). Every
--     library record that belongs to it ends with it (section 2.4), among them the library's own
--     session for that browser, to which the sign-in in progress belongs. When the held session
--     was the same person's, oidc_sessions_move() moves the library's sessions to the new service
--     session first, in that transaction, so the sign-in in progress finishes and no product grant
--     moves: each grant stays with the session that made it, and ends with it.
-- (b) A confirmed sign-out ends the service session behind the library session it signs out, as
--     well as the one the browser's cookie names. oidc_session_owner() says which one that is,
--     for the library session the browser names. The caller has the library session's identifier
--     and hashes it, as the storage adapter does; the hash alone finds nothing.

CREATE FUNCTION oidc_sessions_move(p_from UUID, p_to UUID) RETURNS INTEGER
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, public AS $$
DECLARE f public.sessions%ROWTYPE; t public.sessions%ROWTYPE; n INTEGER;
BEGIN
  SELECT * INTO f FROM public.sessions WHERE id = p_from;
  SELECT * INTO t FROM public.sessions WHERE id = p_to;
  -- Only between two sessions of the same person, in the organisation of the caller's transaction.
  IF f.id IS NULL OR t.id IS NULL OR f.tenant_id <> t.tenant_id OR f.user_id <> t.user_id
     OR f.tenant_id::text IS DISTINCT FROM current_setting('app.tenant_id', true) THEN
    RETURN 0;
  END IF;
  UPDATE public.oidc_records SET session_id = p_to WHERE kind = 'Session' AND session_id = p_from;
  GET DIAGNOSTICS n = ROW_COUNT;
  RETURN n;
END $$;

CREATE FUNCTION oidc_session_owner(p_id_hash BYTEA)
RETURNS TABLE (tenant_id UUID, user_id UUID, session_id UUID)
LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, public AS $$
  SELECT r.tenant_id, r.user_id, r.session_id FROM public.oidc_records r
   WHERE r.kind = 'Session' AND r.id_hash = p_id_hash AND r.session_id IS NOT NULL;
$$;

REVOKE ALL ON FUNCTION oidc_sessions_move(UUID, UUID), oidc_session_owner(BYTEA) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION oidc_sessions_move(UUID, UUID), oidc_session_owner(BYTEA) TO iam_app;
