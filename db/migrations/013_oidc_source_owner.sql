-- 013_oidc_source_owner.sql
-- Stage 3, build item 9: the audit of the protocol (docs/api/stage-3-contract.md sections 2.12
-- and 4; decision 104). Requires 011.
--
-- A refused code exchange, refresh or userinfo call is written to the organisation's chain when
-- the code or token can be attributed to one. A refused code or token is often one that no
-- longer works (its session ended, it expired, it was used), and oidc_record_find() returns live
-- records only. This function says whose a code or token is, whether or not it still works, and
-- nothing else: never the payload. The caller has the code or token itself and hashes it, as the
-- storage adapter does; the hash alone finds nothing.

CREATE FUNCTION oidc_source_owner(p_kind TEXT, p_id_hash BYTEA)
RETURNS TABLE (tenant_id UUID, user_id UUID, session_id UUID, client_id TEXT, expired BOOLEAN, live BOOLEAN)
LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, public AS $$
  SELECT r.tenant_id, r.user_id, r.session_id, r.payload->>'clientId', r.expires_at <= now(), public.oidc_record_live(r)
    FROM public.oidc_records r
   WHERE r.kind = p_kind AND r.kind IN ('AuthorizationCode', 'AccessToken', 'RefreshToken') AND r.id_hash = p_id_hash;
$$;

REVOKE ALL ON FUNCTION oidc_source_owner(TEXT, BYTEA) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION oidc_source_owner(TEXT, BYTEA) TO iam_app;
