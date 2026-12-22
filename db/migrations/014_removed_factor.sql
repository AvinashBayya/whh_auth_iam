-- 014_removed_factor.sql
-- Stage 4a, F4 (Stage 3 review F4, contract section 16 G-9). Requires 011.
--
-- The library keeps the acr and amr of a sign-in in its session record and in each code and
-- refresh token made from it, and a refreshed ID token repeats them. A record made with a second
-- factor (acr urn:whh:acr:mfa) is now live only while its service session still has one
-- (sessions.mfa_verified_at). Removing the factor (DELETE /me/mfa) clears that on the session that
-- removed it and ends the user's other sessions, so the next refresh fails, and the next sign-in
-- to a product goes through the pages again and says what the session has now. The rest is as
-- in 011.

CREATE OR REPLACE FUNCTION oidc_record_live(r public.oidc_records) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, public AS $$
DECLARE g public.oidc_records%ROWTYPE; sid UUID;
BEGIN
  IF r.expires_at <= now() THEN RETURN FALSE; END IF;
  IF r.kind = 'Interaction' THEN RETURN TRUE; END IF;
  IF r.kind = 'Session' AND (r.payload->>'accountId') IS NULL THEN RETURN TRUE; END IF;
  IF r.kind IN ('Session', 'Grant') THEN
    sid := r.session_id;
  ELSE
    -- A code or a token: its grant must be live.
    SELECT * INTO g FROM public.oidc_records WHERE kind = 'Grant' AND id_hash = r.grant_hash;
    IF NOT FOUND OR g.expires_at <= now() THEN RETURN FALSE; END IF;
    sid := g.session_id;
  END IF;
  IF r.payload->>'acr' = 'urn:whh:acr:mfa'
     AND NOT EXISTS (SELECT 1 FROM public.sessions s WHERE s.id = sid AND s.mfa_verified_at IS NOT NULL) THEN
    RETURN FALSE;
  END IF;
  RETURN public.oidc_service_session_usable(sid);
END $$;
