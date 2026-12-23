-- 015_mfa_policy_for_products.sql
-- Stage 4a, F3 (Stage 3 review F3, contract section 16 G-8). Requires 011; replaces the function
-- that 014's oidc_record_live() calls, so it applies to every record from now on.
--
-- A service session is usable for products only while the routes would treat it as full
-- (apps/api/src/http/guards.ts, effectiveSession()). A user who must have a second factor, by
-- the organisation's policy or for this account alone after an owner recovery, and has none, is
-- enroll_only: authorization goes to enrollment, and now refresh and userinfo give nothing
-- either, since every code, token, grant and library session is live only while this is true.
-- The rest is as in 011.

CREATE OR REPLACE FUNCTION oidc_service_session_usable(p_session_id UUID) RETURNS BOOLEAN
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, public AS $$
DECLARE s public.sessions%ROWTYPE; prev TEXT; ok BOOLEAN;
BEGIN
  IF p_session_id IS NULL THEN RETURN FALSE; END IF;
  SELECT * INTO s FROM public.sessions WHERE id = p_session_id;
  IF NOT FOUND OR s.revoked_at IS NOT NULL OR s.idle_expires_at <= now() OR s.absolute_expires_at <= now()
     OR s.scope <> 'full' THEN
    RETURN FALSE;
  END IF;
  prev := current_setting('app.tenant_id', true);
  PERFORM set_config('app.tenant_id', s.tenant_id::text, true);
  SELECT EXISTS (
    SELECT 1 FROM public.tenants t JOIN public.users u ON u.tenant_id = t.id
     WHERE t.id = s.tenant_id AND t.status = 'active'
       AND u.id = s.user_id AND u.status = 'active' AND u.password_reset_required_at IS NULL
       AND CASE WHEN EXISTS (SELECT 1 FROM public.mfa_enrollments m
                              WHERE m.tenant_id = u.tenant_id AND m.user_id = u.id AND m.confirmed_at IS NOT NULL)
                -- The user has a second factor: the session must have been signed in with it.
                THEN s.mfa_verified_at IS NOT NULL
                -- The user has none: it must not be required of them.
                ELSE NOT COALESCE((SELECT p.mfa_required FROM public.tenant_policies p WHERE p.tenant_id = u.tenant_id), TRUE)
                     AND u.mfa_enrollment_required_at IS NULL
           END
  ) INTO ok;
  PERFORM set_config('app.tenant_id', coalesce(prev, ''), true);
  RETURN ok;
END $$;
