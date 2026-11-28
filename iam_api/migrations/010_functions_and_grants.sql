-- Central IAM PostgreSQL DDL
-- 010: Request-context, event-write and pre-tenant lookup functions; role grants
-- Target: PostgreSQL 15+. Apply scripts in numeric order with psql -v ON_ERROR_STOP=1.

BEGIN;
SET LOCAL ROLE central_iam_owner;

-- ---------------------------------------------------------------------------
-- 1. Request context. Sets transaction-local tenant/actor after the API has
--    authenticated and authorized the request (DDD §7). SET LOCAL semantics.
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION central_iam.set_request_context(
  p_tenant_id uuid,
  p_actor_principal_id uuid DEFAULT NULL)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, central_iam
AS $$
BEGIN
  IF p_tenant_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM central_iam.tenants WHERE id = p_tenant_id) THEN
    RAISE EXCEPTION 'tenant context references an unknown tenant' USING ERRCODE = 'P0002';
  END IF;
  IF p_actor_principal_id IS NOT NULL AND NOT EXISTS (
       SELECT 1 FROM central_iam.principals WHERE id = p_actor_principal_id AND status = 'ACTIVE') THEN
    RAISE EXCEPTION 'actor context references an unknown or inactive principal' USING ERRCODE = 'P0002';
  END IF;
  PERFORM set_config('app.tenant_id', coalesce(p_tenant_id::text, ''), true);
  PERFORM set_config('app.actor_principal_id', coalesce(p_actor_principal_id::text, ''), true);
END $$;

-- ---------------------------------------------------------------------------
-- 2. Event writes (ADR-027). Owned by the NOLOGIN audit-writer role. Actor and
--    tenant come from transaction context, never from parameters. Runs inside
--    the caller's transaction, so a failure rolls back the business change.
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION central_iam.record_audit_event(
  p_actor_type text,
  p_action text,
  p_resource_type text,
  p_resource_id uuid,
  p_outcome text,
  p_before_state jsonb DEFAULT NULL,
  p_after_state jsonb DEFAULT NULL,
  p_event_metadata jsonb DEFAULT '{}'::jsonb,
  p_request_id uuid DEFAULT NULL,
  p_correlation_id uuid DEFAULT NULL,
  p_source_ip inet DEFAULT NULL,
  p_user_agent text DEFAULT NULL,
  p_actor_reference text DEFAULT NULL)
RETURNS uuid
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, central_iam
AS $$
DECLARE
  v_actor uuid := central_iam.current_actor_principal_id();
  v_tenant uuid := central_iam.current_tenant_id();
  v_id uuid := gen_random_uuid();
  v_at timestamptz := clock_timestamp();
BEGIN
  IF p_actor_type IN ('SYSTEM','MIGRATION') THEN
    -- Only the release pipeline / bootstrap (a migrator login that is not also a
    -- runtime or worker member) may record system actors. Superusers fail this
    -- check by design, since they are members of every role.
    IF NOT pg_has_role(session_user, 'central_iam_migrator', 'MEMBER')
       OR pg_has_role(session_user, 'central_iam_runtime', 'MEMBER')
       OR pg_has_role(session_user, 'central_iam_worker', 'MEMBER') THEN
      RAISE EXCEPTION 'actor type % is not permitted for this caller', p_actor_type USING ERRCODE = '42501';
    END IF;
    IF p_actor_reference IS NULL THEN
      RAISE EXCEPTION 'actor_reference is required for % events', p_actor_type USING ERRCODE = '22023';
    END IF;
  ELSIF v_actor IS NULL THEN
    RAISE EXCEPTION 'authenticated actor context is required for % events', p_actor_type USING ERRCODE = '42501';
  END IF;

  INSERT INTO central_iam.audit_events (
    occurred_at, id, tenant_id, actor_principal_id, actor_type, actor_reference,
    action, resource_type, resource_id, outcome, request_id, correlation_id,
    source_ip, user_agent, before_state, after_state, event_metadata)
  VALUES (
    v_at, v_id, v_tenant,
    CASE WHEN p_actor_type IN ('SYSTEM','MIGRATION') THEN NULL ELSE v_actor END,
    p_actor_type, p_actor_reference,
    p_action, p_resource_type, p_resource_id, p_outcome, p_request_id, p_correlation_id,
    p_source_ip, left(p_user_agent, 512), p_before_state, p_after_state, coalesce(p_event_metadata, '{}'::jsonb));

  INSERT INTO central_iam.audit_export_outbox (occurred_at, audit_event_id, destination)
  VALUES (v_at, v_id, 'SIEM');

  RETURN v_id;
END $$;

-- Authentication events happen before an actor context exists (e.g. login), so
-- the subject principal is a parameter. Tenant still comes from context (NULL
-- when tenant resolution failed).
CREATE OR REPLACE FUNCTION central_iam.record_auth_event(
  p_event_type text,
  p_outcome text,
  p_failure_code text DEFAULT NULL,
  p_principal_id uuid DEFAULT NULL,
  p_identity_provider_id uuid DEFAULT NULL,
  p_application_id uuid DEFAULT NULL,
  p_assurance_level text DEFAULT NULL,
  p_event_metadata jsonb DEFAULT '{}'::jsonb,
  p_request_id uuid DEFAULT NULL,
  p_correlation_id uuid DEFAULT NULL,
  p_source_ip inet DEFAULT NULL,
  p_user_agent text DEFAULT NULL)
RETURNS uuid
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, central_iam
AS $$
DECLARE v_id uuid := gen_random_uuid();
BEGIN
  INSERT INTO central_iam.auth_events (
    occurred_at, id, tenant_id, principal_id, identity_provider_id, application_id,
    event_type, outcome, failure_code, assurance_level, request_id, correlation_id,
    source_ip, user_agent, event_metadata)
  VALUES (
    clock_timestamp(), v_id, central_iam.current_tenant_id(), p_principal_id, p_identity_provider_id, p_application_id,
    p_event_type, p_outcome, p_failure_code, p_assurance_level, p_request_id, p_correlation_id,
    p_source_ip, left(p_user_agent, 512), coalesce(p_event_metadata, '{}'::jsonb));
  RETURN v_id;
END $$;

-- ---------------------------------------------------------------------------
-- 3. Pre-tenant lookups (DDD §7). Owned by the NOLOGIN BYPASSRLS resolver role.
--    Each returns only the identifiers needed to establish tenant context.
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION central_iam.resolve_tenant_by_key(p_tenant_key text)
RETURNS TABLE (tenant_id uuid, tenant_status text)
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, central_iam
AS $$
  SELECT t.id, t.status::text FROM central_iam.tenants t WHERE t.tenant_key = lower(p_tenant_key);
$$;

CREATE OR REPLACE FUNCTION central_iam.resolve_tenant_by_verified_domain(p_domain text)
RETURNS TABLE (tenant_id uuid, tenant_status text)
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, central_iam
AS $$
  SELECT t.id, t.status::text
    FROM central_iam.tenant_domains d
    JOIN central_iam.tenants t ON t.id = d.tenant_id
   WHERE d.domain = lower(p_domain) AND d.verification_status = 'VERIFIED';
$$;

CREATE OR REPLACE FUNCTION central_iam.resolve_identity_provider_by_issuer(p_issuer text)
RETURNS TABLE (tenant_id uuid, identity_provider_id uuid, provider_status text)
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, central_iam
AS $$
  SELECT p.tenant_id, p.id, p.status::text
    FROM central_iam.identity_providers p
   WHERE p.issuer = p_issuer AND p.status <> 'RETIRED';
$$;

CREATE OR REPLACE FUNCTION central_iam.resolve_tenant_by_sso_cookie(p_cookie_digest bytea)
RETURNS TABLE (tenant_id uuid, sso_session_id uuid)
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, central_iam
AS $$
  SELECT s.tenant_id, s.id FROM central_iam.sso_sessions s
   WHERE s.cookie_digest = p_cookie_digest AND s.status = 'ACTIVE';
$$;

CREATE OR REPLACE FUNCTION central_iam.resolve_tenant_by_authorization_code(p_code_digest bytea)
RETURNS TABLE (tenant_id uuid, application_id uuid)
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, central_iam
AS $$
  SELECT c.tenant_id, c.application_id FROM central_iam.authorization_codes c WHERE c.code_digest = p_code_digest;
$$;

CREATE OR REPLACE FUNCTION central_iam.resolve_tenant_by_refresh_token(p_token_digest bytea)
RETURNS TABLE (tenant_id uuid, family_id uuid)
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, central_iam
AS $$
  SELECT r.tenant_id, r.family_id FROM central_iam.refresh_tokens r WHERE r.token_digest = p_token_digest;
$$;

CREATE OR REPLACE FUNCTION central_iam.resolve_tenant_by_sid(p_sid text)
RETURNS TABLE (tenant_id uuid, sso_session_id uuid)
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, central_iam
AS $$
  SELECT s.tenant_id, s.id FROM central_iam.sso_sessions s WHERE s.sid = p_sid;
$$;

-- ---------------------------------------------------------------------------
-- 4. Ownership of SECURITY DEFINER functions. The owner role temporarily
--    grants CREATE so the new owners can receive the functions, then revokes it.
-- ---------------------------------------------------------------------------
GRANT USAGE, CREATE ON SCHEMA central_iam TO central_iam_audit_writer, central_iam_tenant_resolver;

GRANT INSERT ON central_iam.auth_events, central_iam.audit_events, central_iam.audit_export_outbox TO central_iam_audit_writer;
ALTER FUNCTION central_iam.record_audit_event(text, text, text, uuid, text, jsonb, jsonb, jsonb, uuid, uuid, inet, text, text) OWNER TO central_iam_audit_writer;
ALTER FUNCTION central_iam.record_auth_event(text, text, text, uuid, uuid, uuid, text, jsonb, uuid, uuid, inet, text) OWNER TO central_iam_audit_writer;
GRANT EXECUTE ON FUNCTION central_iam.current_tenant_id(), central_iam.current_actor_principal_id() TO central_iam_audit_writer;

GRANT SELECT ON central_iam.tenants, central_iam.tenant_domains, central_iam.identity_providers,
                central_iam.sso_sessions, central_iam.authorization_codes, central_iam.refresh_tokens
  TO central_iam_tenant_resolver;
ALTER FUNCTION central_iam.resolve_tenant_by_key(text) OWNER TO central_iam_tenant_resolver;
ALTER FUNCTION central_iam.resolve_tenant_by_verified_domain(text) OWNER TO central_iam_tenant_resolver;
ALTER FUNCTION central_iam.resolve_identity_provider_by_issuer(text) OWNER TO central_iam_tenant_resolver;
ALTER FUNCTION central_iam.resolve_tenant_by_sso_cookie(bytea) OWNER TO central_iam_tenant_resolver;
ALTER FUNCTION central_iam.resolve_tenant_by_authorization_code(bytea) OWNER TO central_iam_tenant_resolver;
ALTER FUNCTION central_iam.resolve_tenant_by_refresh_token(bytea) OWNER TO central_iam_tenant_resolver;
ALTER FUNCTION central_iam.resolve_tenant_by_sid(text) OWNER TO central_iam_tenant_resolver;

REVOKE CREATE ON SCHEMA central_iam FROM central_iam_audit_writer, central_iam_tenant_resolver;

-- ---------------------------------------------------------------------------
-- 5. Grants. Nothing is granted to PUBLIC.
-- ---------------------------------------------------------------------------
REVOKE ALL ON ALL TABLES IN SCHEMA central_iam FROM PUBLIC;
REVOKE EXECUTE ON ALL FUNCTIONS IN SCHEMA central_iam FROM PUBLIC;

GRANT USAGE ON SCHEMA central_iam TO
  central_iam_runtime, central_iam_worker, central_iam_audit_reader,
  central_iam_export_worker, central_iam_partition_manager;

-- Runtime (API pods): least-privilege DML. No DELETE except removable config rows,
-- no TRUNCATE, no direct event/outbox writes, no admin_approvals until a policy exists.
GRANT SELECT, INSERT, UPDATE ON
  central_iam.tenants, central_iam.tenant_domains, central_iam.tenant_policies, central_iam.principals,
  central_iam.identity_providers, central_iam.external_identities, central_iam.tenant_memberships,
  central_iam.applications, central_iam.application_redirect_uris, central_iam.application_credentials,
  central_iam.application_tenant_access, central_iam.application_user_assignments,
  central_iam.api_resources, central_iam.oauth_scopes,
  central_iam.application_resource_grants, central_iam.application_scope_grants,
  central_iam.sso_sessions, central_iam.application_sessions, central_iam.authorization_codes,
  central_iam.refresh_token_families, central_iam.refresh_tokens, central_iam.logout_notifications,
  central_iam.signing_keys, central_iam.platform_admin_assignments
  TO central_iam_runtime;
GRANT DELETE ON central_iam.application_redirect_uris TO central_iam_runtime;
GRANT SELECT, INSERT ON central_iam.key_rotation_events TO central_iam_runtime;
GRANT EXECUTE ON FUNCTION
  central_iam.current_tenant_id(), central_iam.current_actor_principal_id(),
  central_iam.set_request_context(uuid, uuid),
  central_iam.record_audit_event(text, text, text, uuid, text, jsonb, jsonb, jsonb, uuid, uuid, inet, text, text),
  central_iam.record_auth_event(text, text, text, uuid, uuid, uuid, text, jsonb, uuid, uuid, inet, text),
  central_iam.resolve_tenant_by_key(text), central_iam.resolve_tenant_by_verified_domain(text),
  central_iam.resolve_identity_provider_by_issuer(text), central_iam.resolve_tenant_by_sso_cookie(bytea),
  central_iam.resolve_tenant_by_authorization_code(bytea), central_iam.resolve_tenant_by_refresh_token(bytea),
  central_iam.resolve_tenant_by_sid(text)
  TO central_iam_runtime;

-- Workers (logout delivery, expiry cleanup). Same RLS as runtime: they iterate
-- tenants (global) and set tenant context per tenant. No BYPASSRLS.
GRANT SELECT ON central_iam.tenants, central_iam.applications, central_iam.principals,
                central_iam.sso_sessions, central_iam.application_sessions, central_iam.signing_keys
  TO central_iam_worker;
GRANT SELECT, UPDATE, DELETE ON central_iam.logout_notifications TO central_iam_worker;
GRANT SELECT, UPDATE ON central_iam.sso_sessions, central_iam.application_sessions,
                        central_iam.refresh_token_families, central_iam.refresh_tokens
  TO central_iam_worker;
GRANT SELECT, DELETE ON central_iam.authorization_codes TO central_iam_worker;
GRANT EXECUTE ON FUNCTION central_iam.current_tenant_id(), central_iam.current_actor_principal_id(),
                          central_iam.set_request_context(uuid, uuid),
                          central_iam.record_auth_event(text, text, text, uuid, uuid, uuid, text, jsonb, uuid, uuid, inet, text)
  TO central_iam_worker;

-- Audit reader: read-only events.
GRANT SELECT ON central_iam.auth_events, central_iam.audit_events, central_iam.key_rotation_events TO central_iam_audit_reader;

-- Export worker: read events, update delivery state only, purge delivered rows.
GRANT SELECT ON central_iam.audit_events TO central_iam_export_worker;
GRANT SELECT, DELETE ON central_iam.audit_export_outbox TO central_iam_export_worker;
GRANT UPDATE (delivery_status, attempt_count, next_attempt_at, delivered_at, last_error_code)
  ON central_iam.audit_export_outbox TO central_iam_export_worker;

-- Partition manager: create partitions and monitor runway. Detach/drop is an
-- approved owner-level maintenance operation, not granted here.
GRANT EXECUTE ON FUNCTION central_iam.ensure_event_partitions(integer),
                          central_iam.create_event_partitions(date, date),
                          central_iam.event_partition_runway_days()
  TO central_iam_partition_manager;
GRANT EXECUTE ON FUNCTION central_iam.event_partition_runway_days() TO central_iam_runtime;

COMMIT;
