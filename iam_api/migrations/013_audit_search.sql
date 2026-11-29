-- Central IAM PostgreSQL DDL
-- 013: Admin audit search through a function owned by the audit reader (ADR-037)
-- Target: PostgreSQL 15+. Forward script: apply with app.ops.migrate.
--
-- REQUIRES A DBA-LEVEL CONNECTION (like 000): it grants role membership, which
-- central_iam_migrator cannot do. Locally apply_ddl.sh already connects as the
-- superuser.
--
-- The runtime role still has no privilege on event tables. It may only call
-- search_audit_events(), which runs as the NOLOGIN audit reader, uses a fixed
-- query, and refuses callers that are not active platform administrators.

BEGIN;

-- Ownership hand-over needs membership in the new owner (as 000 does for the
-- audit writer and tenant resolver). Run before switching to the owner role.
GRANT central_iam_audit_reader TO central_iam_owner;

SET LOCAL ROLE central_iam_owner;

-- The guard reads platform-admin assignments (no other new access).
GRANT SELECT ON central_iam.platform_admin_assignments TO central_iam_audit_reader;

CREATE OR REPLACE FUNCTION central_iam.search_audit_events(
  p_from timestamptz,
  p_to timestamptz,
  p_limit integer,
  p_tenant_id uuid DEFAULT NULL,
  p_actor_principal_id uuid DEFAULT NULL,
  p_action text DEFAULT NULL,
  p_resource_type text DEFAULT NULL,
  p_resource_id uuid DEFAULT NULL,
  p_outcome text DEFAULT NULL,
  p_correlation_id uuid DEFAULT NULL,
  p_after_occurred_at timestamptz DEFAULT NULL,
  p_after_id uuid DEFAULT NULL)
RETURNS TABLE (
  occurred_at timestamptz,
  id uuid,
  tenant_id uuid,
  actor_principal_id uuid,
  actor_type varchar,
  actor_reference varchar,
  action varchar,
  resource_type varchar,
  resource_id uuid,
  outcome varchar,
  correlation_id uuid,
  source_ip inet,
  user_agent varchar,
  before_state jsonb,
  after_state jsonb,
  event_metadata jsonb)
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, central_iam
AS $$
DECLARE
  actor uuid := NULLIF(current_setting('app.actor_principal_id', true), '')::uuid;
BEGIN
  -- Defence in depth: only an active platform administrator may search (ADR-029).
  IF actor IS NULL OR NOT EXISTS (
       SELECT 1 FROM central_iam.platform_admin_assignments a
        WHERE a.principal_id = actor AND a.status = 'ACTIVE'
          AND (a.expires_at IS NULL OR a.expires_at > now())) THEN
    RAISE EXCEPTION 'audit search requires an active platform administrator'
      USING ERRCODE = '42501';
  END IF;
  IF p_from IS NULL OR p_to IS NULL OR p_to <= p_from OR p_to - p_from > interval '93 days' THEN
    RAISE EXCEPTION 'audit search needs a time window of at most 93 days' USING ERRCODE = '22023';
  END IF;
  IF p_limit IS NULL OR p_limit < 1 OR p_limit > 200 THEN
    RAISE EXCEPTION 'audit search page size must be 1-200' USING ERRCODE = '22023';
  END IF;
  IF (p_after_occurred_at IS NULL) <> (p_after_id IS NULL) THEN
    RAISE EXCEPTION 'audit search cursor is incomplete' USING ERRCODE = '22023';
  END IF;

  RETURN QUERY
    SELECT e.occurred_at, e.id, e.tenant_id, e.actor_principal_id, e.actor_type,
           e.actor_reference, e.action, e.resource_type, e.resource_id, e.outcome,
           e.correlation_id, e.source_ip, e.user_agent, e.before_state, e.after_state,
           e.event_metadata
      FROM central_iam.audit_events e
     WHERE e.occurred_at >= p_from AND e.occurred_at < p_to
       AND (p_tenant_id IS NULL OR e.tenant_id = p_tenant_id)
       AND (p_actor_principal_id IS NULL OR e.actor_principal_id = p_actor_principal_id)
       AND (p_action IS NULL OR e.action = p_action)
       AND (p_resource_type IS NULL OR e.resource_type = p_resource_type)
       AND (p_resource_id IS NULL OR e.resource_id = p_resource_id)
       AND (p_outcome IS NULL OR e.outcome = p_outcome)
       AND (p_correlation_id IS NULL OR e.correlation_id = p_correlation_id)
       AND (p_after_occurred_at IS NULL OR (e.occurred_at, e.id) < (p_after_occurred_at, p_after_id))
     ORDER BY e.occurred_at DESC, e.id DESC
     LIMIT p_limit;
END $$;

-- Hand the function to the reader (it needs CREATE on the schema to receive it).
GRANT USAGE, CREATE ON SCHEMA central_iam TO central_iam_audit_reader;
ALTER FUNCTION central_iam.search_audit_events(timestamptz, timestamptz, integer, uuid, uuid, text, text, uuid, text, uuid, timestamptz, uuid)
  OWNER TO central_iam_audit_reader;
REVOKE CREATE ON SCHEMA central_iam FROM central_iam_audit_reader;

REVOKE EXECUTE ON FUNCTION central_iam.search_audit_events(timestamptz, timestamptz, integer, uuid, uuid, text, text, uuid, text, uuid, timestamptz, uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION central_iam.search_audit_events(timestamptz, timestamptz, integer, uuid, uuid, text, text, uuid, text, uuid, timestamptz, uuid) TO central_iam_runtime;

COMMIT;
