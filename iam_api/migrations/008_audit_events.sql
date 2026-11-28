-- Central IAM PostgreSQL DDL
-- 008: Partitioned authentication/audit events, export outbox and partition runway
-- Target: PostgreSQL 15+. Apply scripts in numeric order with psql -v ON_ERROR_STOP=1.
--
-- Events are written only through central_iam.record_audit_event() and
-- central_iam.record_auth_event() (010). Runtime roles have no direct write
-- privilege on these tables (ADR-027).

BEGIN;
SET LOCAL ROLE central_iam_owner;

CREATE TABLE central_iam.auth_events (
  occurred_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  id uuid NOT NULL DEFAULT gen_random_uuid(),
  tenant_id uuid NULL,
  principal_id uuid NULL,
  identity_provider_id uuid NULL,
  application_id uuid NULL,
  event_type varchar(80) NOT NULL,
  outcome varchar(16) NOT NULL CHECK (outcome IN ('SUCCESS','FAILURE','DENIED')),
  failure_code varchar(100) NULL,
  assurance_level varchar(32) NULL
    CHECK (assurance_level IS NULL OR assurance_level IN ('UNKNOWN','SINGLE_FACTOR','MFA','PHISHING_RESISTANT_MFA')),
  request_id uuid NULL,
  correlation_id uuid NULL,
  source_ip inet NULL,
  user_agent varchar(512) NULL,
  event_metadata jsonb NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(event_metadata) = 'object'),
  PRIMARY KEY (occurred_at, id)
) PARTITION BY RANGE (occurred_at);

CREATE TABLE central_iam.audit_events (
  occurred_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  id uuid NOT NULL DEFAULT gen_random_uuid(),
  tenant_id uuid NULL,
  actor_principal_id uuid NULL,
  actor_type varchar(20) NOT NULL CHECK (actor_type IN ('USER','PLATFORM_ADMIN','SERVICE','SYSTEM','MIGRATION')),
  actor_reference varchar(255) NULL,
  action varchar(150) NOT NULL,
  resource_type varchar(100) NOT NULL,
  resource_id uuid NULL,
  outcome varchar(16) NOT NULL CHECK (outcome IN ('SUCCESS','FAILURE','DENIED')),
  request_id uuid NULL,
  correlation_id uuid NULL,
  source_ip inet NULL,
  user_agent varchar(512) NULL,
  before_state jsonb NULL CHECK (before_state IS NULL OR jsonb_typeof(before_state) = 'object'),
  after_state jsonb NULL CHECK (after_state IS NULL OR jsonb_typeof(after_state) = 'object'),
  event_metadata jsonb NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(event_metadata) = 'object'),
  PRIMARY KEY (occurred_at, id),
  CONSTRAINT ck_audit_actor_presence CHECK (
       (actor_type IN ('USER','PLATFORM_ADMIN','SERVICE') AND actor_principal_id IS NOT NULL)
    OR (actor_type IN ('SYSTEM','MIGRATION') AND actor_reference IS NOT NULL))
) PARTITION BY RANGE (occurred_at);

CREATE INDEX ix_auth_events_tenant_time ON central_iam.auth_events(tenant_id, occurred_at DESC);
CREATE INDEX ix_auth_events_principal_time ON central_iam.auth_events(principal_id, occurred_at DESC);
CREATE INDEX ix_auth_events_correlation ON central_iam.auth_events(correlation_id) WHERE correlation_id IS NOT NULL;
CREATE INDEX ix_audit_events_tenant_time ON central_iam.audit_events(tenant_id, occurred_at DESC);
CREATE INDEX ix_audit_events_actor_time ON central_iam.audit_events(actor_principal_id, occurred_at DESC);
CREATE INDEX ix_audit_events_resource_time ON central_iam.audit_events(resource_type, resource_id, occurred_at DESC);
CREATE INDEX ix_audit_events_request ON central_iam.audit_events(request_id) WHERE request_id IS NOT NULL;
CREATE INDEX ix_audit_events_correlation ON central_iam.audit_events(correlation_id) WHERE correlation_id IS NOT NULL;

CREATE TRIGGER trg_audit_events_append_only BEFORE UPDATE OR DELETE ON central_iam.audit_events
  FOR EACH ROW EXECUTE FUNCTION central_iam.prevent_mutation();
CREATE TRIGGER trg_auth_events_append_only BEFORE UPDATE OR DELETE ON central_iam.auth_events
  FOR EACH ROW EXECUTE FUNCTION central_iam.prevent_mutation();

-- Reliable asynchronous SIEM/archive delivery. The event itself remains authoritative.
-- Before a partition is detached, its outbox rows must be DELIVERED and removed (ADR-028).
CREATE TABLE central_iam.audit_export_outbox (
  occurred_at timestamptz NOT NULL,
  audit_event_id uuid NOT NULL,
  destination varchar(80) NOT NULL,
  delivery_status varchar(16) NOT NULL DEFAULT 'PENDING' CHECK (delivery_status IN ('PENDING','DELIVERED','RETRY','DEAD_LETTER')),
  attempt_count integer NOT NULL DEFAULT 0 CHECK (attempt_count >= 0),
  next_attempt_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  delivered_at timestamptz NULL,
  last_error_code varchar(100) NULL,
  PRIMARY KEY (occurred_at, audit_event_id, destination),
  CONSTRAINT fk_audit_outbox_event FOREIGN KEY (occurred_at, audit_event_id)
    REFERENCES central_iam.audit_events(occurred_at, id) ON DELETE RESTRICT,
  CONSTRAINT ck_audit_outbox_delivered CHECK (delivery_status <> 'DELIVERED' OR delivered_at IS NOT NULL)
);
CREATE INDEX ix_audit_outbox_pending ON central_iam.audit_export_outbox(next_attempt_at) WHERE delivery_status IN ('PENDING','RETRY');

-- Partition management (ADR-028). Idempotent: creates any missing monthly
-- partitions for both event tables between p_from and p_to (month starts, UTC).
CREATE OR REPLACE FUNCTION central_iam.create_event_partitions(p_from date, p_to date)
RETURNS integer
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, central_iam
AS $$
DECLARE
  m date;
  t text;
  part text;
  created integer := 0;
BEGIN
  IF p_from IS NULL OR p_to IS NULL OR p_to < p_from THEN
    RAISE EXCEPTION 'invalid partition range' USING ERRCODE = '22023';
  END IF;
  IF p_to > (date_trunc('month', clock_timestamp() AT TIME ZONE 'UTC') + interval '36 months')::date THEN
    RAISE EXCEPTION 'partition range too far ahead' USING ERRCODE = '22023';
  END IF;
  m := date_trunc('month', p_from)::date;
  WHILE m <= p_to LOOP
    FOREACH t IN ARRAY ARRAY['auth_events','audit_events'] LOOP
      part := format('%s_%s', t, to_char(m, 'YYYY_MM'));
      IF to_regclass(format('central_iam.%I', part)) IS NULL THEN
        EXECUTE format(
          'CREATE TABLE central_iam.%I PARTITION OF central_iam.%I FOR VALUES FROM (%L) TO (%L)',
          part, t,
          (m::timestamp AT TIME ZONE 'UTC'),
          ((m + interval '1 month')::timestamp AT TIME ZONE 'UTC'));
        created := created + 1;
      END IF;
    END LOOP;
    m := (m + interval '1 month')::date;
  END LOOP;
  RETURN created;
END $$;

-- Called daily by the maintenance job: keep at least p_months_ahead months of future partitions.
CREATE OR REPLACE FUNCTION central_iam.ensure_event_partitions(p_months_ahead integer DEFAULT 3)
RETURNS integer
LANGUAGE sql
SECURITY DEFINER
SET search_path = pg_catalog, central_iam
AS $$
  SELECT central_iam.create_event_partitions(
    date_trunc('month', clock_timestamp() AT TIME ZONE 'UTC')::date,
    (date_trunc('month', clock_timestamp() AT TIME ZONE 'UTC') + make_interval(months => greatest(p_months_ahead, 1)))::date);
$$;

-- Runway monitoring: months of partitions available after the current month.
CREATE OR REPLACE FUNCTION central_iam.event_partition_runway_days()
RETURNS integer
LANGUAGE sql STABLE
SECURITY DEFINER
SET search_path = pg_catalog, central_iam
AS $$
  SELECT coalesce(min(last_day) - (clock_timestamp() AT TIME ZONE 'UTC')::date, -1)::integer
  FROM (
    SELECT parent.relname,
           max((regexp_match(pg_get_expr(child.relpartbound, child.oid), 'TO \(''([^'']+)''\)'))[1]::timestamptz AT TIME ZONE 'UTC')::date AS last_day
    FROM pg_inherits i
    JOIN pg_class parent ON parent.oid = i.inhparent
    JOIN pg_class child ON child.oid = i.inhrelid
    JOIN pg_namespace n ON n.oid = parent.relnamespace
    WHERE n.nspname = 'central_iam' AND parent.relname IN ('auth_events','audit_events')
    GROUP BY parent.relname
  ) s;
$$;

-- Baseline runway: November 2026 through December 2027 (>= 12 months at go-live).
SELECT central_iam.create_event_partitions(DATE '2026-11-01', DATE '2027-12-01');

COMMIT;
