-- Central IAM PostgreSQL DDL
-- 001: Schema and shared helper functions
-- Target: PostgreSQL 15+. Apply scripts in numeric order with psql -v ON_ERROR_STOP=1.

BEGIN;
SET LOCAL ROLE central_iam_owner;

CREATE SCHEMA IF NOT EXISTS central_iam AUTHORIZATION central_iam_owner;
REVOKE ALL ON SCHEMA central_iam FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE central_iam_owner IN SCHEMA central_iam REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;

-- Standard mutable-row metadata (DDD §5.1). Actor comes only from the
-- transaction-local app.actor_principal_id; clients never supply it.
CREATE OR REPLACE FUNCTION central_iam.set_updated_metadata()
RETURNS trigger LANGUAGE plpgsql
SET search_path = pg_catalog, central_iam
AS $$
DECLARE actor_text text;
BEGIN
  actor_text := NULLIF(current_setting('app.actor_principal_id', true), '');
  IF TG_OP = 'INSERT' THEN
    NEW.created_at := clock_timestamp();
    NEW.created_by := CASE WHEN actor_text IS NULL THEN NULL ELSE actor_text::uuid END;
    NEW.updated_at := NEW.created_at;
    NEW.updated_by := NEW.created_by;
    NEW.version := 1;
  ELSE
    NEW.updated_at := clock_timestamp();
    NEW.updated_by := CASE WHEN actor_text IS NULL THEN NULL ELSE actor_text::uuid END;
    NEW.version := OLD.version + 1;
    -- Creation provenance is immutable.
    NEW.created_at := OLD.created_at;
    NEW.created_by := OLD.created_by;
  END IF;
  RETURN NEW;
END $$;

-- Append-only guard for event tables.
CREATE OR REPLACE FUNCTION central_iam.prevent_mutation()
RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION '% rows are append-only', TG_TABLE_NAME USING ERRCODE = '42501';
END $$;

-- Tenant context for RLS. Missing or malformed context yields NULL, so
-- policies match no rows (fail closed).
CREATE OR REPLACE FUNCTION central_iam.current_tenant_id()
RETURNS uuid LANGUAGE plpgsql STABLE
SET search_path = pg_catalog
AS $$
DECLARE context_text text;
BEGIN
  context_text := NULLIF(current_setting('app.tenant_id', true), '');
  IF context_text IS NULL THEN
    RETURN NULL;
  END IF;
  BEGIN
    RETURN context_text::uuid;
  EXCEPTION WHEN invalid_text_representation THEN
    RETURN NULL;
  END;
END $$;

-- Migration history (written by app.ops.migrate). One row per applied DDL
-- script with its SHA-256, so edited or out-of-order scripts are refused.
CREATE TABLE IF NOT EXISTS central_iam.schema_migrations (
  filename text PRIMARY KEY CHECK (filename ~ '^[0-9]{3}_[a-z0-9_]+\.sql$'),
  checksum_sha256 char(64) NOT NULL CHECK (checksum_sha256 ~ '^[0-9a-f]{64}$'),
  applied_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  applied_by text NOT NULL DEFAULT session_user
);
CREATE TRIGGER trg_schema_migrations_append_only BEFORE UPDATE OR DELETE ON central_iam.schema_migrations
  FOR EACH ROW EXECUTE FUNCTION central_iam.prevent_mutation();

CREATE OR REPLACE FUNCTION central_iam.current_actor_principal_id()
RETURNS uuid LANGUAGE plpgsql STABLE
SET search_path = pg_catalog
AS $$
DECLARE context_text text;
BEGIN
  context_text := NULLIF(current_setting('app.actor_principal_id', true), '');
  IF context_text IS NULL THEN
    RETURN NULL;
  END IF;
  RETURN context_text::uuid;
END $$;

COMMIT;
