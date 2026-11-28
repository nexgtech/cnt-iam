-- Central IAM PostgreSQL DDL
-- 000: Database roles (cluster-level). Run once per cluster as a superuser/DBA.
-- Target: PostgreSQL 15+. Apply scripts in numeric order with psql -v ON_ERROR_STOP=1.
--
-- All roles are created NOLOGIN. Each deployment enables LOGIN (password or
-- certificate) only for the roles its workloads use. See scripts/apply_ddl.sh
-- for local development. The application must never connect as the owner or
-- as a superuser in any environment (DDD v3.0 §8).

BEGIN;

DO $$
DECLARE
  r record;
BEGIN
  FOR r IN SELECT * FROM (VALUES
    ('central_iam_owner',             false), -- owns schema, tables, functions
    ('central_iam_migrator',          false), -- release pipeline; member of owner
    ('central_iam_runtime',           false), -- API pods
    ('central_iam_worker',            false), -- background workers (logout delivery, cleanup)
    ('central_iam_audit_writer',      false), -- owns SECURITY DEFINER event functions
    ('central_iam_audit_reader',      false), -- auditors / SIEM read access
    ('central_iam_export_worker',     false), -- audit outbox delivery
    ('central_iam_partition_manager', false), -- event-partition maintenance
    ('central_iam_tenant_resolver',   true)   -- owns pre-tenant lookup functions only
  ) AS t(rolname, bypass_rls)
  LOOP
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = r.rolname) THEN
      EXECUTE format(
        'CREATE ROLE %I NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION %s',
        r.rolname, CASE WHEN r.bypass_rls THEN 'BYPASSRLS' ELSE 'NOBYPASSRLS' END);
    END IF;
  END LOOP;
END $$;

-- The resolver is the only BYPASSRLS role. It never logs in and owns only the
-- narrowly scoped lookup functions created in 010_functions_and_grants.sql.
ALTER ROLE central_iam_tenant_resolver NOLOGIN BYPASSRLS;
ALTER ROLE central_iam_runtime NOBYPASSRLS NOSUPERUSER;
ALTER ROLE central_iam_worker NOBYPASSRLS NOSUPERUSER;

-- The migrator acts as the owner for DDL. The owner may hand function ownership
-- to the audit-writer and resolver roles (required by ALTER FUNCTION ... OWNER).
GRANT central_iam_owner TO central_iam_migrator;
GRANT central_iam_audit_writer TO central_iam_owner;
GRANT central_iam_tenant_resolver TO central_iam_owner;

DO $$
BEGIN
  EXECUTE format('GRANT CONNECT, CREATE ON DATABASE %I TO central_iam_owner', current_database());
  EXECUTE format('GRANT CONNECT ON DATABASE %I TO central_iam_migrator, central_iam_runtime, central_iam_worker, central_iam_audit_reader, central_iam_export_worker, central_iam_partition_manager', current_database());
  EXECUTE format('REVOKE CREATE, TEMPORARY ON DATABASE %I FROM PUBLIC', current_database());
END $$;

COMMIT;
