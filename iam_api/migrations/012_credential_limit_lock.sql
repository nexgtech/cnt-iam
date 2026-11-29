-- Central IAM PostgreSQL DDL
-- 012: Make the two-active-credentials rule hold under concurrency (ADR-025)
-- Target: PostgreSQL 15+. Forward script: apply with app.ops.migrate.
--
-- 009's validate_application_credential() locked the parent application with
-- FOR SHARE. Concurrent transactions can all hold a share lock, so each one
-- counted the other's uncommitted credential as absent and every insert
-- passed: four parallel inserts left five ACTIVE credentials. FOR UPDATE makes
-- the second writer wait for the first to commit; in READ COMMITTED the count
-- then runs on a fresh snapshot and sees the committed row.
--
-- The rules themselves are unchanged.

BEGIN;
SET LOCAL ROLE central_iam_owner;

CREATE OR REPLACE FUNCTION central_iam.validate_application_credential()
RETURNS trigger LANGUAGE plpgsql
SET search_path = pg_catalog, central_iam
AS $$
DECLARE method text;
DECLARE active_count integer;
BEGIN
  -- Exclusive row lock: serializes credential writes per application.
  SELECT client_auth_method INTO method FROM central_iam.applications WHERE id = NEW.application_id FOR UPDATE;
  IF NOT ((method = 'CLIENT_SECRET_BASIC' AND NEW.credential_type = 'SECRET_DIGEST')
       OR (method = 'PRIVATE_KEY_JWT'     AND NEW.credential_type = 'PUBLIC_JWK')
       OR (method = 'TLS_CLIENT_AUTH'     AND NEW.credential_type = 'MTLS_CERT_THUMBPRINT')) THEN
    RAISE EXCEPTION 'credential type % does not match client auth method %', NEW.credential_type, method USING ERRCODE = '23514';
  END IF;
  IF NEW.status = 'ACTIVE' THEN
    SELECT count(*) INTO active_count FROM central_iam.application_credentials
     WHERE application_id = NEW.application_id AND status = 'ACTIVE' AND id <> NEW.id;
    IF active_count >= 2 THEN
      RAISE EXCEPTION 'at most two active credentials per application' USING ERRCODE = '23514';
    END IF;
  END IF;
  RETURN NEW;
END $$;

COMMIT;
