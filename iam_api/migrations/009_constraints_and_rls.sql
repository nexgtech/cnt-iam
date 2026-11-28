-- Central IAM PostgreSQL DDL
-- 009: Actor foreign keys, metadata triggers, integrity triggers and tenant RLS
-- Target: PostgreSQL 15+. Apply scripts in numeric order with psql -v ON_ERROR_STOP=1.

BEGIN;
SET LOCAL ROLE central_iam_owner;

-- 1. Actor FKs and metadata triggers for every mutable table (DDD §5.1).
DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY[
    'tenants','tenant_domains','tenant_policies','principals',
    'identity_providers','external_identities','tenant_memberships',
    'applications','application_redirect_uris','application_credentials',
    'application_tenant_access','application_user_assignments',
    'api_resources','oauth_scopes','application_resource_grants','application_scope_grants',
    'sso_sessions','application_sessions',
    'signing_keys','platform_admin_assignments','admin_approvals'] LOOP
    EXECUTE format('ALTER TABLE central_iam.%I ADD CONSTRAINT %I FOREIGN KEY (created_by) REFERENCES central_iam.principals(id) ON DELETE RESTRICT', t, 'fk_' || t || '_created_by');
    EXECUTE format('ALTER TABLE central_iam.%I ADD CONSTRAINT %I FOREIGN KEY (updated_by) REFERENCES central_iam.principals(id) ON DELETE RESTRICT', t, 'fk_' || t || '_updated_by');
    EXECUTE format('CREATE TRIGGER %I BEFORE INSERT OR UPDATE ON central_iam.%I FOR EACH ROW EXECUTE FUNCTION central_iam.set_updated_metadata()', 'trg_' || t || '_metadata', t);
  END LOOP;
END $$;

-- 2. Integrity rules that span tables.

-- Redirect URIs: WEB = HTTPS only; NATIVE = HTTPS, RFC 8252 loopback IP literal,
-- or private-use reverse-domain scheme. SERVICE apps have no redirect URIs.
CREATE OR REPLACE FUNCTION central_iam.validate_redirect_uri()
RETURNS trigger LANGUAGE plpgsql
SET search_path = pg_catalog, central_iam
AS $$
DECLARE app_type text;
BEGIN
  SELECT application_type INTO app_type FROM central_iam.applications WHERE id = NEW.application_id;
  IF app_type = 'SERVICE' THEN
    RAISE EXCEPTION 'SERVICE applications cannot register redirect URIs' USING ERRCODE = '23514';
  ELSIF app_type = 'WEB' AND NEW.redirect_uri !~ '^https://[^/?]+' THEN
    RAISE EXCEPTION 'WEB redirect URIs must use https' USING ERRCODE = '23514';
  ELSIF app_type = 'NATIVE' AND NOT (
        NEW.redirect_uri ~ '^https://[^/?]+'
     OR NEW.redirect_uri ~ '^http://(127\.0\.0\.1|\[::1\])(:[0-9]{1,5})?(/|$)'
     OR NEW.redirect_uri ~ '^[a-z][a-z0-9-]*(\.[a-z0-9-]+)+:/') THEN
    RAISE EXCEPTION 'NATIVE redirect URIs must be https, loopback IP literal or a reverse-domain private-use scheme' USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER trg_redirect_uri_validate BEFORE INSERT OR UPDATE ON central_iam.application_redirect_uris
  FOR EACH ROW EXECUTE FUNCTION central_iam.validate_redirect_uri();

-- Credentials must match the application's auth method; at most two ACTIVE (ADR-025).
CREATE OR REPLACE FUNCTION central_iam.validate_application_credential()
RETURNS trigger LANGUAGE plpgsql
SET search_path = pg_catalog, central_iam
AS $$
DECLARE method text;
DECLARE active_count integer;
BEGIN
  SELECT client_auth_method INTO method FROM central_iam.applications WHERE id = NEW.application_id FOR SHARE;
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
CREATE TRIGGER trg_application_credential_validate BEFORE INSERT OR UPDATE ON central_iam.application_credentials
  FOR EACH ROW EXECUTE FUNCTION central_iam.validate_application_credential();

-- A SERVICE application may only be enabled for its bound tenant (ADR-026).
CREATE OR REPLACE FUNCTION central_iam.validate_tenant_access_service_binding()
RETURNS trigger LANGUAGE plpgsql
SET search_path = pg_catalog, central_iam
AS $$
DECLARE app record;
BEGIN
  SELECT application_type, service_tenant_id INTO app FROM central_iam.applications WHERE id = NEW.application_id;
  IF app.application_type = 'SERVICE' AND NEW.tenant_id IS DISTINCT FROM app.service_tenant_id THEN
    RAISE EXCEPTION 'SERVICE application can only be enabled for its bound tenant' USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER trg_tenant_access_service_binding BEFORE INSERT OR UPDATE ON central_iam.application_tenant_access
  FOR EACH ROW EXECUTE FUNCTION central_iam.validate_tenant_access_service_binding();

-- The introspection client of an API resource must be confidential (ADR-031).
CREATE OR REPLACE FUNCTION central_iam.validate_introspection_client()
RETURNS trigger LANGUAGE plpgsql
SET search_path = pg_catalog, central_iam
AS $$
BEGIN
  IF NEW.introspection_client_id IS NOT NULL AND NOT EXISTS (
       SELECT 1 FROM central_iam.applications
        WHERE id = NEW.introspection_client_id AND client_auth_method <> 'NONE') THEN
    RAISE EXCEPTION 'introspection client must be a confidential application' USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER trg_api_resource_introspection_client BEFORE INSERT OR UPDATE ON central_iam.api_resources
  FOR EACH ROW EXECUTE FUNCTION central_iam.validate_introspection_client();

-- Child sessions/families never outlive the SSO session (ADR-016, ADR-024).
CREATE OR REPLACE FUNCTION central_iam.validate_session_lifetime()
RETURNS trigger LANGUAGE plpgsql
SET search_path = pg_catalog, central_iam
AS $$
DECLARE sso_expiry timestamptz;
BEGIN
  IF TG_TABLE_NAME = 'application_sessions' THEN
    SELECT absolute_expires_at INTO sso_expiry FROM central_iam.sso_sessions
     WHERE tenant_id = NEW.tenant_id AND id = NEW.sso_session_id;
    IF NEW.expires_at > sso_expiry THEN
      RAISE EXCEPTION 'application session cannot outlive its SSO session' USING ERRCODE = '23514';
    END IF;
  ELSIF TG_TABLE_NAME = 'refresh_token_families' THEN
    SELECT s.absolute_expires_at INTO sso_expiry
      FROM central_iam.application_sessions a
      JOIN central_iam.sso_sessions s ON s.tenant_id = a.tenant_id AND s.id = a.sso_session_id
     WHERE a.tenant_id = NEW.tenant_id AND a.id = NEW.application_session_id;
    IF NEW.absolute_expires_at > sso_expiry THEN
      RAISE EXCEPTION 'refresh-token family cannot outlive its SSO session' USING ERRCODE = '23514';
    END IF;
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER trg_application_session_lifetime BEFORE INSERT OR UPDATE ON central_iam.application_sessions
  FOR EACH ROW EXECUTE FUNCTION central_iam.validate_session_lifetime();
CREATE TRIGGER trg_refresh_family_lifetime BEFORE INSERT OR UPDATE ON central_iam.refresh_token_families
  FOR EACH ROW EXECUTE FUNCTION central_iam.validate_session_lifetime();

-- 3. Tenant RLS on every tenant-scoped table (DDD §7). Missing context => no rows.
DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY[
    'tenant_domains','tenant_policies','identity_providers','external_identities','tenant_memberships',
    'application_tenant_access','application_user_assignments',
    'application_resource_grants','application_scope_grants',
    'sso_sessions','application_sessions','authorization_codes','refresh_token_families','refresh_tokens',
    'logout_notifications','admin_approvals'] LOOP
    EXECUTE format('ALTER TABLE central_iam.%I ENABLE ROW LEVEL SECURITY', t);
    EXECUTE format('ALTER TABLE central_iam.%I FORCE ROW LEVEL SECURITY', t);
    EXECUTE format('CREATE POLICY %I ON central_iam.%I USING (tenant_id = central_iam.current_tenant_id()) WITH CHECK (tenant_id = central_iam.current_tenant_id())',
                   'tenant_isolation_' || t, t);
  END LOOP;
END $$;

-- Global tables intentionally NOT tenant-RLS (DDD §7): tenants, principals,
-- applications, application_redirect_uris, application_credentials,
-- api_resources, oauth_scopes, signing_keys, key_rotation_events,
-- platform_admin_assignments. Event tables use privilege isolation instead.

COMMIT;
