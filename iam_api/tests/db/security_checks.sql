-- Central IAM database security and integrity checks (DDD v3.0 §12).
-- Run as a superuser against a database where all migrations are applied:
--   psql -v ON_ERROR_STOP=1 -f tests/db/security_checks.sql
-- Everything runs in one transaction that is rolled back; the database is left unchanged.
-- Any failed check raises an exception and stops the run.

\set QUIET on
BEGIN;

-- Helpers (temporary, superuser-owned, callable after SET ROLE).
CREATE FUNCTION pg_temp.expect_error(p_sql text, p_label text) RETURNS void LANGUAGE plpgsql AS $$
BEGIN
  BEGIN
    EXECUTE p_sql;
  EXCEPTION WHEN others THEN
    RAISE NOTICE 'PASS  % (rejected: %)', p_label, SQLERRM;
    RETURN;
  END;
  RAISE EXCEPTION 'FAIL  % — statement was accepted: %', p_label, p_sql;
END $$;

CREATE FUNCTION pg_temp.expect(p_ok boolean, p_label text) RETURNS void LANGUAGE plpgsql AS $$
BEGIN
  IF p_ok IS DISTINCT FROM true THEN
    RAISE EXCEPTION 'FAIL  %', p_label;
  END IF;
  RAISE NOTICE 'PASS  %', p_label;
END $$;

CREATE FUNCTION pg_temp.ctx(p_tenant uuid, p_actor uuid DEFAULT NULL) RETURNS void LANGUAGE sql AS $$
  SELECT set_config('app.tenant_id', coalesce(p_tenant::text, ''), true),
         set_config('app.actor_principal_id', coalesce(p_actor::text, ''), true);
$$;

-- ---------------------------------------------------------------- catalog
SELECT pg_temp.expect(
  (SELECT count(*) = 0 FROM pg_tables WHERE schemaname = 'central_iam' AND tableowner <> 'central_iam_owner'),
  'all tables owned by central_iam_owner');
SELECT pg_temp.expect(
  (SELECT bool_and(NOT rolsuper AND NOT rolbypassrls) FROM pg_roles
    WHERE rolname IN ('central_iam_runtime','central_iam_worker','central_iam_owner','central_iam_audit_writer')),
  'runtime/worker/owner/audit-writer are not superuser and not BYPASSRLS');
SELECT pg_temp.expect(
  (SELECT count(*) = 16 FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
    WHERE n.nspname = 'central_iam' AND c.relrowsecurity AND c.relforcerowsecurity),
  'RLS enabled and forced on 16 tenant-scoped tables');
SELECT pg_temp.expect(
  (SELECT count(*) = 16 FROM pg_policies WHERE schemaname = 'central_iam'),
  '16 tenant isolation policies');
SELECT pg_temp.expect(
  (SELECT count(*) = 0 FROM information_schema.role_table_grants
    WHERE table_schema = 'central_iam' AND grantee = 'PUBLIC'),
  'no table privileges granted to PUBLIC');
SELECT pg_temp.expect(
  NOT has_table_privilege('central_iam_runtime', 'central_iam.audit_events', 'INSERT')
  AND NOT has_table_privilege('central_iam_runtime', 'central_iam.auth_events', 'INSERT')
  AND NOT has_table_privilege('central_iam_runtime', 'central_iam.audit_export_outbox', 'INSERT')
  AND NOT has_table_privilege('central_iam_runtime', 'central_iam.audit_events', 'SELECT'),
  'runtime has no direct access to event/outbox tables');
SELECT pg_temp.expect(
  NOT has_table_privilege('central_iam_runtime', 'central_iam.schema_migrations', 'SELECT')
  AND NOT has_table_privilege('central_iam_runtime', 'central_iam.schema_migrations', 'INSERT'),
  'runtime cannot read or write the migration history');
SELECT pg_temp.expect(
  NOT has_table_privilege('central_iam_runtime', 'central_iam.tenant_memberships', 'TRUNCATE')
  AND NOT has_table_privilege('central_iam_runtime', 'central_iam.tenant_memberships', 'DELETE'),
  'runtime cannot truncate/delete memberships');
SELECT pg_temp.expect(central_iam.event_partition_runway_days() >= 60,
  'event partition runway >= 60 days (alert threshold)');
SELECT 'event partition runway (days): ' || central_iam.event_partition_runway_days() AS info \gset
\warn :info

-- ---------------------------------------------------------------- seed as runtime
SET LOCAL ROLE central_iam_runtime;

-- Fixed IDs for readability.
SELECT pg_temp.ctx(NULL);
INSERT INTO central_iam.tenants (id, tenant_key, name, status) VALUES
  ('a0000000-0000-0000-0000-00000000000a', 'tenant-a', 'Tenant A', 'ACTIVE'),
  ('b0000000-0000-0000-0000-00000000000b', 'tenant-b', 'Tenant B', 'ACTIVE');
INSERT INTO central_iam.principals (id, principal_type) VALUES
  ('a1000000-0000-0000-0000-0000000000a1', 'HUMAN'),
  ('b1000000-0000-0000-0000-0000000000b1', 'HUMAN'),
  ('ad000000-0000-0000-0000-0000000000ad', 'HUMAN'),
  ('5e000000-0000-0000-0000-00000000005e', 'SERVICE');

SELECT pg_temp.ctx('a0000000-0000-0000-0000-00000000000a', 'ad000000-0000-0000-0000-0000000000ad');
INSERT INTO central_iam.identity_providers (id, tenant_id, provider_name, entra_tenant_id, issuer, authority_url, status)
VALUES ('a2000000-0000-0000-0000-0000000000a2', 'a0000000-0000-0000-0000-00000000000a', 'Entra A',
        '11111111-1111-1111-1111-111111111111',
        'https://login.microsoftonline.com/11111111-1111-1111-1111-111111111111/v2.0',
        'https://login.microsoftonline.com/11111111-1111-1111-1111-111111111111/v2.0', 'ACTIVE');
INSERT INTO central_iam.tenant_memberships (id, tenant_id, principal_id, source)
VALUES ('a3000000-0000-0000-0000-0000000000a3', 'a0000000-0000-0000-0000-00000000000a', 'a1000000-0000-0000-0000-0000000000a1', 'PREPROVISIONED');
INSERT INTO central_iam.external_identities (tenant_id, identity_provider_id, principal_id, issuer, subject)
VALUES ('a0000000-0000-0000-0000-00000000000a', 'a2000000-0000-0000-0000-0000000000a2', 'a1000000-0000-0000-0000-0000000000a1',
        'https://login.microsoftonline.com/11111111-1111-1111-1111-111111111111/v2.0', 'oid-user-a');
INSERT INTO central_iam.tenant_domains (tenant_id, domain, verification_status, verified_at)
VALUES ('a0000000-0000-0000-0000-00000000000a', 'tenant-a.example.com', 'VERIFIED', now());

SELECT pg_temp.ctx('b0000000-0000-0000-0000-00000000000b', 'ad000000-0000-0000-0000-0000000000ad');
INSERT INTO central_iam.tenant_memberships (id, tenant_id, principal_id, source)
VALUES ('b3000000-0000-0000-0000-0000000000b3', 'b0000000-0000-0000-0000-00000000000b', 'b1000000-0000-0000-0000-0000000000b1', 'PREPROVISIONED');

-- ---------------------------------------------------------------- tenant isolation
SELECT pg_temp.ctx('a0000000-0000-0000-0000-00000000000a', 'ad000000-0000-0000-0000-0000000000ad');
SELECT pg_temp.expect((SELECT count(*) FROM central_iam.tenant_memberships) = 1, 'tenant A context sees only its own membership');
SELECT pg_temp.expect((SELECT count(*) FROM central_iam.tenant_memberships WHERE tenant_id = 'b0000000-0000-0000-0000-00000000000b') = 0,
  'tenant A context cannot read tenant B rows even when filtering by tenant B id');
SELECT pg_temp.expect_error(
  $$INSERT INTO central_iam.tenant_memberships (tenant_id, principal_id, source) VALUES ('b0000000-0000-0000-0000-00000000000b', 'a1000000-0000-0000-0000-0000000000a1', 'PREPROVISIONED')$$,
  'tenant A context cannot insert a tenant B row (WITH CHECK)');
UPDATE central_iam.tenant_memberships SET status_reason = 'x' WHERE tenant_id = 'b0000000-0000-0000-0000-00000000000b';
SELECT pg_temp.ctx('b0000000-0000-0000-0000-00000000000b');
SELECT pg_temp.expect((SELECT status_reason IS NULL FROM central_iam.tenant_memberships), 'cross-tenant UPDATE affected no rows');

SELECT pg_temp.ctx(NULL);
SELECT pg_temp.expect((SELECT count(*) FROM central_iam.tenant_memberships) = 0, 'missing tenant context returns no rows');
SELECT set_config('app.tenant_id', 'not-a-uuid', true);
SELECT pg_temp.expect((SELECT count(*) FROM central_iam.tenant_memberships) = 0, 'malformed tenant context returns no rows');
SELECT pg_temp.ctx(NULL);
SELECT pg_temp.expect_error(
  $$INSERT INTO central_iam.tenant_memberships (tenant_id, principal_id, source) VALUES ('a0000000-0000-0000-0000-00000000000a', 'ad000000-0000-0000-0000-0000000000ad', 'PREPROVISIONED')$$,
  'missing tenant context rejects writes');

-- ---------------------------------------------------------------- pre-tenant lookups
SELECT pg_temp.expect((SELECT tenant_id FROM central_iam.resolve_identity_provider_by_issuer('https://login.microsoftonline.com/11111111-1111-1111-1111-111111111111/v2.0'))
  = 'a0000000-0000-0000-0000-00000000000a', 'issuer lookup resolves tenant without tenant context');
SELECT pg_temp.expect((SELECT tenant_id FROM central_iam.resolve_tenant_by_verified_domain('Tenant-A.example.com'))
  = 'a0000000-0000-0000-0000-00000000000a', 'verified domain lookup resolves tenant');
SELECT pg_temp.expect((SELECT count(*) FROM central_iam.resolve_tenant_by_verified_domain('unknown.example.com')) = 0,
  'unknown domain resolves nothing');

-- ---------------------------------------------------------------- audit write path
SELECT pg_temp.expect_error(
  $$INSERT INTO central_iam.audit_events (actor_type, actor_reference, action, resource_type, outcome) VALUES ('SYSTEM', 'x', 'a', 'b', 'SUCCESS')$$,
  'runtime cannot insert audit_events directly');
SELECT pg_temp.ctx('a0000000-0000-0000-0000-00000000000a', 'ad000000-0000-0000-0000-0000000000ad');
SELECT pg_temp.expect(
  central_iam.record_audit_event('PLATFORM_ADMIN', 'membership.create', 'tenant_membership',
                                 'a3000000-0000-0000-0000-0000000000a3', 'SUCCESS') IS NOT NULL,
  'runtime records an audit event through record_audit_event()');
SELECT pg_temp.expect_error(
  $$SELECT central_iam.record_audit_event('SYSTEM', 'x', 'y', NULL, 'SUCCESS', p_actor_reference => 'spoof')$$,
  'runtime cannot record SYSTEM actor events');
SELECT pg_temp.ctx('a0000000-0000-0000-0000-00000000000a', NULL);
SELECT pg_temp.expect_error(
  $$SELECT central_iam.record_audit_event('PLATFORM_ADMIN', 'x', 'y', NULL, 'SUCCESS')$$,
  'audit event without authenticated actor context is rejected');
SELECT pg_temp.expect(
  central_iam.record_auth_event('login', 'SUCCESS', p_principal_id => 'a1000000-0000-0000-0000-0000000000a1') IS NOT NULL,
  'runtime records an auth event through record_auth_event()');
RESET ROLE;
SELECT pg_temp.expect(
  (SELECT count(*) FROM central_iam.audit_events e JOIN central_iam.audit_export_outbox o ON o.audit_event_id = e.id
    WHERE e.action = 'membership.create' AND e.actor_principal_id = 'ad000000-0000-0000-0000-0000000000ad'
      AND e.tenant_id = 'a0000000-0000-0000-0000-00000000000a') = 1,
  'audit event carries actor/tenant from context and has an outbox row');
SELECT pg_temp.expect_error($$UPDATE central_iam.audit_events SET action = 'tampered'$$, 'audit events are append-only even for superuser UPDATE');
SET LOCAL ROLE central_iam_runtime;

-- ---------------------------------------------------------------- metadata attribution
SELECT pg_temp.ctx('a0000000-0000-0000-0000-00000000000a', 'ad000000-0000-0000-0000-0000000000ad');
SELECT pg_temp.expect((SELECT created_by = 'ad000000-0000-0000-0000-0000000000ad' AND version = 1
                         FROM central_iam.tenant_memberships WHERE id = 'a3000000-0000-0000-0000-0000000000a3'),
  'created_by comes from actor context');
UPDATE central_iam.tenant_memberships SET created_by = 'b1000000-0000-0000-0000-0000000000b1', status_reason = 'note'
 WHERE id = 'a3000000-0000-0000-0000-0000000000a3';
SELECT pg_temp.expect((SELECT created_by = 'ad000000-0000-0000-0000-0000000000ad' AND version = 2
                         FROM central_iam.tenant_memberships WHERE id = 'a3000000-0000-0000-0000-0000000000a3'),
  'created_by is immutable and version increments');

-- ---------------------------------------------------------------- identity rules
SELECT pg_temp.ctx('b0000000-0000-0000-0000-00000000000b', 'ad000000-0000-0000-0000-0000000000ad');
SELECT pg_temp.expect_error(
  $$INSERT INTO central_iam.identity_providers (tenant_id, provider_name, entra_tenant_id, issuer, authority_url, status)
    VALUES ('b0000000-0000-0000-0000-00000000000b', 'dup', '11111111-1111-1111-1111-111111111111',
            'https://login.microsoftonline.com/11111111-1111-1111-1111-111111111111/v2.0',
            'https://login.microsoftonline.com/11111111-1111-1111-1111-111111111111/v2.0', 'ACTIVE')$$,
  'a second tenant cannot claim an existing Entra directory');
SELECT pg_temp.expect_error(
  $$INSERT INTO central_iam.identity_providers (tenant_id, provider_name, entra_tenant_id, issuer, authority_url)
    VALUES ('b0000000-0000-0000-0000-00000000000b', 'common', '22222222-2222-2222-2222-222222222222',
            'https://login.microsoftonline.com/common/v2.0', 'https://login.microsoftonline.com/common/v2.0')$$,
  'common/organizations authority is impossible');

-- ---------------------------------------------------------------- customer-app IdPs (011)
SELECT pg_temp.ctx('a0000000-0000-0000-0000-00000000000a', 'ad000000-0000-0000-0000-0000000000ad');
SELECT pg_temp.expect_error(
  $$UPDATE central_iam.identity_providers SET app_ownership = 'CUSTOMER_APP', entra_client_id = gen_random_uuid(),
      client_auth_method = 'CLIENT_SECRET', client_secret_reference = 'Ab8Q~raw.secret-value_12345', credential_status = 'UNKNOWN'
    WHERE id = 'a2000000-0000-0000-0000-0000000000a2'$$,
  'a raw secret value is rejected as client_secret_reference');
SELECT pg_temp.expect_error(
  $$UPDATE central_iam.identity_providers SET app_ownership = 'CUSTOMER_APP', credential_status = 'UNKNOWN'
    WHERE id = 'a2000000-0000-0000-0000-0000000000a2'$$,
  'CUSTOMER_APP requires client id, auth method and secret reference');
SELECT pg_temp.expect_error(
  $$UPDATE central_iam.identity_providers SET client_secret_reference = 'akv:kv-ciam-test/central-iam-x'
    WHERE id = 'a2000000-0000-0000-0000-0000000000a2'$$,
  'PLATFORM_APP identity providers carry no client credentials');
UPDATE central_iam.identity_providers SET app_ownership = 'CUSTOMER_APP', entra_client_id = gen_random_uuid(),
    client_auth_method = 'CLIENT_SECRET', client_secret_reference = 'akv:kv-ciam-test/tenant-a-entra', credential_status = 'UNKNOWN'
  WHERE id = 'a2000000-0000-0000-0000-0000000000a2';
SELECT pg_temp.expect((SELECT credential_status = 'UNKNOWN' FROM central_iam.identity_providers
                        WHERE id = 'a2000000-0000-0000-0000-0000000000a2'),
  'customer-app IdP with a Vault reference is accepted');

-- ---------------------------------------------------------------- applications
SELECT pg_temp.ctx(NULL, 'ad000000-0000-0000-0000-0000000000ad');
SELECT pg_temp.expect_error(
  $$INSERT INTO central_iam.applications (client_id, name, owner_reference, application_type, client_auth_method, grant_types)
    VALUES ('spa-client-01', 'SPA', 'team', 'SPA', 'NONE', ARRAY['authorization_code'])$$,
  'public SPA application type is rejected');
SELECT pg_temp.expect_error(
  $$INSERT INTO central_iam.applications (client_id, name, owner_reference, application_type, client_auth_method, grant_types)
    VALUES ('web-client-00', 'Web', 'team', 'WEB', 'NONE', ARRAY['authorization_code'])$$,
  'WEB application without client authentication is rejected');
SELECT pg_temp.expect_error(
  $$INSERT INTO central_iam.applications (client_id, name, owner_reference, application_type, client_auth_method, grant_types)
    VALUES ('svc-client-00', 'Svc', 'team', 'SERVICE', 'PRIVATE_KEY_JWT', ARRAY['client_credentials'])$$,
  'SERVICE application without tenant/principal binding is rejected');
SELECT pg_temp.expect_error(
  $$INSERT INTO central_iam.applications (client_id, name, owner_reference, application_type, client_auth_method, grant_types, service_tenant_id, service_principal_id)
    VALUES ('svc-client-01', 'Svc', 'team', 'SERVICE', 'CLIENT_SECRET_BASIC', ARRAY['client_credentials'],
            'a0000000-0000-0000-0000-00000000000a', '5e000000-0000-0000-0000-00000000005e')$$,
  'SERVICE application with client_secret_basic is rejected');
SELECT pg_temp.expect_error(
  $$INSERT INTO central_iam.applications (client_id, name, owner_reference, application_type, client_auth_method, grant_types, service_tenant_id, service_principal_id)
    VALUES ('svc-client-02', 'Svc', 'team', 'SERVICE', 'PRIVATE_KEY_JWT', ARRAY['client_credentials'],
            'a0000000-0000-0000-0000-00000000000a', 'a1000000-0000-0000-0000-0000000000a1')$$,
  'SERVICE application bound to a HUMAN principal is rejected');

INSERT INTO central_iam.applications (id, client_id, name, owner_reference, application_type, client_auth_method, grant_types, status)
VALUES ('c0000000-0000-0000-0000-00000000000c', 'web-client-01', 'Web', 'team', 'WEB', 'PRIVATE_KEY_JWT',
        ARRAY['authorization_code','refresh_token'], 'ACTIVE');
SELECT pg_temp.expect_error(
  $$INSERT INTO central_iam.application_redirect_uris (application_id, redirect_uri) VALUES ('c0000000-0000-0000-0000-00000000000c', 'http://app.example.com/cb')$$,
  'WEB redirect URI over http is rejected');
SELECT pg_temp.expect_error(
  $$INSERT INTO central_iam.application_redirect_uris (application_id, redirect_uri) VALUES ('c0000000-0000-0000-0000-00000000000c', 'https://*.example.com/cb')$$,
  'wildcard redirect URI is rejected');
INSERT INTO central_iam.application_redirect_uris (application_id, redirect_uri) VALUES ('c0000000-0000-0000-0000-00000000000c', 'https://app.example.com/cb');
SELECT pg_temp.expect_error(
  $$INSERT INTO central_iam.application_credentials (application_id, credential_type, secret_digest, secret_key_version, expires_at)
    VALUES ('c0000000-0000-0000-0000-00000000000c', 'SECRET_DIGEST', decode(repeat('ab', 32), 'hex'), 1, now() + interval '30 days')$$,
  'credential type must match the client auth method');
SELECT pg_temp.expect(
  (SELECT p.prosrc ~ 'FROM central_iam\.applications WHERE id = NEW\.application_id FOR UPDATE'
     FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
    WHERE n.nspname = 'central_iam' AND p.proname = 'validate_application_credential'),
  'credential trigger locks the application exclusively (two-active limit holds under concurrency, 012)');
SELECT pg_temp.expect_error(
  $$INSERT INTO central_iam.application_credentials (application_id, credential_type, kid, public_jwk, expires_at)
    VALUES ('c0000000-0000-0000-0000-00000000000c', 'PUBLIC_JWK', 'k1', '{"kty":"RSA","n":"x","e":"AQAB","d":"secret"}', now() + interval '30 days')$$,
  'private JWK members are rejected');
INSERT INTO central_iam.application_credentials (application_id, credential_type, kid, public_jwk, expires_at) VALUES
  ('c0000000-0000-0000-0000-00000000000c', 'PUBLIC_JWK', 'k1', '{"kty":"RSA","n":"x","e":"AQAB"}', now() + interval '30 days'),
  ('c0000000-0000-0000-0000-00000000000c', 'PUBLIC_JWK', 'k2', '{"kty":"RSA","n":"y","e":"AQAB"}', now() + interval '30 days');
SELECT pg_temp.expect_error(
  $$INSERT INTO central_iam.application_credentials (application_id, credential_type, kid, public_jwk, expires_at)
    VALUES ('c0000000-0000-0000-0000-00000000000c', 'PUBLIC_JWK', 'k3', '{"kty":"RSA","n":"z","e":"AQAB"}', now() + interval '30 days')$$,
  'at most two active credentials per application');

-- Service app bound to tenant A, created with its tenant access in one transaction (deferred FK).
INSERT INTO central_iam.applications (id, client_id, name, owner_reference, application_type, client_auth_method, grant_types, service_tenant_id, service_principal_id)
VALUES ('5c000000-0000-0000-0000-00000000005c', 'svc-client-ok', 'Svc', 'team', 'SERVICE', 'PRIVATE_KEY_JWT',
        ARRAY['client_credentials'], 'a0000000-0000-0000-0000-00000000000a', '5e000000-0000-0000-0000-00000000005e');
SELECT pg_temp.ctx('a0000000-0000-0000-0000-00000000000a', 'ad000000-0000-0000-0000-0000000000ad');
INSERT INTO central_iam.application_tenant_access (tenant_id, application_id) VALUES
  ('a0000000-0000-0000-0000-00000000000a', '5c000000-0000-0000-0000-00000000005c');
SET CONSTRAINTS central_iam.fk_application_service_tenant_access IMMEDIATE;
SELECT pg_temp.expect(true, 'SERVICE application with its single tenant access satisfies the deferred binding');
SET CONSTRAINTS central_iam.fk_application_service_tenant_access DEFERRED;
SELECT pg_temp.ctx('b0000000-0000-0000-0000-00000000000b', 'ad000000-0000-0000-0000-0000000000ad');
SELECT pg_temp.expect_error(
  $$INSERT INTO central_iam.application_tenant_access (tenant_id, application_id) VALUES ('b0000000-0000-0000-0000-00000000000b', '5c000000-0000-0000-0000-00000000005c')$$,
  'SERVICE application cannot be enabled for a second tenant');

-- ---------------------------------------------------------------- API catalog and grants
SELECT pg_temp.ctx(NULL, 'ad000000-0000-0000-0000-0000000000ad');
INSERT INTO central_iam.api_resources (id, resource_key, name, audience, owner_reference) VALUES
  ('d0000000-0000-0000-0000-00000000000d', 'invoices', 'Invoices', 'https://invoices.api.example.com', 'team'),
  ('e0000000-0000-0000-0000-00000000000e', 'orders', 'Orders', 'https://orders.api.example.com', 'team');
INSERT INTO central_iam.oauth_scopes (id, resource_id, scope_value) VALUES
  ('d1000000-0000-0000-0000-0000000000d1', 'd0000000-0000-0000-0000-00000000000d', 'invoice:read'),
  ('e1000000-0000-0000-0000-0000000000e1', 'e0000000-0000-0000-0000-00000000000e', 'order:read');
SELECT pg_temp.expect_error(
  $$INSERT INTO central_iam.oauth_scopes (resource_id, scope_value) VALUES ('d0000000-0000-0000-0000-00000000000d', 'openid')$$,
  'protocol scope names are reserved');
SELECT pg_temp.ctx('a0000000-0000-0000-0000-00000000000a', 'ad000000-0000-0000-0000-0000000000ad');
INSERT INTO central_iam.application_tenant_access (tenant_id, application_id, status, granted_at, approved_by) VALUES
  ('a0000000-0000-0000-0000-00000000000a', 'c0000000-0000-0000-0000-00000000000c', 'ACTIVE', now(), 'ad000000-0000-0000-0000-0000000000ad');
INSERT INTO central_iam.application_resource_grants (id, tenant_id, application_id, resource_id, status, approved_by, approved_at) VALUES
  ('d2000000-0000-0000-0000-0000000000d2', 'a0000000-0000-0000-0000-00000000000a', 'c0000000-0000-0000-0000-00000000000c',
   'd0000000-0000-0000-0000-00000000000d', 'APPROVED', 'ad000000-0000-0000-0000-0000000000ad', now());
SELECT pg_temp.expect_error(
  $$INSERT INTO central_iam.application_scope_grants (tenant_id, application_resource_grant_id, resource_id, scope_id)
    VALUES ('a0000000-0000-0000-0000-00000000000a', 'd2000000-0000-0000-0000-0000000000d2', 'd0000000-0000-0000-0000-00000000000d', 'e1000000-0000-0000-0000-0000000000e1')$$,
  'a scope of another resource cannot be granted under a resource grant');
INSERT INTO central_iam.application_scope_grants (tenant_id, application_resource_grant_id, resource_id, scope_id)
VALUES ('a0000000-0000-0000-0000-00000000000a', 'd2000000-0000-0000-0000-0000000000d2', 'd0000000-0000-0000-0000-00000000000d', 'd1000000-0000-0000-0000-0000000000d1');
SELECT pg_temp.expect(true, 'scope of the granted resource is accepted');

-- ---------------------------------------------------------------- sessions and tokens
INSERT INTO central_iam.sso_sessions (id, tenant_id, principal_id, membership_id, identity_provider_id, sid, cookie_digest,
  authenticated_at, auth_time, assurance_level, idle_expires_at, absolute_expires_at)
VALUES ('f0000000-0000-0000-0000-00000000000f', 'a0000000-0000-0000-0000-00000000000a', 'a1000000-0000-0000-0000-0000000000a1',
  'a3000000-0000-0000-0000-0000000000a3', 'a2000000-0000-0000-0000-0000000000a2', 'sid_AAAAAAAAAAAAAAAAAAAAAA',
  decode(repeat('01', 32), 'hex'), now(), now(), 'MFA', now() + interval '2 hours', now() + interval '12 hours');
SELECT pg_temp.expect_error(
  $$INSERT INTO central_iam.sso_sessions (tenant_id, principal_id, membership_id, identity_provider_id, sid, cookie_digest,
      authenticated_at, auth_time, assurance_level, idle_expires_at, absolute_expires_at)
    VALUES ('a0000000-0000-0000-0000-00000000000a', 'a1000000-0000-0000-0000-0000000000a1', 'a3000000-0000-0000-0000-0000000000a3',
      'a2000000-0000-0000-0000-0000000000a2', 'sid_BBBBBBBBBBBBBBBBBBBBBB', decode(repeat('02', 32), 'hex'),
      now(), now(), 'MFA', now() + interval '2 hours', now() + interval '30 hours')$$,
  'SSO session absolute lifetime above 24 h is rejected');
SELECT pg_temp.expect_error(
  $$INSERT INTO central_iam.application_sessions (tenant_id, sso_session_id, principal_id, membership_id, application_id, expires_at)
    VALUES ('a0000000-0000-0000-0000-00000000000a', 'f0000000-0000-0000-0000-00000000000f', 'a1000000-0000-0000-0000-0000000000a1',
            'a3000000-0000-0000-0000-0000000000a3', 'c0000000-0000-0000-0000-00000000000c', now() + interval '13 hours')$$,
  'application session cannot outlive its SSO session');
INSERT INTO central_iam.application_sessions (id, tenant_id, sso_session_id, principal_id, membership_id, application_id, expires_at)
VALUES ('f1000000-0000-0000-0000-0000000000f1', 'a0000000-0000-0000-0000-00000000000a', 'f0000000-0000-0000-0000-00000000000f',
        'a1000000-0000-0000-0000-0000000000a1', 'a3000000-0000-0000-0000-0000000000a3', 'c0000000-0000-0000-0000-00000000000c',
        now() + interval '12 hours');
SELECT pg_temp.expect_error(
  $$INSERT INTO central_iam.authorization_codes (tenant_id, application_id, principal_id, application_session_id, code_digest,
      redirect_uri, code_challenge, auth_time, expires_at)
    VALUES ('a0000000-0000-0000-0000-00000000000a', 'c0000000-0000-0000-0000-00000000000c', 'a1000000-0000-0000-0000-0000000000a1',
      'f1000000-0000-0000-0000-0000000000f1', decode(repeat('03', 32), 'hex'), 'https://app.example.com/cb',
      repeat('A', 43), now(), clock_timestamp() + interval '5 minutes')$$,
  'authorization code lifetime above 60 s is rejected');
SELECT pg_temp.expect_error(
  $$INSERT INTO central_iam.authorization_codes (tenant_id, application_id, principal_id, application_session_id, code_digest,
      redirect_uri, code_challenge, code_challenge_method, auth_time, expires_at)
    VALUES ('a0000000-0000-0000-0000-00000000000a', 'c0000000-0000-0000-0000-00000000000c', 'a1000000-0000-0000-0000-0000000000a1',
      'f1000000-0000-0000-0000-0000000000f1', decode(repeat('04', 32), 'hex'), 'https://app.example.com/cb',
      repeat('A', 43), 'plain', now(), clock_timestamp() + interval '30 seconds')$$,
  'PKCE plain method is rejected');
INSERT INTO central_iam.refresh_token_families (id, tenant_id, application_session_id, application_id, resource_set, absolute_expires_at)
VALUES ('f2000000-0000-0000-0000-0000000000f2', 'a0000000-0000-0000-0000-00000000000a', 'f1000000-0000-0000-0000-0000000000f1',
        'c0000000-0000-0000-0000-00000000000c', ARRAY['https://invoices.api.example.com'], now() + interval '12 hours');
SELECT pg_temp.expect_error(
  $$INSERT INTO central_iam.refresh_token_families (tenant_id, application_session_id, application_id, resource_set, absolute_expires_at)
    VALUES ('a0000000-0000-0000-0000-00000000000a', 'f1000000-0000-0000-0000-0000000000f1', 'c0000000-0000-0000-0000-00000000000c',
            ARRAY['https://invoices.api.example.com'], now() + interval '20 hours')$$,
  'refresh family cannot outlive its SSO session');
INSERT INTO central_iam.refresh_tokens (tenant_id, family_id, token_digest, digest_key_version, idle_expires_at)
VALUES ('a0000000-0000-0000-0000-00000000000a', 'f2000000-0000-0000-0000-0000000000f2', decode(repeat('05', 32), 'hex'), 1, now() + interval '2 hours');
SELECT pg_temp.expect_error(
  $$INSERT INTO central_iam.refresh_tokens (tenant_id, family_id, token_digest, digest_key_version, idle_expires_at)
    VALUES ('a0000000-0000-0000-0000-00000000000a', 'f2000000-0000-0000-0000-0000000000f2', decode(repeat('06', 32), 'hex'), 1, now() + interval '2 hours')$$,
  'only one ACTIVE refresh token per family (rotation invariant)');
SELECT pg_temp.expect((SELECT tenant_id FROM central_iam.resolve_tenant_by_refresh_token(decode(repeat('05', 32), 'hex')))
  = 'a0000000-0000-0000-0000-00000000000a', 'refresh-token digest lookup resolves tenant for /token');
SELECT pg_temp.ctx('b0000000-0000-0000-0000-00000000000b');
SELECT pg_temp.expect((SELECT count(*) FROM central_iam.refresh_tokens) = 0, 'tenant B context cannot see tenant A refresh tokens');

-- 015: auth_time provenance (SDD 5.3)
SELECT pg_temp.ctx('a0000000-0000-0000-0000-00000000000a');  -- the session belongs to tenant A
SELECT pg_temp.expect(
  (SELECT auth_time_source = 'TOKEN_ISSUED' FROM central_iam.sso_sessions
    WHERE id = 'f0000000-0000-0000-0000-00000000000f'),
  'SSO auth_time defaults to TOKEN_ISSUED (proves no freshness)');
SELECT pg_temp.expect_error(
  $$UPDATE central_iam.sso_sessions SET auth_time_source = 'GUESSED'
     WHERE id = 'f0000000-0000-0000-0000-00000000000f'$$,
  'unknown auth_time_source is rejected');

-- ---------------------------------------------------------------- platform admin and signing keys
SELECT pg_temp.ctx(NULL, 'ad000000-0000-0000-0000-0000000000ad');
SELECT pg_temp.expect_error(
  $$INSERT INTO central_iam.platform_admin_assignments (principal_id, admin_role, granted_by) VALUES ('a1000000-0000-0000-0000-0000000000a1', 'SUPER_ADMIN', 'ad000000-0000-0000-0000-0000000000ad')$$,
  'SUPER_ADMIN role does not exist');
SELECT pg_temp.expect_error(
  $$INSERT INTO central_iam.platform_admin_assignments (principal_id, admin_role, granted_by) VALUES ('ad000000-0000-0000-0000-0000000000ad', 'PLATFORM_ADMIN', 'ad000000-0000-0000-0000-0000000000ad')$$,
  'self-grant of a platform role is rejected');
SELECT pg_temp.expect_error(
  $$INSERT INTO central_iam.platform_admin_assignments (principal_id, admin_role, granted_by, status) VALUES ('a1000000-0000-0000-0000-0000000000a1', 'AUDITOR', 'ad000000-0000-0000-0000-0000000000ad', 'ACTIVE')$$,
  'ACTIVE admin assignment without a separate approver is rejected');
SELECT pg_temp.expect_error(
  $$INSERT INTO central_iam.signing_keys (kid, algorithm, key_type, key_reference, public_jwk) VALUES ('k-es', 'ES256', 'EC', 'akv-key:kv-ciam-test/central-iam-signing/00000000000000000000000000000001', '{}')$$,
  'only RS256 signing keys are allowed');
SELECT pg_temp.expect_error(
  $$INSERT INTO central_iam.signing_keys (kid, key_reference, public_jwk, status, published_at, activated_at)
    VALUES ('k-early', 'akv-key:kv-ciam-test/central-iam-signing/00000000000000000000000000000001', '{"kty":"RSA"}', 'ACTIVE', now(), now() + interval '1 hour')$$,
  'a key cannot sign within 24 h of publication');
SELECT pg_temp.expect_error(
  $$INSERT INTO central_iam.signing_keys (kid, key_reference, public_jwk) VALUES ('k-hcv', 'vault:transit/keys/x', '{"kty":"RSA"}')$$,
  'signing keys reference Azure Key Vault versions or the local dev signer only (014, ADR-039)');
-- RLS: in tenant A's context, so the UPDATE targets the row (zero rows would 'pass' falsely).
SELECT pg_temp.ctx('a0000000-0000-0000-0000-00000000000a', 'ad000000-0000-0000-0000-0000000000ad');
SELECT pg_temp.expect((SELECT count(*) = 1 FROM central_iam.identity_providers WHERE id = 'a2000000-0000-0000-0000-0000000000a2'),
  'the CUSTOMER_APP identity provider is visible in tenant A context');
SELECT pg_temp.expect_error(
  $$UPDATE central_iam.identity_providers SET client_secret_reference = 'vault:kv/central-iam/x' WHERE id = 'a2000000-0000-0000-0000-0000000000a2'$$,
  'identity-provider secrets reference Azure Key Vault (akv:) or env: only (014, ADR-039)');

-- ---------------------------------------------------------------- audit search (013, ADR-037)
RESET ROLE;
SELECT pg_temp.expect(
  (SELECT pg_get_userbyid(p.proowner) = 'central_iam_audit_reader' AND p.prosecdef
          AND p.proconfig::text LIKE '%search_path=pg_catalog, central_iam%'
     FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
    WHERE n.nspname = 'central_iam' AND p.proname = 'search_audit_events'),
  'search_audit_events is SECURITY DEFINER, owned by the audit reader, search_path pinned');
SELECT pg_temp.expect(NOT has_table_privilege('central_iam_runtime', 'central_iam.audit_events', 'SELECT'),
  'runtime still cannot read audit_events directly');
SELECT pg_temp.expect(has_function_privilege('central_iam_runtime', 'central_iam.search_audit_events(timestamptz, timestamptz, integer, uuid, uuid, text, text, uuid, text, uuid, timestamptz, uuid)', 'EXECUTE'),
  'runtime may execute search_audit_events');
SELECT pg_temp.expect(NOT has_function_privilege('central_iam_worker', 'central_iam.search_audit_events(timestamptz, timestamptz, integer, uuid, uuid, text, text, uuid, text, uuid, timestamptz, uuid)', 'EXECUTE'),
  'search_audit_events is not executable through PUBLIC (worker has no access)');
INSERT INTO central_iam.platform_admin_assignments (principal_id, admin_role, assignment_source, status)
  VALUES ('ad000000-0000-0000-0000-0000000000ad', 'AUDITOR', 'BOOTSTRAP', 'ACTIVE');
SET LOCAL ROLE central_iam_runtime;
SELECT pg_temp.ctx(NULL, 'a1000000-0000-0000-0000-0000000000a1');
SELECT pg_temp.expect_error(
  $$SELECT * FROM central_iam.search_audit_events(now() - interval '1 day', now(), 10)$$,
  'audit search refuses an actor who is not an active platform administrator');
SELECT pg_temp.ctx(NULL, NULL);
SELECT pg_temp.expect_error(
  $$SELECT * FROM central_iam.search_audit_events(now() - interval '1 day', now(), 10)$$,
  'audit search refuses a transaction with no actor');
SELECT pg_temp.ctx(NULL, 'ad000000-0000-0000-0000-0000000000ad');
SELECT pg_temp.expect((SELECT count(*) >= 0 FROM central_iam.search_audit_events(now() - interval '1 day', now() + interval '1 minute', 10)),
  'an active platform administrator can search through the function');
SELECT pg_temp.expect_error(
  $$SELECT * FROM central_iam.search_audit_events(now() - interval '94 days', now(), 10)$$,
  'audit search window is capped at 93 days');
SELECT pg_temp.expect_error(
  $$SELECT * FROM central_iam.search_audit_events(now() - interval '1 day', now(), 201)$$,
  'audit search page size is capped at 200');
SELECT pg_temp.expect_error($$SELECT * FROM central_iam.audit_events LIMIT 1$$,
  'runtime direct SELECT on audit_events is still denied');

\warn 'All database security checks passed.'
ROLLBACK;
