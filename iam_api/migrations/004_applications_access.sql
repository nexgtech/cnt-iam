-- Central IAM PostgreSQL DDL
-- 004: Global applications, redirect URIs, client credentials,
--      tenant application access and per-application user assignments
-- Target: PostgreSQL 15+. Apply scripts in numeric order with psql -v ON_ERROR_STOP=1.

BEGIN;
SET LOCAL ROLE central_iam_owner;

-- Global OAuth/OIDC clients (ADR-007, ADR-025, ADR-026).
-- PKCE S256 is mandatory for every authorization_code client and is enforced
-- in the protocol layer; there is no flag that could disable it. Public SPA
-- clients, consent and non-code response types are not supported.
CREATE TABLE central_iam.applications (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  client_id varchar(255) NOT NULL UNIQUE CHECK (client_id ~ '^[A-Za-z0-9._~-]{8,255}$'),
  name varchar(255) NOT NULL,
  owner_reference varchar(255) NOT NULL,
  application_type varchar(16) NOT NULL CHECK (application_type IN ('WEB','NATIVE','SERVICE')),
  client_auth_method varchar(32) NOT NULL
    CHECK (client_auth_method IN ('PRIVATE_KEY_JWT','TLS_CLIENT_AUTH','CLIENT_SECRET_BASIC','NONE')),
  grant_types text[] NOT NULL,
  status varchar(16) NOT NULL DEFAULT 'PENDING' CHECK (status IN ('PENDING','ACTIVE','DISABLED','RETIRED')),
  backchannel_logout_uri text NULL,
  service_tenant_id uuid NULL REFERENCES central_iam.tenants(id) ON DELETE RESTRICT,
  service_principal_id uuid NULL,
  service_principal_type varchar(16) GENERATED ALWAYS AS (CASE WHEN service_principal_id IS NULL THEN NULL ELSE 'SERVICE' END) STORED,
  configuration jsonb NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(configuration) = 'object'),
  created_at timestamptz NOT NULL DEFAULT clock_timestamp(), created_by uuid NULL,
  updated_at timestamptz NOT NULL DEFAULT clock_timestamp(), updated_by uuid NULL,
  version integer NOT NULL DEFAULT 1 CHECK (version > 0),
  -- The service principal must be a SERVICE principal.
  CONSTRAINT fk_application_service_principal FOREIGN KEY (service_principal_id, service_principal_type)
    REFERENCES central_iam.principals(id, principal_type) ON DELETE RESTRICT,
  CONSTRAINT uq_application_service_principal UNIQUE (service_principal_id),
  CONSTRAINT ck_application_auth_by_type CHECK (
       (application_type = 'WEB'     AND client_auth_method IN ('PRIVATE_KEY_JWT','TLS_CLIENT_AUTH','CLIENT_SECRET_BASIC'))
    OR (application_type = 'NATIVE'  AND client_auth_method = 'NONE')
    OR (application_type = 'SERVICE' AND client_auth_method IN ('PRIVATE_KEY_JWT','TLS_CLIENT_AUTH'))),
  CONSTRAINT ck_application_grants CHECK (
    cardinality(grant_types) > 0
    AND grant_types <@ ARRAY['authorization_code','refresh_token','client_credentials']::text[]
    AND ((application_type = 'SERVICE' AND grant_types = ARRAY['client_credentials']::text[])
      OR (application_type <> 'SERVICE' AND 'authorization_code' = ANY(grant_types)
          AND NOT ('client_credentials' = ANY(grant_types))))),
  CONSTRAINT ck_application_service_binding CHECK (
    (application_type = 'SERVICE') = (service_tenant_id IS NOT NULL AND service_principal_id IS NOT NULL)
    AND (application_type = 'SERVICE' OR (service_tenant_id IS NULL AND service_principal_id IS NULL))),
  CONSTRAINT ck_application_backchannel_logout CHECK (
    backchannel_logout_uri IS NULL
    OR (application_type = 'WEB' AND backchannel_logout_uri ~ '^https://[^#*\s]+$'))
);

-- Exact redirect URI allowlist (SDD §3.3). Type-specific rules (HTTPS for WEB,
-- RFC 8252 forms for NATIVE) are enforced by trigger in 009.
CREATE TABLE central_iam.application_redirect_uris (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  application_id uuid NOT NULL REFERENCES central_iam.applications(id) ON DELETE RESTRICT,
  uri_type varchar(16) NOT NULL DEFAULT 'LOGIN' CHECK (uri_type IN ('LOGIN','POST_LOGOUT')),
  redirect_uri text NOT NULL CHECK (redirect_uri !~ '[#*\s]' AND length(redirect_uri) <= 2048),
  created_at timestamptz NOT NULL DEFAULT clock_timestamp(), created_by uuid NULL,
  updated_at timestamptz NOT NULL DEFAULT clock_timestamp(), updated_by uuid NULL,
  version integer NOT NULL DEFAULT 1 CHECK (version > 0),
  CONSTRAINT uq_application_redirect_uri UNIQUE (application_id, uri_type, redirect_uri)
);

-- Client credentials (ADR-025). Never raw secrets or private keys.
CREATE TABLE central_iam.application_credentials (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  application_id uuid NOT NULL REFERENCES central_iam.applications(id) ON DELETE RESTRICT,
  credential_type varchar(24) NOT NULL CHECK (credential_type IN ('SECRET_DIGEST','PUBLIC_JWK','MTLS_CERT_THUMBPRINT')),
  kid varchar(255) NULL,
  secret_digest bytea NULL CHECK (secret_digest IS NULL OR octet_length(secret_digest) = 32),
  secret_key_version integer NULL CHECK (secret_key_version IS NULL OR secret_key_version > 0),
  public_jwk jsonb NULL CHECK (public_jwk IS NULL OR (jsonb_typeof(public_jwk) = 'object' AND NOT (public_jwk ?| ARRAY['d','p','q','dp','dq','qi','k']))),
  cert_thumbprint_s256 varchar(64) NULL CHECK (cert_thumbprint_s256 IS NULL OR cert_thumbprint_s256 ~ '^[A-Za-z0-9_-]{43}$'),
  status varchar(16) NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE','REVOKED','EXPIRED')),
  not_before timestamptz NOT NULL DEFAULT clock_timestamp(),
  expires_at timestamptz NOT NULL,
  revoked_at timestamptz NULL,
  created_at timestamptz NOT NULL DEFAULT clock_timestamp(), created_by uuid NULL,
  updated_at timestamptz NOT NULL DEFAULT clock_timestamp(), updated_by uuid NULL,
  version integer NOT NULL DEFAULT 1 CHECK (version > 0),
  CONSTRAINT ck_credential_material CHECK (
       (credential_type = 'SECRET_DIGEST' AND secret_digest IS NOT NULL AND secret_key_version IS NOT NULL
          AND public_jwk IS NULL AND cert_thumbprint_s256 IS NULL)
    OR (credential_type = 'PUBLIC_JWK' AND public_jwk IS NOT NULL AND kid IS NOT NULL
          AND secret_digest IS NULL AND cert_thumbprint_s256 IS NULL)
    OR (credential_type = 'MTLS_CERT_THUMBPRINT' AND cert_thumbprint_s256 IS NOT NULL
          AND secret_digest IS NULL AND public_jwk IS NULL)),
  CONSTRAINT ck_credential_lifetime CHECK (expires_at > not_before),
  -- Client secrets expire within 12 months (ADR-025).
  CONSTRAINT ck_credential_secret_max_lifetime CHECK (credential_type <> 'SECRET_DIGEST' OR expires_at <= not_before + interval '366 days'),
  CONSTRAINT ck_credential_revoked_at CHECK (status <> 'REVOKED' OR revoked_at IS NOT NULL),
  CONSTRAINT uq_credential_app_kid UNIQUE (application_id, kid)
);
CREATE INDEX ix_application_credentials_active ON central_iam.application_credentials(application_id) WHERE status = 'ACTIVE';
CREATE UNIQUE INDEX uq_credential_mtls_thumbprint ON central_iam.application_credentials(cert_thumbprint_s256) WHERE status = 'ACTIVE' AND cert_thumbprint_s256 IS NOT NULL;

-- Tenant enablement of a global application (ADR-007, ADR-030).
CREATE TABLE central_iam.application_tenant_access (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL REFERENCES central_iam.tenants(id) ON DELETE RESTRICT,
  application_id uuid NOT NULL REFERENCES central_iam.applications(id) ON DELETE RESTRICT,
  status varchar(16) NOT NULL DEFAULT 'PENDING' CHECK (status IN ('PENDING','ACTIVE','SUSPENDED','REVOKED','EXPIRED')),
  assignment_required boolean NOT NULL DEFAULT false,
  granted_at timestamptz NULL,
  granted_by uuid NULL REFERENCES central_iam.principals(id) ON DELETE RESTRICT,
  approved_by uuid NULL REFERENCES central_iam.principals(id) ON DELETE RESTRICT,
  expires_at timestamptz NULL,
  revoked_at timestamptz NULL,
  revocation_reason varchar(255) NULL,
  created_at timestamptz NOT NULL DEFAULT clock_timestamp(), created_by uuid NULL,
  updated_at timestamptz NOT NULL DEFAULT clock_timestamp(), updated_by uuid NULL,
  version integer NOT NULL DEFAULT 1 CHECK (version > 0),
  CONSTRAINT uq_application_tenant_access UNIQUE (tenant_id, application_id),
  CONSTRAINT uq_application_tenant_access_tenant_id UNIQUE (tenant_id, id),
  CONSTRAINT ck_app_tenant_access_dates CHECK (expires_at IS NULL OR granted_at IS NULL OR expires_at > granted_at),
  CONSTRAINT ck_app_tenant_access_active_granted CHECK (status <> 'ACTIVE' OR (granted_at IS NOT NULL AND approved_by IS NOT NULL)),
  CONSTRAINT ck_app_tenant_access_revoked_at CHECK (status <> 'REVOKED' OR revoked_at IS NOT NULL)
);
CREATE INDEX ix_application_tenant_access_tenant_status ON central_iam.application_tenant_access(tenant_id, status);
CREATE INDEX ix_application_tenant_access_app_status ON central_iam.application_tenant_access(application_id, status);

-- A SERVICE application is bound to exactly one tenant (ADR-026). Deferred so
-- the application and its tenant-access row can be created in one transaction.
ALTER TABLE central_iam.applications
  ADD CONSTRAINT fk_application_service_tenant_access FOREIGN KEY (service_tenant_id, id)
  REFERENCES central_iam.application_tenant_access(tenant_id, application_id)
  ON DELETE RESTRICT DEFERRABLE INITIALLY DEFERRED;

-- Optional per-application user assignment (ADR-030). Not RBAC.
CREATE TABLE central_iam.application_user_assignments (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL,
  application_id uuid NOT NULL,
  membership_id uuid NOT NULL,
  status varchar(16) NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE','REVOKED')),
  assigned_by uuid NULL REFERENCES central_iam.principals(id) ON DELETE RESTRICT,
  revoked_at timestamptz NULL,
  created_at timestamptz NOT NULL DEFAULT clock_timestamp(), created_by uuid NULL,
  updated_at timestamptz NOT NULL DEFAULT clock_timestamp(), updated_by uuid NULL,
  version integer NOT NULL DEFAULT 1 CHECK (version > 0),
  CONSTRAINT fk_assignment_tenant_access FOREIGN KEY (tenant_id, application_id)
    REFERENCES central_iam.application_tenant_access(tenant_id, application_id) ON DELETE RESTRICT,
  CONSTRAINT fk_assignment_membership FOREIGN KEY (tenant_id, membership_id)
    REFERENCES central_iam.tenant_memberships(tenant_id, id) ON DELETE RESTRICT,
  CONSTRAINT uq_assignment UNIQUE (tenant_id, application_id, membership_id),
  CONSTRAINT ck_assignment_revoked_at CHECK (status <> 'REVOKED' OR revoked_at IS NOT NULL)
);
CREATE INDEX ix_assignments_membership ON central_iam.application_user_assignments(tenant_id, membership_id);

COMMIT;
