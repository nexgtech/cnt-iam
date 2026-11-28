-- Central IAM PostgreSQL DDL
-- 005: Global API resource/scope catalog and tenant-scoped application grants
-- Target: PostgreSQL 15+. Apply scripts in numeric order with psql -v ON_ERROR_STOP=1.

BEGIN;
SET LOCAL ROLE central_iam_owner;

-- Platform-registered protected APIs (ADR-023). The audience is the RFC 8707
-- resource indicator: an absolute HTTPS URI without a fragment, globally unique.
CREATE TABLE central_iam.api_resources (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  resource_key varchar(100) NOT NULL UNIQUE CHECK (resource_key ~ '^[a-z0-9][a-z0-9._-]{1,99}$'),
  name varchar(255) NOT NULL,
  audience varchar(512) NOT NULL UNIQUE CHECK (audience ~ '^https://[^#*\s?]+$'),
  owner_reference varchar(255) NOT NULL,
  status varchar(16) NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE','DISABLED','RETIRED')),
  -- Confidential client allowed to call /iam/introspect for this resource (ADR-031).
  introspection_client_id uuid NULL REFERENCES central_iam.applications(id) ON DELETE RESTRICT,
  configuration jsonb NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(configuration) = 'object'),
  created_at timestamptz NOT NULL DEFAULT clock_timestamp(), created_by uuid NULL,
  updated_at timestamptz NOT NULL DEFAULT clock_timestamp(), updated_by uuid NULL,
  version integer NOT NULL DEFAULT 1 CHECK (version > 0)
);

-- Scopes belong to exactly one resource. Protocol scopes are reserved.
CREATE TABLE central_iam.oauth_scopes (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  resource_id uuid NOT NULL REFERENCES central_iam.api_resources(id) ON DELETE RESTRICT,
  scope_value varchar(150) NOT NULL
    CHECK (scope_value ~ '^[a-z0-9][a-z0-9:._-]{0,149}$'
       AND scope_value NOT IN ('openid','profile','email','offline_access','address','phone')),
  description text NULL,
  status varchar(16) NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE','DISABLED','RETIRED')),
  created_at timestamptz NOT NULL DEFAULT clock_timestamp(), created_by uuid NULL,
  updated_at timestamptz NOT NULL DEFAULT clock_timestamp(), updated_by uuid NULL,
  version integer NOT NULL DEFAULT 1 CHECK (version > 0),
  CONSTRAINT uq_scope_resource_value UNIQUE (resource_id, scope_value),
  CONSTRAINT uq_scope_resource_id UNIQUE (resource_id, id)
);

-- Tenant approval of an application's access to a resource.
CREATE TABLE central_iam.application_resource_grants (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL,
  application_id uuid NOT NULL,
  resource_id uuid NOT NULL REFERENCES central_iam.api_resources(id) ON DELETE RESTRICT,
  status varchar(16) NOT NULL DEFAULT 'PENDING' CHECK (status IN ('PENDING','APPROVED','SUSPENDED','REVOKED')),
  approved_by uuid NULL REFERENCES central_iam.principals(id) ON DELETE RESTRICT,
  approved_at timestamptz NULL,
  revoked_at timestamptz NULL,
  created_at timestamptz NOT NULL DEFAULT clock_timestamp(), created_by uuid NULL,
  updated_at timestamptz NOT NULL DEFAULT clock_timestamp(), updated_by uuid NULL,
  version integer NOT NULL DEFAULT 1 CHECK (version > 0),
  CONSTRAINT fk_app_resource_tenant_access FOREIGN KEY (tenant_id, application_id)
    REFERENCES central_iam.application_tenant_access(tenant_id, application_id) ON DELETE RESTRICT,
  CONSTRAINT uq_application_resource_grant UNIQUE (tenant_id, application_id, resource_id),
  CONSTRAINT uq_app_resource_grant_tenant_id UNIQUE (tenant_id, id),
  CONSTRAINT uq_app_resource_grant_tenant_resource UNIQUE (tenant_id, id, resource_id),
  CONSTRAINT ck_app_resource_approved CHECK (status <> 'APPROVED' OR (approved_at IS NOT NULL AND approved_by IS NOT NULL)),
  CONSTRAINT ck_app_resource_revoked_at CHECK (status <> 'REVOKED' OR revoked_at IS NOT NULL)
);
CREATE INDEX ix_app_resource_grants_tenant_app_status ON central_iam.application_resource_grants(tenant_id, application_id, status);

-- Individual scope grants under an approved resource grant. The two composite
-- FKs guarantee the scope belongs to the same resource as the parent grant.
CREATE TABLE central_iam.application_scope_grants (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL,
  application_resource_grant_id uuid NOT NULL,
  resource_id uuid NOT NULL,
  scope_id uuid NOT NULL,
  status varchar(16) NOT NULL DEFAULT 'APPROVED' CHECK (status IN ('APPROVED','REVOKED')),
  approved_by uuid NULL REFERENCES central_iam.principals(id) ON DELETE RESTRICT,
  approved_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  revoked_at timestamptz NULL,
  created_at timestamptz NOT NULL DEFAULT clock_timestamp(), created_by uuid NULL,
  updated_at timestamptz NOT NULL DEFAULT clock_timestamp(), updated_by uuid NULL,
  version integer NOT NULL DEFAULT 1 CHECK (version > 0),
  CONSTRAINT fk_app_scope_parent_same_resource FOREIGN KEY (tenant_id, application_resource_grant_id, resource_id)
    REFERENCES central_iam.application_resource_grants(tenant_id, id, resource_id) ON DELETE RESTRICT,
  CONSTRAINT fk_app_scope_scope_same_resource FOREIGN KEY (resource_id, scope_id)
    REFERENCES central_iam.oauth_scopes(resource_id, id) ON DELETE RESTRICT,
  CONSTRAINT uq_app_scope_grant UNIQUE (application_resource_grant_id, scope_id),
  CONSTRAINT ck_app_scope_revoked_at CHECK (status <> 'REVOKED' OR revoked_at IS NOT NULL)
);
CREATE INDEX ix_app_scope_grants_parent_status ON central_iam.application_scope_grants(tenant_id, application_resource_grant_id, status);

COMMIT;
