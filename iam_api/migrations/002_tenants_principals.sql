-- Central IAM PostgreSQL DDL
-- 002: Tenant registry, tenant configuration and global principals
-- Target: PostgreSQL 15+. Apply scripts in numeric order with psql -v ON_ERROR_STOP=1.

BEGIN;
SET LOCAL ROLE central_iam_owner;

-- Global platform registry (not tenant-RLS; platform-admin services only).
CREATE TABLE central_iam.tenants (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_key varchar(100) NOT NULL UNIQUE CHECK (tenant_key ~ '^[a-z0-9][a-z0-9-]{1,99}$'),
  name varchar(255) NOT NULL,
  status varchar(20) NOT NULL DEFAULT 'PROVISIONING'
    CHECK (status IN ('PROVISIONING','ACTIVE','SUSPENDED','RETIRING','RETIRED')),
  is_platform_tenant boolean NOT NULL DEFAULT false,
  created_at timestamptz NOT NULL DEFAULT clock_timestamp(), created_by uuid NULL,
  updated_at timestamptz NOT NULL DEFAULT clock_timestamp(), updated_by uuid NULL,
  version integer NOT NULL DEFAULT 1 CHECK (version > 0),
  CONSTRAINT ck_platform_tenant_key CHECK (NOT is_platform_tenant OR tenant_key = 'platform')
);
-- At most one platform tenant (ADR-029).
CREATE UNIQUE INDEX uq_tenants_single_platform ON central_iam.tenants(is_platform_tenant) WHERE is_platform_tenant;

-- Verified domains drive home-realm discovery (ADR-021). A domain belongs to one tenant.
CREATE TABLE central_iam.tenant_domains (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL REFERENCES central_iam.tenants(id) ON DELETE RESTRICT,
  domain varchar(253) NOT NULL,
  verification_method varchar(16) NOT NULL DEFAULT 'DNS_TXT' CHECK (verification_method IN ('DNS_TXT','MANUAL')),
  verification_challenge varchar(255) NULL,
  verification_status varchar(20) NOT NULL DEFAULT 'PENDING'
    CHECK (verification_status IN ('PENDING','VERIFIED','REJECTED','DISABLED')),
  verified_at timestamptz NULL,
  created_at timestamptz NOT NULL DEFAULT clock_timestamp(), created_by uuid NULL,
  updated_at timestamptz NOT NULL DEFAULT clock_timestamp(), updated_by uuid NULL,
  version integer NOT NULL DEFAULT 1 CHECK (version > 0),
  CONSTRAINT uq_tenant_domains_tenant_id UNIQUE (tenant_id, id),
  CONSTRAINT uq_tenant_domains_domain UNIQUE (domain),
  CONSTRAINT ck_tenant_domain_normalized CHECK (domain = lower(domain) AND domain ~ '^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$'),
  CONSTRAINT ck_tenant_domain_verified_at CHECK (verification_status <> 'VERIFIED' OR verified_at IS NOT NULL)
);

-- Versioned tenant policy (DDD §3.3). policy_config is validated against a
-- versioned JSON schema in the service layer before activation; the checks
-- below only guarantee the mandatory keys exist and enums are valid.
CREATE TABLE central_iam.tenant_policies (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL REFERENCES central_iam.tenants(id) ON DELETE RESTRICT,
  policy_version integer NOT NULL CHECK (policy_version > 0),
  policy_config jsonb NOT NULL CHECK (jsonb_typeof(policy_config) = 'object'),
  status varchar(20) NOT NULL DEFAULT 'DRAFT' CHECK (status IN ('DRAFT','ACTIVE','INACTIVE')),
  effective_from timestamptz NULL,
  created_at timestamptz NOT NULL DEFAULT clock_timestamp(), created_by uuid NULL,
  updated_at timestamptz NOT NULL DEFAULT clock_timestamp(), updated_by uuid NULL,
  version integer NOT NULL DEFAULT 1 CHECK (version > 0),
  CONSTRAINT uq_tenant_policy_version UNIQUE (tenant_id, policy_version),
  CONSTRAINT uq_tenant_policies_tenant_id UNIQUE (tenant_id, id),
  CONSTRAINT ck_tenant_policy_active_effective CHECK (status <> 'ACTIVE' OR effective_from IS NOT NULL),
  CONSTRAINT ck_tenant_policy_required_keys CHECK (
    policy_config ?& ARRAY['membership_mode','allow_guest_users','minimum_assurance',
                           'sso_idle_seconds','sso_absolute_seconds','refresh_idle_seconds',
                           'access_token_seconds','upstream_logout']),
  CONSTRAINT ck_tenant_policy_membership_mode CHECK (
    policy_config->>'membership_mode' IN ('PREPROVISIONED','JIT_APP_ROLE')
    AND (policy_config->>'membership_mode' <> 'JIT_APP_ROLE' OR length(coalesce(policy_config->>'jit_required_app_role','')) > 0)),
  CONSTRAINT ck_tenant_policy_assurance CHECK (
    policy_config->>'minimum_assurance' IN ('SINGLE_FACTOR','MFA','PHISHING_RESISTANT_MFA')),
  -- Platform maximums (ADR-024): SSO idle 8 h, SSO absolute 24 h, refresh idle 8 h, access token 15 min.
  CONSTRAINT ck_tenant_policy_lifetimes CHECK (
    (policy_config->>'sso_idle_seconds')::int BETWEEN 300 AND 28800
    AND (policy_config->>'sso_absolute_seconds')::int BETWEEN 900 AND 86400
    AND (policy_config->>'sso_idle_seconds')::int <= (policy_config->>'sso_absolute_seconds')::int
    AND (policy_config->>'refresh_idle_seconds')::int BETWEEN 300 AND 28800
    AND (policy_config->>'access_token_seconds')::int BETWEEN 60 AND 900)
);
CREATE UNIQUE INDEX uq_tenant_policy_one_active ON central_iam.tenant_policies(tenant_id) WHERE status = 'ACTIVE';

-- Global internal principals (ADR-005). No email/UPN: identity is the UUID.
CREATE TABLE central_iam.principals (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  principal_type varchar(16) NOT NULL DEFAULT 'HUMAN' CHECK (principal_type IN ('HUMAN','SERVICE')),
  status varchar(16) NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE','DISABLED','RETIRED')),
  created_at timestamptz NOT NULL DEFAULT clock_timestamp(), created_by uuid NULL,
  updated_at timestamptz NOT NULL DEFAULT clock_timestamp(), updated_by uuid NULL,
  version integer NOT NULL DEFAULT 1 CHECK (version > 0),
  CONSTRAINT uq_principals_id_type UNIQUE (id, principal_type)
);

COMMIT;
