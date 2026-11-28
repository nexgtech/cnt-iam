-- Central IAM PostgreSQL DDL
-- 003: Identity providers, external identities and tenant memberships
-- Target: PostgreSQL 15+. Apply scripts in numeric order with psql -v ON_ERROR_STOP=1.

BEGIN;
SET LOCAL ROLE central_iam_owner;

-- Tenant Entra configuration (ADR-018). Central IAM authenticates to Entra with
-- one platform multi-tenant application whose certificate lives in Vault, so
-- there is no per-tenant client ID or secret here. The authority is always
-- tenant-specific; 'common'/'organizations' are impossible by construction.
CREATE TABLE central_iam.identity_providers (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL REFERENCES central_iam.tenants(id) ON DELETE RESTRICT,
  provider_type varchar(30) NOT NULL DEFAULT 'ENTRA_ID' CHECK (provider_type IN ('ENTRA_ID')),
  provider_name varchar(255) NOT NULL,
  entra_tenant_id uuid NOT NULL,
  issuer text NOT NULL,
  authority_url text NOT NULL,
  status varchar(16) NOT NULL DEFAULT 'PENDING' CHECK (status IN ('PENDING','ACTIVE','DISABLED','RETIRED')),
  -- Maps Conditional Access authentication-context IDs (acrs) to assurance levels (ADR-022),
  -- e.g. {"c1": "MFA", "c2": "PHISHING_RESISTANT_MFA"}.
  assurance_context_map jsonb NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(assurance_context_map) = 'object'),
  allowed_claims jsonb NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(allowed_claims) = 'array'),
  created_at timestamptz NOT NULL DEFAULT clock_timestamp(), created_by uuid NULL,
  updated_at timestamptz NOT NULL DEFAULT clock_timestamp(), updated_by uuid NULL,
  version integer NOT NULL DEFAULT 1 CHECK (version > 0),
  CONSTRAINT uq_idp_tenant_id UNIQUE (tenant_id, id),
  CONSTRAINT uq_idp_tenant_id_issuer UNIQUE (tenant_id, id, issuer),
  CONSTRAINT ck_idp_entra_issuer CHECK (issuer = 'https://login.microsoftonline.com/' || entra_tenant_id::text || '/v2.0'),
  CONSTRAINT ck_idp_entra_authority CHECK (authority_url = 'https://login.microsoftonline.com/' || entra_tenant_id::text || '/v2.0')
);
-- One directory belongs to exactly one tenant (ADR-019), and a tenant has at most one active IdP.
CREATE UNIQUE INDEX uq_idp_issuer_not_retired ON central_iam.identity_providers(issuer) WHERE status <> 'RETIRED';
CREATE UNIQUE INDEX uq_idp_one_active_per_tenant ON central_iam.identity_providers(tenant_id) WHERE status = 'ACTIVE';

-- External identity key is (issuer, subject) where subject = Entra oid (ADR-019).
-- provider_sub is the pairwise Entra sub, kept for diagnostics only; never used for lookup.
-- email/display_name are display attributes only and deliberately have no index.
CREATE TABLE central_iam.external_identities (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL,
  identity_provider_id uuid NOT NULL,
  principal_id uuid NOT NULL REFERENCES central_iam.principals(id) ON DELETE RESTRICT,
  issuer text NOT NULL,
  subject varchar(255) NOT NULL CHECK (length(subject) > 0),
  provider_sub varchar(255) NULL,
  is_guest boolean NOT NULL DEFAULT false,
  email varchar(320) NULL,
  display_name varchar(255) NULL,
  first_linked_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  last_authenticated_at timestamptz NULL,
  created_at timestamptz NOT NULL DEFAULT clock_timestamp(), created_by uuid NULL,
  updated_at timestamptz NOT NULL DEFAULT clock_timestamp(), updated_by uuid NULL,
  version integer NOT NULL DEFAULT 1 CHECK (version > 0),
  CONSTRAINT fk_external_identity_idp_tenant_issuer FOREIGN KEY (tenant_id, identity_provider_id, issuer)
    REFERENCES central_iam.identity_providers(tenant_id, id, issuer) ON DELETE RESTRICT,
  CONSTRAINT uq_external_identity_issuer_subject UNIQUE (issuer, subject),
  CONSTRAINT uq_external_identity_tenant_id UNIQUE (tenant_id, id),
  CONSTRAINT uq_external_identity_tenant_principal UNIQUE (tenant_id, principal_id)
);
CREATE INDEX ix_external_identity_principal ON central_iam.external_identities(principal_id);

-- Tenant membership (ADR-006, ADR-020).
CREATE TABLE central_iam.tenant_memberships (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL REFERENCES central_iam.tenants(id) ON DELETE RESTRICT,
  principal_id uuid NOT NULL REFERENCES central_iam.principals(id) ON DELETE RESTRICT,
  membership_type varchar(16) NOT NULL DEFAULT 'STANDARD' CHECK (membership_type IN ('STANDARD','GUEST','SERVICE')),
  source varchar(16) NOT NULL CHECK (source IN ('PREPROVISIONED','JIT','BOOTSTRAP')),
  status varchar(16) NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE','SUSPENDED','REVOKED','EXPIRED')),
  joined_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  expires_at timestamptz NULL,
  suspended_at timestamptz NULL,
  revoked_at timestamptz NULL,
  status_reason varchar(255) NULL,
  created_at timestamptz NOT NULL DEFAULT clock_timestamp(), created_by uuid NULL,
  updated_at timestamptz NOT NULL DEFAULT clock_timestamp(), updated_by uuid NULL,
  version integer NOT NULL DEFAULT 1 CHECK (version > 0),
  CONSTRAINT uq_membership_tenant_principal UNIQUE (tenant_id, principal_id),
  CONSTRAINT uq_membership_tenant_id UNIQUE (tenant_id, id),
  CONSTRAINT uq_membership_tenant_id_principal UNIQUE (tenant_id, id, principal_id),
  CONSTRAINT ck_membership_dates CHECK (expires_at IS NULL OR expires_at > joined_at),
  CONSTRAINT ck_membership_revoked_at CHECK (status <> 'REVOKED' OR revoked_at IS NOT NULL),
  CONSTRAINT ck_membership_suspended_at CHECK (status <> 'SUSPENDED' OR suspended_at IS NOT NULL),
  CONSTRAINT ck_membership_service_source CHECK (membership_type <> 'SERVICE' OR source = 'PREPROVISIONED')
);
CREATE INDEX ix_memberships_principal_status ON central_iam.tenant_memberships(principal_id, status);
CREATE INDEX ix_memberships_tenant_status ON central_iam.tenant_memberships(tenant_id, status);

COMMIT;
