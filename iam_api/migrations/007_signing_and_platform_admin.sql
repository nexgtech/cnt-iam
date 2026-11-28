-- Central IAM PostgreSQL DDL
-- 007: Signing-key metadata and platform administration
-- Target: PostgreSQL 15+. Apply scripts in numeric order with psql -v ON_ERROR_STOP=1.

BEGIN;
SET LOCAL ROLE central_iam_owner;

-- Public key metadata only; private keys stay in Vault (ADR-011, ADR-024).
-- Lifecycle: GENERATED -> PUBLISHED (in JWKS, not signing) -> ACTIVE (signing)
--            -> RETIRING (in JWKS, not signing) -> RETIRED; any -> COMPROMISED.
CREATE TABLE central_iam.signing_keys (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  kid varchar(255) NOT NULL UNIQUE CHECK (kid ~ '^[A-Za-z0-9._-]{1,255}$'),
  algorithm varchar(8) NOT NULL DEFAULT 'RS256' CHECK (algorithm = 'RS256'),
  key_type varchar(8) NOT NULL DEFAULT 'RSA' CHECK (key_type = 'RSA'),
  key_size integer NOT NULL DEFAULT 3072 CHECK (key_size >= 3072),
  key_reference text NOT NULL,
  public_jwk jsonb NOT NULL CHECK (jsonb_typeof(public_jwk) = 'object' AND NOT (public_jwk ?| ARRAY['d','p','q','dp','dq','qi'])),
  public_key_thumbprint varchar(64) NULL,
  status varchar(16) NOT NULL DEFAULT 'GENERATED'
    CHECK (status IN ('GENERATED','PUBLISHED','ACTIVE','RETIRING','RETIRED','COMPROMISED')),
  published_at timestamptz NULL,
  activated_at timestamptz NULL,
  retired_at timestamptz NULL,
  compromised_at timestamptz NULL,
  created_at timestamptz NOT NULL DEFAULT clock_timestamp(), created_by uuid NULL,
  updated_at timestamptz NOT NULL DEFAULT clock_timestamp(), updated_by uuid NULL,
  version integer NOT NULL DEFAULT 1 CHECK (version > 0),
  CONSTRAINT ck_signing_key_published_time CHECK (status NOT IN ('PUBLISHED','ACTIVE','RETIRING') OR published_at IS NOT NULL),
  CONSTRAINT ck_signing_key_active_time CHECK (status <> 'ACTIVE' OR activated_at IS NOT NULL),
  -- Publish at least 24 h before signing (ADR-024).
  CONSTRAINT ck_signing_key_publish_lead CHECK (activated_at IS NULL OR published_at IS NULL OR activated_at >= published_at + interval '24 hours'),
  CONSTRAINT ck_signing_key_retired_time CHECK (status <> 'RETIRED' OR retired_at IS NOT NULL),
  CONSTRAINT ck_signing_key_compromised_time CHECK (status <> 'COMPROMISED' OR compromised_at IS NOT NULL)
);
CREATE UNIQUE INDEX uq_signing_key_one_active ON central_iam.signing_keys(algorithm) WHERE status = 'ACTIVE';

-- Append-only key lifecycle history.
CREATE TABLE central_iam.key_rotation_events (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  signing_key_id uuid NOT NULL REFERENCES central_iam.signing_keys(id) ON DELETE RESTRICT,
  event_type varchar(16) NOT NULL CHECK (event_type IN ('GENERATED','PUBLISHED','ACTIVATED','RETIRING','RETIRED','COMPROMISED')),
  actor_principal_id uuid NULL REFERENCES central_iam.principals(id) ON DELETE RESTRICT,
  actor_type varchar(20) NOT NULL CHECK (actor_type IN ('PLATFORM_ADMIN','SYSTEM')),
  actor_reference varchar(255) NULL,
  event_metadata jsonb NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(event_metadata) = 'object'),
  occurred_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  CONSTRAINT ck_key_event_actor CHECK (actor_principal_id IS NOT NULL OR (actor_type = 'SYSTEM' AND actor_reference IS NOT NULL))
);
CREATE TRIGGER trg_key_rotation_events_append_only BEFORE UPDATE OR DELETE ON central_iam.key_rotation_events
  FOR EACH ROW EXECUTE FUNCTION central_iam.prevent_mutation();

-- Platform administration (ADR-029). Fixed role set; no SUPER_ADMIN.
-- Holders must also have an active membership in the platform tenant
-- (checked by the service layer on every request).
CREATE TABLE central_iam.platform_admin_assignments (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  principal_id uuid NOT NULL REFERENCES central_iam.principals(id) ON DELETE RESTRICT,
  admin_role varchar(32) NOT NULL CHECK (admin_role IN ('PLATFORM_ADMIN','SECURITY_ADMIN','AUDITOR')),
  assignment_source varchar(16) NOT NULL DEFAULT 'ADMIN' CHECK (assignment_source IN ('ADMIN','BOOTSTRAP')),
  status varchar(16) NOT NULL DEFAULT 'PENDING' CHECK (status IN ('PENDING','ACTIVE','REJECTED','REVOKED')),
  granted_by uuid NULL REFERENCES central_iam.principals(id) ON DELETE RESTRICT,
  approved_by uuid NULL REFERENCES central_iam.principals(id) ON DELETE RESTRICT,
  granted_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  approved_at timestamptz NULL,
  expires_at timestamptz NULL,
  revoked_at timestamptz NULL,
  created_at timestamptz NOT NULL DEFAULT clock_timestamp(), created_by uuid NULL,
  updated_at timestamptz NOT NULL DEFAULT clock_timestamp(), updated_by uuid NULL,
  version integer NOT NULL DEFAULT 1 CHECK (version > 0),
  -- No self-grant, no self-approval, proposer and approver differ.
  CONSTRAINT ck_platform_admin_no_self_grant CHECK (granted_by IS NULL OR granted_by <> principal_id),
  CONSTRAINT ck_platform_admin_no_self_approve CHECK (approved_by IS NULL OR (approved_by <> principal_id AND approved_by IS DISTINCT FROM granted_by)),
  -- Admin-sourced assignments need a proposer; ACTIVE needs an approver unless bootstrap.
  CONSTRAINT ck_platform_admin_grantor CHECK (assignment_source = 'BOOTSTRAP' OR granted_by IS NOT NULL),
  CONSTRAINT ck_platform_admin_active_approved CHECK (
    status <> 'ACTIVE' OR assignment_source = 'BOOTSTRAP' OR (approved_by IS NOT NULL AND approved_at IS NOT NULL)),
  CONSTRAINT ck_platform_admin_expiry CHECK (expires_at IS NULL OR expires_at > granted_at),
  CONSTRAINT ck_platform_admin_revoked_at CHECK (status <> 'REVOKED' OR revoked_at IS NOT NULL)
);
CREATE UNIQUE INDEX uq_platform_admin_active_role ON central_iam.platform_admin_assignments(principal_id, admin_role)
  WHERE status IN ('PENDING','ACTIVE');
CREATE INDEX ix_platform_admin_principal_status ON central_iam.platform_admin_assignments(principal_id, status);

-- Optional dual-control approvals. Not granted to runtime until an access
-- policy is approved (DDD §7); drop if dual control is not enabled.
CREATE TABLE central_iam.admin_approvals (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NULL REFERENCES central_iam.tenants(id) ON DELETE RESTRICT,
  requested_by uuid NOT NULL REFERENCES central_iam.principals(id) ON DELETE RESTRICT,
  approved_by uuid NULL REFERENCES central_iam.principals(id) ON DELETE RESTRICT,
  action_type varchar(100) NOT NULL,
  target_resource_type varchar(100) NOT NULL,
  target_resource_id uuid NULL,
  approval_status varchar(16) NOT NULL DEFAULT 'PENDING' CHECK (approval_status IN ('PENDING','APPROVED','REJECTED','CANCELLED')),
  request_payload jsonb NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(request_payload) = 'object'),
  decision_reason text NULL,
  requested_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  decided_at timestamptz NULL,
  created_at timestamptz NOT NULL DEFAULT clock_timestamp(), created_by uuid NULL,
  updated_at timestamptz NOT NULL DEFAULT clock_timestamp(), updated_by uuid NULL,
  version integer NOT NULL DEFAULT 1 CHECK (version > 0),
  CONSTRAINT ck_approval_decision CHECK ((approval_status = 'PENDING' AND approved_by IS NULL AND decided_at IS NULL)
                                      OR (approval_status <> 'PENDING' AND decided_at IS NOT NULL)),
  CONSTRAINT ck_approval_no_self_approval CHECK (approved_by IS NULL OR approved_by <> requested_by)
);
CREATE INDEX ix_admin_approvals_pending ON central_iam.admin_approvals(requested_at) WHERE approval_status = 'PENDING';

COMMIT;
