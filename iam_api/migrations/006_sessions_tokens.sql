-- Central IAM PostgreSQL DDL
-- 006: SSO sessions, application sessions, authorization codes,
--      refresh-token families/tokens and back-channel logout delivery
-- Target: PostgreSQL 15+. Apply scripts in numeric order with psql -v ON_ERROR_STOP=1.

BEGIN;
SET LOCAL ROLE central_iam_owner;

-- Browser SSO session at Central IAM (ADR-016). The cookie value is never
-- stored, only its SHA-256 digest. sid is the public identifier used in tokens.
CREATE TABLE central_iam.sso_sessions (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL,
  principal_id uuid NOT NULL,
  membership_id uuid NOT NULL,
  identity_provider_id uuid NOT NULL,
  sid varchar(64) NOT NULL UNIQUE CHECK (sid ~ '^[A-Za-z0-9_-]{22,64}$'),
  cookie_digest bytea NOT NULL UNIQUE CHECK (octet_length(cookie_digest) = 32),
  status varchar(16) NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE','REVOKED','EXPIRED')),
  authenticated_at timestamptz NOT NULL,
  auth_time timestamptz NOT NULL,
  assurance_level varchar(32) NOT NULL
    CHECK (assurance_level IN ('UNKNOWN','SINGLE_FACTOR','MFA','PHISHING_RESISTANT_MFA')),
  acr varchar(255) NULL,
  amr text[] NOT NULL DEFAULT ARRAY[]::text[],
  authn_context text[] NOT NULL DEFAULT ARRAY[]::text[],
  last_seen_at timestamptz NULL,
  idle_expires_at timestamptz NOT NULL,
  absolute_expires_at timestamptz NOT NULL,
  revoked_at timestamptz NULL,
  revocation_reason varchar(100) NULL,
  created_at timestamptz NOT NULL DEFAULT clock_timestamp(), created_by uuid NULL,
  updated_at timestamptz NOT NULL DEFAULT clock_timestamp(), updated_by uuid NULL,
  version integer NOT NULL DEFAULT 1 CHECK (version > 0),
  CONSTRAINT fk_sso_membership_principal FOREIGN KEY (tenant_id, membership_id, principal_id)
    REFERENCES central_iam.tenant_memberships(tenant_id, id, principal_id) ON DELETE RESTRICT,
  CONSTRAINT fk_sso_identity_provider FOREIGN KEY (tenant_id, identity_provider_id)
    REFERENCES central_iam.identity_providers(tenant_id, id) ON DELETE RESTRICT,
  CONSTRAINT uq_sso_tenant_id UNIQUE (tenant_id, id),
  CONSTRAINT uq_sso_binding UNIQUE (tenant_id, id, principal_id, membership_id),
  CONSTRAINT ck_sso_expiry CHECK (absolute_expires_at > authenticated_at
                                  AND idle_expires_at <= absolute_expires_at
                                  AND absolute_expires_at <= authenticated_at + interval '24 hours'),
  CONSTRAINT ck_sso_revoked_at CHECK (status <> 'REVOKED' OR revoked_at IS NOT NULL)
);
CREATE INDEX ix_sso_tenant_principal_status ON central_iam.sso_sessions(tenant_id, principal_id, status);
CREATE INDEX ix_sso_active_expiry ON central_iam.sso_sessions(absolute_expires_at) WHERE status = 'ACTIVE';

-- Per-client session under an SSO session (replaces the v2.1 `sessions` table).
CREATE TABLE central_iam.application_sessions (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL,
  sso_session_id uuid NOT NULL,
  principal_id uuid NOT NULL,
  membership_id uuid NOT NULL,
  application_id uuid NOT NULL,
  status varchar(16) NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE','REVOKED','EXPIRED')),
  expires_at timestamptz NOT NULL,
  revoked_at timestamptz NULL,
  revocation_reason varchar(100) NULL,
  created_at timestamptz NOT NULL DEFAULT clock_timestamp(), created_by uuid NULL,
  updated_at timestamptz NOT NULL DEFAULT clock_timestamp(), updated_by uuid NULL,
  version integer NOT NULL DEFAULT 1 CHECK (version > 0),
  CONSTRAINT fk_app_session_sso FOREIGN KEY (tenant_id, sso_session_id, principal_id, membership_id)
    REFERENCES central_iam.sso_sessions(tenant_id, id, principal_id, membership_id) ON DELETE RESTRICT,
  CONSTRAINT fk_app_session_tenant_access FOREIGN KEY (tenant_id, application_id)
    REFERENCES central_iam.application_tenant_access(tenant_id, application_id) ON DELETE RESTRICT,
  CONSTRAINT uq_app_session_tenant_id UNIQUE (tenant_id, id),
  CONSTRAINT uq_app_session_binding UNIQUE (tenant_id, id, application_id, principal_id),
  CONSTRAINT uq_app_session_tenant_id_app UNIQUE (tenant_id, id, application_id),
  CONSTRAINT uq_app_session_per_sso_app UNIQUE (sso_session_id, application_id),
  CONSTRAINT ck_app_session_revoked_at CHECK (status <> 'REVOKED' OR revoked_at IS NOT NULL)
);
CREATE INDEX ix_app_sessions_sso ON central_iam.application_sessions(tenant_id, sso_session_id);
CREATE INDEX ix_app_sessions_tenant_app_status ON central_iam.application_sessions(tenant_id, application_id, status);

-- One-time authorization codes: digest only, 60-second lifetime (ADR-024).
CREATE TABLE central_iam.authorization_codes (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL,
  application_id uuid NOT NULL,
  principal_id uuid NOT NULL,
  application_session_id uuid NOT NULL,
  code_digest bytea NOT NULL UNIQUE CHECK (octet_length(code_digest) = 32),
  redirect_uri text NOT NULL,
  code_challenge varchar(43) NOT NULL CHECK (code_challenge ~ '^[A-Za-z0-9_-]{43}$'),
  code_challenge_method varchar(4) NOT NULL DEFAULT 'S256' CHECK (code_challenge_method = 'S256'),
  nonce varchar(512) NULL,
  scopes text[] NOT NULL DEFAULT ARRAY[]::text[],
  resources text[] NOT NULL DEFAULT ARRAY[]::text[],
  auth_time timestamptz NOT NULL,
  expires_at timestamptz NOT NULL,
  consumed_at timestamptz NULL,
  created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  CONSTRAINT fk_auth_code_app_session FOREIGN KEY (tenant_id, application_session_id, application_id, principal_id)
    REFERENCES central_iam.application_sessions(tenant_id, id, application_id, principal_id) ON DELETE RESTRICT,
  CONSTRAINT ck_auth_code_expiry CHECK (expires_at > created_at AND expires_at <= created_at + interval '60 seconds'),
  CONSTRAINT ck_auth_code_consumed CHECK (consumed_at IS NULL OR consumed_at >= created_at)
);
CREATE INDEX ix_authorization_codes_expiry ON central_iam.authorization_codes(expires_at);

-- Refresh-token families belong to an application session; never outlive the SSO session.
CREATE TABLE central_iam.refresh_token_families (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL,
  application_session_id uuid NOT NULL,
  application_id uuid NOT NULL,
  resource_set text[] NOT NULL CHECK (cardinality(resource_set) > 0),
  scope_set text[] NOT NULL DEFAULT ARRAY[]::text[],
  status varchar(16) NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE','REVOKED','EXPIRED')),
  absolute_expires_at timestamptz NOT NULL,
  originating_code_digest bytea NULL CHECK (originating_code_digest IS NULL OR octet_length(originating_code_digest) = 32),
  created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  revoked_at timestamptz NULL,
  revocation_reason varchar(100) NULL,
  CONSTRAINT fk_refresh_family_app_session FOREIGN KEY (tenant_id, application_session_id, application_id)
    REFERENCES central_iam.application_sessions(tenant_id, id, application_id) ON DELETE RESTRICT,
  CONSTRAINT uq_refresh_family_tenant_id UNIQUE (tenant_id, id),
  CONSTRAINT ck_refresh_family_expiry CHECK (absolute_expires_at > created_at),
  CONSTRAINT ck_refresh_family_revoked_at CHECK (status <> 'REVOKED' OR revoked_at IS NOT NULL)
);
CREATE INDEX ix_refresh_families_app_session ON central_iam.refresh_token_families(tenant_id, application_session_id);
CREATE INDEX ix_refresh_families_origin_code ON central_iam.refresh_token_families(originating_code_digest) WHERE originating_code_digest IS NOT NULL;

-- Opaque refresh tokens: keyed HMAC digest only, versioned key.
CREATE TABLE central_iam.refresh_tokens (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL,
  family_id uuid NOT NULL,
  token_digest bytea NOT NULL UNIQUE CHECK (octet_length(token_digest) = 32),
  digest_key_version integer NOT NULL CHECK (digest_key_version > 0),
  parent_token_id uuid NULL,
  status varchar(16) NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE','CONSUMED','REVOKED','EXPIRED')),
  issued_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  idle_expires_at timestamptz NOT NULL,
  consumed_at timestamptz NULL,
  revoked_at timestamptz NULL,
  reuse_detected_at timestamptz NULL,
  CONSTRAINT fk_refresh_token_family FOREIGN KEY (tenant_id, family_id)
    REFERENCES central_iam.refresh_token_families(tenant_id, id) ON DELETE RESTRICT,
  CONSTRAINT uq_refresh_token_family_id UNIQUE (tenant_id, family_id, id),
  CONSTRAINT fk_refresh_token_parent_same_family FOREIGN KEY (tenant_id, family_id, parent_token_id)
    REFERENCES central_iam.refresh_tokens(tenant_id, family_id, id) ON DELETE RESTRICT,
  CONSTRAINT ck_refresh_token_expiry CHECK (idle_expires_at > issued_at),
  CONSTRAINT ck_refresh_token_consumed CHECK (status <> 'CONSUMED' OR consumed_at IS NOT NULL),
  CONSTRAINT ck_refresh_token_revoked CHECK (status <> 'REVOKED' OR revoked_at IS NOT NULL)
);
-- Rotation invariant: at most one usable token per family at any time.
CREATE UNIQUE INDEX uq_refresh_token_one_active_per_family ON central_iam.refresh_tokens(family_id) WHERE status = 'ACTIVE';
CREATE INDEX ix_refresh_tokens_family ON central_iam.refresh_tokens(tenant_id, family_id);
CREATE INDEX ix_refresh_tokens_active_expiry ON central_iam.refresh_tokens(idle_expires_at) WHERE status = 'ACTIVE';

-- Durable back-channel logout delivery (ADR-017). The logout token itself is
-- never stored; it is regenerated per attempt.
CREATE TABLE central_iam.logout_notifications (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL,
  sso_session_id uuid NOT NULL,
  application_id uuid NOT NULL REFERENCES central_iam.applications(id) ON DELETE RESTRICT,
  delivery_status varchar(16) NOT NULL DEFAULT 'PENDING' CHECK (delivery_status IN ('PENDING','DELIVERED','RETRY','DEAD_LETTER')),
  attempt_count integer NOT NULL DEFAULT 0 CHECK (attempt_count >= 0),
  next_attempt_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  delivered_at timestamptz NULL,
  last_error_code varchar(100) NULL,
  created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  CONSTRAINT fk_logout_sso FOREIGN KEY (tenant_id, sso_session_id)
    REFERENCES central_iam.sso_sessions(tenant_id, id) ON DELETE RESTRICT,
  CONSTRAINT uq_logout_notification UNIQUE (sso_session_id, application_id),
  CONSTRAINT ck_logout_delivered CHECK (delivery_status <> 'DELIVERED' OR delivered_at IS NOT NULL)
);
CREATE INDEX ix_logout_notifications_pending ON central_iam.logout_notifications(tenant_id, next_attempt_at)
  WHERE delivery_status IN ('PENDING','RETRY');

COMMIT;
