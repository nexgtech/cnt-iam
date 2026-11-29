-- Central IAM PostgreSQL DDL
-- 011: Customer-owned Entra app registrations (ADR-036)
-- Target: PostgreSQL 15+. Forward script: apply with app.ops.migrate.
--
-- An identity provider signs in either with the platform's multi-tenant Entra
-- app (PLATFORM_APP, ADR-018) or with a registration in the customer's own
-- directory (CUSTOMER_APP), which has its own client ID and client secret.
--
-- The secret VALUE and its EXPIRY live in Vault, written there by an
-- administrator on the client's own rotation schedule:
--   vault:<path>  ->  { "client_secret": "...", "expires_at": "<ISO-8601>" }
-- Central IAM stores only the reference, plus what it last OBSERVED about the
-- credential (expiry read from Vault and a health check against Entra), so it
-- can warn before expiry instead of failing when users sign in.

BEGIN;
SET LOCAL ROLE central_iam_owner;

ALTER TABLE central_iam.identity_providers
  ADD COLUMN app_ownership varchar(16) NOT NULL DEFAULT 'PLATFORM_APP'
    CHECK (app_ownership IN ('PLATFORM_APP','CUSTOMER_APP')),
  ADD COLUMN entra_client_id uuid NULL,
  ADD COLUMN client_auth_method varchar(16) NULL
    CHECK (client_auth_method IS NULL OR client_auth_method IN ('CLIENT_SECRET','CERTIFICATE')),
  -- A pointer into the secret store, never the secret itself.
  ADD COLUMN client_secret_reference varchar(300) NULL
    CHECK (client_secret_reference IS NULL OR (
         client_secret_reference ~ '^vault:[a-z0-9][a-z0-9/_.-]{0,250}$'
      OR client_secret_reference ~ '^env:[A-Z][A-Z0-9_]{2,100}$')),
  ADD COLUMN certificate_thumbprint varchar(40) NULL
    CHECK (certificate_thumbprint IS NULL OR certificate_thumbprint ~ '^[A-F0-9]{40}$'),
  -- Observed state, written by the credential health check (Sprint 2).
  ADD COLUMN credential_status varchar(16) NULL
    CHECK (credential_status IS NULL OR credential_status IN ('UNKNOWN','OK','EXPIRING','EXPIRED','INVALID','ERROR')),
  ADD COLUMN credential_expires_at timestamptz NULL,
  ADD COLUMN credential_checked_at timestamptz NULL,
  ADD COLUMN credential_check_code varchar(64) NULL CHECK (credential_check_code IS NULL OR credential_check_code ~ '^[A-Za-z0-9_.:-]+$'),
  ADD CONSTRAINT ck_idp_app_ownership CHECK (
       (app_ownership = 'PLATFORM_APP'
          AND entra_client_id IS NULL AND client_auth_method IS NULL
          AND client_secret_reference IS NULL AND certificate_thumbprint IS NULL
          AND credential_status IS NULL)
    OR (app_ownership = 'CUSTOMER_APP'
          AND entra_client_id IS NOT NULL AND client_auth_method IS NOT NULL
          AND client_secret_reference IS NOT NULL AND credential_status IS NOT NULL
          AND (client_auth_method = 'CERTIFICATE') = (certificate_thumbprint IS NOT NULL)));

CREATE INDEX ix_idp_credential_watch ON central_iam.identity_providers(credential_expires_at)
  WHERE app_ownership = 'CUSTOMER_APP' AND status <> 'RETIRED';

COMMIT;
