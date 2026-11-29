-- Central IAM PostgreSQL DDL
-- 014: Azure Key Vault reference formats (ADR-039)
-- Target: PostgreSQL 15+. Forward script: apply with app.ops.migrate.
--
-- HashiCorp Vault is replaced by Azure Key Vault. References become:
--   identity_providers.client_secret_reference  akv:<vault-name>/<secret-name>  (or env:VAR locally)
--   signing_keys.key_reference                  akv-key:<vault-name>/<key-name>/<version>
--                                               (or dev-local:... from the local dev signer, ADR-035)
-- Existing vault: references must be re-pointed first; this script refuses to run
-- while any remain, rather than silently rewriting them.

BEGIN;
SET LOCAL ROLE central_iam_owner;

DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM central_iam.identity_providers WHERE client_secret_reference LIKE 'vault:%')
     OR EXISTS (SELECT 1 FROM central_iam.signing_keys
                 WHERE key_reference NOT LIKE 'dev-local:%' AND key_reference NOT LIKE 'akv-key:%') THEN
    RAISE EXCEPTION 'migrate vault: references to Azure Key Vault (akv:/akv-key:) before applying 014 (ADR-039)';
  END IF;
END $$;

-- Replace 011's inline CHECK (auto-named), found by its definition.
DO $$
DECLARE c record;
BEGIN
  FOR c IN
    SELECT conname FROM pg_constraint
     WHERE conrelid = 'central_iam.identity_providers'::regclass AND contype = 'c'
       AND pg_get_constraintdef(oid) LIKE '%client_secret_reference%'
       AND pg_get_constraintdef(oid) LIKE '%^vault:%'
  LOOP
    EXECUTE format('ALTER TABLE central_iam.identity_providers DROP CONSTRAINT %I', c.conname);
  END LOOP;
END $$;

ALTER TABLE central_iam.identity_providers
  ADD CONSTRAINT ck_idp_client_secret_reference CHECK (
    client_secret_reference IS NULL
    OR client_secret_reference ~ '^akv:[a-z][a-z0-9-]{1,22}[a-z0-9]/[a-z0-9]([a-z0-9-]{0,125}[a-z0-9])?$'
    OR client_secret_reference ~ '^env:[A-Z][A-Z0-9_]{2,100}$');

ALTER TABLE central_iam.signing_keys
  ADD CONSTRAINT ck_signing_key_reference CHECK (
    key_reference ~ '^akv-key:[a-z][a-z0-9-]{1,22}[a-z0-9]/[a-z0-9]([a-z0-9-]{0,125}[a-z0-9])?/[0-9a-f]{32}$'
    OR key_reference ~ '^dev-local:[A-Za-z0-9._:-]{1,240}$');

COMMIT;
