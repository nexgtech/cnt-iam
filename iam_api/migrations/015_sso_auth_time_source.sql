-- Central IAM PostgreSQL DDL
-- 015: how an SSO session's auth_time was established (SDD §5.3, ADR-016, ADR-022)
-- Target: PostgreSQL 15+. Forward script: apply with app.ops.migrate.
--
-- auth_time only proves freshness when it came from a validated upstream
-- auth_time claim, or from a re-authentication Central IAM forced (prompt=login)
-- that completed inside the authorization transaction. Otherwise it is the
-- upstream ID token's issue time, which Entra may have produced from its own
-- older session: such a session can never satisfy max_age or a freshness policy.

BEGIN;
SET LOCAL ROLE central_iam_owner;

ALTER TABLE central_iam.sso_sessions
  ADD COLUMN auth_time_source varchar(16) NOT NULL DEFAULT 'TOKEN_ISSUED'
    CONSTRAINT ck_sso_auth_time_source
    CHECK (auth_time_source IN ('UPSTREAM_CLAIM', 'FORCED_REAUTH', 'TOKEN_ISSUED'));

COMMENT ON COLUMN central_iam.sso_sessions.auth_time_source IS
  'UPSTREAM_CLAIM / FORCED_REAUTH: auth_time proves freshness. TOKEN_ISSUED: it does not (SDD 5.3).';

COMMIT;
