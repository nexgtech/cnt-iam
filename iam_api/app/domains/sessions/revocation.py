"""Session revocation workflow (DDD §6, SDD §8.3, ADR-017).

One statement, in the caller's tenant-scoped transaction:
* revokes matching ACTIVE SSO sessions, the application sessions under them,
  their refresh-token families and ACTIVE refresh tokens;
* queues a back-channel logout notification for every revoked application
  session whose application registered a ``backchannel_logout_uri``.

Scope is the tenant in context, optionally narrowed to one principal or to
sessions created through one identity provider.
"""

from dataclasses import dataclass
from uuid import UUID

from app.core.database import Connection

_REVOKE_SQL = """
WITH revoked_sso AS (
  UPDATE central_iam.sso_sessions
     SET status = 'REVOKED', revoked_at = now(), revocation_reason = %(reason)s
   WHERE tenant_id = %(tenant)s AND status = 'ACTIVE'
     AND (%(principal)s::uuid IS NULL OR principal_id = %(principal)s::uuid)
     AND (%(idp)s::uuid IS NULL OR identity_provider_id = %(idp)s::uuid)
  RETURNING id),
revoked_app AS (
  UPDATE central_iam.application_sessions a
     SET status = 'REVOKED', revoked_at = now(), revocation_reason = %(reason)s
   WHERE a.tenant_id = %(tenant)s AND a.status = 'ACTIVE'
     AND (a.sso_session_id IN (SELECT id FROM revoked_sso)
          OR (%(principal)s::uuid IS NULL AND %(idp)s::uuid IS NULL))
  RETURNING a.id, a.sso_session_id, a.application_id),
revoked_families AS (
  UPDATE central_iam.refresh_token_families f
     SET status = 'REVOKED', revoked_at = now(), revocation_reason = %(reason)s
   WHERE f.tenant_id = %(tenant)s AND f.status = 'ACTIVE'
     AND f.application_session_id IN (SELECT id FROM revoked_app)
  RETURNING f.id),
revoked_tokens AS (
  UPDATE central_iam.refresh_tokens t
     SET status = 'REVOKED', revoked_at = now()
   WHERE t.tenant_id = %(tenant)s AND t.status = 'ACTIVE'
     AND t.family_id IN (SELECT id FROM revoked_families)
  RETURNING t.id),
queued AS (
  INSERT INTO central_iam.logout_notifications (tenant_id, sso_session_id, application_id)
  SELECT DISTINCT %(tenant)s::uuid, ra.sso_session_id, ra.application_id
    FROM revoked_app ra
    JOIN central_iam.applications app
      ON app.id = ra.application_id AND app.backchannel_logout_uri IS NOT NULL
  ON CONFLICT (sso_session_id, application_id) DO NOTHING
  RETURNING id)
SELECT (SELECT count(*) FROM revoked_sso)      AS sso_sessions,
       (SELECT count(*) FROM revoked_families) AS refresh_token_families,
       (SELECT count(*) FROM revoked_tokens)   AS refresh_tokens,
       (SELECT count(*) FROM queued)           AS logout_notifications
"""


@dataclass(frozen=True)
class RevocationCounts:
    """How much a revocation affected."""

    sso_sessions: int = 0
    refresh_token_families: int = 0
    refresh_tokens: int = 0
    logout_notifications: int = 0

    def as_metadata(self) -> dict[str, int]:
        """Audit metadata."""
        return {
            "revoked_sso_sessions": self.sso_sessions,
            "revoked_refresh_token_families": self.refresh_token_families,
            "revoked_refresh_tokens": self.refresh_tokens,
            "queued_logout_notifications": self.logout_notifications,
        }


async def revoke_sessions(
    conn: Connection,
    *,
    tenant_id: UUID,
    reason: str,
    principal_id: UUID | None = None,
    identity_provider_id: UUID | None = None,
) -> RevocationCounts:
    """Revoke sessions in ``tenant_id`` (optionally one principal's, or one IdP's)."""
    row = await (
        await conn.execute(
            _REVOKE_SQL,
            {
                "tenant": tenant_id,
                "reason": reason,
                "principal": principal_id,
                "idp": identity_provider_id,
            },
        )
    ).fetchone()
    assert row is not None  # noqa: S101 - aggregate query always returns a row
    return RevocationCounts(**{key: int(value) for key, value in row.items()})
