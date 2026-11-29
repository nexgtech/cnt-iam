"""Public signing keys (``GET /iam/jwks``), ADR-024 and ADR-032.

Lists the keys relying parties may verify Central IAM tokens with: PUBLISHED
(about to sign), ACTIVE and RETIRING (recently signed). Compromised and retired
keys are absent. ``dev-local:`` keys appear only when ENVIRONMENT=local.
"""

from typing import Any

from fastapi import APIRouter, Request, Response

from app.core.database import Database
from app.domains.keys.models import JWKS_MAX_AGE_SECONDS
from app.domains.keys.service import published_jwks

router = APIRouter(prefix="/iam", tags=["oidc"])


@router.get("/jwks")
async def jwks(request: Request, response: Response) -> dict[str, list[dict[str, Any]]]:
    """The public JWK Set (RFC 7517). Cached by clients for up to 5 minutes."""
    database: Database = request.app.state.database
    async with database.platform_transaction() as conn:
        keys = await published_jwks(
            conn, include_dev_keys=request.app.state.settings.trust_dev_signing_keys
        )
    response.headers["Cache-Control"] = f"public, max-age={JWKS_MAX_AGE_SECONDS}"
    return {"keys": keys}
