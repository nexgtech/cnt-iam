from typing import Any

import pytest
from pydantic import ValidationError

from app.domains.catalog.models import ResourceCreate, ScopeCreate, ScopeUpdate, validate_audience
from app.domains.grants.models import GRANT_TRANSITIONS, GrantCreate, GrantStatus


@pytest.mark.parametrize(
    "audience",
    [
        "https://api.example.com",
        "https://api.example.com/orders",
        "https://api.example.com:8443/v1",
    ],
)
def test_valid_audiences(audience: str) -> None:
    assert validate_audience(audience) == audience


@pytest.mark.parametrize(
    "audience",
    [
        "http://api.example.com",
        "HTTPS://api.example.com",
        "https://api.example.com?x=1",
        "https://api.example.com#f",
        "https://*.example.com",
        "https://user@api.example.com",
        "https:///path-only",
        "https://api.example.com/" + "a" * 512,
        "urn:example:api",
    ],
)
def test_invalid_audiences(audience: str) -> None:
    with pytest.raises(ValueError, match="audience") as caught:
        validate_audience(audience)
    assert audience not in str(caught.value)


def resource(**extra: Any) -> dict[str, Any]:
    return {
        "resource_key": "orders-api",
        "name": "Orders",
        "audience": "https://orders.example.com",
        "owner_reference": "orders-team",
        **extra,
    }


@pytest.mark.parametrize(
    ("body", "message"),
    [
        (resource(resource_key="Orders"), "resource_key"),
        (resource(resource_key="a"), "resource_key"),
        (resource(scopes=[{"scope_value": "openid"}]), "protocol"),
        (resource(scopes=[{"scope_value": "offline_access"}]), "protocol"),
        (resource(scopes=[{"scope_value": "Orders.Read"}]), "scope_value"),
        (
            resource(scopes=[{"scope_value": "orders.read"}, {"scope_value": "orders.read"}]),
            "duplicates",
        ),
        (resource(id="chosen"), "Extra"),
    ],
)
def test_invalid_resources(body: dict[str, Any], message: str) -> None:
    with pytest.raises(ValidationError, match=message):
        ResourceCreate.model_validate(body)


def test_valid_resource_and_scope_forms() -> None:
    created = ResourceCreate.model_validate(
        resource(scopes=[{"scope_value": "orders.read"}, {"scope_value": "orders:write"}])
    )
    assert [s.scope_value for s in created.scopes] == ["orders.read", "orders:write"]
    assert ScopeCreate.model_validate({"scope_value": "x"}).description is None


def test_scope_update_rules() -> None:
    with pytest.raises(ValidationError, match="provide"):
        ScopeUpdate.model_validate({})
    with pytest.raises(ValidationError, match="reason"):
        ScopeUpdate.model_validate({"status": "DISABLED"})
    assert ScopeUpdate.model_validate({"description": None}).description is None


def test_grant_models() -> None:
    with pytest.raises(ValidationError, match="duplicates"):
        GrantCreate.model_validate(
            {
                "application_id": "7d2c5a1e-4b8f-4f5e-9a3c-1f0e6d7b8a90",
                "resource_id": "7d2c5a1e-4b8f-4f5e-9a3c-1f0e6d7b8a91",
                "scopes": ["a", "a"],
            }
        )
    assert GRANT_TRANSITIONS[GrantStatus.REVOKED] == frozenset()
    assert GrantStatus.APPROVED not in GRANT_TRANSITIONS[GrantStatus.PENDING]
