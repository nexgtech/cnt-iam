"""Request/response models for global applications and their credentials.

Rules mirror the DDL (004, 009) and ADR-025/026 so invalid input gets a 422
before any SQL runs; the database constraints remain the backstop.
"""

import re
from datetime import datetime
from enum import StrEnum
from typing import Annotated, Any, Literal, Self
from urllib.parse import urlsplit
from uuid import UUID

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StringConstraints,
    field_validator,
    model_validator,
)

_STRICT = ConfigDict(extra="forbid", str_strip_whitespace=True)

Name = Annotated[str, StringConstraints(min_length=1, max_length=255)]
Reason = Annotated[str, StringConstraints(min_length=3, max_length=255)]
MAX_REDIRECT_URIS = 20
MAX_URI_LENGTH = 2048


class ApplicationType(StrEnum):
    WEB = "WEB"
    NATIVE = "NATIVE"
    SERVICE = "SERVICE"


class ClientAuthMethod(StrEnum):
    PRIVATE_KEY_JWT = "PRIVATE_KEY_JWT"
    TLS_CLIENT_AUTH = "TLS_CLIENT_AUTH"
    CLIENT_SECRET_BASIC = "CLIENT_SECRET_BASIC"  # noqa: S105 - an enum name, not a secret
    NONE = "NONE"


class ApplicationStatus(StrEnum):
    PENDING = "PENDING"
    ACTIVE = "ACTIVE"
    DISABLED = "DISABLED"
    RETIRED = "RETIRED"


class CredentialType(StrEnum):
    PUBLIC_JWK = "PUBLIC_JWK"
    SECRET_DIGEST = "SECRET_DIGEST"  # noqa: S105 - an enum name, not a secret
    MTLS_CERT_THUMBPRINT = "MTLS_CERT_THUMBPRINT"


# ADR-025: client authentication allowed per application type (first = default).
AUTH_METHODS: dict[ApplicationType, tuple[ClientAuthMethod, ...]] = {
    ApplicationType.WEB: (
        ClientAuthMethod.PRIVATE_KEY_JWT,
        ClientAuthMethod.TLS_CLIENT_AUTH,
        ClientAuthMethod.CLIENT_SECRET_BASIC,
    ),
    ApplicationType.NATIVE: (ClientAuthMethod.NONE,),
    ApplicationType.SERVICE: (ClientAuthMethod.PRIVATE_KEY_JWT, ClientAuthMethod.TLS_CLIENT_AUTH),
}

# The credential each auth method uses (mirrors the 009 trigger).
CREDENTIAL_FOR_METHOD: dict[ClientAuthMethod, CredentialType] = {
    ClientAuthMethod.PRIVATE_KEY_JWT: CredentialType.PUBLIC_JWK,
    ClientAuthMethod.CLIENT_SECRET_BASIC: CredentialType.SECRET_DIGEST,
    ClientAuthMethod.TLS_CLIENT_AUTH: CredentialType.MTLS_CERT_THUMBPRINT,
}

# Statuses that end access: high-impact, because they revoke sessions in every tenant.
ACCESS_ENDING_STATUSES = frozenset({ApplicationStatus.DISABLED, ApplicationStatus.RETIRED})

APP_TRANSITIONS: dict[ApplicationStatus, frozenset[ApplicationStatus]] = {
    ApplicationStatus.PENDING: frozenset({ApplicationStatus.ACTIVE, ApplicationStatus.RETIRED}),
    ApplicationStatus.ACTIVE: frozenset({ApplicationStatus.DISABLED, ApplicationStatus.RETIRED}),
    ApplicationStatus.DISABLED: frozenset({ApplicationStatus.ACTIVE, ApplicationStatus.RETIRED}),
    ApplicationStatus.RETIRED: frozenset(),
}


def grant_types_for(app_type: ApplicationType, *, allow_refresh_tokens: bool) -> list[str]:
    """Grant types for an application (ADR-025: SERVICE = client_credentials only)."""
    if app_type is ApplicationType.SERVICE:
        return ["client_credentials"]
    return (
        ["authorization_code", "refresh_token"] if allow_refresh_tokens else ["authorization_code"]
    )


# ---------------------------------------------------------------- URI rules

# The DDL's own patterns (004 CHECK, 009 trigger), matched literally and case-
# sensitively so that anything accepted here is also accepted by the database.
_HTTPS = re.compile(r"^https://[^/?]+")
_LOOPBACK = re.compile(r"^http://(127\.0\.0\.1|\[::1\])(?::(?P<port>[0-9]{1,5}))?(/|$)")
_PRIVATE_USE = re.compile(r"^[a-z][a-z0-9-]*(\.[a-z0-9-]+)+:/")
MAX_PORT = 65535


def _basic_uri_checks(uri: str) -> None:
    if len(uri) > MAX_URI_LENGTH:
        raise ValueError(f"URIs must be at most {MAX_URI_LENGTH} characters")
    if any(ch.isspace() for ch in uri) or "#" in uri or "*" in uri:
        raise ValueError("URIs must not contain whitespace, fragments (#) or wildcards (*)")


def _is_https(uri: str) -> bool:
    """Lowercase ``https://`` with a real host and no userinfo (DDL: ``^https://[^/?]+``)."""
    if not _HTTPS.match(uri):
        return False
    parts = urlsplit(uri)
    return bool(parts.hostname) and "@" not in parts.netloc


def _is_loopback(uri: str) -> bool:
    """RFC 8252 §7.3: ``http://127.0.0.1`` or ``http://[::1]``, optional port, then ``/`` or end."""
    match = _LOOPBACK.match(uri)
    if match is None:
        return False
    port = match["port"]
    return port is None or 1 <= int(port) <= MAX_PORT


def validate_redirect_uri(uri: str, app_type: ApplicationType) -> str:
    """Exact-match redirect URI rules (SDD §3.3, RFC 8252; mirrors the 009 trigger).

    * WEB: ``https://`` only.
    * NATIVE: ``https://``, a loopback IP literal over http (``127.0.0.1`` or
      ``[::1]``, never "localhost"), or a reverse-domain private-use scheme
      (``com.example.app:/callback``).
    * SERVICE: none.

    Schemes are matched case-sensitively, as registered URIs are compared byte
    for byte at authorization time.

    Raises:
        ValueError: With a message that never repeats the URI.
    """
    _basic_uri_checks(uri)
    if app_type is ApplicationType.SERVICE:
        raise ValueError("SERVICE applications cannot have redirect URIs")
    if _is_https(uri):
        return uri
    if app_type is ApplicationType.NATIVE:
        if _is_loopback(uri) or _PRIVATE_USE.match(uri):
            return uri
        raise ValueError(
            "NATIVE redirect URIs must be https://, http://127.0.0.1 or http://[::1] "
            "(optional port, then / or end), or a reverse-domain scheme such as "
            "com.example.app:/callback"
        )
    raise ValueError("WEB redirect URIs must start with https://")


def validate_backchannel_uri(uri: str) -> str:
    """Back-channel logout URI: ``https://``, no fragment or wildcard (ADR-016, 004 CHECK).

    Raises:
        ValueError: If the URI is not an acceptable https URL.
    """
    _basic_uri_checks(uri)
    if not _is_https(uri):
        raise ValueError("backchannel_logout_uri must start with https://")
    return uri


def _check_uri_list(uris: list[str], app_type: ApplicationType, field: str) -> None:
    if len(set(uris)) != len(uris):
        raise ValueError(f"{field} contains duplicates")
    for uri in uris:
        try:
            validate_redirect_uri(uri, app_type)
        except ValueError as exc:
            raise ValueError(f"{field}: {exc}") from None


RedirectList = Annotated[list[str], Field(max_length=MAX_REDIRECT_URIS)]


# ---------------------------------------------------------------- applications


class ApplicationCreate(BaseModel):
    """Register a global application. ``client_id`` is generated by Central IAM."""

    model_config = _STRICT
    name: Name
    owner_reference: Annotated[
        str, Field(min_length=1, max_length=255, description="Owning team or contact")
    ]
    application_type: ApplicationType
    client_auth_method: ClientAuthMethod | None = Field(
        default=None, description="Defaults to PRIVATE_KEY_JWT (WEB, SERVICE) or NONE (NATIVE)"
    )
    allow_refresh_tokens: bool | None = Field(
        default=None, description="WEB/NATIVE only; default true. SERVICE apps never get them."
    )
    redirect_uris: RedirectList = []
    post_logout_redirect_uris: RedirectList = []
    backchannel_logout_uri: str | None = None
    service_tenant_id: UUID | None = Field(
        default=None, description="SERVICE only: the one tenant the service acts in (ADR-026)"
    )

    @model_validator(mode="after")
    def _check(self) -> Self:
        app_type = self.application_type
        method = self.client_auth_method or AUTH_METHODS[app_type][0]
        if method not in AUTH_METHODS[app_type]:
            allowed = ", ".join(m.value for m in AUTH_METHODS[app_type])
            raise ValueError(f"{app_type.value} applications must use one of: {allowed}")
        self.client_auth_method = method
        if app_type is ApplicationType.SERVICE:
            if self.service_tenant_id is None:
                raise ValueError("SERVICE applications require service_tenant_id")
            if self.allow_refresh_tokens:
                raise ValueError("SERVICE applications cannot use refresh tokens")
            if self.redirect_uris or self.post_logout_redirect_uris:
                raise ValueError("SERVICE applications cannot have redirect URIs")
        elif self.service_tenant_id is not None:
            raise ValueError("service_tenant_id is only for SERVICE applications")
        if self.backchannel_logout_uri is not None:
            if app_type is not ApplicationType.WEB:
                raise ValueError("only WEB applications can register a backchannel_logout_uri")
            validate_backchannel_uri(self.backchannel_logout_uri)
        _check_uri_list(self.redirect_uris, app_type, "redirect_uris")
        _check_uri_list(self.post_logout_redirect_uris, app_type, "post_logout_redirect_uris")
        return self

    @property
    def grant_types(self) -> list[str]:
        """The grant types this registration resolves to."""
        allow = self.allow_refresh_tokens if self.allow_refresh_tokens is not None else True
        return grant_types_for(self.application_type, allow_refresh_tokens=allow)


class ApplicationUpdate(BaseModel):
    """Change descriptive fields, refresh-token use or the back-channel URI.

    Send ``"backchannel_logout_uri": null`` to remove it. Type and client
    authentication method cannot change: register a new application instead.
    """

    model_config = _STRICT
    name: Name | None = None
    owner_reference: Annotated[str, Field(min_length=1, max_length=255)] | None = None
    allow_refresh_tokens: bool | None = None
    backchannel_logout_uri: str | None = None

    @field_validator("backchannel_logout_uri")
    @classmethod
    def _valid_uri(cls, value: str | None) -> str | None:
        return None if value is None else validate_backchannel_uri(value)

    @model_validator(mode="after")
    def _not_empty(self) -> Self:
        if not self.model_fields_set:
            raise ValueError("provide at least one field to change")
        for field in ("name", "owner_reference", "allow_refresh_tokens"):
            if field in self.model_fields_set and getattr(self, field) is None:
                raise ValueError(f"{field} cannot be null")
        return self


class RedirectUrisReplace(BaseModel):
    """The complete login and post-logout redirect URI lists (exact match)."""

    model_config = _STRICT
    redirect_uris: RedirectList
    post_logout_redirect_uris: RedirectList = []


class ApplicationStatusChange(BaseModel):
    """A lifecycle transition, with a reason for the audit trail."""

    model_config = _STRICT
    status: ApplicationStatus
    reason: Reason


class Application(BaseModel):
    """A registered application."""

    id: UUID
    client_id: str
    name: str
    owner_reference: str
    application_type: ApplicationType
    client_auth_method: ClientAuthMethod
    grant_types: list[str]
    status: ApplicationStatus
    redirect_uris: list[str]
    post_logout_redirect_uris: list[str]
    backchannel_logout_uri: str | None
    service_tenant_id: UUID | None
    service_principal_id: UUID | None
    created_at: datetime
    updated_at: datetime
    version: int


class ApplicationStatusResult(BaseModel):
    """The application after a status change, and what it revoked."""

    application: Application
    revoked_application_sessions: int
    revoked_refresh_token_families: int
    queued_logout_notifications: int
    revoked_credentials: int


# ---------------------------------------------------------------- credentials

ValidDays = Annotated[int, Field(ge=1, le=730)]


class PublicJwkCredentialCreate(BaseModel):
    """Register a public key for ``private_key_jwt`` (the private key never leaves the client)."""

    model_config = ConfigDict(extra="forbid")
    type: Literal["PUBLIC_JWK"]
    jwk: dict[str, Any] = Field(description="Public JWK: RSA (>= 2048 bits) or EC P-256/384/521")
    valid_days: ValidDays = 365


class ClientSecretCredentialCreate(BaseModel):
    """Generate a client secret (``client_secret_basic``). It is returned once."""

    model_config = ConfigDict(extra="forbid")
    type: Literal["CLIENT_SECRET"]
    valid_days: Annotated[int, Field(ge=1, le=366)] = 180


class MtlsCredentialCreate(BaseModel):
    """Register a client certificate by SHA-256 thumbprint (``tls_client_auth``)."""

    model_config = ConfigDict(extra="forbid")
    type: Literal["MTLS_CERT_THUMBPRINT"]
    cert_thumbprint_s256: Annotated[
        str, StringConstraints(pattern=r"^[A-Za-z0-9_-]{43}$"), Field(description="x5t#S256")
    ]
    valid_days: ValidDays = 365


CredentialCreate = Annotated[
    PublicJwkCredentialCreate | ClientSecretCredentialCreate | MtlsCredentialCreate,
    Field(discriminator="type"),
]


class CredentialRevoke(BaseModel):
    """Why a credential is being revoked."""

    model_config = _STRICT
    reason: Reason


class Credential(BaseModel):
    """A client credential. Never includes secret material or digests."""

    id: UUID
    application_id: UUID
    credential_type: CredentialType
    kid: str | None
    public_jwk: dict[str, Any] | None
    cert_thumbprint_s256: str | None
    status: Literal["ACTIVE", "REVOKED", "EXPIRED"]
    not_before: datetime
    expires_at: datetime
    revoked_at: datetime | None
    created_at: datetime


class CredentialCreated(BaseModel):
    """A new credential. ``client_secret`` is present only for secrets, and only now."""

    credential: Credential
    client_secret: str | None = Field(
        default=None, description="Shown once. Store it in your secret manager immediately."
    )
