"""Data and response models. JSON uses camelCase, matching the Platform Insights UI."""

from datetime import date, datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field
from pydantic.alias_generators import to_camel

StatusLevel = Literal["good", "warning", "serious", "critical"]
GrantType = Literal["authorization_code", "refresh_token", "client_credentials"]


class CamelModel(BaseModel):
    """Base model: camelCase in JSON, snake_case in Python; unknown fields rejected."""

    model_config = ConfigDict(
        alias_generator=to_camel, populate_by_name=True, extra="forbid", frozen=True
    )


class Tokens(BaseModel):
    """Access tokens issued per grant type (keys are OAuth grant names, not camelCased)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    authorization_code: int = Field(ge=0)
    refresh_token: int = Field(ge=0)
    client_credentials: int = Field(ge=0)


class Assurance(CamelModel):
    """Successful sign-ins by authentication strength."""

    mfa: int = Field(ge=0)
    password: int = Field(ge=0)


class DailyRow(CamelModel):
    """One tenant's metrics for one day."""

    date: date
    tenant: str
    sign_in_success: int = Field(ge=0)
    sign_in_failed: int = Field(ge=0)
    failures: dict[str, int]
    tokens: Tokens
    active_users: int = Field(ge=0)
    assurance: Assurance
    token_p95_ms: int = Field(ge=0)


class Tenant(CamelModel):
    """A tenant and its user count."""

    id: str
    name: str
    users: int = Field(ge=0)


class Service(CamelModel):
    """Current health of one platform component."""

    name: str
    component: str
    status: StatusLevel
    latency_p95_ms: int = Field(ge=0)
    uptime30d: float = Field(ge=0, le=100, alias="uptime30d")


class Credential(CamelModel):
    """Expiry state of a tenant's customer-owned Entra client secret (no secret values)."""

    tenant: str
    provider: str
    status: StatusLevel
    label: str
    expires_at: datetime


class MetricsFile(CamelModel):
    """The whole sample data file."""

    generated_at: datetime
    environment: str
    tenants: list[Tenant]
    daily: list[DailyRow]
    services: list[Service]
    credentials: list[Credential]


class DayPoint(CamelModel):
    """Metrics for one day, summed over the selected tenants."""

    date: date
    sign_ins: int
    failed: int
    success_rate: float
    tokens: Tokens
    active_users: int
    mfa_share: float
    token_p95_ms: float


class Totals(CamelModel):
    """Totals for a period."""

    sign_ins: int
    success: int
    failed: int
    success_rate: float
    peak_active_users: int
    mfa_share: float
    tokens: int
    token_p95_ms: float


class Period(CamelModel):
    """An inclusive date range."""

    from_: date = Field(alias="from")
    to: date


class LabelledValue(CamelModel):
    """A named count, e.g. failures for one reason."""

    id: str
    label: str
    value: int


class Summary(CamelModel):
    """Everything the dashboard needs for one filter, with the previous period for deltas."""

    tenant: str
    days: int
    period: Period
    previous_period: Period
    current: Totals
    previous: Totals
    failures_by_reason: list[LabelledValue]
    sign_ins_by_tenant: list[LabelledValue]
    assurance: Assurance


class DailySeries(CamelModel):
    """Per-day points for one filter."""

    tenant: str
    days: int
    period: Period
    points: list[DayPoint]


class Health(CamelModel):
    """Liveness response."""

    status: Literal["ok"]
    data_generated_at: datetime
