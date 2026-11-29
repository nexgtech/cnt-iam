"""Loads the sample data once and aggregates it. Pure functions, no I/O after load."""

from collections import defaultdict
from collections.abc import Iterable
from pathlib import Path

from insight_api.models import (
    Assurance,
    DailyRow,
    DailySeries,
    DayPoint,
    LabelledValue,
    MetricsFile,
    Period,
    Summary,
    Tokens,
    Totals,
)

DEFAULT_DATA_FILE = Path(__file__).parent / "data" / "platform-metrics.json"
ALL_TENANTS = "all"

FAILURE_LABELS = {
    "invalid_grant": "Invalid or expired code",
    "session_expired": "Session expired",
    "mfa_required": "MFA not completed",
    "access_denied": "Not assigned to app",
    "invalid_client": "Invalid client credential",
}


class UnknownTenantError(LookupError):
    """The requested tenant is not in the data set."""


def load_metrics(path: Path = DEFAULT_DATA_FILE) -> MetricsFile:
    """Read and validate the metrics file.

    Raises:
        pydantic.ValidationError: If the file does not match the expected shape.
    """
    return MetricsFile.model_validate_json(path.read_bytes())


class MetricsStore:
    """Read-only view over a validated metrics file."""

    def __init__(self, data: MetricsFile) -> None:
        self.data = data
        self.dates = sorted({row.date for row in data.daily})
        self.tenant_names = {t.id: t.name for t in data.tenants}

    @property
    def max_days(self) -> int:
        """Longest range that still has a full previous period to compare with."""
        return len(self.dates) // 2

    def check_tenant(self, tenant: str) -> None:
        """Raise UnknownTenantError unless ``tenant`` is ``all`` or a known tenant ID."""
        if tenant != ALL_TENANTS and tenant not in self.tenant_names:
            raise UnknownTenantError(tenant)

    def _windows(self, days: int) -> tuple[list[DailyRow], list[DailyRow], Period, Period]:
        current_dates = self.dates[-days:]
        previous_dates = self.dates[-2 * days : -days]
        current_set, previous_set = set(current_dates), set(previous_dates)
        current = [r for r in self.data.daily if r.date in current_set]
        previous = [r for r in self.data.daily if r.date in previous_set]
        return (
            current,
            previous,
            Period(from_=current_dates[0], to=current_dates[-1]),
            Period(from_=previous_dates[0], to=previous_dates[-1]),
        )

    def _scoped(self, rows: Iterable[DailyRow], tenant: str) -> list[DailyRow]:
        return [r for r in rows if tenant == ALL_TENANTS or r.tenant == tenant]

    def summary(self, days: int, tenant: str) -> Summary:
        """Totals for the last ``days`` days and the period before, for one tenant or all."""
        self.check_tenant(tenant)
        current_all, previous_all, period, previous_period = self._windows(days)
        current = self._scoped(current_all, tenant)
        previous = self._scoped(previous_all, tenant)

        failures: dict[str, int] = defaultdict(int)
        by_tenant: dict[str, int] = defaultdict(int)
        for row in current:
            for reason, count in row.failures.items():
                failures[reason] += count
            by_tenant[row.tenant] += row.sign_in_success + row.sign_in_failed

        return Summary(
            tenant=tenant,
            days=days,
            period=period,
            previous_period=previous_period,
            current=_totals(current),
            previous=_totals(previous),
            failures_by_reason=sorted(
                (
                    LabelledValue(id=k, label=FAILURE_LABELS.get(k, k), value=v)
                    for k, v in failures.items()
                ),
                key=lambda item: -item.value,
            ),
            sign_ins_by_tenant=sorted(
                (
                    LabelledValue(id=k, label=self.tenant_names.get(k, k), value=v)
                    for k, v in by_tenant.items()
                ),
                key=lambda item: -item.value,
            ),
            assurance=Assurance(
                mfa=sum(r.assurance.mfa for r in current),
                password=sum(r.assurance.password for r in current),
            ),
        )

    def daily(self, days: int, tenant: str) -> DailySeries:
        """Per-day points for the last ``days`` days, summed over the selected tenants."""
        self.check_tenant(tenant)
        current_all, _, period, _ = self._windows(days)
        rows = self._scoped(current_all, tenant)
        by_date: dict[object, list[DailyRow]] = defaultdict(list)
        for row in rows:
            by_date[row.date].append(row)
        return DailySeries(
            tenant=tenant,
            days=days,
            period=period,
            points=[
                _day_point(group) for _, group in sorted(by_date.items(), key=lambda kv: str(kv[0]))
            ],
        )


def _ratio(numerator: float, denominator: float) -> float:
    return numerator / denominator if denominator else 0.0


def _weighted_p95(rows: list[DailyRow]) -> float:
    # Weighted by sign-ins so a quiet tenant doesn't skew the platform figure.
    weight = sum(r.sign_in_success + r.sign_in_failed for r in rows)
    return _ratio(
        sum(r.token_p95_ms * (r.sign_in_success + r.sign_in_failed) for r in rows), weight
    )


def _day_point(rows: list[DailyRow]) -> DayPoint:
    success = sum(r.sign_in_success for r in rows)
    failed = sum(r.sign_in_failed for r in rows)
    return DayPoint(
        date=rows[0].date,
        sign_ins=success + failed,
        failed=failed,
        success_rate=_ratio(success, success + failed),
        tokens=Tokens(
            authorization_code=sum(r.tokens.authorization_code for r in rows),
            refresh_token=sum(r.tokens.refresh_token for r in rows),
            client_credentials=sum(r.tokens.client_credentials for r in rows),
        ),
        active_users=sum(r.active_users for r in rows),
        mfa_share=_ratio(sum(r.assurance.mfa for r in rows), success),
        token_p95_ms=_weighted_p95(rows),
    )


def _totals(rows: list[DailyRow]) -> Totals:
    success = sum(r.sign_in_success for r in rows)
    failed = sum(r.sign_in_failed for r in rows)
    daily_active: dict[object, int] = defaultdict(int)
    for r in rows:
        daily_active[r.date] += r.active_users
    return Totals(
        sign_ins=success + failed,
        success=success,
        failed=failed,
        success_rate=_ratio(success, success + failed),
        peak_active_users=max(daily_active.values(), default=0),
        mfa_share=_ratio(sum(r.assurance.mfa for r in rows), success),
        tokens=sum(
            r.tokens.authorization_code + r.tokens.refresh_token + r.tokens.client_credentials
            for r in rows
        ),
        token_p95_ms=_weighted_p95(rows),
    )
