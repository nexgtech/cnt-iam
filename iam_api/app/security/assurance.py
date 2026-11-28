"""Normalized authentication assurance levels (ADR-022)."""

from enum import IntEnum

ACR_PREFIX = "urn:central-iam:assurance:"


class AssuranceLevel(IntEnum):
    """Ordered levels; ``UNKNOWN`` never satisfies ``MFA`` or above."""

    UNKNOWN = 0
    SINGLE_FACTOR = 1
    MFA = 2
    PHISHING_RESISTANT_MFA = 3

    @property
    def acr(self) -> str:
        """The ``acr`` claim value for this level."""
        return ACR_PREFIX + self.name.lower()

    @classmethod
    def from_acr(cls, acr: str | None) -> "AssuranceLevel":
        """Parse an ``acr`` claim. Anything unrecognised is ``UNKNOWN`` (fail closed)."""
        if acr is None or not acr.startswith(ACR_PREFIX):
            return cls.UNKNOWN
        try:
            return cls[acr.removeprefix(ACR_PREFIX).upper()]
        except KeyError:
            return cls.UNKNOWN
