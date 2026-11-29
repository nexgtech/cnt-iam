"""DNS TXT lookups for domain-ownership verification."""

from typing import Protocol

import dns.asyncresolver
import dns.exception
import dns.resolver

CHALLENGE_LABEL = "_central-iam-challenge"
CHALLENGE_PREFIX = "central-iam-verification="


class DnsLookupError(Exception):
    """DNS could not be queried (timeout, SERVFAIL). Not the same as 'record absent'."""


class TxtResolver(Protocol):
    """Resolves TXT records for a name."""

    async def txt_records(self, name: str) -> list[str]:
        """Return TXT strings for ``name``; empty if none exist."""
        ...


def challenge_record(domain: str, challenge: str) -> tuple[str, str]:
    """The TXT record name and value an owner must publish."""
    return f"{CHALLENGE_LABEL}.{domain}", f"{CHALLENGE_PREFIX}{challenge}"


class DnsPythonTxtResolver:
    """Real resolver (system nameservers), with a short bounded timeout."""

    def __init__(self, lifetime_seconds: float = 5.0) -> None:
        self._resolver = dns.asyncresolver.Resolver()
        self._resolver.lifetime = lifetime_seconds

    async def txt_records(self, name: str) -> list[str]:
        """Resolve TXT records; NXDOMAIN/no-answer mean no records."""
        try:
            answer = await self._resolver.resolve(name, "TXT")
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
            return []
        except dns.exception.DNSException as exc:
            raise DnsLookupError(type(exc).__name__) from exc
        return [b"".join(record.strings).decode("utf-8", "replace") for record in answer]
