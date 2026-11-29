"""Check that a secret reference resolves: ``python -m app.ops.check_secret akv:<vault>/<secret>``.

Prints whether the secret was found, its version and its expiry. **Never the
value.** Uses the same settings and credentials as the API (locally: ``az
login`` against a vault listed in KEY_VAULT_NAMES).
"""

import argparse
import asyncio
import sys
from datetime import UTC, datetime

from app.core.config import ConfigurationError, get_settings
from app.core.key_vault import KeyVaultSecretStore, SecretStoreError, build_credential
from app.core.secret_resolver import SecretResolver
from app.core.secrets import SecretReferenceError


async def check(reference: str) -> int:
    """Resolve ``reference`` and report its metadata. Returns the exit code."""
    settings = get_settings()
    store = (
        KeyVaultSecretStore(settings, build_credential(settings))
        if settings.key_vault_name_set
        else None
    )
    resolver = SecretResolver(store, allow_env=settings.is_local, cache_seconds=0)
    try:
        resolved = await resolver.resolve(reference)
    except (SecretReferenceError, SecretStoreError) as exc:
        sys.stderr.write(f"FAILED: {exc}\n")  # messages never contain secret values
        return 1
    finally:
        if store is not None:
            await store.close()
    expiry = resolved.expires_at
    if expiry is None:
        when = "no expiry set"
    else:
        days = (expiry - datetime.now(UTC)).days
        when = (
            f"expires {expiry.isoformat()} ({days} days)"
            if days >= 0
            else f"EXPIRED {expiry.isoformat()}"
        )
    sys.stdout.write(
        f"OK: {reference} resolved; version {resolved.version or '-'}; {when}. Value not shown.\n"
    )
    return 0


def main(argv: list[str] | None = None) -> int:
    """CLI entry point."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("reference", help="akv:<vault>/<secret> or, locally, env:<VAR>")
    args = parser.parse_args(argv)
    try:
        return asyncio.run(check(args.reference))
    except ConfigurationError as exc:
        sys.stderr.write(f"Configuration error: {exc}\n")
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
