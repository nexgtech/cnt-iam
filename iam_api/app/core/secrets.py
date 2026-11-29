"""Secret references (ADR-036).

Central IAM never stores secret values. Configuration holds a *reference* that
the runtime resolves from the secret store when it needs the value:

* ``vault:<path>``: a Vault KV secret (all environments). For a customer-app
  identity provider the secret has two fields, maintained by an administrator
  on the client's own rotation schedule::

      { "client_secret": "<value>", "expires_at": "<ISO-8601 timestamp>" }

* ``env:<VAR_NAME>``: an environment variable holding the secret value, for
  **local development only** (there is no expiry to read).

The admin API validates references but never resolves them, so secret values
cannot be read back through it. The format is strict on purpose: a raw secret
pasted where a reference belongs fails validation.
"""

import re
from dataclasses import dataclass
from typing import Literal

_VAULT_REF = re.compile(r"^vault:(?P<path>[a-z0-9][a-z0-9/_.-]{0,250})$")
_ENV_REF = re.compile(r"^env:(?P<var>[A-Z][A-Z0-9_]{2,100})$")

VAULT_SECRET_FIELD = "client_secret"  # noqa: S105 - a field name, not a secret
VAULT_EXPIRY_FIELD = "expires_at"


class SecretReferenceError(ValueError):
    """The reference is malformed or not allowed here. Never contains a secret."""


@dataclass(frozen=True, slots=True)
class SecretReference:
    """A parsed secret reference."""

    scheme: Literal["vault", "env"]
    location: str

    @classmethod
    def parse(cls, value: str, *, allow_env: bool) -> "SecretReference":
        """Parse and validate a reference.

        Raises:
            SecretReferenceError: If malformed, or ``env:`` outside local development.
        """
        if match := _VAULT_REF.match(value):
            return cls(scheme="vault", location=match["path"])
        if match := _ENV_REF.match(value):
            if not allow_env:
                raise SecretReferenceError(
                    "env: secret references are only allowed in local development; use vault:"
                )
            return cls(scheme="env", location=match["var"])
        # Deliberately do not echo the value: it might be a pasted secret.
        raise SecretReferenceError(
            "client_secret_reference must be 'vault:<path>' (or 'env:<VAR>' locally), "
            "never the secret value itself"
        )

    def __str__(self) -> str:
        return f"{self.scheme}:{self.location}"
