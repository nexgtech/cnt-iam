"""Secret and key references (ADR-036, ADR-039).

Central IAM never stores secret values. Configuration holds a *reference* that
the runtime resolves when it needs the value:

* ``akv:<vault-name>/<secret-name>``: an Azure Key Vault secret (all
  environments). For a customer-app identity provider the secret's **value** is
  the client secret and its native **expiry date** is when it expires; an
  administrator adds a new version on the client's own rotation schedule.
* ``env:<VAR_NAME>``: an environment variable holding the value, for **local
  development only** (there is no expiry to read).

Signing keys use ``akv-key:<vault-name>/<key-name>/<version>`` (see
``KEY_REFERENCE``), pinning the exact Key Vault key version.

The admin API validates references but never resolves them, so secret values
cannot be read back through it. The format is strict on purpose: a raw secret
pasted where a reference belongs fails validation.
"""

import re
from dataclasses import dataclass
from typing import Literal

# Azure naming rules, restricted to lowercase so references compare exactly.
_VAULT = r"[a-z][a-z0-9-]{1,22}[a-z0-9]"
_OBJECT = r"[a-z0-9](?:[a-z0-9-]{0,125}[a-z0-9])?"
_AKV_REF = re.compile(rf"^akv:(?P<vault>{_VAULT})/(?P<name>{_OBJECT})$")
_ENV_REF = re.compile(r"^env:(?P<var>[A-Z][A-Z0-9_]{2,100})$")
KEY_REFERENCE = re.compile(
    rf"^akv-key:(?P<vault>{_VAULT})/(?P<name>{_OBJECT})/(?P<version>[0-9a-f]{{32}})$"
)


class SecretReferenceError(ValueError):
    """The reference is malformed or not allowed here. Never contains a secret."""


@dataclass(frozen=True, slots=True)
class SecretReference:
    """A parsed secret reference."""

    scheme: Literal["akv", "env"]
    location: str

    @classmethod
    def parse(cls, value: str, *, allow_env: bool) -> "SecretReference":
        """Parse and validate a reference.

        Raises:
            SecretReferenceError: If malformed, or ``env:`` outside local development.
        """
        if match := _AKV_REF.match(value):
            return cls(scheme="akv", location=f"{match['vault']}/{match['name']}")
        if match := _ENV_REF.match(value):
            if not allow_env:
                raise SecretReferenceError(
                    "env: secret references are only allowed in local development; use akv:"
                )
            return cls(scheme="env", location=match["var"])
        # Deliberately do not echo the value: it might be a pasted secret.
        raise SecretReferenceError(
            "client_secret_reference must be 'akv:<vault-name>/<secret-name>' "
            "(or 'env:<VAR>' locally), never the secret value itself"
        )

    @property
    def vault_name(self) -> str | None:
        """The Key Vault name, for ``akv:`` references."""
        return self.location.split("/", 1)[0] if self.scheme == "akv" else None

    @property
    def secret_name(self) -> str | None:
        """The secret's name in its vault, for ``akv:`` references."""
        return self.location.split("/", 1)[1] if self.scheme == "akv" else None

    def __str__(self) -> str:
        return f"{self.scheme}:{self.location}"
