"""Azure Key Vault access (ADR-039), through Microsoft's official async SDK.

Credentials are never configured: on AKS, Workload Identity (or a managed
identity); locally, the Azure SDK's developer credentials (``az login``) against
a dev Key Vault. Errors never contain secret values.
"""

import logging
import os
from dataclasses import dataclass
from datetime import datetime
from typing import Protocol

from azure.core.credentials_async import AsyncTokenCredential
from azure.core.exceptions import (
    ClientAuthenticationError,
    HttpResponseError,
    ResourceNotFoundError,
    ServiceRequestError,
    ServiceResponseError,
)
from azure.identity.aio import (
    ChainedTokenCredential,
    DefaultAzureCredential,
    ManagedIdentityCredential,
    WorkloadIdentityCredential,
)
from azure.keyvault.secrets.aio import SecretClient
from pydantic import SecretStr

from app.core.config import Settings

logger = logging.getLogger(__name__)

HTTP_FORBIDDEN = 403
HTTP_UNAUTHORIZED = 401


class SecretStoreError(Exception):
    """A secret could not be read. The message never contains a secret value."""


class SecretNotFoundError(SecretStoreError):
    """The secret does not exist, or its latest version is disabled."""


class SecretAccessDeniedError(SecretStoreError):
    """The workload identity is not allowed to read the secret."""


class SecretStoreUnavailableError(SecretStoreError):
    """Key Vault could not be reached, or is not configured."""


@dataclass(frozen=True, slots=True)
class StoredSecret:
    """A secret's latest enabled version."""

    value: SecretStr
    expires_at: datetime | None
    version: str | None


class SecretStore(Protocol):
    """Reads secrets by vault and name."""

    async def get_secret(self, vault_name: str, secret_name: str) -> StoredSecret:
        """The latest enabled version.

        Raises:
            SecretStoreError: Not found, access denied or unavailable.
        """
        ...

    async def close(self) -> None:
        """Release connections."""
        ...


def build_credential(settings: Settings) -> AsyncTokenCredential:
    """The Azure credential for this environment (ADR-039).

    Outside local: only workload identity or a managed identity, never stored
    secrets, environment service principals or developer logins.
    """
    if settings.is_local:
        return DefaultAzureCredential(exclude_interactive_browser_credential=True)
    if os.environ.get("AZURE_FEDERATED_TOKEN_FILE"):  # set by the AKS Workload Identity webhook
        return ChainedTokenCredential(WorkloadIdentityCredential(), ManagedIdentityCredential())
    return ManagedIdentityCredential()


class KeyVaultSecretStore:
    """Secret reads from the allowlisted vaults, one SDK client per vault."""

    def __init__(self, settings: Settings, credential: AsyncTokenCredential) -> None:
        self._settings = settings
        self._credential = credential
        self._clients: dict[str, SecretClient] = {}

    def _client(self, vault_name: str) -> SecretClient:
        if vault_name not in self._settings.key_vault_name_set:
            raise SecretAccessDeniedError("the vault is not in KEY_VAULT_NAMES")
        client = self._clients.get(vault_name)
        if client is None:
            timeout = self._settings.key_vault_timeout_seconds
            client = SecretClient(
                vault_url=f"https://{vault_name}.{self._settings.key_vault_dns_suffix}",
                credential=self._credential,
                connection_timeout=timeout,
                read_timeout=timeout,
                retry_total=2,
            )
            self._clients[vault_name] = client
        return client

    async def get_secret(self, vault_name: str, secret_name: str) -> StoredSecret:
        """The latest enabled version of ``secret_name``.

        Raises:
            SecretStoreError: Not found or disabled, access denied, or unavailable.
        """
        client = self._client(vault_name)
        try:
            secret = await client.get_secret(secret_name)
        except ResourceNotFoundError:
            raise SecretNotFoundError("the secret was not found") from None
        except ClientAuthenticationError:
            raise SecretStoreUnavailableError("could not authenticate to Key Vault") from None
        except HttpResponseError as exc:
            if exc.status_code in (HTTP_FORBIDDEN, HTTP_UNAUTHORIZED):
                raise SecretAccessDeniedError("access to the secret was denied") from None
            raise SecretStoreUnavailableError(f"Key Vault returned {exc.status_code}") from None
        except (ServiceRequestError, ServiceResponseError, TimeoutError, OSError):
            raise SecretStoreUnavailableError("Key Vault could not be reached") from None
        if secret.properties.enabled is False or secret.value is None:
            raise SecretNotFoundError("the secret's latest version is disabled or empty")
        return StoredSecret(
            value=SecretStr(secret.value),
            expires_at=secret.properties.expires_on,
            version=secret.properties.version,
        )

    async def close(self) -> None:
        """Close every vault client and the credential."""
        for client in self._clients.values():
            await client.close()
        self._clients.clear()
        await self._credential.close()
