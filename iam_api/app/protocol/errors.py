"""Protocol error types for /iam/authorize (RFC 6749 §4.1.2.1, RFC 9207)."""


class ClientRequestError(Exception):
    """The client or redirect URI can't be trusted: show an error page, never redirect."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason  # for logs only; the page is generic


class AuthorizeError(Exception):
    """An error returned to the validated redirect URI with ``error``, ``state`` and ``iss``."""

    def __init__(self, error: str, description: str) -> None:
        super().__init__(f"{error}: {description}")
        self.error = error
        self.description = description  # fixed text, never request input
