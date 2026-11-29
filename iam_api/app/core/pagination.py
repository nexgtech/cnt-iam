"""Opaque keyset-pagination cursors."""

import base64
import binascii
import json
from datetime import datetime
from typing import Any
from uuid import UUID

from app.core.errors import ApiError


def encode_cursor(sort_value: Any, row_id: UUID) -> str:
    """Opaque cursor for keyset pagination. Not a security boundary: it only
    positions a listing the caller is already authorized to read."""
    value = sort_value.isoformat() if isinstance(sort_value, datetime) else sort_value
    raw = json.dumps({"v": value, "id": str(row_id)}, separators=(",", ":")).encode()
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def decode_cursor(cursor: str) -> tuple[Any, UUID]:
    """Decode a cursor. Raises a 400 ``INVALID_CURSOR`` for anything malformed."""
    invalid = ApiError(400, "INVALID_CURSOR", "The pagination cursor is not valid.")
    try:
        padded = cursor + "=" * (-len(cursor) % 4)
        data = json.loads(base64.urlsafe_b64decode(padded.encode()))
        row_id = UUID(str(data["id"])) if isinstance(data, dict) else None
    except (ValueError, TypeError, KeyError, binascii.Error):
        raise invalid from None
    if row_id is None or set(data) != {"v", "id"}:
        raise invalid
    value = data["v"]
    if not isinstance(value, str | int) or isinstance(value, bool):
        raise invalid
    return value, row_id
