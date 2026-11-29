"""Shared JOSE hardening used by every token validator (ADR-038)."""

import base64
import binascii
import json
from typing import Any

# Header members that would let a token choose its own verification key.
TOKEN_SUPPLIED_KEY_HEADERS = ("jku", "x5u", "jwk", "x5c")


def _reject_duplicate_members(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    names = [name for name, _ in pairs]
    if len(names) != len(set(names)):
        raise ValueError("duplicate member name")
    return dict(pairs)


def has_duplicate_members(token: str) -> bool:
    """Whether the header or payload JSON repeats a member name.

    JSON parsers disagree on duplicates (first vs last wins); RFC 7515 §4 allows
    rejecting them, and we do, so no two parsers can read one token differently.
    """
    try:
        for segment in token.split(".")[:2]:
            raw = base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4))
            json.loads(raw, object_pairs_hook=_reject_duplicate_members)
    except ValueError:
        return True
    except (binascii.Error, TypeError):
        return False  # not decodable: PyJWT reports it as malformed
    return False
