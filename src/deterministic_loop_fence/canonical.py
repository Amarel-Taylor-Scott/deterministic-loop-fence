"""Canonical JSON serialization, strict parsing, and SHA-256 helpers."""

from __future__ import annotations

import hashlib
import json
from typing import Any, List, Tuple


class CanonicalJsonError(ValueError):
    """Raised when JSON input is non-canonical, malformed, or contains duplicate keys."""


def _reject_constant(token: str) -> Any:
    raise CanonicalJsonError(f"Non-standard JSON numeric constant rejected: {token}")


def _unique_object_pairs(pairs: List[Tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise CanonicalJsonError(f"Duplicate JSON object key rejected: {key!r}")
        result[key] = value
    return result


def canonical_json(value: Any) -> str:
    """Serialize a JSON-compatible value into deterministic compact ASCII JSON."""
    try:
        return json.dumps(
            value,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
            allow_nan=False,
        )
    except (TypeError, ValueError) as exc:
        raise CanonicalJsonError(f"Value is not canonically JSON-serializable: {exc}") from exc


def loads_strict_json(raw: str) -> Any:
    """Parse JSON while rejecting duplicate object keys and NaN/Infinity constants."""
    if not isinstance(raw, str):
        raise CanonicalJsonError("Expected JSON text input")
    try:
        return json.loads(
            raw,
            object_pairs_hook=_unique_object_pairs,
            parse_constant=_reject_constant,
        )
    except CanonicalJsonError:
        raise
    except (TypeError, ValueError) as exc:
        raise CanonicalJsonError(f"Malformed JSON payload: {exc}") from exc


def sha256_hex(text: str) -> str:
    """Return the lowercase hexadecimal SHA-256 digest of UTF-8 text."""
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def canonical_sha256(value: Any) -> str:
    """Return the SHA-256 digest of the canonical JSON representation of value."""
    return sha256_hex(canonical_json(value))
