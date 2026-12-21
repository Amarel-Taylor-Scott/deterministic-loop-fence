"""Pure-stdlib RFC 8785 JSON Canonicalization Scheme (JCS) encoder and verifier."""

from __future__ import annotations

import hashlib
import hmac
import math
from typing import Any, Mapping, Optional

from .grid_runtime import NodeGrid, load_default_grid


class JcsCanonicalizationError(ValueError):
    """Raised when a value cannot be serialized under RFC 8785 JCS."""


def _resolve_jcs_cfg(grid: Optional[NodeGrid] = None) -> Mapping[str, Any]:
    active = load_default_grid() if grid is None else grid
    return active.jcs_config()


def format_jcs_number(
    value: int | float,
    *,
    grid: Optional[NodeGrid] = None,
) -> str:
    """Serialize a finite JSON number per RFC 8785 / ECMAScript Number::toString(10)."""
    cfg = _resolve_jcs_cfg(grid)
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise JcsCanonicalizationError(f"Expected int or float, got {type(value).__name__}")
    if isinstance(value, int):
        if value == 0:
            return "0"
        try:
            as_float = float(value)
        except OverflowError as exc:
            raise JcsCanonicalizationError("Integer overflows IEEE-754 binary64") from exc
        if not math.isfinite(as_float) or int(as_float) != value:
            raise JcsCanonicalizationError(
                f"Integer {value} is not exactly representable as IEEE-754 binary64"
            )
        num = as_float
    else:
        if not math.isfinite(value):
            raise JcsCanonicalizationError(f"Non-finite number not allowed: {value!r}")
        if value == 0.0:
            return "0"
        num = value

    sign = "-" if num < 0.0 else ""
    raw = repr(abs(num)).lower()
    if "e" in raw:
        mantissa, exp_str = raw.split("e", 1)
        exp_val = int(exp_str)
    else:
        mantissa = raw
        exp_val = 0

    if "." in mantissa:
        dot_idx = mantissa.index(".")
        frac_digits = len(mantissa) - dot_idx - 1
        digits_raw = mantissa[:dot_idx] + mantissa[dot_idx + 1 :]
    else:
        frac_digits = 0
        digits_raw = mantissa

    digits_no_lead = digits_raw.lstrip("0")
    digits = digits_no_lead.rstrip("0")
    trailing_zeros = len(digits_no_lead) - len(digits)
    sig_count = len(digits)
    decimal_exp = exp_val - frac_digits + trailing_zeros + sig_count

    max_fixed_exp = int(cfg["min_scientific_exp_inclusive"])
    min_fixed_exp = int(cfg["max_small_scientific_exp_exclusive"])

    if sig_count <= decimal_exp <= max_fixed_exp:
        return sign + digits + ("0" * (decimal_exp - sig_count))
    if 0 < decimal_exp <= max_fixed_exp:
        return sign + digits[:decimal_exp] + "." + digits[decimal_exp:]
    if min_fixed_exp < decimal_exp <= 0:
        return sign + "0." + ("0" * (-decimal_exp)) + digits

    sci_exp = decimal_exp - 1
    exp_sign = "+" if sci_exp >= 0 else "-"
    exp_digits = str(abs(sci_exp))
    if sig_count == 1:
        body = digits
    else:
        body = digits[0] + "." + digits[1:]
    return f"{sign}{body}e{exp_sign}{exp_digits}"


def format_jcs_string(
    value: str,
    *,
    grid: Optional[NodeGrid] = None,
) -> str:
    """Serialize a JSON string per RFC 8785 Section 3.2.2.2."""
    cfg = _resolve_jcs_cfg(grid)
    if not isinstance(value, str):
        raise JcsCanonicalizationError(f"Expected str, got {type(value).__name__}")
    escape_map = cfg["char_escape_map"]
    ctrl_limit = int(cfg["control_char_limit"])
    escape_width = int(cfg["unicode_escape_width"])
    surrogate_low = int(cfg["surrogate_low"])
    surrogate_high = int(cfg["surrogate_high"])

    out = ['"']
    for ch in value:
        code = ord(ch)
        if surrogate_low <= code <= surrogate_high:
            raise JcsCanonicalizationError(
                f"Unpaired surrogate code unit U+{code:0{escape_width}X} not allowed"
            )
        mapped = escape_map.get(ch)
        if mapped is not None:
            out.append(mapped)
        elif code < ctrl_limit:
            out.append(f"\\u{code:0{escape_width}x}")
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def utf16_code_unit_sort_key(key: str) -> bytes:
    """Return a byte key ordered identically to UTF-16 code-unit lexicographic order."""
    return key.encode("utf-16-be", errors="surrogatepass")


def _encode_jcs(
    value: Any,
    grid: NodeGrid,
    depth: int,
    max_depth: int,
    item_sep: str,
    kv_sep: str,
) -> str:
    if depth > max_depth:
        raise JcsCanonicalizationError(
            f"Value nesting depth exceeds configured max_nesting_depth={max_depth}"
        )
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return format_jcs_number(value, grid=grid)
    if isinstance(value, str):
        return format_jcs_string(value, grid=grid)
    if isinstance(value, (list, tuple)):
        next_depth = depth + 1
        encoded = [
            _encode_jcs(item, grid, next_depth, max_depth, item_sep, kv_sep)
            for item in value
        ]
        return "[" + item_sep.join(encoded) + "]"
    if isinstance(value, Mapping):
        next_depth = depth + 1
        keys = list(value.keys())
        for key in keys:
            if not isinstance(key, str):
                raise JcsCanonicalizationError(
                    f"Object keys must be strings, got {type(key).__name__}"
                )
        keys.sort(key=utf16_code_unit_sort_key)
        members = [
            format_jcs_string(key, grid=grid)
            + kv_sep
            + _encode_jcs(value[key], grid, next_depth, max_depth, item_sep, kv_sep)
            for key in keys
        ]
        return "{" + item_sep.join(members) + "}"
    raise JcsCanonicalizationError(f"Unsupported JSON value type: {type(value).__name__}")


def jcs_canonicalize(
    value: Any,
    *,
    grid: Optional[NodeGrid] = None,
) -> str:
    """Canonicalize value to an exact RFC 8785 JCS UTF-8 string."""
    active = load_default_grid() if grid is None else grid
    cfg = active.jcs_config()
    seps = cfg["separators"]
    item_sep = str(seps[0])
    kv_sep = str(seps[1])
    max_depth = int(cfg["max_nesting_depth"])
    return _encode_jcs(value, active, 0, max_depth, item_sep, kv_sep)


def jcs_sha256(
    value: Any,
    *,
    grid: Optional[NodeGrid] = None,
) -> str:
    """Compute SHA-256 hex digest over UTF-8 RFC 8785 JCS canonical bytes."""
    canonical = jcs_canonicalize(value, grid=grid).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def verify_jcs_receipt(
    receipt: Mapping[str, Any],
    *,
    hash_field: str = "receipt_sha256",
    grid: Optional[NodeGrid] = None,
) -> bool:
    """Verify an RFC 8785 JCS SHA-256 digest embedded in a receipt mapping."""
    if not isinstance(receipt, Mapping):
        return False
    expected = receipt.get(hash_field)
    if not isinstance(expected, str) or not expected:
        return False
    body = {k: v for k, v in receipt.items() if k != hash_field}
    computed = jcs_sha256(body, grid=grid)
    return hmac.compare_digest(computed, expected)
