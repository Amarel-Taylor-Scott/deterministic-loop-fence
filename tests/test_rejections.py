"""Tests for closed 6-code typed rejections and root_cause walker."""

from __future__ import annotations

import pytest

from deterministic_loop_fence import (
    REJECTION_CODES,
    LoopRejection,
    cap_admitted_values,
    exception_chain,
    make_rejection,
    root_cause,
)


def test_closed_six_code_vocabulary() -> None:
    assert REJECTION_CODES == (
        "argument_not_admitted",
        "argument_type_invalid",
        "precondition_missing",
        "permission_missing",
        "repeated_identical_failure",
        "executor_error",
    )
    for code in REJECTION_CODES:
        rej = make_rejection(code, f"failed with {code}")
        assert rej.code == code
        assert rej.to_dict()["code"] == code

    with pytest.raises(ValueError, match="Unsupported rejection code"):
        LoopRejection(code="unknown_custom_code", message="nope")

    with pytest.raises(ValueError, match="not admitted"):
        make_rejection("unknown_custom_code", "nope")


def test_admitted_values_capping_and_truncation_flag() -> None:
    values = [f"v{i}" for i in range(25)]
    capped = cap_admitted_values(values, max_admitted=5)
    assert capped == {
        "admitted_values": ["v0", "v1", "v2", "v3", "v4"],
        "total": 25,
        "truncated": True,
    }

    uncapped = cap_admitted_values(["a", "b"], max_admitted=5)
    assert uncapped == {
        "admitted_values": ["a", "b"],
        "total": 2,
        "truncated": False,
    }

    rej = make_rejection("argument_not_admitted", "invalid mode", field="mode", admitted_values=values, max_admitted=3)
    data = rej.to_dict()
    assert data["admitted_values"] == ["v0", "v1", "v2"]
    assert data["total"] == 25
    assert data["truncated"] is True


def test_root_cause_walks_cause_and_context_wrappers() -> None:
    deep = KeyError("missing-slot")
    mid = ValueError("decode failed")
    top = RuntimeError("pipeline aborted")
    mid.__cause__ = deep
    top.__context__ = mid

    assert root_cause(top) is deep
    chain = exception_chain(top)
    assert chain[0] == "RuntimeError: pipeline aborted"
    assert chain[1] == "ValueError: decode failed"
    assert "KeyError" in chain[2]

    suppressed = RuntimeError("public error")
    suppressed.__suppress_context__ = True
    suppressed.__context__ = deep
    assert root_cause(suppressed) is suppressed


def test_root_cause_handles_cycles_and_depth_cap() -> None:
    a = RuntimeError("a")
    b = RuntimeError("b")
    a.__cause__ = b
    b.__cause__ = a
    assert root_cause(a, max_depth=10) is b

    c1 = RuntimeError("c1")
    c2 = RuntimeError("c2")
    c3 = RuntimeError("c3")
    c4 = RuntimeError("c4")
    c4.__cause__ = c3
    c3.__cause__ = c2
    c2.__cause__ = c1
    assert root_cause(c4, max_depth=2) is c2
