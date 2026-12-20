"""Tests for canonical action fencing."""

from __future__ import annotations

import pytest

from deterministic_loop_fence import (
    ActionFence,
    RejectionError,
    canonical_action_digest,
    make_rejection,
)


def test_canonical_digest_ignores_dict_key_order() -> None:
    d1 = canonical_action_digest("op.write", {"b": 2, "a": 1, "nested": {"y": True, "x": False}})
    d2 = canonical_action_digest("op.write", {"nested": {"x": False, "y": True}, "a": 1, "b": 2})
    d3 = canonical_action_digest("op.write", {"a": 1, "b": 3, "nested": {"x": False, "y": True}})
    assert d1 == d2
    assert len(d1) == 64
    assert d1 != d3


def test_canonical_digest_rejects_nan_and_blank_capability() -> None:
    with pytest.raises(RejectionError) as err_cap:
        canonical_action_digest("   ", {"a": 1})
    assert err_cap.value.rejection.code == "argument_type_invalid"

    with pytest.raises(RejectionError) as err_nan:
        canonical_action_digest("op.read", {"x": float("nan")})
    assert err_nan.value.rejection.code == "argument_type_invalid"


def test_fence_trips_after_threshold_and_attaches_last_rejection() -> None:
    fence = ActionFence(identical_failures_before_fence=2)
    args = {"z": 9, "a": 1}
    r1 = make_rejection("precondition_missing", "missing token")
    r2 = make_rejection("executor_error", "remote 503")

    assert fence.check("op.sync", args) is None
    assert fence.record_failure("op.sync", args, r1) is None
    assert fence.check("op.sync", {"a": 1, "z": 9}) is None

    tripped = fence.record_failure("op.sync", {"a": 1, "z": 9}, r2)
    assert tripped is not None
    assert tripped.code == "repeated_identical_failure"
    assert tripped.details["failure_count"] == 2
    assert tripped.details["last_rejection"]["code"] == "executor_error"
    assert tripped.details["last_rejection"]["message"] == "remote 503"

    blocked = fence.check("op.sync", args)
    assert blocked is not None
    assert blocked.code == "repeated_identical_failure"
    assert blocked.details["action_digest"] == canonical_action_digest("op.sync", args)


def test_fence_clears_on_success_and_snapshot_roundtrip() -> None:
    fence = ActionFence(regime="strict")
    assert fence.threshold == 1
    rej = make_rejection("permission_missing", "denied")
    tripped = fence.record_failure("op.delete", {"id": "item-1"}, rej)
    assert tripped is not None

    restored = ActionFence.from_json(fence.to_canonical_json())
    assert restored.check("op.delete", {"id": "item-1"}) is not None
    assert restored.record_success("op.delete", {"id": "item-1"}) is True
    assert restored.check("op.delete", {"id": "item-1"}) is None


def test_fence_execute_wraps_exceptions_and_prevents_repeat() -> None:
    fence = ActionFence(identical_failures_before_fence=2)
    calls = 0

    def boom() -> None:
        nonlocal calls
        calls += 1
        inner = ValueError("bad upstream frame")
        raise RuntimeError("wrapper failed") from inner

    with pytest.raises(RejectionError) as first:
        fence.execute("op.call", {"k": 1}, boom)
    assert first.value.rejection.code == "executor_error"
    assert first.value.rejection.details["root_cause_type"] == "ValueError"

    with pytest.raises(RejectionError) as second:
        fence.execute("op.call", {"k": 1}, boom)
    assert second.value.rejection.code == "executor_error"
    assert calls == 2

    with pytest.raises(RejectionError) as third:
        fence.execute("op.call", {"k": 1}, boom)
    assert third.value.rejection.code == "repeated_identical_failure"
    assert calls == 2
