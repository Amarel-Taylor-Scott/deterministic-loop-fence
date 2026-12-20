"""Tests for value-less opaque credential leases."""

from __future__ import annotations

import pytest

from deterministic_loop_fence import Lease, LeaseBroker, RejectionError


class FakeClock:
    def __init__(self, start: float = 1000.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


def test_lease_is_always_valueless() -> None:
    clock = FakeClock()
    broker = LeaseBroker(clock=clock)
    lease = broker.issue("vault://ref/alpha", ["read", "act"], ttl_seconds=60.0, use_ceiling=2)
    assert lease.value_included is False
    data = lease.to_dict()
    assert data["value_included"] is False
    assert "secret" not in data
    assert "value" not in data

    with pytest.raises(ValueError, match="value-less"):
        Lease(
            lease_id="x",
            credential_ref="ref",
            scopes=("read",),
            issued_at=0.0,
            expires_at=10.0,
            use_ceiling=1,
            value_included=True,
        )


def test_scopes_expiry_and_use_ceiling_enforced() -> None:
    clock = FakeClock()
    broker = LeaseBroker(clock=clock)
    lease = broker.issue("ref://item-1", ["read"], ttl_seconds=10.0, use_ceiling=2)

    with pytest.raises(RejectionError) as wrong_scope:
        broker.use(lease.lease_id, "write")
    assert wrong_scope.value.rejection.code == "permission_missing"

    r1 = broker.use(lease.lease_id, "read")
    assert r1["authorized"] is True
    assert r1["uses_remaining"] == 1
    assert r1["value_included"] is False

    r2 = broker.use(lease.lease_id, "read")
    assert r2["uses_remaining"] == 0

    with pytest.raises(RejectionError) as exhausted:
        broker.use(lease.lease_id, "read")
    assert exhausted.value.rejection.code == "permission_missing"

    short_lease = broker.issue("ref://item-2", ["act"], ttl_seconds=5.0, use_ceiling=3)
    clock.advance(5.0)
    with pytest.raises(RejectionError) as expired:
        broker.use(short_lease.lease_id, "act")
    assert expired.value.rejection.code == "permission_missing"


def test_live_lease_cap_and_parent_ref_revocation() -> None:
    clock = FakeClock()
    broker = LeaseBroker(max_live_leases=3, clock=clock)
    l1 = broker.issue("ref://parent-a", ["read"], ttl_seconds=60.0)
    l2 = broker.issue("ref://parent-a", ["write"], ttl_seconds=60.0)
    l3 = broker.issue("ref://parent-b", ["read"], ttl_seconds=60.0)

    with pytest.raises(RejectionError) as capped:
        broker.issue("ref://parent-c", ["read"], ttl_seconds=60.0)
    assert capped.value.rejection.code == "precondition_missing"

    killed = broker.revoke_ref("ref://parent-a")
    assert killed == 2
    assert broker.live_count() == 1

    for dead in (l1, l2):
        with pytest.raises(RejectionError) as err:
            broker.use(dead.lease_id, dead.scopes[0])
        assert err.value.rejection.code == "permission_missing"

    assert broker.use(l3.lease_id, "read")["authorized"] is True
