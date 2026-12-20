"""Value-less opaque credential lease broker with scopes, expiry, caps, and revocation."""

from __future__ import annotations

import secrets
import time
from dataclasses import dataclass
from typing import Callable, Dict, Iterable, List, Optional, Tuple

from .grid_runtime import NodeGrid, load_default_grid
from .rejections import RejectionError, make_rejection


ALLOWED_SCOPES: Tuple[str, ...] = ("read", "write", "act")


@dataclass(frozen=True)
class Lease:
    """Opaque value-less capability lease; never carries raw secret material."""

    lease_id: str
    credential_ref: str
    scopes: Tuple[str, ...]
    issued_at: float
    expires_at: float
    use_ceiling: int
    uses_consumed: int = 0
    revoked: bool = False
    value_included: bool = False

    def __post_init__(self) -> None:
        if self.value_included is not False:
            raise ValueError("Lease must remain value-less (value_included must be False)")
        if not isinstance(self.lease_id, str) or not self.lease_id:
            raise ValueError("lease_id must be a non-empty string")
        if not isinstance(self.credential_ref, str) or not self.credential_ref:
            raise ValueError("credential_ref must be a non-empty string")
        if not self.scopes:
            raise ValueError("Lease scopes must not be empty")
        for scope in self.scopes:
            if scope not in ALLOWED_SCOPES:
                raise ValueError(f"Unsupported lease scope: {scope!r}")
        if isinstance(self.use_ceiling, bool) or self.use_ceiling < 1:
            raise ValueError("use_ceiling must be an integer >= 1")
        if isinstance(self.uses_consumed, bool) or self.uses_consumed < 0:
            raise ValueError("uses_consumed must be a non-negative integer")

    @property
    def uses_remaining(self) -> int:
        remaining = self.use_ceiling - self.uses_consumed
        return remaining if remaining > 0 else 0

    def to_dict(self) -> Dict[str, object]:
        return {
            "lease_id": self.lease_id,
            "credential_ref": self.credential_ref,
            "scopes": list(self.scopes),
            "issued_at": self.issued_at,
            "expires_at": self.expires_at,
            "use_ceiling": self.use_ceiling,
            "uses_consumed": self.uses_consumed,
            "uses_remaining": self.uses_remaining,
            "revoked": self.revoked,
            "value_included": False,
        }


class LeaseBroker:
    """Issues, validates, redeems, and revokes opaque value-less Leases."""

    def __init__(
        self,
        *,
        max_live_leases: Optional[int] = None,
        max_lease_uses: Optional[int] = None,
        min_ttl_seconds: Optional[float] = None,
        max_ttl_seconds: Optional[float] = None,
        token_bytes: Optional[int] = None,
        clock: Callable[[], float] = time.time,
        regime: Optional[str] = None,
        grid: Optional[NodeGrid] = None,
    ) -> None:
        self._grid = load_default_grid() if grid is None else grid
        self._regime = regime
        resolved = self._grid.resolve(regime)
        self._allowed_scopes = self._grid.vocabulary("lease_scopes")
        self._clock = clock

        self._max_live_leases = (
            int(resolved["max_live_leases"])
            if max_live_leases is None
            else self._validate_axis("max_live_leases", max_live_leases)
        )
        self._max_lease_uses = (
            int(resolved["max_lease_uses"])
            if max_lease_uses is None
            else self._validate_axis("max_lease_uses", max_lease_uses)
        )
        self._min_ttl_seconds = (
            float(resolved["min_lease_ttl_seconds"])
            if min_ttl_seconds is None
            else float(self._validate_axis("min_lease_ttl_seconds", min_ttl_seconds))
        )
        self._max_ttl_seconds = (
            float(resolved["max_lease_ttl_seconds"])
            if max_ttl_seconds is None
            else float(self._validate_axis("max_lease_ttl_seconds", max_ttl_seconds))
        )
        self._token_bytes = (
            int(resolved["lease_token_bytes"])
            if token_bytes is None
            else self._validate_axis("lease_token_bytes", token_bytes)
        )
        self._leases: Dict[str, Lease] = {}

    def _validate_axis(self, axis: str, value: Any) -> Any:
        self._grid.bounds(axis).validate_value(value)
        return value

    def _is_live(self, lease: Lease, now: float) -> bool:
        return (
            not lease.revoked
            and now < lease.expires_at
            and lease.uses_consumed < lease.use_ceiling
        )

    def _prune_inactive(self, now: float) -> None:
        stale_ids = [
            lease_id
            for lease_id, lease in self._leases.items()
            if not self._is_live(lease, now)
        ]
        for lease_id in stale_ids:
            self._leases.pop(lease_id, None)

    def live_count(self) -> int:
        now = float(self._clock())
        return sum(1 for lease in self._leases.values() if self._is_live(lease, now))

    def issue(
        self,
        credential_ref: str,
        scopes: Iterable[str],
        *,
        ttl_seconds: float,
        use_ceiling: int = 1,
    ) -> Lease:
        """Issue a new value-less Lease scoped to credential_ref."""
        if not isinstance(credential_ref, str) or not credential_ref.strip():
            raise RejectionError(
                make_rejection(
                    "argument_type_invalid",
                    "credential_ref must be a non-empty string",
                    field="credential_ref",
                    grid=self._grid,
                    regime=self._regime,
                )
            )
        normalized_scopes: List[str] = []
        for scope in scopes:
            if not isinstance(scope, str):
                raise RejectionError(
                    make_rejection(
                        "argument_type_invalid",
                        "Each scope must be a string",
                        field="scopes",
                        grid=self._grid,
                        regime=self._regime,
                    )
                )
            if scope not in self._allowed_scopes:
                raise RejectionError(
                    make_rejection(
                        "argument_not_admitted",
                        f"Scope {scope!r} is not admitted",
                        field="scopes",
                        admitted_values=self._allowed_scopes,
                        grid=self._grid,
                        regime=self._regime,
                    )
                )
            if scope not in normalized_scopes:
                normalized_scopes.append(scope)
        if not normalized_scopes:
            raise RejectionError(
                make_rejection(
                    "precondition_missing",
                    "At least one lease scope is required",
                    field="scopes",
                    admitted_values=self._allowed_scopes,
                    grid=self._grid,
                    regime=self._regime,
                )
            )

        if isinstance(ttl_seconds, bool) or not isinstance(ttl_seconds, (int, float)):
            raise RejectionError(
                make_rejection(
                    "argument_type_invalid",
                    "ttl_seconds must be numeric",
                    field="ttl_seconds",
                    grid=self._grid,
                    regime=self._regime,
                )
            )
        ttl = float(ttl_seconds)
        if ttl < self._min_ttl_seconds or ttl > self._max_ttl_seconds:
            raise RejectionError(
                make_rejection(
                    "argument_not_admitted",
                    f"ttl_seconds must lie in [{self._min_ttl_seconds}, {self._max_ttl_seconds}]",
                    field="ttl_seconds",
                    details={
                        "min_ttl_seconds": self._min_ttl_seconds,
                        "max_ttl_seconds": self._max_ttl_seconds,
                        "requested": ttl,
                    },
                    grid=self._grid,
                    regime=self._regime,
                )
            )

        if isinstance(use_ceiling, bool) or not isinstance(use_ceiling, int):
            raise RejectionError(
                make_rejection(
                    "argument_type_invalid",
                    "use_ceiling must be an integer",
                    field="use_ceiling",
                    grid=self._grid,
                    regime=self._regime,
                )
            )
        if use_ceiling < 1 or use_ceiling > self._max_lease_uses:
            raise RejectionError(
                make_rejection(
                    "argument_not_admitted",
                    f"use_ceiling must lie in [1, {self._max_lease_uses}]",
                    field="use_ceiling",
                    details={"max_lease_uses": self._max_lease_uses, "requested": use_ceiling},
                    grid=self._grid,
                    regime=self._regime,
                )
            )

        now = float(self._clock())
        self._prune_inactive(now)
        if len(self._leases) >= self._max_live_leases:
            raise RejectionError(
                make_rejection(
                    "precondition_missing",
                    f"Live lease cap ({self._max_live_leases}) reached",
                    field="max_live_leases",
                    details={"max_live_leases": self._max_live_leases},
                    grid=self._grid,
                    regime=self._regime,
                )
            )

        lease_id = secrets.token_urlsafe(self._token_bytes)
        lease = Lease(
            lease_id=lease_id,
            credential_ref=credential_ref,
            scopes=tuple(normalized_scopes),
            issued_at=now,
            expires_at=now + ttl,
            use_ceiling=use_ceiling,
            uses_consumed=0,
            revoked=False,
            value_included=False,
        )
        self._leases[lease_id] = lease
        return lease

    def use(self, lease_id: str, scope: str) -> Dict[str, object]:
        """Authorize a single scoped operation and decrement remaining lease uses."""
        if not isinstance(scope, str) or scope not in self._allowed_scopes:
            raise RejectionError(
                make_rejection(
                    "argument_not_admitted",
                    f"Scope {scope!r} is not admitted",
                    field="scope",
                    admitted_values=self._allowed_scopes,
                    grid=self._grid,
                    regime=self._regime,
                )
            )
        lease = self._leases.get(lease_id)
        if lease is None:
            raise RejectionError(
                make_rejection(
                    "permission_missing",
                    "Lease is unknown, expired, exhausted, or revoked",
                    field="lease_id",
                    grid=self._grid,
                    regime=self._regime,
                )
            )
        now = float(self._clock())
        if lease.revoked:
            raise RejectionError(
                make_rejection(
                    "permission_missing",
                    "Lease has been revoked",
                    field="lease_id",
                    details={"credential_ref": lease.credential_ref},
                    grid=self._grid,
                    regime=self._regime,
                )
            )
        if now >= lease.expires_at:
            self._leases.pop(lease_id, None)
            raise RejectionError(
                make_rejection(
                    "permission_missing",
                    "Lease has expired",
                    field="lease_id",
                    details={"credential_ref": lease.credential_ref},
                    grid=self._grid,
                    regime=self._regime,
                )
            )
        if scope not in lease.scopes:
            raise RejectionError(
                make_rejection(
                    "permission_missing",
                    f"Lease does not grant scope {scope!r}",
                    field="scope",
                    admitted_values=lease.scopes,
                    grid=self._grid,
                    regime=self._regime,
                )
            )
        if lease.uses_consumed >= lease.use_ceiling:
            self._leases.pop(lease_id, None)
            raise RejectionError(
                make_rejection(
                    "permission_missing",
                    "Lease use_ceiling is exhausted",
                    field="use_ceiling",
                    details={"credential_ref": lease.credential_ref},
                    grid=self._grid,
                    regime=self._regime,
                )
            )

        updated = Lease(
            lease_id=lease.lease_id,
            credential_ref=lease.credential_ref,
            scopes=lease.scopes,
            issued_at=lease.issued_at,
            expires_at=lease.expires_at,
            use_ceiling=lease.use_ceiling,
            uses_consumed=lease.uses_consumed + 1,
            revoked=False,
            value_included=False,
        )
        self._leases[lease_id] = updated
        return {
            "authorized": True,
            "lease_id": updated.lease_id,
            "credential_ref": updated.credential_ref,
            "scope": scope,
            "uses_consumed": updated.uses_consumed,
            "uses_remaining": updated.uses_remaining,
            "value_included": False,
        }

    def revoke_lease(self, lease_id: str) -> bool:
        """Immediately revoke a single lease by ID."""
        lease = self._leases.pop(lease_id, None)
        return lease is not None

    def revoke_ref(self, credential_ref: str) -> int:
        """Immediately revoke all live leases bound to parent credential_ref."""
        now = float(self._clock())
        killed = 0
        for lease_id in list(self._leases.keys()):
            lease = self._leases[lease_id]
            if lease.credential_ref == credential_ref:
                if self._is_live(lease, now):
                    killed = killed + 1
                self._leases.pop(lease_id, None)
        return killed

    def list_live(self) -> List[Lease]:
        now = float(self._clock())
        return [lease for lease in self._leases.values() if self._is_live(lease, now)]
