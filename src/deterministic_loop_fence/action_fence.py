"""Canonical (capability_ref, args) SHA-256 repeated-failure action fence."""

from __future__ import annotations

from collections import OrderedDict
from dataclasses import dataclass
from typing import Any, Callable, Dict, Mapping, Optional, TypeVar

from .canonical import CanonicalJsonError, canonical_sha256, loads_strict_json, canonical_json
from .grid_runtime import NodeGrid, load_default_grid
from .rejections import LoopRejection, RejectionError, make_rejection


T = TypeVar("T")


def canonical_action_digest(capability_ref: str, args: Mapping[str, Any] | Any) -> str:
    """Compute SHA-256 over canonical (capability_ref, sorted JSON args)."""
    if not isinstance(capability_ref, str) or not capability_ref.strip():
        raise RejectionError(
            make_rejection(
                "argument_type_invalid",
                "capability_ref must be a non-empty string",
                field="capability_ref",
            )
        )
    try:
        envelope = {
            "args": args,
            "capability_ref": capability_ref,
        }
        return canonical_sha256(envelope)
    except CanonicalJsonError as exc:
        raise RejectionError(
            make_rejection(
                "argument_type_invalid",
                f"Action arguments are not canonically JSON-serializable: {exc}",
                field="args",
                cause=exc,
            )
        ) from exc


@dataclass
class _FailureRecord:
    capability_ref: str
    digest: str
    failure_count: int
    last_rejection: LoopRejection


class ActionFence:
    """Blocks identical repeated failing actions after a grid-configured threshold."""

    def __init__(
        self,
        *,
        identical_failures_before_fence: Optional[int] = None,
        max_tracked_actions: Optional[int] = None,
        regime: Optional[str] = None,
        grid: Optional[NodeGrid] = None,
    ) -> None:
        self._grid = load_default_grid() if grid is None else grid
        self._regime = regime
        resolved = self._grid.resolve(regime)
        if identical_failures_before_fence is None:
            self._threshold = int(resolved["identical_failures_before_fence"])
        else:
            self._grid.bounds("identical_failures_before_fence").validate_value(
                identical_failures_before_fence
            )
            self._threshold = identical_failures_before_fence

        if max_tracked_actions is None:
            self._max_tracked = int(resolved["max_tracked_actions"])
        else:
            self._grid.bounds("max_tracked_actions").validate_value(max_tracked_actions)
            self._max_tracked = max_tracked_actions

        self._records: OrderedDict[str, _FailureRecord] = OrderedDict()

    @property
    def threshold(self) -> int:
        return self._threshold

    @property
    def max_tracked_actions(self) -> int:
        return self._max_tracked

    def _evict_if_needed(self) -> None:
        while len(self._records) > self._max_tracked:
            self._records.popitem(last=False)

    def _build_fence_rejection(self, record: _FailureRecord) -> LoopRejection:
        return make_rejection(
            "repeated_identical_failure",
            f"Action {record.capability_ref} fenced after {record.failure_count} identical failures",
            field="action_digest",
            details={
                "action_digest": record.digest,
                "capability_ref": record.capability_ref,
                "failure_count": record.failure_count,
                "identical_failures_before_fence": self._threshold,
                "last_rejection": record.last_rejection.to_dict(),
            },
            grid=self._grid,
            regime=self._regime,
        )

    def check(self, capability_ref: str, args: Any) -> Optional[LoopRejection]:
        """Return a repeated_identical_failure rejection if the action is fenced, else None."""
        digest = canonical_action_digest(capability_ref, args)
        record = self._records.get(digest)
        if record is None:
            return None
        if record.failure_count >= self._threshold:
            return self._build_fence_rejection(record)
        return None

    def record_failure(
        self,
        capability_ref: str,
        args: Any,
        rejection: LoopRejection,
    ) -> Optional[LoopRejection]:
        """Record a typed failure for the canonical action digest and return fence rejection if tripped."""
        if not isinstance(rejection, LoopRejection):
            raise RejectionError(
                make_rejection(
                    "argument_type_invalid",
                    "rejection must be a LoopRejection instance",
                    field="rejection",
                    grid=self._grid,
                    regime=self._regime,
                )
            )
        digest = canonical_action_digest(capability_ref, args)
        existing = self._records.get(digest)
        if existing is None:
            record = _FailureRecord(
                capability_ref=capability_ref,
                digest=digest,
                failure_count=1,
                last_rejection=rejection,
            )
        else:
            record = _FailureRecord(
                capability_ref=capability_ref,
                digest=digest,
                failure_count=existing.failure_count + 1,
                last_rejection=rejection,
            )
            self._records.move_to_end(digest)
        self._records[digest] = record
        self._evict_if_needed()
        if record.failure_count >= self._threshold:
            return self._build_fence_rejection(record)
        return None

    def record_success(self, capability_ref: str, args: Any) -> bool:
        """Clear any failure history or active fence for the canonical action digest."""
        digest = canonical_action_digest(capability_ref, args)
        removed = self._records.pop(digest, None)
        return removed is not None

    def execute(self, capability_ref: str, args: Any, fn: Callable[[], T]) -> T:
        """Execute fn under the fence, recording success or typed failure automatically."""
        blocked = self.check(capability_ref, args)
        if blocked is not None:
            raise RejectionError(blocked)
        try:
            outcome = fn()
        except RejectionError as exc:
            self.record_failure(capability_ref, args, exc.rejection)
            raise
        except Exception as exc:
            typed = make_rejection(
                "executor_error",
                str(exc) or type(exc).__name__,
                field="executor",
                cause=exc,
                grid=self._grid,
                regime=self._regime,
            )
            self.record_failure(capability_ref, args, typed)
            raise RejectionError(typed) from exc
        self.record_success(capability_ref, args)
        return outcome

    def state_snapshot(self) -> Dict[str, Any]:
        """Return a JSON-serializable snapshot of tracked failure counts."""
        entries: Dict[str, Dict[str, Any]] = {}
        for digest, record in self._records.items():
            entries[digest] = {
                "capability_ref": record.capability_ref,
                "digest": record.digest,
                "failure_count": record.failure_count,
                "fenced": record.failure_count >= self._threshold,
                "last_rejection": record.last_rejection.to_dict(),
            }
        return {
            "identical_failures_before_fence": self._threshold,
            "max_tracked_actions": self._max_tracked,
            "entries": entries,
        }

    @classmethod
    def from_snapshot(
        cls,
        snapshot: Mapping[str, Any],
        *,
        grid: Optional[NodeGrid] = None,
        regime: Optional[str] = None,
    ) -> "ActionFence":
        """Restore an ActionFence from a state_snapshot dictionary."""
        fence = cls(
            identical_failures_before_fence=int(snapshot["identical_failures_before_fence"]),
            max_tracked_actions=int(snapshot["max_tracked_actions"]),
            grid=grid,
            regime=regime,
        )
        raw_entries = snapshot.get("entries", {})
        if not isinstance(raw_entries, Mapping):
            raise ValueError("Fence snapshot entries must be a mapping")
        for digest, item in raw_entries.items():
            raw_rej = item["last_rejection"]
            rej = LoopRejection(
                code=str(raw_rej["code"]),
                message=str(raw_rej["message"]),
                field=raw_rej.get("field"),
                admitted_values=(
                    tuple(raw_rej["admitted_values"])
                    if "admitted_values" in raw_rej
                    else None
                ),
                total=raw_rej.get("total"),
                truncated=bool(raw_rej.get("truncated", False)),
                details=dict(raw_rej.get("details", {})),
                cause_chain=tuple(raw_rej.get("cause_chain", ())),
            )
            fence._records[str(digest)] = _FailureRecord(
                capability_ref=str(item["capability_ref"]),
                digest=str(item["digest"]),
                failure_count=int(item["failure_count"]),
                last_rejection=rej,
            )
        return fence

    def to_canonical_json(self) -> str:
        return canonical_json(self.state_snapshot())

    @classmethod
    def from_json(
        cls,
        raw: str,
        *,
        grid: Optional[NodeGrid] = None,
        regime: Optional[str] = None,
    ) -> "ActionFence":
        return cls.from_snapshot(loads_strict_json(raw), grid=grid, regime=regime)

    def reset(self) -> None:
        self._records.clear()
