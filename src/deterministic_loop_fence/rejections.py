"""Closed-vocabulary typed rejections and root-cause exception walker."""

from __future__ import annotations

import copy
from dataclasses import dataclass, field as dataclass_field
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

from .grid_runtime import NodeGrid, load_default_grid


REJECTION_CODES: Tuple[str, ...] = (
    "argument_not_admitted",
    "argument_type_invalid",
    "precondition_missing",
    "permission_missing",
    "repeated_identical_failure",
    "executor_error",
)


def _resolve_grid(grid: Optional[NodeGrid]) -> NodeGrid:
    return load_default_grid() if grid is None else grid


def _resolve_positive_int(value: Optional[int], axis: str, grid: Optional[NodeGrid], regime: Optional[str]) -> int:
    if value is None:
        resolved = _resolve_grid(grid).resolve(regime)
        return int(resolved[axis])
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise ValueError(f"{axis} must be a positive integer")
    return value


def cap_admitted_values(
    values: Sequence[Any],
    *,
    max_admitted: Optional[int] = None,
    grid: Optional[NodeGrid] = None,
    regime: Optional[str] = None,
) -> Dict[str, Any]:
    """Cap an admitted-values list and attach exact total and truncated metadata."""
    cap = _resolve_positive_int(max_admitted, "admitted_values_cap", grid, regime)
    items = list(values)
    total = len(items)
    if total > cap:
        return {
            "admitted_values": items[:cap],
            "total": total,
            "truncated": True,
        }
    return {
        "admitted_values": items,
        "total": total,
        "truncated": False,
    }


def root_cause(
    exc: BaseException,
    *,
    max_depth: Optional[int] = None,
    grid: Optional[NodeGrid] = None,
    regime: Optional[str] = None,
) -> BaseException:
    """Walk __cause__ and non-suppressed __context__ wrappers to the root exception."""
    depth_limit = _resolve_positive_int(max_depth, "cause_chain_depth_cap", grid, regime)
    current: BaseException = exc
    seen: set[int] = {id(current)}
    steps = 0
    while steps < depth_limit:
        if current.__cause__ is not None:
            nxt = current.__cause__
        elif not current.__suppress_context__ and current.__context__ is not None:
            nxt = current.__context__
        else:
            break
        if id(nxt) in seen:
            break
        seen.add(id(nxt))
        current = nxt
        steps = steps + 1
    return current


def exception_chain(
    exc: BaseException,
    *,
    max_depth: Optional[int] = None,
    grid: Optional[NodeGrid] = None,
    regime: Optional[str] = None,
) -> Tuple[str, ...]:
    """Return formatted wrapper-to-root exception labels up to max_depth links."""
    depth_limit = _resolve_positive_int(max_depth, "cause_chain_depth_cap", grid, regime)
    labels: List[str] = []
    current: Optional[BaseException] = exc
    seen: set[int] = set()
    steps = 0
    while current is not None and steps <= depth_limit:
        if id(current) in seen:
            break
        seen.add(id(current))
        message = str(current)
        if message:
            labels.append(f"{type(current).__name__}: {message}")
        else:
            labels.append(type(current).__name__)
        if current.__cause__ is not None:
            current = current.__cause__
        elif not current.__suppress_context__ and current.__context__ is not None:
            current = current.__context__
        else:
            break
        steps = steps + 1
    return tuple(labels)


@dataclass(frozen=True)
class LoopRejection:
    """Immutable typed rejection record constrained to the closed 6-code vocabulary."""

    code: str
    message: str
    field: Optional[str] = None
    admitted_values: Optional[Tuple[Any, ...]] = None
    total: Optional[int] = None
    truncated: bool = False
    details: Dict[str, Any] = dataclass_field(default_factory=dict)
    cause_chain: Tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if self.code not in REJECTION_CODES:
            raise ValueError(f"Unsupported rejection code: {self.code!r}")
        if not isinstance(self.message, str) or not self.message:
            raise ValueError("Rejection message must be a non-empty string")
        if self.admitted_values is not None:
            object.__setattr__(self, "admitted_values", tuple(self.admitted_values))
            if self.total is None:
                object.__setattr__(self, "total", len(self.admitted_values))
            if self.total < len(self.admitted_values):
                raise ValueError("Rejection total cannot be smaller than admitted_values length")
        object.__setattr__(self, "details", copy.deepcopy(dict(self.details)))
        object.__setattr__(self, "cause_chain", tuple(self.cause_chain))

    def to_dict(self) -> Dict[str, Any]:
        payload: Dict[str, Any] = {
            "code": self.code,
            "message": self.message,
        }
        if self.field is not None:
            payload["field"] = self.field
        if self.admitted_values is not None:
            payload["admitted_values"] = list(self.admitted_values)
            payload["total"] = self.total
            payload["truncated"] = self.truncated
        if self.details:
            payload["details"] = copy.deepcopy(self.details)
        if self.cause_chain:
            payload["cause_chain"] = list(self.cause_chain)
        return payload


class RejectionError(RuntimeError):
    """Exception carrying a structured LoopRejection payload."""

    def __init__(self, rejection: LoopRejection) -> None:
        super().__init__(f"{rejection.code}: {rejection.message}")
        self.rejection = rejection


def make_rejection(
    code: str,
    message: str,
    *,
    field: Optional[str] = None,
    admitted_values: Optional[Sequence[Any]] = None,
    details: Optional[Mapping[str, Any]] = None,
    cause: Optional[BaseException] = None,
    max_admitted: Optional[int] = None,
    max_depth: Optional[int] = None,
    grid: Optional[NodeGrid] = None,
    regime: Optional[str] = None,
) -> LoopRejection:
    """Construct a LoopRejection using grid-configured caps and vocabulary checks."""
    active_grid = _resolve_grid(grid)
    allowed_codes = active_grid.vocabulary("rejection_codes")
    if code not in allowed_codes:
        raise ValueError(f"Rejection code not admitted by grid vocabulary: {code!r}")

    capped_values: Optional[Tuple[Any, ...]] = None
    total: Optional[int] = None
    truncated = False
    if admitted_values is not None:
        capped = cap_admitted_values(
            admitted_values,
            max_admitted=max_admitted,
            grid=active_grid,
            regime=regime,
        )
        capped_values = tuple(capped["admitted_values"])
        total = int(capped["total"])
        truncated = bool(capped["truncated"])

    chain: Tuple[str, ...] = ()
    extra_details: Dict[str, Any] = copy.deepcopy(dict(details)) if details else {}
    if cause is not None:
        chain = exception_chain(cause, max_depth=max_depth, grid=active_grid, regime=regime)
        deepest = root_cause(cause, max_depth=max_depth, grid=active_grid, regime=regime)
        extra_details.setdefault("root_cause_type", type(deepest).__name__)
        extra_details.setdefault("root_cause_message", str(deepest))

    return LoopRejection(
        code=code,
        message=message,
        field=field,
        admitted_values=capped_values,
        total=total,
        truncated=truncated,
        details=extra_details,
        cause_chain=chain,
    )
