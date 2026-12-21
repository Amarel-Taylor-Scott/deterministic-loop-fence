"""Declarative NodeGrid, ParameterBounds, and GridLedger runtime."""

from __future__ import annotations

import copy
import json
import os
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Tuple


class GridValidationError(ValueError):
    """Raised when a configuration grid, constraint, or lifecycle transition fails."""


class ParameterBounds:
    """Validation and runtime clamping helper for one NodeGrid axis."""

    def __init__(self, key: str, axis: Mapping[str, Any]) -> None:
        self.key = key
        self.kind = str(axis.get("type", ""))
        self.axis = copy.deepcopy(dict(axis))

    def validate_value(self, value: Any) -> None:
        if self.kind == "integer_range":
            if isinstance(value, bool) or not isinstance(value, int):
                raise GridValidationError(f"Expected integer for axis {self.key}")
            low = int(self.axis["low"])
            high = int(self.axis["high"])
            if value < low or value > high:
                raise GridValidationError(
                    f"Value {value} out of bounds [{low}, {high}] for {self.key}"
                )
            return
        if self.kind == "float_range":
            if isinstance(value, bool) or not isinstance(value, (int, float)):
                raise GridValidationError(f"Expected numeric value for axis {self.key}")
            numeric = float(value)
            low = float(self.axis["low"])
            high = float(self.axis["high"])
            if numeric < low or numeric > high:
                raise GridValidationError(
                    f"Value {numeric} out of bounds [{low}, {high}] for {self.key}"
                )
            return
        if self.kind == "choice":
            choices = self.axis.get("values", [])
            if value not in choices:
                raise GridValidationError(f"Value not admitted for axis {self.key}")
            return
        if self.kind == "boolean":
            if not isinstance(value, bool):
                raise GridValidationError(f"Expected boolean for axis {self.key}")
            return
        raise GridValidationError(f"Unsupported axis type for {self.key}: {self.kind}")

    def clamp_int(self, candidate: int) -> int:
        if self.kind != "integer_range":
            raise GridValidationError(f"Axis {self.key} is not integer_range")
        if isinstance(candidate, bool) or not isinstance(candidate, int):
            raise GridValidationError(f"Candidate for {self.key} must be integer")
        low = int(self.axis["low"])
        high = int(self.axis["high"])
        if candidate < low:
            return low
        if candidate > high:
            return high
        return candidate

    def clamp_float(self, candidate: float) -> float:
        if self.kind != "float_range":
            raise GridValidationError(f"Axis {self.key} is not float_range")
        if isinstance(candidate, bool) or not isinstance(candidate, (int, float)):
            raise GridValidationError(f"Candidate for {self.key} must be numeric")
        value = float(candidate)
        low = float(self.axis["low"])
        high = float(self.axis["high"])
        if value < low:
            return low
        if value > high:
            return high
        return value


class GridLedger:
    """Tracks cell lifecycle states and blocks promoting unverified cells."""

    def __init__(self, lifecycle_order: List[str], entries: Mapping[str, Any]) -> None:
        self._lifecycle = [str(state) for state in lifecycle_order]
        if not self._lifecycle:
            raise GridValidationError("Ledger lifecycle order cannot be empty")
        self._entries: Dict[str, Dict[str, Any]] = {}
        for cell_id, payload in entries.items():
            record = copy.deepcopy(dict(payload))
            state = str(record.get("state", ""))
            if state not in self._lifecycle:
                raise GridValidationError(f"Invalid lifecycle state for {cell_id}: {state}")
            self._entries[str(cell_id)] = record

    @property
    def lifecycle_order(self) -> List[str]:
        return list(self._lifecycle)

    def get_state(self, cell_id: str) -> str:
        if cell_id not in self._entries:
            raise GridValidationError(f"Unknown ledger cell: {cell_id}")
        return str(self._entries[cell_id]["state"])

    def can_transition(self, current_state: str, target_state: str) -> bool:
        if current_state not in self._lifecycle or target_state not in self._lifecycle:
            return False
        return self._lifecycle.index(target_state) == self._lifecycle.index(current_state) + 1

    def transition(
        self,
        cell_id: str,
        target_state: str,
        evidence: str = "",
        cost_ms: Optional[float] = None,
    ) -> str:
        if cell_id not in self._entries:
            raise GridValidationError(f"Unknown ledger cell: {cell_id}")
        current_state = self.get_state(cell_id)
        if not self.can_transition(current_state, target_state):
            raise GridValidationError(
                f"Illegal transition for {cell_id}: {current_state} -> {target_state}"
            )
        record = self._entries[cell_id]
        record["state"] = target_state
        if evidence:
            record["evidence"] = evidence
        if cost_ms is not None:
            if cost_ms < 0.0:
                raise GridValidationError("Observed cost_ms cannot be negative")
            record["cost_ms"] = float(cost_ms)
        return target_state

    def summary(self) -> Dict[str, Any]:
        counts: Dict[str, int] = {state: 0 for state in self._lifecycle}
        for record in self._entries.values():
            state = str(record["state"])
            counts[state] = counts[state] + 1
        return {
            "cell_count": len(self._entries),
            "counts_by_state": counts,
            "cells": copy.deepcopy(self._entries),
        }


class NodeGrid:
    """Validated multi-axis configuration settings grid backed by JSON specs."""

    def __init__(self, spec: Mapping[str, Any]) -> None:
        self._spec = copy.deepcopy(dict(spec))
        self.schema_id = str(self._spec["schema_id"])
        self.grid_id = str(self._spec["grid_id"])
        self.generation = int(self._spec["generation"])
        self.default_regime = str(self._spec["default_regime"])
        self._axes: Dict[str, ParameterBounds] = {
            name: ParameterBounds(name, axis)
            for name, axis in self._spec.get("axes", {}).items()
        }
        self._constraints: List[Dict[str, Any]] = [
            dict(item) for item in self._spec.get("constraints", [])
        ]
        self._regimes: Dict[str, Dict[str, Any]] = {
            name: dict(values) for name, values in self._spec.get("regimes", {}).items()
        }
        self._closed_vocabularies: Dict[str, Tuple[str, ...]] = {
            name: tuple(str(item) for item in values)
            for name, values in self._spec.get("closed_vocabularies", {}).items()
        }
        self._tamper_guard: Dict[str, Any] = copy.deepcopy(
            dict(self._spec.get("tamper_guard", {}))
        )
        self._merkle: Dict[str, Any] = copy.deepcopy(
            dict(self._spec.get("merkle", {}))
        )
        self._jcs: Dict[str, Any] = copy.deepcopy(
            dict(self._spec.get("jcs", {}))
        )
        self._computer_use_fence: Dict[str, Any] = copy.deepcopy(
            dict(self._spec.get("computer_use_fence", {}))
        )
        self._conformance: Dict[str, Any] = copy.deepcopy(
            dict(self._spec.get("conformance", {}))
        )
        self.ledger = GridLedger(
            list(self._spec.get("lifecycle_order", [])),
            dict(self._spec.get("ledger_cells", {})),
        )
        if self.default_regime not in self._regimes:
            raise GridValidationError(f"Default regime missing: {self.default_regime}")
        for regime_name in self._regimes:
            self.resolve(regime_name)

    def _check_constraints(self, values: Mapping[str, Any], regime_name: str) -> None:
        for rule in self._constraints:
            kind = str(rule.get("kind", ""))
            left_key = str(rule.get("left", ""))
            right_key = str(rule.get("right", ""))
            left = values[left_key]
            right = values[right_key]
            if kind == "lt" and not (left < right):
                raise GridValidationError(
                    f"Constraint {left_key} < {right_key} violated in regime {regime_name}"
                )
            if kind == "le" and not (left <= right):
                raise GridValidationError(
                    f"Constraint {left_key} <= {right_key} violated in regime {regime_name}"
                )
            if kind not in {"lt", "le"}:
                raise GridValidationError(f"Unsupported constraint kind: {kind}")

    def resolve(
        self,
        regime: Optional[str] = None,
        overrides: Optional[Mapping[str, Any]] = None,
    ) -> Dict[str, Any]:
        selected = self.default_regime if regime is None else regime
        if selected not in self._regimes:
            raise GridValidationError(f"Unknown regime: {selected}")
        resolved = copy.deepcopy(self._regimes[selected])
        if overrides:
            for key, value in overrides.items():
                if key not in self._axes:
                    raise GridValidationError(f"Unknown grid axis override: {key}")
                resolved[key] = value
        for key, bounds in self._axes.items():
            if key not in resolved:
                raise GridValidationError(f"Missing axis {key} in regime {selected}")
            bounds.validate_value(resolved[key])
        self._check_constraints(resolved, selected)
        return resolved

    def vocabulary(self, name: str) -> Tuple[str, ...]:
        if name not in self._closed_vocabularies:
            raise GridValidationError(f"Unknown closed vocabulary: {name}")
        return self._closed_vocabularies[name]

    def tamper_guard_config(self) -> Dict[str, Any]:
        return copy.deepcopy(self._tamper_guard)

    def merkle_config(self) -> Dict[str, Any]:
        return copy.deepcopy(self._merkle)

    def jcs_config(self) -> Dict[str, Any]:
        return copy.deepcopy(self._jcs)

    def computer_use_fence_config(self) -> Dict[str, Any]:
        return copy.deepcopy(self._computer_use_fence)

    def conformance_config(self) -> Dict[str, Any]:
        return copy.deepcopy(self._conformance)

    def bounds(self, axis_name: str) -> ParameterBounds:
        if axis_name not in self._axes:
            raise GridValidationError(f"Unknown axis: {axis_name}")
        return self._axes[axis_name]

    def status(self) -> Dict[str, Any]:
        return {
            "schema_id": self.schema_id,
            "grid_id": self.grid_id,
            "generation": self.generation,
            "default_regime": self.default_regime,
            "regimes": sorted(self._regimes.keys()),
            "axis_count": len(self._axes),
            "vocabularies": {
                name: list(values) for name, values in self._closed_vocabularies.items()
            },
            "ledger": self.ledger.summary(),
        }


def default_config_path() -> Path:
    """Locate config/loop_fence_grid.json via env override or package root."""
    env_override = os.environ.get("DETERMINISTIC_LOOP_FENCE_GRID")
    if env_override:
        return Path(env_override)
    pkg_candidate = Path(__file__).resolve().parent / "config" / "loop_fence_grid.json"
    if pkg_candidate.is_file():
        return pkg_candidate
    return Path(__file__).resolve().parent.parent.parent / "config" / "loop_fence_grid.json"


def load_grid(path: str | Path) -> NodeGrid:
    """Load and validate a NodeGrid from a JSON file."""
    target = Path(path)
    spec = json.loads(target.read_text(encoding="utf-8"))
    return NodeGrid(spec)


def load_default_grid() -> NodeGrid:
    """Load the bundled default configuration settings grid."""
    return load_grid(default_config_path())
