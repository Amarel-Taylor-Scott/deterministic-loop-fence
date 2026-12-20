"""Closed 4-record cross-linked mutant verification bundle protocol."""

from __future__ import annotations

import copy
from pathlib import Path
from typing import Any, Dict, Mapping, Optional, Tuple

from .canonical import CanonicalJsonError, canonical_json, canonical_sha256, loads_strict_json
from .grid_runtime import NodeGrid, load_default_grid


MUTANT_RECORD_TYPES: Tuple[str, ...] = (
    "scenario",
    "reference_observation",
    "known_wrong_counterpart",
    "case_work_proposal",
)


class ProtocolViolationError(ValueError):
    """Raised when a 4-record mutant protocol bundle violates structural or mutant invariants."""


def _require_non_empty_str(value: Any, label: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ProtocolViolationError(f"{label} must be a non-empty string")
    return value


def _normalize_json_value(value: Any, label: str) -> Any:
    try:
        return loads_strict_json(canonical_json(value))
    except CanonicalJsonError as exc:
        raise ProtocolViolationError(f"{label} is not strictly JSON-serializable: {exc}") from exc


def _seal_record(record_body: Dict[str, Any]) -> Dict[str, Any]:
    body = copy.deepcopy(record_body)
    body.pop("record_sha256", None)
    body["record_sha256"] = canonical_sha256(body)
    return body


def _verify_record_digest(record: Mapping[str, Any], label: str) -> None:
    if "record_sha256" not in record:
        raise ProtocolViolationError(f"{label} missing record_sha256")
    recorded = record["record_sha256"]
    body = {key: value for key, value in record.items() if key != "record_sha256"}
    expected = canonical_sha256(body)
    if recorded != expected:
        raise ProtocolViolationError(f"{label} record_sha256 mismatch")


def build_bundle(
    *,
    scenario_id: str,
    scenario_spec: Mapping[str, Any],
    reference_observation_id: str,
    reference_output: Any,
    known_wrong_counterpart_id: str,
    wrong_output: Any,
    case_work_proposal_id: str,
    proposal_summary: str,
    proposal_metadata: Optional[Mapping[str, Any]] = None,
    effects_authorized: Optional[list[Any]] = None,
    grid: Optional[NodeGrid] = None,
) -> Dict[str, Any]:
    """Build and validate a sealed 4-record cross-linked mutant protocol bundle."""
    active_grid = load_default_grid() if grid is None else grid
    allowed_types = active_grid.vocabulary("mutant_record_types")
    if allowed_types != MUTANT_RECORD_TYPES:
        raise ProtocolViolationError("Grid mutant_record_types does not match closed 4-record protocol")

    s_id = _require_non_empty_str(scenario_id, "scenario_id")
    r_id = _require_non_empty_str(reference_observation_id, "reference_observation_id")
    w_id = _require_non_empty_str(known_wrong_counterpart_id, "known_wrong_counterpart_id")
    p_id = _require_non_empty_str(case_work_proposal_id, "case_work_proposal_id")
    summary = _require_non_empty_str(proposal_summary, "proposal_summary")

    norm_spec = _normalize_json_value(dict(scenario_spec), "scenario_spec")
    norm_ref = _normalize_json_value(reference_output, "reference_output")
    norm_wrong = _normalize_json_value(wrong_output, "wrong_output")
    norm_meta = _normalize_json_value(
        dict(proposal_metadata) if proposal_metadata is not None else {},
        "proposal_metadata",
    )
    effects = [] if effects_authorized is None else list(effects_authorized)

    scenario = _seal_record(
        {
            "record_type": "scenario",
            "record_id": s_id,
            "links": {},
            "spec": norm_spec,
        }
    )
    reference_observation = _seal_record(
        {
            "record_type": "reference_observation",
            "record_id": r_id,
            "links": {"scenario_id": s_id},
            "observed_output": norm_ref,
        }
    )
    known_wrong_counterpart = _seal_record(
        {
            "record_type": "known_wrong_counterpart",
            "record_id": w_id,
            "links": {
                "scenario_id": s_id,
                "reference_observation_id": r_id,
            },
            "observed_output": norm_wrong,
        }
    )
    case_work_proposal = _seal_record(
        {
            "record_type": "case_work_proposal",
            "record_id": p_id,
            "links": {
                "scenario_id": s_id,
                "reference_observation_id": r_id,
                "known_wrong_counterpart_id": w_id,
            },
            "summary": summary,
            "metadata": norm_meta,
            "effects_authorized": effects,
        }
    )

    records = {
        "scenario": scenario,
        "reference_observation": reference_observation,
        "known_wrong_counterpart": known_wrong_counterpart,
        "case_work_proposal": case_work_proposal,
    }
    bundle = {
        "protocol_version": "1",
        "records": records,
        "bundle_sha256": canonical_sha256(records),
    }
    validate_bundle(bundle, grid=active_grid)
    return bundle


def validate_bundle(
    bundle: Mapping[str, Any],
    *,
    grid: Optional[NodeGrid] = None,
) -> Dict[str, Any]:
    """Validate closed 4-record completeness, cross-links, mutant contrast, and zero effects."""
    active_grid = load_default_grid() if grid is None else grid
    expected_types = set(active_grid.vocabulary("mutant_record_types"))

    if not isinstance(bundle, Mapping):
        raise ProtocolViolationError("Bundle must be a JSON object")
    records = bundle.get("records")
    if not isinstance(records, Mapping):
        raise ProtocolViolationError("Bundle missing records mapping")
    actual_types = set(records.keys())
    if actual_types != expected_types:
        missing = sorted(expected_types - actual_types)
        extra = sorted(actual_types - expected_types)
        raise ProtocolViolationError(
            f"Bundle must contain exact closed 4-record set; missing={missing}, extra={extra}"
        )

    seen_ids: set[str] = set()
    for record_type in MUTANT_RECORD_TYPES:
        record = records[record_type]
        if not isinstance(record, Mapping):
            raise ProtocolViolationError(f"Record {record_type} must be a mapping")
        if record.get("record_type") != record_type:
            raise ProtocolViolationError(
                f"Record under {record_type} has mismatched record_type={record.get('record_type')!r}"
            )
        rec_id = _require_non_empty_str(record.get("record_id"), f"{record_type}.record_id")
        if rec_id in seen_ids:
            raise ProtocolViolationError(f"Duplicate record_id across bundle: {rec_id!r}")
        seen_ids.add(rec_id)
        _verify_record_digest(record, record_type)

    scenario = records["scenario"]
    reference = records["reference_observation"]
    counterpart = records["known_wrong_counterpart"]
    proposal = records["case_work_proposal"]

    s_id = scenario["record_id"]
    r_id = reference["record_id"]
    w_id = counterpart["record_id"]

    if reference.get("links") != {"scenario_id": s_id}:
        raise ProtocolViolationError("reference_observation.links must link scenario_id")
    if counterpart.get("links") != {
        "scenario_id": s_id,
        "reference_observation_id": r_id,
    }:
        raise ProtocolViolationError(
            "known_wrong_counterpart.links must link scenario_id and reference_observation_id"
        )
    if proposal.get("links") != {
        "scenario_id": s_id,
        "reference_observation_id": r_id,
        "known_wrong_counterpart_id": w_id,
    }:
        raise ProtocolViolationError(
            "case_work_proposal.links must link scenario_id, reference_observation_id, and known_wrong_counterpart_id"
        )

    if "observed_output" not in reference:
        raise ProtocolViolationError("reference_observation missing observed_output")
    if "observed_output" not in counterpart:
        raise ProtocolViolationError("known_wrong_counterpart missing observed_output")

    ref_canonical = canonical_json(reference["observed_output"])
    wrong_canonical = canonical_json(counterpart["observed_output"])
    if wrong_canonical == ref_canonical:
        raise ProtocolViolationError(
            "known_wrong_counterpart observed_output must differ canonically from reference_observation"
        )

    effects = proposal.get("effects_authorized")
    if not isinstance(effects, list) or len(effects) != 0:
        raise ProtocolViolationError(
            "case_work_proposal.effects_authorized must be an empty list []"
        )

    if "bundle_sha256" in bundle:
        expected_bundle_sha = canonical_sha256(records)
        if bundle["bundle_sha256"] != expected_bundle_sha:
            raise ProtocolViolationError("bundle_sha256 mismatch")

    return {
        "valid": True,
        "record_count": len(MUTANT_RECORD_TYPES),
        "record_types": list(MUTANT_RECORD_TYPES),
        "scenario_id": s_id,
        "reference_observation_id": r_id,
        "known_wrong_counterpart_id": w_id,
        "case_work_proposal_id": proposal["record_id"],
        "effects_authorized": [],
        "bundle_sha256": canonical_sha256(records),
    }


def load_bundle_json(raw: str, *, grid: Optional[NodeGrid] = None) -> Dict[str, Any]:
    """Strictly parse a JSON string and validate it as a 4-record mutant bundle."""
    try:
        parsed = loads_strict_json(raw)
    except CanonicalJsonError as exc:
        raise ProtocolViolationError(f"Bundle JSON failed strict parsing: {exc}") from exc
    if not isinstance(parsed, dict):
        raise ProtocolViolationError("Bundle JSON root must be an object")
    validate_bundle(parsed, grid=grid)
    return parsed


def load_bundle_file(path: str | Path, *, grid: Optional[NodeGrid] = None) -> Dict[str, Any]:
    """Load and validate a 4-record mutant bundle JSON file."""
    return load_bundle_json(Path(path).read_text(encoding="utf-8"), grid=grid)
