"""Tests for closed 4-record cross-linked mutant protocol."""

from __future__ import annotations

import copy
import json

import pytest

from deterministic_loop_fence import (
    MUTANT_RECORD_TYPES,
    ProtocolViolationError,
    build_bundle,
    load_bundle_json,
    validate_bundle,
)


def _sample_bundle() -> dict:
    return build_bundle(
        scenario_id="scn-001",
        scenario_spec={"input": [1, 2, 3], "mode": "strict"},
        reference_observation_id="obs-ref-001",
        reference_output={"total": 6, "ok": True},
        known_wrong_counterpart_id="obs-bad-001",
        wrong_output={"total": 5, "ok": False},
        case_work_proposal_id="prop-001",
        proposal_summary="Preserve strict summation check.",
        proposal_metadata={"origin": "unit-test"},
    )


def test_valid_four_record_bundle_roundtrip() -> None:
    bundle = _sample_bundle()
    summary = validate_bundle(bundle)
    assert summary["valid"] is True
    assert summary["record_count"] == 4
    assert tuple(summary["record_types"]) == MUTANT_RECORD_TYPES
    assert summary["effects_authorized"] == []

    reloaded = load_bundle_json(json.dumps(bundle))
    assert reloaded["bundle_sha256"] == bundle["bundle_sha256"]


def test_rejects_identical_canonical_wrong_and_reference_outputs() -> None:
    with pytest.raises(ProtocolViolationError, match="differ canonically"):
        build_bundle(
            scenario_id="scn-002",
            scenario_spec={"x": 1},
            reference_observation_id="obs-ref-002",
            reference_output={"b": 2, "a": 1},
            known_wrong_counterpart_id="obs-bad-002",
            wrong_output={"a": 1, "b": 2},
            case_work_proposal_id="prop-002",
            proposal_summary="Should fail because canonical JSON matches.",
        )


def test_rejects_non_empty_effects_authorized() -> None:
    with pytest.raises(ProtocolViolationError, match="effects_authorized"):
        build_bundle(
            scenario_id="scn-003",
            scenario_spec={"x": 1},
            reference_observation_id="obs-ref-003",
            reference_output={"ok": True},
            known_wrong_counterpart_id="obs-bad-003",
            wrong_output={"ok": False},
            case_work_proposal_id="prop-003",
            proposal_summary="Should fail because effects are authorized.",
            effects_authorized=["write_remote"],
        )


def test_rejects_extra_missing_broken_links_and_duplicate_keys() -> None:
    bundle = _sample_bundle()

    missing = copy.deepcopy(bundle)
    del missing["records"]["known_wrong_counterpart"]
    with pytest.raises(ProtocolViolationError, match="closed 4-record set"):
        validate_bundle(missing)

    extra = copy.deepcopy(bundle)
    extra["records"]["extra_note"] = {"record_type": "extra_note"}
    with pytest.raises(ProtocolViolationError, match="closed 4-record set"):
        validate_bundle(extra)

    broken = copy.deepcopy(bundle)
    broken["records"]["case_work_proposal"]["links"]["known_wrong_counterpart_id"] = "obs-other"
    # Even if digest is bypassed, links fail; first digest check trips.
    with pytest.raises(ProtocolViolationError, match="record_sha256|links"):
        validate_bundle(broken)

    dup_raw = '{"protocol_version":"1","protocol_version":"1","records":{}}'
    with pytest.raises(ProtocolViolationError, match="Duplicate JSON object key"):
        load_bundle_json(dup_raw)
