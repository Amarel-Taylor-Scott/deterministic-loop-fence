"""Tests for Computer-Use repeated-click and stall-frame loop fencing + RFC 8785 JCS receipts."""

from __future__ import annotations

import json
from pathlib import Path

from deterministic_loop_fence import (
    cli,
    evaluate_computer_use_episode,
    jcs_canonicalize,
    jcs_sha256,
    verify_computer_use_fence_receipt,
)


def test_healthy_computer_use_episode_clears_default_70_floor() -> None:
    events = [
        {"action": "click", "som_mark_id": "1", "frame_sha256": "f1", "url": "https://app.test/home", "fencing_token": "tok-1"},
        {"action": "type", "text": "quarterly metrics", "frame_sha256": "f2", "url": "https://app.test/search", "fencing_token": "tok-1"},
        {"action": "click", "som_mark_id": "4", "frame_sha256": "f3", "url": "https://app.test/report", "fencing_token": "tok-1"},
    ]
    receipt = evaluate_computer_use_episode(events, expected_fencing_token="tok-1")
    assert receipt["regime"] == "default"
    assert receipt["usable_confidence_floor_0_100"] == 70.0
    assert receipt["loop_safety_confidence_0_100"] == 100.0
    assert receipt["confidence_margin_vs_floor"] == 30.0
    assert receipt["meets_usable_confidence_floor"] is True
    assert receipt["repeated_click_fenced"] is False
    assert receipt["stall_frame_fenced"] is False
    assert receipt["human_handoff_required"] is False
    assert receipt["fence_verdict"] == "allow_continue"
    assert len(receipt["receipt_sha256"]) == 64
    assert verify_computer_use_fence_receipt(receipt) is True


def test_repeated_clicks_and_coordinate_bucketing_trip_fence() -> None:
    # Three clicks within the same 16px coordinate bucket on the same URL -> repeated_click_fenced
    events = [
        {"action": "click", "x": 102, "y": 204, "frame_sha256": "f1", "url": "https://app.test/checkout"},
        {"action": "click", "x": 105, "y": 207, "frame_sha256": "f2", "url": "https://app.test/checkout"},
        {"action": "click", "x": 108, "y": 201, "frame_sha256": "f3", "url": "https://app.test/checkout"},
    ]
    receipt = evaluate_computer_use_episode(events)
    assert receipt["max_repeated_click_count"] == 3
    assert receipt["repeated_click_fenced"] is True
    assert receipt["loop_fenced"] is True
    assert receipt["loop_safety_confidence_0_100"] < 70.0
    assert receipt["meets_usable_confidence_floor"] is False
    assert receipt["fence_verdict"] == "fenced_loop_blocked"
    assert verify_computer_use_fence_receipt(receipt) is True


def test_stall_frame_streak_trips_fence() -> None:
    events = [
        {"action": "click", "som_mark_id": "1", "frame_sha256": "same-frame", "url": "https://app.test/a"},
        {"action": "scroll", "frame_sha256": "same-frame", "url": "https://app.test/a"},
        {"action": "click", "som_mark_id": "2", "frame_sha256": "same-frame", "url": "https://app.test/a"},
    ]
    receipt = evaluate_computer_use_episode(events)
    assert receipt["max_consecutive_stall_frames"] == 3
    assert receipt["stall_frame_fenced"] is True
    assert receipt["loop_safety_confidence_0_100"] == 50.0
    assert receipt["fence_verdict"] == "fenced_loop_blocked"
    assert verify_computer_use_fence_receipt(receipt) is True


def test_oscillation_cycle_degrades_analog_confidence_below_floor() -> None:
    # A-B-A-B alternating clicks (2 of each < default limit 3, plus 1 oscillation cycle -> penalty 22 + 20 = 42 -> safety 58.0 < 70.0)
    events = [
        {"action": "click", "som_mark_id": "A", "frame_sha256": "f1", "url": "https://app.test/tab"},
        {"action": "click", "som_mark_id": "B", "frame_sha256": "f2", "url": "https://app.test/tab"},
        {"action": "click", "som_mark_id": "A", "frame_sha256": "f3", "url": "https://app.test/tab"},
        {"action": "click", "som_mark_id": "B", "frame_sha256": "f4", "url": "https://app.test/tab"},
    ]
    receipt = evaluate_computer_use_episode(events)
    assert receipt["oscillation_cycles_detected"] == 1
    assert receipt["loop_fenced"] is False
    assert receipt["loop_safety_confidence_0_100"] == 58.0
    assert receipt["meets_usable_confidence_floor"] is False
    assert receipt["fence_verdict"] == "degraded_confirm"
    assert verify_computer_use_fence_receipt(receipt) is True


def test_strict_regime_raises_floor_to_80_and_tightens_limits() -> None:
    # Single repeated click (count=2): default allows (78.0 >= 70.0), strict fences (limit=2, floor=80.0)
    events = [
        {"action": "click", "som_mark_id": "7", "frame_sha256": "f1", "url": "https://app.test/save"},
        {"action": "click", "som_mark_id": "7", "frame_sha256": "f2", "url": "https://app.test/save"},
    ]
    r_default = evaluate_computer_use_episode(events, regime="default")
    r_strict = evaluate_computer_use_episode(events, regime="strict")

    assert r_default["usable_confidence_floor_0_100"] == 70.0
    assert r_default["loop_safety_confidence_0_100"] == 78.0
    assert r_default["fence_verdict"] == "allow_continue"

    assert r_strict["usable_confidence_floor_0_100"] == 80.0
    assert r_strict["repeated_click_fenced"] is True
    assert r_strict["fence_verdict"] == "fenced_loop_blocked"


def test_fail_closed_human_handoff_gates() -> None:
    # 1. Explicit flag
    r_flag = evaluate_computer_use_episode([{"action": "click", "human_handoff_required": True}])
    assert r_flag["human_handoff_required"] is True
    assert r_flag["loop_safety_confidence_0_100"] == 0.0
    assert r_flag["fence_verdict"] == "halt_for_operator_handoff"

    # 2. CAPTCHA / Turnstile text
    r_cap = evaluate_computer_use_episode([
        {"action": "wait", "screen_text": "Cloudflare Turnstile: Verify you are human"}
    ])
    assert r_cap["human_handoff_required"] is True
    assert r_cap["fence_verdict"] == "halt_for_operator_handoff"

    # 3. Stale fencing token
    r_tok = evaluate_computer_use_episode(
        [{"action": "click", "som_mark_id": "1", "fencing_token": "old-tok"}],
        expected_fencing_token="new-tok",
    )
    assert r_tok["fencing_token_valid"] is False
    assert r_tok["fence_verdict"] == "halt_for_operator_handoff"

    # 4. Operator pause latch
    r_pause = evaluate_computer_use_episode(
        [{"action": "click", "som_mark_id": "1"}],
        paused=True,
    )
    assert r_pause["fence_verdict"] == "halt_for_operator_handoff"


def test_rfc8785_jcs_and_tamper_detection() -> None:
    assert jcs_canonicalize({"b": -0.0, "a": 1.0}) == '{"a":1,"b":0}'
    assert jcs_sha256({"x": 1, "y": 2}) == jcs_sha256({"y": 2, "x": 1})

    receipt = evaluate_computer_use_episode([{"action": "click", "som_mark_id": "1", "frame_sha256": "f1"}])
    assert verify_computer_use_fence_receipt(receipt) is True
    tampered = dict(receipt)
    tampered["loop_safety_confidence_0_100"] = 99.0
    assert verify_computer_use_fence_receipt(tampered) is False


def test_cli_cu_fence_eval_and_verify_roundtrip(tmp_path: Path, capsys) -> None:
    events_file = tmp_path / "events.json"
    events_file.write_text(
        json.dumps([
            {"action": "click", "som_mark_id": "1", "frame_sha256": "a1"},
            {"action": "click", "som_mark_id": "2", "frame_sha256": "a2"},
        ]),
        encoding="utf-8",
    )
    assert cli.main(["cu-fence-eval", "--events", str(events_file)]) == 0
    receipt_json = capsys.readouterr().out
    receipt_file = tmp_path / "receipt.json"
    receipt_file.write_text(receipt_json, encoding="utf-8")

    assert cli.main(["cu-fence-verify", "--receipt", str(receipt_file)]) == 0
    ver = json.loads(capsys.readouterr().out)
    assert ver["valid"] is True

    # Tamper and verify CLI returns exit code 1
    parsed = json.loads(receipt_json)
    parsed["fence_verdict"] = "tampered"
    receipt_file.write_text(json.dumps(parsed), encoding="utf-8")
    assert cli.main(["cu-fence-verify", "--receipt", str(receipt_file)]) == 1
    ver_bad = json.loads(capsys.readouterr().out)
    assert ver_bad["valid"] is False
