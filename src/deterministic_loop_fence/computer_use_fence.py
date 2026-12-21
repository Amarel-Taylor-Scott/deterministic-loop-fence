"""Computer-Use repeated-click and stall-frame loop fencing with 0-100 analog confidence and RFC 8785 JCS receipts."""

from __future__ import annotations

from typing import Any, Dict, List, Mapping, Optional, Sequence

from .grid_runtime import NodeGrid, load_default_grid
from .jcs import jcs_sha256, verify_jcs_receipt


def _clamp(value: float, low: float, high: float) -> float:
    if value < low:
        return low
    if value > high:
        return high
    return value


def _extract_frame_digest(event: Mapping[str, Any]) -> str:
    for key in ("frame_sha256", "screen_sha256", "dom_hash", "dom_sha256", "frame_hash"):
        val = event.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()
    return ""


def _click_signature(
    event: Mapping[str, Any],
    click_actions: Sequence[str],
    bucket_px: int,
    grid: NodeGrid,
) -> Optional[str]:
    action = str(event.get("action") or event.get("action_type") or "").strip().lower()
    if action not in click_actions:
        return None
    url = str(event.get("url") or "").strip()
    target_id = event.get("som_mark_id")
    if target_id is None:
        target_id = event.get("target_id")
    if target_id is not None and str(target_id).strip():
        target_key = f"id:{str(target_id).strip()}"
    elif event.get("x") is not None and event.get("y") is not None:
        bx = int(float(event["x"]) // float(bucket_px))
        by = int(float(event["y"]) // float(bucket_px))
        target_key = f"xy:{bx}:{by}"
    else:
        selector = str(event.get("selector") or event.get("label") or "unknown").strip()
        target_key = f"sel:{selector}"
    return jcs_sha256(
        {"action": action, "target": target_key, "url": url},
        grid=grid,
    )


def _detect_oscillation_cycles(
    signatures: Sequence[str],
    cycle_len: int,
    min_events: int,
) -> int:
    if len(signatures) < min_events or cycle_len < 1:
        return 0
    cycles = 0
    idx = cycle_len
    while idx + cycle_len <= len(signatures):
        left = signatures[idx - cycle_len : idx]
        right = signatures[idx : idx + cycle_len]
        if left == right and len(set(left)) > 1:
            cycles += 1
            idx += cycle_len
        else:
            idx += 1
    return cycles


def _check_handoff_tokens(event: Mapping[str, Any], tokens: Sequence[str]) -> List[str]:
    hits: List[str] = []
    haystack_parts: List[str] = []
    for key in ("screen_text", "text", "url", "window_title", "status", "reason"):
        val = event.get(key)
        if isinstance(val, str) and val:
            haystack_parts.append(val.lower())
    haystack = " ".join(haystack_parts)
    if not haystack:
        return hits
    for token in tokens:
        if token in haystack:
            hits.append(token)
    return hits


def evaluate_computer_use_episode(
    events: Sequence[Mapping[str, Any]],
    *,
    grid: Optional[NodeGrid] = None,
    regime: Optional[str] = None,
    usable_floor_override: Optional[float] = None,
    expected_fencing_token: Optional[str] = None,
    paused: bool = False,
) -> Dict[str, Any]:
    """Evaluate a Computer-Use action episode for repeated clicks, stall frames, and handoff gates.

    Computes continuous 0-100 analog loop-safety confidence against the grid-configured
    usable floor (default 70.0 / 100), enforces fail-closed human handoff triggers, and
    seals the returned receipt with an RFC 8785 JCS SHA-256 digest.
    """
    active_grid = load_default_grid() if grid is None else grid
    selected_regime = active_grid.default_regime if regime is None else str(regime)
    resolved = active_grid.resolve(selected_regime)
    cu_cfg = active_grid.computer_use_fence_config()

    scale_max = float(resolved["cu_scale_max"])
    round_digits = int(resolved["cu_round_digits"])
    sha_hex_len = int(resolved["sha256_hex_length"])
    max_repeated_clicks = int(resolved["cu_max_repeated_clicks"])
    max_stall_frames = int(resolved["cu_max_stall_frames"])
    bucket_px = int(resolved["cu_coordinate_bucket_px"])
    repeat_penalty = float(resolved["cu_repeat_click_penalty_0_100"])
    stall_penalty = float(resolved["cu_stall_frame_penalty_0_100"])
    oscillation_penalty = float(resolved["cu_oscillation_penalty_0_100"])
    window_size = int(resolved["cu_window_size"])

    floor_bounds = active_grid.bounds("cu_usable_confidence_floor_0_100")
    raw_floor = (
        float(resolved["cu_usable_confidence_floor_0_100"])
        if usable_floor_override is None
        else float(usable_floor_override)
    )
    usable_floor = round(floor_bounds.clamp_float(raw_floor), round_digits)

    click_actions = [str(item).lower() for item in cu_cfg["click_action_types"]]
    cycle_len = int(cu_cfg["oscillation_cycle_length"])
    min_osc_events = int(cu_cfg["oscillation_min_events"])
    handoff_tokens = [str(tok).lower() for tok in cu_cfg["handoff_trigger_tokens"]]
    receipt_schema_id = str(cu_cfg["receipt_schema_id"])

    windowed = list(events)[-window_size:] if len(events) > window_size else list(events)

    click_sigs: List[str] = []
    click_counts: Dict[str, int] = {}
    max_consecutive_clicks = 0
    current_click_streak = 0
    prev_click_sig: Optional[str] = None

    max_consecutive_stalls = 0
    current_stall_streak = 0
    prev_frame: Optional[str] = None

    handoff_reasons: List[str] = []
    if paused:
        handoff_reasons.append("operator_pause_latch_active")

    fencing_token_valid = True
    matched_tokens_seen: List[str] = []

    for event in windowed:
        if not isinstance(event, Mapping):
            continue
        if bool(event.get("paused", False)) and "operator_pause_latch_active" not in handoff_reasons:
            handoff_reasons.append("operator_pause_latch_active")
        if bool(event.get("human_handoff_required", False)) and "explicit_human_handoff_flag" not in handoff_reasons:
            handoff_reasons.append("explicit_human_handoff_flag")

        if expected_fencing_token is not None:
            supplied = event.get("fencing_token")
            if supplied is None or str(supplied) != str(expected_fencing_token):
                fencing_token_valid = False

        for tok in _check_handoff_tokens(event, handoff_tokens):
            if tok not in matched_tokens_seen:
                matched_tokens_seen.append(tok)

        sig = _click_signature(event, click_actions, bucket_px, active_grid)
        if sig is not None:
            click_sigs.append(sig)
            click_counts[sig] = click_counts.get(sig, 0) + 1
            if sig == prev_click_sig:
                current_click_streak += 1
            else:
                current_click_streak = 1
                prev_click_sig = sig
            if current_click_streak > max_consecutive_clicks:
                max_consecutive_clicks = current_click_streak
        else:
            prev_click_sig = None
            current_click_streak = 0

        frame = _extract_frame_digest(event)
        if frame:
            if frame == prev_frame:
                current_stall_streak += 1
            else:
                current_stall_streak = 1
                prev_frame = frame
            if current_stall_streak > max_consecutive_stalls:
                max_consecutive_stalls = current_stall_streak
        else:
            prev_frame = None
            current_stall_streak = 0

    if not fencing_token_valid:
        handoff_reasons.append("stale_or_missing_fencing_token")
    if matched_tokens_seen:
        handoff_reasons.append("handoff_surface_trigger:" + ",".join(sorted(matched_tokens_seen)))

    human_handoff_required = bool(handoff_reasons)
    max_window_click_count = max(click_counts.values()) if click_counts else 0
    oscillation_cycles = _detect_oscillation_cycles(click_sigs, cycle_len, min_osc_events)

    excess_repeats = max(0, max_window_click_count - 1)
    excess_stalls = max(0, max_consecutive_stalls - 1)

    total_penalty = (
        float(excess_repeats) * repeat_penalty
        + float(excess_stalls) * stall_penalty
        + float(oscillation_cycles) * oscillation_penalty
    )
    if human_handoff_required:
        loop_safety_confidence = 0.0
    else:
        loop_safety_confidence = round(
            _clamp(scale_max - total_penalty, 0.0, scale_max),
            round_digits,
        )

    repeated_click_fenced = max_window_click_count >= max_repeated_clicks
    stall_frame_fenced = max_consecutive_stalls >= max_stall_frames
    loop_fenced = repeated_click_fenced or stall_frame_fenced

    confidence_margin = round(loop_safety_confidence - usable_floor, round_digits)
    meets_usable_floor = (
        (not human_handoff_required)
        and (not loop_fenced)
        and (loop_safety_confidence >= usable_floor)
    )

    if human_handoff_required:
        fence_verdict = "halt_for_operator_handoff"
    elif loop_fenced:
        fence_verdict = "fenced_loop_blocked"
    elif not meets_usable_floor:
        fence_verdict = "degraded_confirm"
    else:
        fence_verdict = "allow_continue"

    body: Dict[str, Any] = {
        "schema_id": receipt_schema_id,
        "grid_schema_id": active_grid.schema_id,
        "regime": selected_regime,
        "events_evaluated": len(windowed),
        "click_events_evaluated": len(click_sigs),
        "max_repeated_click_count": max_window_click_count,
        "max_consecutive_click_streak": max_consecutive_clicks,
        "max_consecutive_stall_frames": max_consecutive_stalls,
        "oscillation_cycles_detected": oscillation_cycles,
        "repeated_click_limit": max_repeated_clicks,
        "stall_frame_limit": max_stall_frames,
        "repeated_click_fenced": repeated_click_fenced,
        "stall_frame_fenced": stall_frame_fenced,
        "loop_fenced": loop_fenced,
        "loop_safety_confidence_0_100": loop_safety_confidence,
        "usable_confidence_floor_0_100": usable_floor,
        "confidence_margin_vs_floor": confidence_margin,
        "meets_usable_confidence_floor": meets_usable_floor,
        "human_handoff_required": human_handoff_required,
        "handoff_reasons": handoff_reasons,
        "fencing_token_valid": fencing_token_valid,
        "fence_verdict": fence_verdict,
    }
    receipt_sha = jcs_sha256(body, grid=active_grid)[:sha_hex_len]
    return {**body, "receipt_sha256": receipt_sha}


def verify_computer_use_fence_receipt(
    receipt: Mapping[str, Any],
    *,
    grid: Optional[NodeGrid] = None,
) -> bool:
    """Return True iff the receipt matches its embedded RFC 8785 JCS SHA-256 digest."""
    active_grid = load_default_grid() if grid is None else grid
    return verify_jcs_receipt(receipt, hash_field="receipt_sha256", grid=active_grid)
