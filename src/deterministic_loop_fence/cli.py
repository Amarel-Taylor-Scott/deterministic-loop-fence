"""Command-line interface for deterministic-loop-fence."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, List, Optional

from .action_fence import ActionFence, canonical_action_digest
from .canonical import CanonicalJsonError, loads_strict_json
from .check_tamper_guard import check_paths, check_unified_diff
from .computer_use_fence import (
    evaluate_computer_use_episode,
    verify_computer_use_fence_receipt,
)
from .durable_ledger import LedgerError, append_entry, init_ledger, verify_ledger
from .gates import run_all_gates
from .grid_runtime import GridValidationError, load_default_grid
from .jcs import JcsCanonicalizationError
from .merkle_tiles import (
    MerkleTileError,
    export_ledger_static_checkpoint,
    verify_ledger_static_checkpoint,
)
from .mutant_protocol import ProtocolViolationError, load_bundle_file
from .rejections import RejectionError, make_rejection


def _emit(payload: Any, fmt: str, indent: int) -> None:
    if fmt == "json":
        print(json.dumps(payload, sort_keys=True, indent=indent))
        return
    if isinstance(payload, dict):
        for key, value in payload.items():
            print(f"{key}: {value}")
        return
    print(str(payload))


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="deterministic-loop-fence",
        description="Pure-stdlib deterministic loop fence, lease, ledger, mutant bundle, and tamper guard CLI.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_grid = sub.add_parser("grid-status", help="Inspect the configuration settings grid and ledger.")
    p_grid.add_argument("--format", choices=("text", "json"), default="json")

    p_digest = sub.add_parser("action-digest", help="Compute canonical SHA-256 digest for (capability_ref, args).")
    p_digest.add_argument("--capability", required=True)
    p_digest.add_argument("--args", required=True, help="JSON value for action arguments.")
    p_digest.add_argument("--format", choices=("text", "json"), default="json")

    p_fence = sub.add_parser("fence-check", help="Check or update a persisted ActionFence snapshot.")
    p_fence.add_argument("--state", required=True, help="Path to ActionFence snapshot JSON file.")
    p_fence.add_argument("--capability", required=True)
    p_fence.add_argument("--args", required=True, help="JSON value for action arguments.")
    p_fence.add_argument("--regime", default=None)
    group = p_fence.add_mutually_exclusive_group()
    group.add_argument("--record-failure", default=None, help="Typed rejection code to record.")
    group.add_argument("--record-success", action="store_true")
    p_fence.add_argument("--message", default="recorded action failure")
    p_fence.add_argument("--format", choices=("text", "json"), default="json")

    p_init = sub.add_parser("ledger-init", help="Initialize a new symlink/hardlink-safe hash-chained JSONL ledger.")
    p_init.add_argument("--path", required=True)
    p_init.add_argument("--regime", default=None)
    p_init.add_argument("--format", choices=("text", "json"), default="json")

    p_append = sub.add_parser("ledger-append", help="Append one canonical entry to a hash-chained JSONL ledger.")
    p_append.add_argument("--path", required=True)
    p_append.add_argument("--payload", required=True, help="Strict JSON payload string.")
    p_append.add_argument("--regime", default=None)
    p_append.add_argument("--format", choices=("text", "json"), default="json")

    p_verify = sub.add_parser("ledger-verify", help="Verify link safety, canonical JSON, and hash chain.")
    p_verify.add_argument("--path", required=True)
    p_verify.add_argument("--regime", default=None)
    p_verify.add_argument("--format", choices=("text", "json"), default="json")

    p_mutant = sub.add_parser("mutant-verify", help="Validate a closed 4-record mutant protocol JSON bundle.")
    p_mutant.add_argument("--bundle", required=True)
    p_mutant.add_argument("--format", choices=("text", "json"), default="json")

    p_tamper = sub.add_parser("tamper-check", help="Refuse diffs or paths modifying protected files.")
    tgroup = p_tamper.add_mutually_exclusive_group(required=True)
    tgroup.add_argument("--diff", help="Path to unified diff file, or '-' for stdin.")
    tgroup.add_argument("--paths", nargs="+", help="Explicit candidate file paths.")
    p_tamper.add_argument("--extra-pattern", action="append", default=[])
    p_tamper.add_argument("--regime", default=None)
    p_tamper.add_argument("--format", choices=("text", "json"), default="json")

    p_conf = sub.add_parser("conformance-check", help="Run AST, naming, stdlib, and zero-em-dash gates.")
    p_conf.add_argument("--root", default=".")
    p_conf.add_argument("--format", choices=("text", "json"), default="json")

    p_mckpt = sub.add_parser("merkle-checkpoint", help="Export a pure-stdlib Tessera-style static Merkle tile checkpoint over a JSONL ledger.")
    p_mckpt.add_argument("--ledger", required=True)
    p_mckpt.add_argument("--origin", default=None)
    p_mckpt.add_argument("--tile-height", type=int, default=None)
    p_mckpt.add_argument("--out-dir", default=None)
    p_mckpt.add_argument("--out-bundle", default=None, help="Optional JSON file path to write the full bundle.")
    p_mckpt.add_argument("--regime", default=None)
    p_mckpt.add_argument("--format", choices=("text", "json"), default="json")

    p_mver = sub.add_parser("merkle-verify", help="Verify a pure-stdlib static Merkle tile checkpoint bundle and optional JSONL ledger.")
    p_mver.add_argument("--bundle", required=True)
    p_mver.add_argument("--ledger", default=None)
    p_mver.add_argument("--origin", default=None)
    p_mver.add_argument("--regime", default=None)
    p_mver.add_argument("--format", choices=("text", "json"), default="json")

    p_cu = sub.add_parser(
        "cu-fence-eval",
        help="Evaluate a Computer-Use action episode for repeated clicks, stall frames, 0-100 analog confidence, and RFC 8785 JCS receipt.",
    )
    p_cu.add_argument("--events", required=True, help="JSON file containing a list of steps (or object with events list), or '-' for stdin.")
    p_cu.add_argument("--regime", default=None, help="Grid regime (default 70/100 floor, strict 80/100 floor).")
    p_cu.add_argument("--usable-floor", type=float, default=None, help="Optional 0-100 usable safety confidence floor override.")
    p_cu.add_argument("--expected-fencing-token", default=None, help="Expected fencing token for fail-closed lease check.")
    p_cu.add_argument("--paused", action="store_true", help="Assert operator pause latch (fail-closed handoff).")
    p_cu.add_argument("--format", choices=("text", "json"), default="json")

    p_cu_ver = sub.add_parser(
        "cu-fence-verify",
        help="Verify an RFC 8785 JCS Computer-Use loop-fence receipt JSON.",
    )
    p_cu_ver.add_argument("--receipt", required=True, help="Path to receipt JSON file, or '-' for stdin.")
    p_cu_ver.add_argument("--format", choices=("text", "json"), default="json")
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    grid = load_default_grid()
    indent = int(grid.resolve()["json_indent"])

    try:
        if args.command == "grid-status":
            _emit(grid.status(), args.format, indent)
            return 0

        if args.command == "action-digest":
            parsed_args = loads_strict_json(args.args)
            digest = canonical_action_digest(args.capability, parsed_args)
            _emit({"capability_ref": args.capability, "action_digest": digest}, args.format, indent)
            return 0

        if args.command == "fence-check":
            state_path = Path(args.state)
            if state_path.exists():
                fence = ActionFence.from_json(
                    state_path.read_text(encoding="utf-8"),
                    grid=grid,
                    regime=args.regime,
                )
            else:
                fence = ActionFence(grid=grid, regime=args.regime)
            parsed_args = loads_strict_json(args.args)
            digest = canonical_action_digest(args.capability, parsed_args)
            if args.record_success:
                cleared = fence.record_success(args.capability, parsed_args)
                state_path.write_text(fence.to_canonical_json() + "\n", encoding="utf-8")
                _emit({"action_digest": digest, "cleared": cleared, "fenced": False}, args.format, indent)
                return 0
            if args.record_failure is not None:
                rej = make_rejection(
                    args.record_failure,
                    args.message,
                    grid=grid,
                    regime=args.regime,
                )
                tripped = fence.record_failure(args.capability, parsed_args, rej)
                state_path.write_text(fence.to_canonical_json() + "\n", encoding="utf-8")
                if tripped is not None:
                    _emit({"action_digest": digest, "fenced": True, "rejection": tripped.to_dict()}, args.format, indent)
                    return 1
                _emit({"action_digest": digest, "fenced": False, "recorded_failure": rej.to_dict()}, args.format, indent)
                return 0
            blocked = fence.check(args.capability, parsed_args)
            if blocked is not None:
                _emit({"action_digest": digest, "fenced": True, "rejection": blocked.to_dict()}, args.format, indent)
                return 1
            _emit({"action_digest": digest, "fenced": False}, args.format, indent)
            return 0

        if args.command == "ledger-init":
            result = init_ledger(args.path, grid=grid, regime=args.regime)
            _emit(result.to_dict(), args.format, indent)
            return 0

        if args.command == "ledger-append":
            payload = loads_strict_json(args.payload)
            entry = append_entry(args.path, payload, grid=grid, regime=args.regime)
            _emit(entry, args.format, indent)
            return 0

        if args.command == "ledger-verify":
            result = verify_ledger(args.path, grid=grid, regime=args.regime)
            _emit(result.to_dict(), args.format, indent)
            return 0

        if args.command == "mutant-verify":
            bundle = load_bundle_file(args.bundle, grid=grid)
            from .mutant_protocol import validate_bundle

            summary = validate_bundle(bundle, grid=grid)
            _emit(summary, args.format, indent)
            return 0

        if args.command == "tamper-check":
            if args.diff is not None:
                diff_text = sys.stdin.read() if args.diff == "-" else Path(args.diff).read_text(encoding="utf-8")
                verdict = check_unified_diff(
                    diff_text,
                    extra_patterns=args.extra_pattern,
                    grid=grid,
                    regime=args.regime,
                )
            else:
                verdict = check_paths(
                    args.paths,
                    extra_patterns=args.extra_pattern,
                    grid=grid,
                    regime=args.regime,
                )
            _emit(verdict.to_dict(), args.format, indent)
            return 0 if verdict.allowed else 1

        if args.command == "conformance-check":
            violations = run_all_gates(args.root, grid=grid)
            payload = {
                "ok": len(violations) == 0,
                "violation_count": len(violations),
                "violations": [item.to_dict() for item in violations],
            }
            _emit(payload, args.format, indent)
            return 0 if len(violations) == 0 else 1

        if args.command == "merkle-checkpoint":
            bundle = export_ledger_static_checkpoint(
                args.ledger,
                origin=args.origin,
                tile_height=args.tile_height,
                out_dir=args.out_dir,
                grid=grid,
                regime=args.regime,
            )
            if args.out_bundle:
                Path(args.out_bundle).write_text(
                    json.dumps(bundle, sort_keys=True, indent=indent) + "\n",
                    encoding="utf-8",
                )
            _emit(bundle["checkpoint"], args.format, indent)
            return 0

        if args.command == "merkle-verify":
            bundle_data = json.loads(Path(args.bundle).read_text(encoding="utf-8"))
            ok = verify_ledger_static_checkpoint(
                bundle_data,
                ledger_path=args.ledger,
                expected_origin=args.origin,
                grid=grid,
                regime=args.regime,
            )
            _emit({"verified": ok}, args.format, indent)
            return 0 if ok else 1

        if args.command == "cu-fence-eval":
            raw_text = sys.stdin.read() if args.events == "-" else Path(args.events).read_text(encoding="utf-8")
            parsed_events = loads_strict_json(raw_text)
            if isinstance(parsed_events, dict):
                step_list = parsed_events.get("events", [])
                expected_tok = args.expected_fencing_token or parsed_events.get("expected_fencing_token")
                paused_flag = bool(args.paused or parsed_events.get("paused", False))
            elif isinstance(parsed_events, list):
                step_list = parsed_events
                expected_tok = args.expected_fencing_token
                paused_flag = bool(args.paused)
            else:
                raise ValueError("Events payload must be a JSON list or object containing 'events'")
            receipt = evaluate_computer_use_episode(
                step_list,
                grid=grid,
                regime=args.regime,
                usable_floor_override=args.usable_floor,
                expected_fencing_token=expected_tok,
                paused=paused_flag,
            )
            _emit(receipt, args.format, indent)
            return 0 if receipt["fence_verdict"] == "allow_continue" else 1

        if args.command == "cu-fence-verify":
            raw_receipt = sys.stdin.read() if args.receipt == "-" else Path(args.receipt).read_text(encoding="utf-8")
            receipt_data = loads_strict_json(raw_receipt)
            ok = verify_computer_use_fence_receipt(receipt_data, grid=grid)
            _emit(
                {
                    "valid": ok,
                    "receipt_sha256": receipt_data.get("receipt_sha256") if isinstance(receipt_data, dict) else None,
                },
                args.format,
                indent,
            )
            return 0 if ok else 1

    except (
        CanonicalJsonError,
        GridValidationError,
        JcsCanonicalizationError,
        LedgerError,
        MerkleTileError,
        ProtocolViolationError,
        RejectionError,
        ValueError,
        OSError,
    ) as exc:
        err_payload: dict[str, Any] = {"ok": False, "error": str(exc)}
        if isinstance(exc, RejectionError):
            err_payload["rejection"] = exc.rejection.to_dict()
        _emit(err_payload, args.format, indent)
        return 1

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
