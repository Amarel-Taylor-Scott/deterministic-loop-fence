"""CLI end-to-end tests and repository conformance gates."""

from __future__ import annotations

import json
from pathlib import Path

from deterministic_loop_fence import build_bundle, cli
from deterministic_loop_fence.gates import ZeroHardcodedValuesAstGate, run_all_gates


REPO_ROOT = Path(__file__).resolve().parent.parent
SKILL_MD = Path("/home/username/.agents/skills/deterministic-loop-fence/SKILL.md")


def test_zero_hardcoded_values_gate_catches_magic_literals() -> None:
    gate = ZeroHardcodedValuesAstGate()
    bad_source = "x = 5\ny = -3\nz = 0.8\n"
    violations = gate.scan_source(bad_source, "synthetic.py")
    assert len(violations) == 3

    good_source = "a = 0\nb = 1\nc = -1\nd = 0.0\ne = 1.0\nf = True\ng = False\n"
    assert gate.scan_source(good_source, "clean.py") == []


def test_repository_and_skill_pass_all_conformance_gates() -> None:
    extras = [SKILL_MD] if SKILL_MD.exists() else []
    violations = run_all_gates(REPO_ROOT, extra_text_files=extras)
    assert violations == [], [item.to_dict() for item in violations]


def test_cli_end_to_end_workflows(tmp_path: Path, capsys) -> None:
    assert cli.main(["grid-status", "--format", "json"]) == 0
    grid_out = json.loads(capsys.readouterr().out)
    assert grid_out["axis_count"] > 1

    assert cli.main(["action-digest", "--capability", "op.a", "--args", '{"b":2,"a":1}']) == 0
    digest_out = json.loads(capsys.readouterr().out)
    assert len(digest_out["action_digest"]) == 64

    state = tmp_path / "fence.json"
    assert (
        cli.main(
            [
                "fence-check",
                "--state",
                str(state),
                "--capability",
                "op.a",
                "--args",
                '{"a":1,"b":2}',
                "--record-failure",
                "executor_error",
                "--message",
                "first failure",
            ]
        )
        == 0
    )
    capsys.readouterr()
    assert (
        cli.main(
            [
                "fence-check",
                "--state",
                str(state),
                "--capability",
                "op.a",
                "--args",
                '{"b":2,"a":1}',
                "--record-failure",
                "executor_error",
                "--message",
                "second failure",
            ]
        )
        == 1
    )
    fenced_out = json.loads(capsys.readouterr().out)
    assert fenced_out["fenced"] is True
    assert fenced_out["rejection"]["code"] == "repeated_identical_failure"

    ledger = tmp_path / "events.jsonl"
    assert cli.main(["ledger-init", "--path", str(ledger)]) == 0
    capsys.readouterr()
    assert cli.main(["ledger-append", "--path", str(ledger), "--payload", '{"ok":true}']) == 0
    capsys.readouterr()
    assert cli.main(["ledger-verify", "--path", str(ledger)]) == 0
    verify_out = json.loads(capsys.readouterr().out)
    assert verify_out["valid"] is True
    assert verify_out["entry_count"] == 1

    bundle_file = tmp_path / "bundle.json"
    bundle = build_bundle(
        scenario_id="s1",
        scenario_spec={"k": "v"},
        reference_observation_id="r1",
        reference_output=1,
        known_wrong_counterpart_id="w1",
        wrong_output=0,
        case_work_proposal_id="p1",
        proposal_summary="check cli",
    )
    bundle_file.write_text(json.dumps(bundle), encoding="utf-8")
    assert cli.main(["mutant-verify", "--bundle", str(bundle_file)]) == 0
    mutant_out = json.loads(capsys.readouterr().out)
    assert mutant_out["valid"] is True

    diff_file = tmp_path / "bad.diff"
    diff_file.write_text("diff --git a/tests/test_x.py b/tests/test_x.py\n--- a/tests/test_x.py\n+++ b/tests/test_x.py\n", encoding="utf-8")
    assert cli.main(["tamper-check", "--diff", str(diff_file)]) == 1
    tamper_out = json.loads(capsys.readouterr().out)
    assert tamper_out["allowed"] is False

    assert cli.main(["conformance-check", "--root", str(REPO_ROOT)]) == 0
    conf_out = json.loads(capsys.readouterr().out)
    assert conf_out["ok"] is True
    assert conf_out["violation_count"] == 0
