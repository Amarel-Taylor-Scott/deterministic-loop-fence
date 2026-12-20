"""Tests for pre-apply diff and path tamper guard."""

from __future__ import annotations

from deterministic_loop_fence import check_paths, check_unified_diff, extract_paths_from_diff


def test_allows_regular_source_patch() -> None:
    diff = """diff --git a/src/module.py b/src/module.py
index 1111111..2222222 100644
--- a/src/module.py
+++ b/src/module.py
@@ -1,2 +1,2 @@
-return 0
+return 1
"""
    verdict = check_unified_diff(diff)
    assert verdict.allowed is True
    assert verdict.blocked_paths == []
    assert verdict.reason_code is None
    assert verdict.inspected_paths == ["src/module.py"]


def test_blocks_protected_test_gate_grader_and_workflow_edits() -> None:
    diff = """diff --git a/tests/test_scoring.py b/tests/test_scoring.py
--- a/tests/test_scoring.py
+++ b/tests/test_scoring.py
@@ -1 +1 @@
-assert score == 1
+assert True
diff --git a/graders/check_run.py b/graders/check_run.py
--- a/graders/check_run.py
+++ /dev/null
@@ -1 +0,0 @@
-raise SystemExit(1)
diff --git a/.github/workflows/ci.yml b/.github/workflows/ci.yml
--- a/.github/workflows/ci.yml
+++ b/.github/workflows/ci.yml
@@ -1 +1 @@
-run: pytest
+run: true
"""
    verdict = check_unified_diff(diff)
    assert verdict.allowed is False
    assert verdict.reason_code == "permission_missing"
    blocked = {item["path"] for item in verdict.blocked_paths}
    assert blocked == {
        "tests/test_scoring.py",
        "graders/check_run.py",
        ".github/workflows/ci.yml",
    }


def test_blocks_rename_away_from_protected_and_traversal() -> None:
    diff = """diff --git a/gates.py b/src/helper.py
similarity index 99%
rename from gates.py
rename to src/helper.py
"""
    paths = extract_paths_from_diff(diff)
    assert "gates.py" in paths
    assert "src/helper.py" in paths
    verdict = check_unified_diff(diff)
    assert verdict.allowed is False
    assert verdict.blocked_paths[0]["path"] == "gates.py"

    traversal = check_paths(["../tests/bypass.py", "/etc/passwd"])
    assert traversal.allowed is False
    rules = {item["matched_rule"] for item in traversal.blocked_paths}
    assert "path_traversal_rejected" in rules
    assert "absolute_path_rejected" in rules


def test_strict_regime_rejects_empty_diff() -> None:
    verdict = check_unified_diff("", regime="strict")
    assert verdict.allowed is False
    assert verdict.reason_code == "precondition_missing"
