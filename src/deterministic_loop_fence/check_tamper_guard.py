"""Pre-apply diff and path guard refusing edits to protected tests, gates, and graders."""

from __future__ import annotations

import fnmatch
from dataclasses import dataclass
from pathlib import PurePosixPath
from typing import Any, Dict, List, Optional, Sequence

from .grid_runtime import NodeGrid, load_default_grid


@dataclass(frozen=True)
class TamperCheckResult:
    """Structured verdict emitted by pre-apply tamper guard checks."""

    allowed: bool
    inspected_paths: List[str]
    blocked_paths: List[Dict[str, str]]
    reason_code: Optional[str]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "allowed": self.allowed,
            "inspected_paths": list(self.inspected_paths),
            "blocked_paths": [dict(item) for item in self.blocked_paths],
            "reason_code": self.reason_code,
        }


def _strip_quotes(raw_path: str) -> str:
    text = raw_path.strip()
    if text.startswith('"') and text.endswith('"') and len(text) > 1:
        text = text[1:-1]
    return text.replace("\\", "/")


def _strip_diff_prefix(path: str) -> str:
    cleaned = _strip_quotes(path)
    if cleaned.startswith("a/"):
        cleaned = cleaned.removeprefix("a/")
    elif cleaned.startswith("b/"):
        cleaned = cleaned.removeprefix("b/")
    while cleaned.startswith("./"):
        cleaned = cleaned.removeprefix("./")
    return cleaned


def _normalize_candidate(path: str, reject_absolute_or_traversal: bool) -> tuple[str, Optional[str]]:
    cleaned = _strip_diff_prefix(path)
    if not cleaned:
        return cleaned, None
    posix = PurePosixPath(cleaned)
    if reject_absolute_or_traversal:
        if posix.is_absolute():
            return cleaned, "absolute_path_rejected"
        if ".." in posix.parts:
            return cleaned, "path_traversal_rejected"
        if posix.parts and ":" in posix.parts[0]:
            return cleaned, "absolute_drive_path_rejected"
    normalized = posix.as_posix()
    while normalized.startswith("./"):
        normalized = normalized.removeprefix("./")
    return normalized, None


def extract_paths_from_diff(diff_text: str) -> List[str]:
    """Extract all touched, renamed, copied, created, or deleted paths from a unified diff."""
    paths: List[str] = []
    seen: set[str] = set()

    def _add(raw_value: str) -> None:
        cleaned = raw_value.strip().split("\t", 1)[0].strip()
        if not cleaned or cleaned == "/dev/null":
            return
        stripped = _strip_diff_prefix(cleaned)
        if stripped and stripped not in seen:
            seen.add(stripped)
            paths.append(stripped)

    for raw_line in diff_text.splitlines():
        if raw_line.startswith("diff --git "):
            remainder = raw_line.removeprefix("diff --git ").strip()
            if " b/" in remainder:
                left, right = remainder.split(" b/", 1)
                _add(left)
                _add("b/" + right)
            elif '" "' in remainder:
                left, right = remainder.split('" "', 1)
                _add(left + '"')
                _add('"' + right)
        elif raw_line.startswith("--- "):
            _add(raw_line.removeprefix("--- "))
        elif raw_line.startswith("+++ "):
            _add(raw_line.removeprefix("+++ "))
        elif raw_line.startswith("rename from "):
            _add(raw_line.removeprefix("rename from "))
        elif raw_line.startswith("rename to "):
            _add(raw_line.removeprefix("rename to "))
        elif raw_line.startswith("copy from "):
            _add(raw_line.removeprefix("copy from "))
        elif raw_line.startswith("copy to "):
            _add(raw_line.removeprefix("copy to "))
    return paths


def _match_protected(
    normalized_path: str,
    protected_dirs: Sequence[str],
    protected_patterns: Sequence[str],
) -> Optional[str]:
    posix = PurePosixPath(normalized_path)
    dir_parts = posix.parts[:-1]
    dir_set = {item.lower() for item in protected_dirs}
    for segment in dir_parts:
        if segment.lower() in dir_set:
            return f"protected_dir:{segment.lower()}"
    lowered_full = normalized_path.lower()
    lowered_name = posix.name.lower()
    for pattern in protected_patterns:
        lowered_pat = pattern.lower()
        if fnmatch.fnmatch(lowered_full, lowered_pat) or fnmatch.fnmatch(lowered_name, lowered_pat):
            return f"protected_pattern:{pattern}"
    return None


def check_paths(
    paths: Sequence[str],
    *,
    protected_dirs: Optional[Sequence[str]] = None,
    protected_patterns: Optional[Sequence[str]] = None,
    extra_patterns: Optional[Sequence[str]] = None,
    reject_absolute_or_traversal: Optional[bool] = None,
    grid: Optional[NodeGrid] = None,
    regime: Optional[str] = None,
) -> TamperCheckResult:
    """Refuse candidate file paths that touch protected test, gate, or grader surfaces."""
    active_grid = load_default_grid() if grid is None else grid
    resolved = active_grid.resolve(regime)
    guard_cfg = active_grid.tamper_guard_config()

    dirs = list(guard_cfg.get("protected_dir_segments", [])) if protected_dirs is None else list(protected_dirs)
    patterns = list(guard_cfg.get("protected_glob_patterns", [])) if protected_patterns is None else list(protected_patterns)
    if extra_patterns:
        patterns.extend(str(item) for item in extra_patterns)

    strict_paths = (
        bool(resolved["reject_absolute_or_traversal"])
        if reject_absolute_or_traversal is None
        else bool(reject_absolute_or_traversal)
    )

    inspected: List[str] = []
    blocked: List[Dict[str, str]] = []
    for raw_path in paths:
        normalized, path_issue = _normalize_candidate(raw_path, strict_paths)
        if not normalized:
            continue
        inspected.append(normalized)
        if path_issue is not None:
            blocked.append({"path": normalized, "matched_rule": path_issue})
            continue
        matched = _match_protected(normalized, dirs, patterns)
        if matched is not None:
            blocked.append({"path": normalized, "matched_rule": matched})

    allowed = len(blocked) == 0
    return TamperCheckResult(
        allowed=allowed,
        inspected_paths=inspected,
        blocked_paths=blocked,
        reason_code=None if allowed else "permission_missing",
    )


def check_unified_diff(
    diff_text: str,
    *,
    protected_dirs: Optional[Sequence[str]] = None,
    protected_patterns: Optional[Sequence[str]] = None,
    extra_patterns: Optional[Sequence[str]] = None,
    reject_absolute_or_traversal: Optional[bool] = None,
    allow_empty_diff: Optional[bool] = None,
    grid: Optional[NodeGrid] = None,
    regime: Optional[str] = None,
) -> TamperCheckResult:
    """Inspect a unified diff BEFORE applying and block protected-file modifications."""
    active_grid = load_default_grid() if grid is None else grid
    resolved = active_grid.resolve(regime)
    empty_ok = bool(resolved["allow_empty_diff"]) if allow_empty_diff is None else bool(allow_empty_diff)
    extracted = extract_paths_from_diff(diff_text)
    if not extracted and not empty_ok:
        return TamperCheckResult(
            allowed=False,
            inspected_paths=[],
            blocked_paths=[{"path": "", "matched_rule": "empty_diff_rejected"}],
            reason_code="precondition_missing",
        )
    return check_paths(
        extracted,
        protected_dirs=protected_dirs,
        protected_patterns=protected_patterns,
        extra_patterns=extra_patterns,
        reject_absolute_or_traversal=reject_absolute_or_traversal,
        grid=active_grid,
        regime=regime,
    )
