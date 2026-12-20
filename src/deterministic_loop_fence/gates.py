"""AST, naming, pure-stdlib, and zero-em-dash conformance gates."""

from __future__ import annotations

import ast
import json
import re
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set

from .grid_runtime import NodeGrid, load_default_grid


ALLOWED_NUMERIC_IDENTITIES: Set[Any] = {0, 1, -1, 0.0, 1.0}
EM_DASH_CHAR = "\u2014"
IDENTIFIER_SPLIT_RE = re.compile(r"[^a-zA-Z0-9]+")
CAMEL_SPLIT_RE = re.compile(r"(?<!^)(?=[A-Z])")


@dataclass(frozen=True)
class GateViolation:
    """Structured conformance gate failure."""

    gate: str
    path: str
    symbol: str
    detail: str

    def to_dict(self) -> Dict[str, str]:
        return asdict(self)


def _is_allowed_numeric(value: Any) -> bool:
    if isinstance(value, bool):
        return True
    if not isinstance(value, (int, float, complex)):
        return True
    if isinstance(value, complex):
        return False
    return value in ALLOWED_NUMERIC_IDENTITIES


def _normalize_tokens(text: str) -> List[str]:
    spaced = CAMEL_SPLIT_RE.sub("_", text)
    return [part for part in IDENTIFIER_SPLIT_RE.split(spaced.lower()) if part]


class ZeroHardcodedValuesAstGate:
    """Rejects inline numeric magic literals outside {0, 1, -1, 0.0, 1.0}."""

    gate_name = "ZeroHardcodedValuesAstGate"

    def scan_source(self, source: str, path_label: str) -> List[GateViolation]:
        tree = ast.parse(source, filename=path_label)
        violations: List[GateViolation] = []
        skip_ids: Set[int] = set()

        for node in ast.walk(tree):
            if (
                isinstance(node, ast.UnaryOp)
                and isinstance(node.op, ast.USub)
                and isinstance(node.operand, ast.Constant)
                and not isinstance(node.operand.value, bool)
                and isinstance(node.operand.value, (int, float))
            ):
                skip_ids.add(id(node.operand))
                negated = -node.operand.value
                if not _is_allowed_numeric(negated):
                    violations.append(
                        GateViolation(
                            gate=self.gate_name,
                            path=path_label,
                            symbol=f"line:{node.lineno}",
                            detail=f"Disallowed negated numeric literal: {negated}",
                        )
                    )

        for node in ast.walk(tree):
            if isinstance(node, ast.Constant) and id(node) not in skip_ids:
                if not _is_allowed_numeric(node.value):
                    violations.append(
                        GateViolation(
                            gate=self.gate_name,
                            path=path_label,
                            symbol=f"line:{node.lineno}",
                            detail=f"Disallowed numeric literal: {node.value!r}",
                        )
                    )
        return violations

    def scan_file(self, path: str | Path) -> List[GateViolation]:
        target = Path(path)
        return self.scan_source(target.read_text(encoding="utf-8"), str(target))

    def scan_directory(self, directory: str | Path) -> List[GateViolation]:
        target = Path(directory)
        violations: List[GateViolation] = []
        for py_file in sorted(target.glob("*.py")):
            violations.extend(self.scan_file(py_file))
        return violations


class DomainAgnosticNamingGate:
    """Rejects vertical or industry tokens in filenames, symbols, and schema IDs."""

    gate_name = "DomainAgnosticNamingGate"

    def __init__(self, forbidden_tokens: Iterable[str]) -> None:
        self._forbidden = [token.lower() for token in forbidden_tokens if token]

    def check_text(self, text: str, path_label: str, symbol: str) -> List[GateViolation]:
        violations: List[GateViolation] = []
        lowered = text.lower()
        parts = _normalize_tokens(text)
        joined = "_".join(parts)
        token_set = set(parts)
        for banned in self._forbidden:
            hit = (banned in lowered or banned in joined) if "_" in banned else (banned in token_set)
            if hit:
                violations.append(
                    GateViolation(
                        gate=self.gate_name,
                        path=path_label,
                        symbol=symbol,
                        detail=f"Forbidden domain-coupled token: {banned}",
                    )
                )
        return violations

    def scan_python_file(self, path: str | Path) -> List[GateViolation]:
        target = Path(path)
        violations = self.check_text(target.stem, str(target), "module")
        tree = ast.parse(target.read_text(encoding="utf-8"), filename=str(target))
        for node in ast.walk(tree):
            if isinstance(node, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
                violations.extend(self.check_text(node.name, str(target), node.name))
        return violations

    def scan_json_file(self, path: str | Path) -> List[GateViolation]:
        target = Path(path)
        violations = self.check_text(target.stem, str(target), "json_file")
        data = json.loads(target.read_text(encoding="utf-8"))
        if isinstance(data, dict):
            for key in ("schema_id", "grid_id"):
                if key in data and isinstance(data[key], str):
                    violations.extend(self.check_text(data[key], str(target), key))
        return violations

    def scan_root(self, root: str | Path) -> List[GateViolation]:
        base = Path(root)
        violations: List[GateViolation] = []
        for folder in ("src", "config", "tests"):
            sub = base / folder
            if not sub.exists():
                continue
            for entry in sorted(sub.rglob("*")):
                if "__pycache__" in entry.parts or not entry.is_file():
                    continue
                if entry.suffix == ".py":
                    violations.extend(self.scan_python_file(entry))
                elif entry.suffix == ".json" and entry.parent.name == "config":
                    violations.extend(self.scan_json_file(entry))
        return violations


class StdlibOnlyImportGate:
    """Ensures every imported top-level module in src is Python stdlib or local."""

    gate_name = "StdlibOnlyImportGate"

    def scan_directory(self, directory: str | Path) -> List[GateViolation]:
        target = Path(directory)
        stdlib = set(sys.stdlib_module_names)
        violations: List[GateViolation] = []
        for py_file in sorted(target.glob("*.py")):
            tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".", 1)[0]
                        if top not in stdlib:
                            violations.append(
                                GateViolation(
                                    gate=self.gate_name,
                                    path=str(py_file),
                                    symbol=alias.name,
                                    detail=f"Non-stdlib import rejected: {top}",
                                )
                            )
                elif isinstance(node, ast.ImportFrom):
                    if node.level > 0:
                        continue
                    if node.module is None:
                        continue
                    top = node.module.split(".", 1)[0]
                    if top not in stdlib:
                        violations.append(
                            GateViolation(
                                gate=self.gate_name,
                                path=str(py_file),
                                symbol=node.module,
                                detail=f"Non-stdlib import rejected: {top}",
                            )
                        )
        return violations


class ZeroEmDashGate:
    """Rejects literal Unicode em dash characters across repository text files."""

    gate_name = "ZeroEmDashGate"

    def __init__(self, suffixes: Sequence[str], ignored_dirs: Sequence[str]) -> None:
        self._suffixes = tuple(suffixes)
        self._ignored = set(ignored_dirs)

    def scan_paths(self, paths: Iterable[Path]) -> List[GateViolation]:
        violations: List[GateViolation] = []
        for path in paths:
            if not path.is_file():
                continue
            text = path.read_text(encoding="utf-8")
            if EM_DASH_CHAR in text:
                violations.append(
                    GateViolation(
                        gate=self.gate_name,
                        path=str(path),
                        symbol="em_dash",
                        detail="Literal Unicode em dash found",
                    )
                )
        return violations

    def scan_root(self, root: str | Path) -> List[GateViolation]:
        base = Path(root)
        candidates: List[Path] = []
        for entry in sorted(base.rglob("*")):
            if any(part in self._ignored for part in entry.parts):
                continue
            if entry.is_file() and entry.suffix in self._suffixes:
                candidates.append(entry)
        return self.scan_paths(candidates)


def run_all_gates(
    repo_root: str | Path,
    *,
    grid: Optional[NodeGrid] = None,
    extra_text_files: Optional[Sequence[Path]] = None,
) -> List[GateViolation]:
    """Run AST zero-magic-literal, naming, stdlib-only, and zero-em-dash gates."""
    active_grid = load_default_grid() if grid is None else grid
    conf = active_grid.conformance_config()
    base = Path(repo_root)
    src_pkg = base / "src" / "deterministic_loop_fence"

    violations: List[GateViolation] = []
    violations.extend(ZeroHardcodedValuesAstGate().scan_directory(src_pkg))
    violations.extend(
        DomainAgnosticNamingGate(conf.get("forbidden_domain_tokens", [])).scan_root(base)
    )
    violations.extend(StdlibOnlyImportGate().scan_directory(src_pkg))
    em_gate = ZeroEmDashGate(
        conf.get("scanned_text_suffixes", ()),
        conf.get("ignored_dir_names", ()),
    )
    violations.extend(em_gate.scan_root(base))
    if extra_text_files:
        violations.extend(em_gate.scan_paths(extra_text_files))
    return violations
