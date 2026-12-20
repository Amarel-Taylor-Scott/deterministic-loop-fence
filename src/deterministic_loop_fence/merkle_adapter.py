"""Optional evidence_core adapter for static Merkle checkpoints over JSONL ledgers."""

from __future__ import annotations

import hmac
import importlib
from pathlib import Path
from typing import Any, Dict, Mapping, Optional, Sequence

from .durable_ledger import LedgerError, read_entries
from .grid_runtime import NodeGrid

_OPTIONAL_MODULE = "evidence_core"
_MISSING_MSG = (
    "Optional dependency 'evidence-core' is required for static Merkle checkpoint operations. "
    "Install evidence-core or add its src directory to PYTHONPATH."
)


def _load_evidence_core() -> Any | None:
    try:
        return importlib.import_module(_OPTIONAL_MODULE)
    except ImportError:
        return None


def is_evidence_core_available() -> bool:
    """Return True when the optional evidence_core package can be imported."""
    return _load_evidence_core() is not None


def _require_evidence_core() -> Any:
    ec = _load_evidence_core()
    if ec is None:
        raise RuntimeError(_MISSING_MSG)
    return ec


def _encode_entry_leaves(entries: Sequence[Mapping[str, Any]], ec: Any) -> list[bytes]:
    if not isinstance(entries, Sequence) or isinstance(entries, (bytes, bytearray, str)):
        raise ValueError("entries must be a sequence of ledger record mappings")
    leaves: list[bytes] = []
    for entry in entries:
        if not isinstance(entry, Mapping):
            raise ValueError(f"Expected mapping ledger entry, got {type(entry).__name__}")
        leaves.append(bytes(ec.canonicalize_bytes(dict(entry))))
    return leaves


def export_entries_checkpoint_bundle(
    entries: Sequence[Mapping[str, Any]],
    *,
    origin: Optional[str] = None,
    algorithm: Optional[str] = None,
    tile_height: Optional[int] = None,
    out_dir: Optional[str | Path] = None,
) -> Dict[str, Any]:
    """Export a static append-only Merkle tile checkpoint bundle over ledger record entries."""
    ec = _require_evidence_core()
    leaves = _encode_entry_leaves(entries, ec)
    kwargs: Dict[str, Any] = {}
    if origin is not None:
        kwargs["origin"] = origin
    if algorithm is not None:
        kwargs["algorithm"] = algorithm
    if tile_height is not None:
        kwargs["tile_height"] = tile_height
    if out_dir is not None:
        kwargs["out_dir"] = out_dir
    return dict(ec.export_static_checkpoint_bundle(leaves, **kwargs))


def export_ledger_checkpoint_bundle(
    ledger_path: str | Path,
    *,
    origin: Optional[str] = None,
    algorithm: Optional[str] = None,
    tile_height: Optional[int] = None,
    out_dir: Optional[str | Path] = None,
    grid: Optional[NodeGrid] = None,
    regime: Optional[str] = None,
) -> Dict[str, Any]:
    """Verify a hash-chained JSONL ledger and export its static Merkle tile checkpoint bundle."""
    ec = _require_evidence_core()
    entries = read_entries(ledger_path, grid=grid, regime=regime)
    leaves = _encode_entry_leaves(entries, ec)
    kwargs: Dict[str, Any] = {}
    if origin is not None:
        kwargs["origin"] = origin
    if algorithm is not None:
        kwargs["algorithm"] = algorithm
    if tile_height is not None:
        kwargs["tile_height"] = tile_height
    if out_dir is not None:
        kwargs["out_dir"] = out_dir
    return dict(ec.export_static_checkpoint_bundle(leaves, **kwargs))


def verify_ledger_checkpoint_bundle(
    bundle: Mapping[str, Any],
    *,
    ledger_path: Optional[str | Path] = None,
    expected_origin: Optional[str] = None,
    grid: Optional[NodeGrid] = None,
    regime: Optional[str] = None,
) -> bool:
    """Verify a static Merkle checkpoint bundle and optionally cross-check a JSONL ledger file."""
    ec = _require_evidence_core()
    if not ec.verify_static_checkpoint_bundle(dict(bundle), expected_origin=expected_origin):
        return False
    if ledger_path is None:
        return True
    try:
        entries = read_entries(ledger_path, grid=grid, regime=regime)
    except LedgerError:
        return False
    checkpoint = bundle.get("checkpoint")
    if not isinstance(checkpoint, Mapping):
        return False
    expected_size = checkpoint.get("tree_size")
    expected_root = checkpoint.get("root")
    algorithm = checkpoint.get("algorithm")
    if (
        isinstance(expected_size, bool)
        or not isinstance(expected_size, int)
        or len(entries) != expected_size
        or not isinstance(expected_root, str)
    ):
        return False
    leaves = _encode_entry_leaves(entries, ec)
    recomputed_root = str(ec.compute_root(leaves, algorithm=algorithm))
    return hmac.compare_digest(recomputed_root, expected_root)
