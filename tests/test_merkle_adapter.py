"""Standalone and live-parity tests for the optional evidence_core Merkle adapter."""

from __future__ import annotations

import copy
import importlib
from pathlib import Path
from typing import Any

import pytest

from deterministic_loop_fence import (
    LedgerError,
    append_entry,
    export_entries_checkpoint_bundle,
    export_ledger_checkpoint_bundle,
    init_ledger,
    is_evidence_core_available,
    read_entries,
    verify_ledger_checkpoint_bundle,
)

SIBLING_EVIDENCE_CORE_SRC = Path(__file__).resolve().parents[2] / "evidence-core" / "src"


def _block_evidence_core(monkeypatch: pytest.MonkeyPatch) -> None:
    real_import = importlib.import_module

    def _guarded(name: str, package: str | None = None) -> Any:
        if name == "evidence_core" or name.startswith("evidence_core."):
            raise ModuleNotFoundError("No module named 'evidence_core'")
        return real_import(name, package)

    monkeypatch.setattr(importlib, "import_module", _guarded)


def test_standalone_absent_evidence_core(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    _block_evidence_core(monkeypatch)
    assert is_evidence_core_available() is False

    ledger = tmp_path / "events.jsonl"
    init_ledger(ledger)
    append_entry(ledger, {"event": "probe", "ok": True})

    with pytest.raises(RuntimeError, match="evidence-core"):
        export_ledger_checkpoint_bundle(ledger)
    with pytest.raises(RuntimeError, match="evidence-core"):
        export_entries_checkpoint_bundle([{"index": 0}])
    with pytest.raises(RuntimeError, match="evidence-core"):
        verify_ledger_checkpoint_bundle({})


def test_live_parity_and_tamper_rejection(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    if not SIBLING_EVIDENCE_CORE_SRC.is_dir():
        pytest.skip("Sibling evidence-core checkout not present in isolated environment")
    monkeypatch.syspath_prepend(str(SIBLING_EVIDENCE_CORE_SRC))
    ec = importlib.import_module("evidence_core")

    assert is_evidence_core_available() is True

    empty_ledger = tmp_path / "empty.jsonl"
    init_ledger(empty_ledger)
    empty_bundle = export_ledger_checkpoint_bundle(
        empty_ledger,
        origin="urn:loop-fence:empty",
    )
    assert empty_bundle["checkpoint"]["tree_size"] == 0
    assert (
        verify_ledger_checkpoint_bundle(
            empty_bundle,
            ledger_path=empty_ledger,
            expected_origin="urn:loop-fence:empty",
        )
        is True
    )

    ledger = tmp_path / "actions.jsonl"
    init_ledger(ledger)
    append_entry(ledger, {"action": "op.alpha", "status": "ok", "note": "\u65e5\u672c\u8a9e"})
    append_entry(ledger, {"action": "op.beta", "status": "fenced", "mark": "\U0001f600"})
    append_entry(ledger, {"action": "op.gamma", "status": "ok", "count": 2})

    bundle_dir = tmp_path / "bundle"
    bundle = export_ledger_checkpoint_bundle(
        ledger,
        origin="urn:loop-fence:actions",
        tile_height=2,
        out_dir=bundle_dir,
    )
    entries = read_entries(ledger)
    expected_leaves = [ec.canonicalize_bytes(entry) for entry in entries]
    expected_bundle = ec.export_static_checkpoint_bundle(
        expected_leaves,
        origin="urn:loop-fence:actions",
        tile_height=2,
    )
    assert bundle == expected_bundle
    assert export_entries_checkpoint_bundle(entries, origin="urn:loop-fence:actions", tile_height=2) == expected_bundle
    assert (bundle_dir / "checkpoint.json").is_file()
    assert (bundle_dir / "checkpoint").is_file()

    assert (
        verify_ledger_checkpoint_bundle(
            bundle,
            ledger_path=ledger,
            expected_origin="urn:loop-fence:actions",
        )
        is True
    )
    assert (
        verify_ledger_checkpoint_bundle(
            bundle,
            ledger_path=empty_ledger,
            expected_origin="urn:loop-fence:actions",
        )
        is False
    )
    assert (
        verify_ledger_checkpoint_bundle(
            bundle,
            ledger_path=ledger,
            expected_origin="urn:loop-fence:wrong-origin",
        )
        is False
    )

    # Tamper tile leaf hash.
    tampered_tile = copy.deepcopy(bundle)
    tile_key = next(iter(tampered_tile["tiles"]))
    orig_hex = tampered_tile["tiles"][tile_key]["hashes"][0]
    tampered_tile["tiles"][tile_key]["hashes"][0] = ("1" if orig_hex[0] == "0" else "0") + orig_hex[1:]
    assert verify_ledger_checkpoint_bundle(tampered_tile, ledger_path=ledger) is False

    # Tamper checkpoint root.
    tampered_root = copy.deepcopy(bundle)
    alg, digest_hex = tampered_root["checkpoint"]["root"].split(":", 1)
    tampered_root["checkpoint"]["root"] = f"{alg}:{('1' if digest_hex[0] == '0' else '0') + digest_hex[1:]}"
    assert verify_ledger_checkpoint_bundle(tampered_root, ledger_path=ledger) is False

    # Ledger drift after checkpoint export must fail cross-check.
    append_entry(ledger, {"action": "op.delta", "status": "ok"})
    assert verify_ledger_checkpoint_bundle(bundle, ledger_path=ledger) is False

    # Corrupted ledger file must fail closed on verify and raise on export.
    corrupt = tmp_path / "corrupt.jsonl"
    corrupt.write_text('{"bad":true}\n', encoding="utf-8")
    assert verify_ledger_checkpoint_bundle(bundle, ledger_path=corrupt) is False
    with pytest.raises(LedgerError):
        export_ledger_checkpoint_bundle(corrupt)
