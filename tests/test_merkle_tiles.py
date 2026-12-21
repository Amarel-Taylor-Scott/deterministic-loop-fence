"""Pure-stdlib Tessera-style static Merkle tile checkpoint and RFC 6962 proof tests."""

from __future__ import annotations

import copy
import hashlib
import importlib
import json
from pathlib import Path

import pytest

from deterministic_loop_fence import (
    MerkleTileError,
    append_entry,
    build_static_merkle_tree,
    compute_merkle_root,
    export_ledger_static_checkpoint,
    export_static_tile_checkpoint,
    generate_consistency_proof,
    generate_inclusion_proof,
    init_ledger,
    verify_consistency_proof,
    verify_inclusion_proof,
    verify_ledger_static_checkpoint,
    verify_static_tile_checkpoint,
)
from deterministic_loop_fence.cli import main as cli_main

SIBLING_EVIDENCE_CORE_SRC = Path(__file__).resolve().parents[2] / "evidence-core" / "src"


def test_rfc6962_domain_separation_prevents_second_preimage_confusion() -> None:
    leaf_a = b"alpha-record"
    leaf_b = b"beta-record"
    two_leaf_tree = build_static_merkle_tree([leaf_a, leaf_b])

    h_a = hashlib.sha256(b"\x00" + leaf_a).digest()
    h_b = hashlib.sha256(b"\x00" + leaf_b).digest()
    expected_root = "sha256:" + hashlib.sha256(b"\x01" + h_a + h_b).hexdigest()
    assert two_leaf_tree.root == expected_root

    # Forging a 1-leaf tree whose single leaf equals (h_a || h_b) must yield a different root.
    forged_single_leaf_tree = build_static_merkle_tree([h_a + h_b])
    assert forged_single_leaf_tree.root != two_leaf_tree.root


def test_exhaustive_inclusion_and_consistency_proofs_across_tree_sizes() -> None:
    all_leaves = [f"entry-{idx:03d}".encode("utf-8") for idx in range(25)]

    # Empty tree root and trivial consistency proof
    empty_root = compute_merkle_root([])
    assert empty_root == "sha256:" + hashlib.sha256(b"").hexdigest()
    c_empty = generate_consistency_proof(all_leaves, 0, 5)
    assert verify_consistency_proof(c_empty, expected_first_root=empty_root) is True

    # Test inclusion proofs for every leaf across non-power-of-two and power-of-two sizes
    for size in (1, 2, 3, 4, 5, 7, 8, 9, 15, 16, 17, 25):
        subset = all_leaves[:size]
        root = compute_merkle_root(subset)
        for idx in range(size):
            proof = generate_inclusion_proof(subset, idx)
            assert verify_inclusion_proof(subset[idx], proof, expected_root=root) is True
            # Tampered leaf must fail
            assert verify_inclusion_proof(subset[idx] + b"!", proof, expected_root=root) is False

    # Test consistency proofs across representative (first_size, second_size) pairs
    for first in (1, 2, 3, 4, 5, 7, 8, 12, 16):
        for second in (first, first + 1, 16, 17, 25):
            if second < first or second > len(all_leaves):
                continue
            proof = generate_consistency_proof(all_leaves, first, second)
            r1 = compute_merkle_root(all_leaves[:first])
            r2 = compute_merkle_root(all_leaves[:second])
            assert (
                verify_consistency_proof(
                    proof,
                    expected_first_root=r1,
                    expected_second_root=r2,
                )
                is True
            )

    # Tampered consistency proof sibling hash must fail closed
    tampered = generate_consistency_proof(all_leaves, 5, 17)
    first_hash = tampered["proof_hashes"][0]
    tampered["proof_hashes"][0] = ("a" if first_hash[0] != "a" else "b") + first_hash[1:]
    assert verify_consistency_proof(tampered) is False

    # Out-of-bounds leaf index raises MerkleTileError
    with pytest.raises(MerkleTileError):
        generate_inclusion_proof(all_leaves[:3], 3)


def test_tessera_static_tile_bundle_export_verify_and_tamper_rejection(tmp_path: Path) -> None:
    leaves = [f"tile-leaf-{i}".encode("utf-8") for i in range(19)]
    out_dir = tmp_path / "tessera_tiles"
    bundle = export_static_tile_checkpoint(
        leaves,
        origin="urn:loop-fence:test-log",
        tile_height=2,
        out_dir=out_dir,
    )
    assert bundle["checkpoint"]["tree_size"] == 19
    assert (out_dir / "checkpoint").is_file()
    assert (out_dir / "checkpoint.json").is_file()
    # At tile_height=2 (width=4): 19 leaves -> 4 full tiles + 1 partial tile of width 3 at level 0
    assert "tile/0/000.json" in bundle["tiles"]
    assert "tile/0/004.p/3.json" in bundle["tiles"]
    assert "tile/1/000.json" in bundle["tiles"]

    assert verify_static_tile_checkpoint(bundle, expected_origin="urn:loop-fence:test-log") is True
    assert verify_static_tile_checkpoint(bundle, expected_origin="urn:loop-fence:wrong") is False

    # Tamper a level-1 tile hash
    bad_upper = copy.deepcopy(bundle)
    h0 = bad_upper["tiles"]["tile/1/000.json"]["hashes"][0]
    bad_upper["tiles"]["tile/1/000.json"]["hashes"][0] = ("0" if h0[0] != "0" else "1") + h0[1:]
    assert verify_static_tile_checkpoint(bad_upper) is False

    # Drop a required tile
    missing_tile = copy.deepcopy(bundle)
    del missing_tile["tiles"]["tile/0/004.p/3.json"]
    assert verify_static_tile_checkpoint(missing_tile) is False


def test_ledger_static_checkpoint_and_cli_roundtrip(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    ledger = tmp_path / "events.jsonl"
    init_ledger(ledger)
    for step in range(6):
        append_entry(ledger, {"step": step, "status": "verified"})

    out_dir = tmp_path / "tiles_cli"
    bundle_file = tmp_path / "bundle.json"
    rc = cli_main([
        "merkle-checkpoint",
        "--ledger",
        str(ledger),
        "--origin",
        "urn:loop-fence:cli-test",
        "--tile-height",
        "2",
        "--out-dir",
        str(out_dir),
        "--out-bundle",
        str(bundle_file),
    ])
    assert rc == 0
    ckpt = json.loads(capsys.readouterr().out)
    assert ckpt["tree_size"] == 6
    assert bundle_file.is_file()

    rc_ver = cli_main([
        "merkle-verify",
        "--bundle",
        str(bundle_file),
        "--ledger",
        str(ledger),
        "--origin",
        "urn:loop-fence:cli-test",
    ])
    assert rc_ver == 0
    ver_out = json.loads(capsys.readouterr().out)
    assert ver_out["verified"] is True

    # Appending another entry invalidates the old bundle against the mutated ledger
    append_entry(ledger, {"step": 6, "status": "drifted"})
    rc_drift = cli_main([
        "merkle-verify",
        "--bundle",
        str(bundle_file),
        "--ledger",
        str(ledger),
        "--origin",
        "urn:loop-fence:cli-test",
    ])
    assert rc_drift == 1
    assert json.loads(capsys.readouterr().out)["verified"] is False

    # Direct API verification still passes on matching bundle without ledger drift check
    loaded_bundle = json.loads(bundle_file.read_text(encoding="utf-8"))
    assert verify_ledger_static_checkpoint(loaded_bundle, expected_origin="urn:loop-fence:cli-test") is True


def test_cross_package_parity_with_evidence_core_if_present(monkeypatch: pytest.MonkeyPatch) -> None:
    if not SIBLING_EVIDENCE_CORE_SRC.is_dir():
        pytest.skip("Sibling evidence-core checkout not present")
    monkeypatch.syspath_prepend(str(SIBLING_EVIDENCE_CORE_SRC))
    ec = importlib.import_module("evidence_core")

    leaves = [f"parity-{i}".encode("utf-8") for i in range(11)]
    assert compute_merkle_root(leaves) == ec.compute_root(leaves, algorithm="sha256")
    inc = generate_inclusion_proof(leaves, 7)
    assert ec.verify_inclusion_proof(leaves[7], inc) is True
    cons = generate_consistency_proof(leaves, 5, 11)
    assert ec.verify_consistency_proof(cons) is True
