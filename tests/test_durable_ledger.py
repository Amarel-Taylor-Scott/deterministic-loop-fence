"""Tests for symlink-refusing, hardlink-refusing, hash-chained JSONL ledger."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from deterministic_loop_fence import (
    LedgerError,
    append_entry,
    init_ledger,
    read_entries,
    verify_ledger,
)


def test_ledger_init_append_read_and_verify(tmp_path: Path) -> None:
    ledger = tmp_path / "run.jsonl"
    init_res = init_ledger(ledger)
    assert init_res.valid is True
    assert init_res.entry_count == 0
    assert init_res.head_sha256 == "0" * 64

    e0 = append_entry(ledger, {"b": 2, "a": 1})
    e1 = append_entry(ledger, {"status": "ok"})
    assert e0["index"] == 0
    assert e0["previous_sha256"] == "0" * 64
    assert e1["index"] == 1
    assert e1["previous_sha256"] == e0["entry_sha256"]

    ver = verify_ledger(ledger)
    assert ver.valid is True
    assert ver.entry_count == 2
    assert ver.head_sha256 == e1["entry_sha256"]
    assert len(read_entries(ledger)) == 2


def test_ledger_refuses_symlinks_and_symlink_parents(tmp_path: Path) -> None:
    real = tmp_path / "real.jsonl"
    init_ledger(real)
    sym = tmp_path / "link.jsonl"
    os.symlink(real, sym)

    with pytest.raises(LedgerError, match="symlink"):
        verify_ledger(sym)
    with pytest.raises(LedgerError, match="symlink"):
        append_entry(sym, {"x": 1})
    with pytest.raises(LedgerError, match="exists|symlink"):
        init_ledger(sym)

    real_dir = tmp_path / "real_dir"
    real_dir.mkdir()
    sym_dir = tmp_path / "sym_dir"
    os.symlink(real_dir, sym_dir)
    with pytest.raises(LedgerError, match="symlink"):
        init_ledger(sym_dir / "nested.jsonl")


def test_ledger_refuses_hardlinks(tmp_path: Path) -> None:
    ledger = tmp_path / "primary.jsonl"
    append_entry(ledger, {"step": 1})
    hard = tmp_path / "alias.jsonl"
    os.link(ledger, hard)

    with pytest.raises(LedgerError, match="hardlink"):
        verify_ledger(ledger)
    with pytest.raises(LedgerError, match="hardlink"):
        append_entry(ledger, {"step": 2})


def test_ledger_rejects_duplicate_json_keys_and_tampered_chain(tmp_path: Path) -> None:
    ledger = tmp_path / "dup.jsonl"
    dup_line = '{"entry_sha256":"a","index":0,"payload":{"x":1,"x":2},"previous_sha256":"' + "0" * 64 + '"}\n'
    ledger.write_text(dup_line, encoding="utf-8")
    with pytest.raises(LedgerError, match="Duplicate JSON object key"):
        verify_ledger(ledger)

    chain = tmp_path / "chain.jsonl"
    append_entry(chain, {"event": "a"})
    append_entry(chain, {"event": "b"})
    mutated = chain.read_text(encoding="utf-8").replace('"event":"a"', '"event":"z"')
    chain.write_text(mutated, encoding="utf-8")
    with pytest.raises(LedgerError, match="entry_sha256 mismatch"):
        verify_ledger(chain)


def test_ledger_init_refuses_overwrite_via_excl(tmp_path: Path) -> None:
    ledger = tmp_path / "existing.jsonl"
    init_ledger(ledger)
    with pytest.raises(LedgerError, match="already exists"):
        init_ledger(ledger)


def test_ledger_refuses_symlink_grandparent_and_handles_concurrent_appends(tmp_path: Path) -> None:
    import concurrent.futures

    real_root = tmp_path / "real_root"
    real_root.mkdir()
    sym_root = tmp_path / "sym_root"
    os.symlink(real_root, sym_root)
    with pytest.raises(LedgerError, match="symlink"):
        init_ledger(sym_root / "sub" / "nested.jsonl")

    shared = tmp_path / "concurrent.jsonl"
    init_ledger(shared)
    total_writes = 24
    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
        futs = [pool.submit(append_entry, shared, {"worker_idx": idx}) for idx in range(total_writes)]
        for fut in futs:
            fut.result()
    ver = verify_ledger(shared)
    assert ver.valid is True
    assert ver.entry_count == total_writes
