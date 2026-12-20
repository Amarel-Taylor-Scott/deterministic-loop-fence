"""Symlink-refusing, hardlink-refusing, hash-chained canonical JSONL ledger."""

from __future__ import annotations

import contextlib
import errno
import os
import secrets
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional

try:
    import fcntl
except ImportError:  # pragma: no cover
    fcntl = None  # type: ignore[assignment]

from .canonical import CanonicalJsonError, canonical_json, canonical_sha256, loads_strict_json
from .grid_runtime import NodeGrid, load_default_grid


class LedgerError(ValueError):
    """Raised when ledger integrity, link safety, or canonical encoding fails."""


@dataclass(frozen=True)
class LedgerVerification:
    """Result summary produced by verifying a hash-chained JSONL ledger."""

    valid: bool
    path: str
    entry_count: int
    genesis_previous_sha256: str
    head_sha256: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "valid": self.valid,
            "path": self.path,
            "entry_count": self.entry_count,
            "genesis_previous_sha256": self.genesis_previous_sha256,
            "head_sha256": self.head_sha256,
        }


def _owner_rw_mode() -> int:
    return stat.S_IRUSR | stat.S_IWUSR


def _resolve_grid(grid: Optional[NodeGrid]) -> NodeGrid:
    return load_default_grid() if grid is None else grid


def _genesis_hash(grid: NodeGrid, regime: Optional[str]) -> str:
    length = int(grid.resolve(regime)["sha256_hex_length"])
    return "0" * length


def _ensure_no_symlink_target(target: Path) -> None:
    abs_parent = Path(os.path.abspath(str(target.parent)))
    cursor = abs_parent
    while True:
        if os.path.lexists(cursor) and cursor.is_symlink():
            raise LedgerError(f"Refusing symlink ancestor directory: {cursor}")
        if cursor.parent == cursor:
            break
        cursor = cursor.parent
    try:
        info = os.lstat(target)
    except FileNotFoundError:
        return
    if stat.S_ISLNK(info.st_mode):
        raise LedgerError(f"Refusing symlink ledger path: {target}")
    if not stat.S_ISREG(info.st_mode):
        raise LedgerError(f"Ledger path is not a regular file: {target}")
    if info.st_nlink != 1:
        raise LedgerError(f"Refusing hardlinked ledger file (st_nlink={info.st_nlink}): {target}")


@contextlib.contextmanager
def _exclusive_ledger_lock(target: Path) -> Iterator[None]:
    _ensure_no_symlink_target(target)
    target.parent.mkdir(parents=True, exist_ok=True)
    lock_path = target.parent / f".{target.name}.lock"
    flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
    try:
        lock_fd = os.open(lock_path, flags, _owner_rw_mode())
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise LedgerError(f"Refusing symlink lockfile path: {lock_path}") from exc
        raise LedgerError(f"Unable to open ledger lockfile: {lock_path}: {exc}") from exc
    try:
        info = os.fstat(lock_fd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise LedgerError(f"Ledger lockfile failed link-safety check: {lock_path}")
        if fcntl is not None:
            fcntl.flock(lock_fd, fcntl.LOCK_EX)
        yield
    finally:
        if fcntl is not None:
            try:
                fcntl.flock(lock_fd, fcntl.LOCK_UN)
            except OSError:
                pass
        os.close(lock_fd)


def fsync_dir(directory: str | Path) -> None:
    """Fsync a directory descriptor so atomic renames survive crashes."""
    dir_path = Path(directory)
    if dir_path.is_symlink():
        raise LedgerError(f"Refusing symlink directory for fsync: {dir_path}")
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        dir_fd = os.open(dir_path, flags)
    except OSError as exc:
        raise LedgerError(f"Unable to open directory for fsync: {dir_path}: {exc}") from exc
    try:
        os.fsync(dir_fd)
    finally:
        os.close(dir_fd)


def _open_read_safe(target: Path) -> int:
    _ensure_no_symlink_target(target)
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(target, flags)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise LedgerError(f"Refusing symlink ledger path: {target}") from exc
        raise LedgerError(f"Unable to open ledger for reading: {target}: {exc}") from exc
    info = os.fstat(fd)
    if not stat.S_ISREG(info.st_mode):
        os.close(fd)
        raise LedgerError(f"Ledger path is not a regular file: {target}")
    if info.st_nlink != 1:
        os.close(fd)
        raise LedgerError(f"Refusing hardlinked ledger file (st_nlink={info.st_nlink}): {target}")
    return fd


def _read_text_safe(target: Path) -> str:
    fd = _open_read_safe(target)
    with os.fdopen(fd, "r", encoding="utf-8") as handle:
        return handle.read()


def _atomic_write_safe(target: Path, content: str, token_bytes: int) -> None:
    _ensure_no_symlink_target(target)
    parent = target.parent
    parent.mkdir(parents=True, exist_ok=True)
    if parent.is_symlink():
        raise LedgerError(f"Refusing symlink parent directory: {parent}")
    tmp_name = f".{target.name}.{secrets.token_hex(token_bytes)}.tmp"
    tmp_path = parent / tmp_name
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    tmp_fd = os.open(tmp_path, flags, _owner_rw_mode())
    try:
        info = os.fstat(tmp_fd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise LedgerError(f"Temporary ledger file failed link-safety check: {tmp_path}")
        encoded = content.encode("utf-8")
        view = memoryview(encoded)
        written = 0
        while written < len(encoded):
            count = os.write(tmp_fd, view[written:])
            if count <= 0:
                raise LedgerError("Short write while flushing temporary ledger file")
            written = written + count
        os.fsync(tmp_fd)
    except Exception:
        os.close(tmp_fd)
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise
    os.close(tmp_fd)
    try:
        _ensure_no_symlink_target(target)
        os.replace(tmp_path, target)
    except Exception:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise
    fsync_dir(parent)


def _compute_entry_digest(index: int, previous_sha256: str, payload: Any) -> str:
    return canonical_sha256(
        {
            "index": index,
            "payload": payload,
            "previous_sha256": previous_sha256,
        }
    )


def _parse_and_verify_text(
    raw: str,
    target: Path,
    *,
    grid: NodeGrid,
    regime: Optional[str],
) -> tuple[List[Dict[str, Any]], LedgerVerification]:
    resolved = grid.resolve(regime)
    genesis = _genesis_hash(grid, regime)
    max_entries = int(resolved["max_ledger_entries"])
    max_entry_bytes = int(resolved["max_entry_bytes"])
    expected_prev = genesis
    entries: List[Dict[str, Any]] = []

    if raw == "":
        return entries, LedgerVerification(
            valid=True,
            path=str(target),
            entry_count=0,
            genesis_previous_sha256=genesis,
            head_sha256=genesis,
        )

    lines = raw.splitlines()
    if len(lines) > max_entries:
        raise LedgerError(f"Ledger entry count exceeds max_ledger_entries ({max_entries})")

    for expected_index, line in enumerate(lines):
        if len(line.encode("utf-8")) > max_entry_bytes:
            raise LedgerError(
                f"Ledger line {expected_index} exceeds max_entry_bytes ({max_entry_bytes})"
            )
        try:
            record = loads_strict_json(line)
        except CanonicalJsonError as exc:
            raise LedgerError(f"Line {expected_index} failed strict JSON parse: {exc}") from exc
        if not isinstance(record, dict):
            raise LedgerError(f"Line {expected_index} must be a JSON object")
        expected_keys = {"entry_sha256", "index", "payload", "previous_sha256"}
        if set(record.keys()) != expected_keys:
            raise LedgerError(f"Line {expected_index} has unexpected keys: {sorted(record.keys())}")
        if line != canonical_json(record):
            raise LedgerError(f"Line {expected_index} is not in canonical JSON form")
        idx = record["index"]
        if isinstance(idx, bool) or not isinstance(idx, int) or idx != expected_index:
            raise LedgerError(f"Line {expected_index} index mismatch: got {idx!r}")
        prev = record["previous_sha256"]
        if prev != expected_prev:
            raise LedgerError(
                f"Line {expected_index} previous_sha256 mismatch: expected {expected_prev}, got {prev!r}"
            )
        recomputed = _compute_entry_digest(expected_index, expected_prev, record["payload"])
        if record["entry_sha256"] != recomputed:
            raise LedgerError(f"Line {expected_index} entry_sha256 mismatch")
        expected_prev = recomputed
        entries.append(record)

    return entries, LedgerVerification(
        valid=True,
        path=str(target),
        entry_count=len(entries),
        genesis_previous_sha256=genesis,
        head_sha256=expected_prev,
    )


def init_ledger(
    path: str | Path,
    *,
    grid: Optional[NodeGrid] = None,
    regime: Optional[str] = None,
) -> LedgerVerification:
    """Create a new empty ledger file using O_EXCL and O_NOFOLLOW."""
    active_grid = _resolve_grid(grid)
    target = Path(path)
    _ensure_no_symlink_target(target)
    target.parent.mkdir(parents=True, exist_ok=True)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(target, flags, _owner_rw_mode())
    except FileExistsError as exc:
        raise LedgerError(f"Ledger file already exists: {target}") from exc
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise LedgerError(f"Refusing symlink ledger path: {target}") from exc
        raise LedgerError(f"Failed to initialize ledger: {target}: {exc}") from exc
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise LedgerError(f"Initialized ledger failed link-safety check: {target}")
        os.fsync(fd)
    finally:
        os.close(fd)
    fsync_dir(target.parent)
    genesis = _genesis_hash(active_grid, regime)
    return LedgerVerification(
        valid=True,
        path=str(target),
        entry_count=0,
        genesis_previous_sha256=genesis,
        head_sha256=genesis,
    )


def append_entry(
    path: str | Path,
    payload: Any,
    *,
    grid: Optional[NodeGrid] = None,
    regime: Optional[str] = None,
) -> Dict[str, Any]:
    """Verify existing chain, append one canonical hash-chained entry, and atomically replace."""
    active_grid = _resolve_grid(grid)
    resolved = active_grid.resolve(regime)
    max_entries = int(resolved["max_ledger_entries"])
    max_entry_bytes = int(resolved["max_entry_bytes"])
    token_bytes = int(resolved["lease_token_bytes"])
    target = Path(path)

    try:
        normalized_payload = loads_strict_json(canonical_json(payload))
    except CanonicalJsonError as exc:
        raise LedgerError(f"Payload is not strictly JSON-serializable: {exc}") from exc

    with _exclusive_ledger_lock(target):
        existing_raw = ""
        if os.path.lexists(target):
            existing_raw = _read_text_safe(target)
        entries, verification = _parse_and_verify_text(
            existing_raw,
            target,
            grid=active_grid,
            regime=regime,
        )
        if len(entries) >= max_entries:
            raise LedgerError(f"Ledger reached max_ledger_entries ({max_entries})")

        next_index = len(entries)
        prev_hash = verification.head_sha256
        entry_hash = _compute_entry_digest(next_index, prev_hash, normalized_payload)
        entry = {
            "entry_sha256": entry_hash,
            "index": next_index,
            "payload": normalized_payload,
            "previous_sha256": prev_hash,
        }
        encoded_line = canonical_json(entry)
        if len(encoded_line.encode("utf-8")) > max_entry_bytes:
            raise LedgerError(f"Encoded entry exceeds max_entry_bytes ({max_entry_bytes})")

        if existing_raw and not existing_raw.endswith("\n"):
            new_raw = existing_raw + "\n" + encoded_line + "\n"
        else:
            new_raw = existing_raw + encoded_line + "\n"
        _atomic_write_safe(target, new_raw, token_bytes)
        return entry


def read_entries(
    path: str | Path,
    *,
    grid: Optional[NodeGrid] = None,
    regime: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """Safely read and verify all entries from a canonical hash-chained JSONL ledger."""
    active_grid = _resolve_grid(grid)
    target = Path(path)
    raw = _read_text_safe(target)
    entries, _ = _parse_and_verify_text(raw, target, grid=active_grid, regime=regime)
    return entries


def verify_ledger(
    path: str | Path,
    *,
    grid: Optional[NodeGrid] = None,
    regime: Optional[str] = None,
) -> LedgerVerification:
    """Verify link safety, strict JSON, canonical formatting, and hash-chain continuity."""
    active_grid = _resolve_grid(grid)
    target = Path(path)
    raw = _read_text_safe(target)
    _, verification = _parse_and_verify_text(raw, target, grid=active_grid, regime=regime)
    return verification
