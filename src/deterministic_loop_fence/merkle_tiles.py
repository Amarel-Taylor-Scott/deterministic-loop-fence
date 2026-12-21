"""Pure-stdlib Tessera-style static Merkle tile checkpoints with RFC 6962 domain separation."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

from .canonical import canonical_json
from .durable_ledger import LedgerError, read_entries
from .grid_runtime import NodeGrid, load_default_grid


class MerkleTileError(ValueError):
    """Raised when static Merkle tile construction or proof inputs are invalid."""


@dataclass(frozen=True)
class StaticMerkleTree:
    """Immutable RFC 6962 append-only Merkle tree snapshot."""

    algorithm: str
    tree_size: int
    root: str
    root_bytes: bytes
    leaf_hashes: Tuple[bytes, ...]
    levels: Tuple[Tuple[bytes, ...], ...]


def _resolve_context(
    grid: Optional[NodeGrid],
    regime: Optional[str],
) -> Tuple[NodeGrid, Dict[str, Any], Dict[str, Any]]:
    active_grid = load_default_grid() if grid is None else grid
    resolved = active_grid.resolve(regime)
    merkle_cfg = active_grid.merkle_config()
    return active_grid, resolved, merkle_cfg


def _is_strict_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _sha256_raw(payload: bytes) -> bytes:
    return hashlib.sha256(payload).digest()


def _hash_leaf(data: bytes, merkle_cfg: Mapping[str, Any]) -> bytes:
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise MerkleTileError(f"Leaf data must be bytes-like, got {type(data).__name__}")
    prefix = bytes.fromhex(str(merkle_cfg["leaf_prefix_hex"]))
    return _sha256_raw(prefix + bytes(data))


def _hash_node(left: bytes, right: bytes, merkle_cfg: Mapping[str, Any]) -> bytes:
    prefix = bytes.fromhex(str(merkle_cfg["node_prefix_hex"]))
    return _sha256_raw(prefix + left + right)


def _empty_root_bytes(merkle_cfg: Mapping[str, Any]) -> bytes:
    payload = bytes.fromhex(str(merkle_cfg["empty_payload_hex"]))
    return _sha256_raw(payload)


def _largest_power_of_two_less_than(n: int) -> int:
    return 1 << ((n - 1).bit_length() - 1)


def _is_power_of_two(n: int) -> bool:
    return n > 0 and (n & (n - 1)) == 0


def _format_tagged_root(alg: str, digest_bytes: bytes) -> str:
    return f"{alg}:{digest_bytes.hex()}"


def _parse_tagged_root(
    tagged: Any,
    expected_alg: str,
    hex_len: int,
    allowed_hex: str,
) -> Optional[bytes]:
    if not isinstance(tagged, str) or ":" not in tagged:
        return None
    alg, digest_hex = tagged.split(":", 1)
    if alg != expected_alg or len(digest_hex) != hex_len:
        return None
    allowed = set(allowed_hex)
    if any(ch not in allowed for ch in digest_hex):
        return None
    return bytes.fromhex(digest_hex)


def _validate_hex_digest(value: Any, hex_len: int, allowed_hex: str) -> Optional[bytes]:
    if not isinstance(value, str) or len(value) != hex_len:
        return None
    allowed = set(allowed_hex)
    if any(ch not in allowed for ch in value):
        return None
    return bytes.fromhex(value)


def _bag_peaks(
    levels: Sequence[Sequence[bytes]],
    merkle_cfg: Mapping[str, Any],
) -> bytes:
    peaks = [level[-1] for level in levels if (len(level) & 1) == 1]
    if not peaks:
        return _empty_root_bytes(merkle_cfg)
    acc = peaks[0]
    for peak in peaks[1:]:
        acc = _hash_node(peak, acc, merkle_cfg)
    return acc


def build_static_merkle_tree(
    leaves: Sequence[bytes],
    *,
    grid: Optional[NodeGrid] = None,
    regime: Optional[str] = None,
) -> StaticMerkleTree:
    """Build an append-only RFC 6962 domain-separated SHA-256 Merkle tree."""
    _, _, merkle_cfg = _resolve_context(grid, regime)
    alg = str(merkle_cfg["digest_algorithm"])
    if not isinstance(leaves, Sequence) or isinstance(leaves, (bytes, bytearray, str)):
        raise MerkleTileError("leaves must be a sequence of bytes objects")
    size = len(leaves)
    if size == 0:
        empty_digest = _empty_root_bytes(merkle_cfg)
        return StaticMerkleTree(
            algorithm=alg,
            tree_size=0,
            root=_format_tagged_root(alg, empty_digest),
            root_bytes=empty_digest,
            leaf_hashes=(),
            levels=(),
        )

    leaf_hashes = tuple(_hash_leaf(item, merkle_cfg) for item in leaves)
    levels: List[Tuple[bytes, ...]] = [leaf_hashes]
    step = int(merkle_cfg["binary_radix"])
    current = leaf_hashes
    while len(current) > 1:
        pair_count = len(current) // step
        next_level = tuple(
            _hash_node(current[idx * step], current[idx * step + 1], merkle_cfg)
            for idx in range(pair_count)
        )
        levels.append(next_level)
        current = next_level

    root_bytes = _bag_peaks(levels, merkle_cfg)
    return StaticMerkleTree(
        algorithm=alg,
        tree_size=size,
        root=_format_tagged_root(alg, root_bytes),
        root_bytes=root_bytes,
        leaf_hashes=leaf_hashes,
        levels=tuple(levels),
    )


def compute_merkle_root(
    leaves: Sequence[bytes],
    *,
    grid: Optional[NodeGrid] = None,
    regime: Optional[str] = None,
) -> str:
    """Compute the tagged RFC 6962 SHA-256 Merkle root digest for leaves."""
    return build_static_merkle_tree(leaves, grid=grid, regime=regime).root


def _subtree_hash(
    leaf_hashes: Sequence[bytes],
    start: int,
    end: int,
    merkle_cfg: Mapping[str, Any],
) -> bytes:
    span = end - start
    if span == 0:
        return _empty_root_bytes(merkle_cfg)
    if span == 1:
        return leaf_hashes[start]
    split = _largest_power_of_two_less_than(span)
    left = _subtree_hash(leaf_hashes, start, start + split, merkle_cfg)
    right = _subtree_hash(leaf_hashes, start + split, end, merkle_cfg)
    return _hash_node(left, right, merkle_cfg)


def _inclusion_path(
    leaf_hashes: Sequence[bytes],
    leaf_index: int,
    start: int,
    end: int,
    merkle_cfg: Mapping[str, Any],
) -> List[bytes]:
    span = end - start
    if span <= 1:
        return []
    split = _largest_power_of_two_less_than(span)
    if leaf_index < split:
        path = _inclusion_path(leaf_hashes, leaf_index, start, start + split, merkle_cfg)
        path.append(_subtree_hash(leaf_hashes, start + split, end, merkle_cfg))
        return path
    path = _inclusion_path(leaf_hashes, leaf_index - split, start + split, end, merkle_cfg)
    path.append(_subtree_hash(leaf_hashes, start, start + split, merkle_cfg))
    return path


def generate_inclusion_proof(
    leaves: Sequence[bytes],
    leaf_index: int,
    *,
    grid: Optional[NodeGrid] = None,
    regime: Optional[str] = None,
) -> Dict[str, Any]:
    """Generate a verifiable RFC 6962 Merkle inclusion proof for leaf_index."""
    active_grid, resolved, merkle_cfg = _resolve_context(grid, regime)
    tree = build_static_merkle_tree(leaves, grid=active_grid, regime=regime)
    if not _is_strict_int(leaf_index) or leaf_index < 0 or leaf_index >= tree.tree_size:
        raise MerkleTileError(
            f"leaf_index {leaf_index!r} out of range for tree_size={tree.tree_size}"
        )
    path = _inclusion_path(tree.leaf_hashes, leaf_index, 0, tree.tree_size, merkle_cfg)
    max_steps = int(resolved["merkle_max_proof_steps"])
    if len(path) > max_steps:
        raise MerkleTileError("Inclusion proof exceeds configured merkle_max_proof_steps")
    return {
        "schema_id": str(merkle_cfg["inclusion_proof_schema_id"]),
        "algorithm": tree.algorithm,
        "tree_size": tree.tree_size,
        "leaf_index": leaf_index,
        "leaf_hash": tree.leaf_hashes[leaf_index].hex(),
        "root": tree.root,
        "proof_hashes": [node.hex() for node in path],
    }


def verify_inclusion_proof(
    leaf_data: bytes,
    proof: Mapping[str, Any],
    *,
    expected_root: Optional[str] = None,
    grid: Optional[NodeGrid] = None,
    regime: Optional[str] = None,
) -> bool:
    """Verify an RFC 6962 domain-separated Merkle inclusion proof."""
    _, resolved, merkle_cfg = _resolve_context(grid, regime)
    if not isinstance(proof, Mapping):
        return False
    alg = str(merkle_cfg["digest_algorithm"])
    hex_len = int(resolved["sha256_hex_length"])
    allowed_hex = str(merkle_cfg["lowercase_hex_chars"])
    max_steps = int(resolved["merkle_max_proof_steps"])

    proof_root_bytes = _parse_tagged_root(proof.get("root"), alg, hex_len, allowed_hex)
    if proof_root_bytes is None:
        return False
    declared_alg = proof.get("algorithm")
    if declared_alg is not None and declared_alg != alg:
        return False
    tree_size = proof.get("tree_size")
    leaf_index = proof.get("leaf_index")
    proof_hashes_raw = proof.get("proof_hashes")
    if (
        not _is_strict_int(tree_size)
        or not _is_strict_int(leaf_index)
        or not isinstance(proof_hashes_raw, list)
    ):
        return False
    if tree_size <= 0 or leaf_index < 0 or leaf_index >= tree_size:
        return False
    if len(proof_hashes_raw) > max_steps:
        return False

    proof_nodes: List[bytes] = []
    for entry in proof_hashes_raw:
        decoded = _validate_hex_digest(entry, hex_len, allowed_hex)
        if decoded is None:
            return False
        proof_nodes.append(decoded)

    try:
        computed_leaf = _hash_leaf(leaf_data, merkle_cfg)
    except MerkleTileError:
        return False
    declared_leaf = proof.get("leaf_hash")
    if declared_leaf is not None:
        decoded_leaf = _validate_hex_digest(declared_leaf, hex_len, allowed_hex)
        if decoded_leaf is None or not hmac.compare_digest(decoded_leaf, computed_leaf):
            return False

    fn = leaf_index
    sn = tree_size - 1
    current = computed_leaf
    for sibling in proof_nodes:
        if sn == 0:
            return False
        if (fn & 1) == 1 or fn == sn:
            current = _hash_node(sibling, current, merkle_cfg)
            while (fn & 1) == 0 and fn != 0:
                fn >>= 1
                sn >>= 1
        else:
            current = _hash_node(current, sibling, merkle_cfg)
        fn >>= 1
        sn >>= 1
    if sn != 0:
        return False

    if not hmac.compare_digest(current, proof_root_bytes):
        return False
    if expected_root is not None:
        expected_bytes = _parse_tagged_root(expected_root, alg, hex_len, allowed_hex)
        if expected_bytes is None:
            return False
        return hmac.compare_digest(current, expected_bytes)
    return True


def _consistency_subproof(
    leaf_hashes: Sequence[bytes],
    first_size: int,
    start: int,
    end: int,
    include_subtree_root: bool,
    merkle_cfg: Mapping[str, Any],
) -> List[bytes]:
    span = end - start
    if first_size == span:
        if include_subtree_root:
            return []
        return [_subtree_hash(leaf_hashes, start, end, merkle_cfg)]
    split = _largest_power_of_two_less_than(span)
    if first_size <= split:
        path = _consistency_subproof(
            leaf_hashes,
            first_size,
            start,
            start + split,
            include_subtree_root,
            merkle_cfg,
        )
        path.append(_subtree_hash(leaf_hashes, start + split, end, merkle_cfg))
        return path
    path = _consistency_subproof(
        leaf_hashes,
        first_size - split,
        start + split,
        end,
        False,
        merkle_cfg,
    )
    path.append(_subtree_hash(leaf_hashes, start, start + split, merkle_cfg))
    return path


def generate_consistency_proof(
    leaves: Sequence[bytes],
    first_size: int,
    second_size: Optional[int] = None,
    *,
    grid: Optional[NodeGrid] = None,
    regime: Optional[str] = None,
) -> Dict[str, Any]:
    """Generate an RFC 6962 append-only consistency proof from first_size to second_size."""
    active_grid, resolved, merkle_cfg = _resolve_context(grid, regime)
    if not isinstance(leaves, Sequence) or isinstance(leaves, (bytes, bytearray, str)):
        raise MerkleTileError("leaves must be a sequence of bytes objects")
    target_size = len(leaves) if second_size is None else second_size
    if not _is_strict_int(first_size) or not _is_strict_int(target_size):
        raise MerkleTileError("first_size and second_size must be integers")
    if first_size < 0 or target_size < first_size or target_size > len(leaves):
        raise MerkleTileError(
            f"Invalid consistency sizes: first_size={first_size}, second_size={target_size}, available={len(leaves)}"
        )

    first_tree = build_static_merkle_tree(leaves[:first_size], grid=active_grid, regime=regime)
    second_tree = build_static_merkle_tree(leaves[:target_size], grid=active_grid, regime=regime)
    if first_size == 0 or first_size == target_size:
        proof_nodes: List[bytes] = []
    else:
        proof_nodes = _consistency_subproof(
            second_tree.leaf_hashes,
            first_size,
            0,
            target_size,
            True,
            merkle_cfg,
        )
    max_steps = int(resolved["merkle_max_proof_steps"])
    if len(proof_nodes) > max_steps:
        raise MerkleTileError("Consistency proof exceeds configured merkle_max_proof_steps")
    return {
        "schema_id": str(merkle_cfg["consistency_proof_schema_id"]),
        "algorithm": second_tree.algorithm,
        "first_size": first_size,
        "second_size": target_size,
        "first_root": first_tree.root,
        "second_root": second_tree.root,
        "proof_hashes": [node.hex() for node in proof_nodes],
    }


def verify_consistency_proof(
    proof: Mapping[str, Any],
    *,
    expected_first_root: Optional[str] = None,
    expected_second_root: Optional[str] = None,
    grid: Optional[NodeGrid] = None,
    regime: Optional[str] = None,
) -> bool:
    """Verify an RFC 6962 append-only consistency proof."""
    _, resolved, merkle_cfg = _resolve_context(grid, regime)
    if not isinstance(proof, Mapping):
        return False
    alg = str(merkle_cfg["digest_algorithm"])
    hex_len = int(resolved["sha256_hex_length"])
    allowed_hex = str(merkle_cfg["lowercase_hex_chars"])
    max_steps = int(resolved["merkle_max_proof_steps"])

    first_size = proof.get("first_size")
    second_size = proof.get("second_size")
    proof_hashes_raw = proof.get("proof_hashes")
    if (
        not _is_strict_int(first_size)
        or not _is_strict_int(second_size)
        or not isinstance(proof_hashes_raw, list)
    ):
        return False
    if first_size < 0 or second_size < first_size or len(proof_hashes_raw) > max_steps:
        return False

    declared_alg = proof.get("algorithm")
    if declared_alg is not None and declared_alg != alg:
        return False

    first_bytes = _parse_tagged_root(proof.get("first_root"), alg, hex_len, allowed_hex)
    second_bytes = _parse_tagged_root(proof.get("second_root"), alg, hex_len, allowed_hex)
    if first_bytes is None or second_bytes is None:
        return False

    if expected_first_root is not None:
        exp_first = _parse_tagged_root(expected_first_root, alg, hex_len, allowed_hex)
        if exp_first is None or not hmac.compare_digest(first_bytes, exp_first):
            return False
    if expected_second_root is not None:
        exp_second = _parse_tagged_root(expected_second_root, alg, hex_len, allowed_hex)
        if exp_second is None or not hmac.compare_digest(second_bytes, exp_second):
            return False

    if first_size == 0:
        if proof_hashes_raw:
            return False
        return hmac.compare_digest(first_bytes, _empty_root_bytes(merkle_cfg))
    if first_size == second_size:
        if proof_hashes_raw:
            return False
        return hmac.compare_digest(first_bytes, second_bytes)
    if not proof_hashes_raw:
        return False

    nodes: List[bytes] = []
    for entry in proof_hashes_raw:
        decoded = _validate_hex_digest(entry, hex_len, allowed_hex)
        if decoded is None:
            return False
        nodes.append(decoded)

    if _is_power_of_two(first_size):
        nodes.insert(0, first_bytes)

    fn = first_size - 1
    sn = second_size - 1
    while (fn & 1) == 1:
        fn >>= 1
        sn >>= 1

    fr = nodes[0]
    sr = nodes[0]
    for sibling in nodes[1:]:
        if sn == 0:
            return False
        if (fn & 1) == 1 or fn == sn:
            fr = _hash_node(sibling, fr, merkle_cfg)
            sr = _hash_node(sibling, sr, merkle_cfg)
            while (fn & 1) == 0 and fn != 0:
                fn >>= 1
                sn >>= 1
        else:
            sr = _hash_node(sr, sibling, merkle_cfg)
        fn >>= 1
        sn >>= 1

    return (
        sn == 0
        and hmac.compare_digest(fr, first_bytes)
        and hmac.compare_digest(sr, second_bytes)
    )


def _tile_relpath(
    tile_level: int,
    tile_index: int,
    width: int,
    full_width: int,
    merkle_cfg: Mapping[str, Any],
) -> str:
    prefix = str(merkle_cfg["tile_dir_prefix"])
    pad = int(merkle_cfg["tile_index_pad_digits"])
    ext = str(merkle_cfg["tile_extension"])
    partial_marker = str(merkle_cfg["tile_partial_marker"])
    padded_idx = str(tile_index).zfill(pad)
    if width < full_width:
        return f"{prefix}/{tile_level}/{padded_idx}{partial_marker}/{width}{ext}"
    return f"{prefix}/{tile_level}/{padded_idx}{ext}"


def export_static_tile_checkpoint(
    leaves: Sequence[bytes],
    *,
    origin: Optional[str] = None,
    tile_height: Optional[int] = None,
    out_dir: Optional[str | Path] = None,
    grid: Optional[NodeGrid] = None,
    regime: Optional[str] = None,
) -> Dict[str, Any]:
    """Export a Tessera-style static append-only Merkle tile checkpoint bundle."""
    active_grid, resolved, merkle_cfg = _resolve_context(grid, regime)
    effective_origin = str(merkle_cfg["default_origin"]) if origin is None else str(origin).strip()
    if not effective_origin or "\n" in effective_origin:
        raise MerkleTileError("origin must be a non-empty single-line string")
    effective_tile_height = (
        int(resolved["merkle_tile_height"]) if tile_height is None else int(tile_height)
    )
    active_grid.bounds("merkle_tile_height").validate_value(effective_tile_height)

    tree = build_static_merkle_tree(leaves, grid=active_grid, regime=regime)
    tile_width = 1 << effective_tile_height
    tiles: Dict[str, Dict[str, Any]] = {}

    if tree.tree_size > 0:
        tile_level = 0
        while True:
            node_level = tile_level * effective_tile_height
            if node_level >= len(tree.levels):
                break
            level_nodes = tree.levels[node_level]
            tile_count = (len(level_nodes) + tile_width - 1) // tile_width
            for tile_index in range(tile_count):
                start = tile_index * tile_width
                end = min(start + tile_width, len(level_nodes))
                segment = level_nodes[start:end]
                width = len(segment)
                relpath = _tile_relpath(tile_level, tile_index, width, tile_width, merkle_cfg)
                tiles[relpath] = {
                    "level": tile_level,
                    "node_level": node_level,
                    "index": tile_index,
                    "width": width,
                    "is_partial": width < tile_width,
                    "hashes": [node.hex() for node in segment],
                }
            tile_level += 1

    root_b64 = base64.b64encode(tree.root_bytes).decode("ascii")
    checkpoint_text = f"{effective_origin}\n{tree.tree_size}\n{root_b64}\n"
    checkpoint_obj = {
        "schema_id": str(merkle_cfg["checkpoint_schema_id"]),
        "origin": effective_origin,
        "algorithm": tree.algorithm,
        "tree_size": tree.tree_size,
        "root": tree.root,
        "root_hash_hex": tree.root_bytes.hex(),
        "root_hash_b64": root_b64,
        "tile_height": effective_tile_height,
        "tile_width": tile_width,
    }
    bundle = {
        "schema_id": str(merkle_cfg["bundle_schema_id"]),
        "checkpoint": checkpoint_obj,
        "checkpoint_text": checkpoint_text,
        "tiles": tiles,
    }

    if out_dir is not None:
        base = Path(out_dir).expanduser().resolve()
        base.mkdir(parents=True, exist_ok=True)
        indent = int(resolved["json_indent"])
        ckpt_json = base / str(merkle_cfg["checkpoint_filename"])
        ckpt_txt = base / str(merkle_cfg["checkpoint_text_filename"])
        ckpt_json.write_text(
            json.dumps(checkpoint_obj, indent=indent, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        ckpt_txt.write_text(checkpoint_text, encoding="utf-8")
        for relpath, tile_obj in tiles.items():
            dest = (base / relpath).resolve()
            if base not in dest.parents:
                raise MerkleTileError(f"Tile path escapes output directory: {relpath}")
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_text(
                json.dumps(tile_obj, indent=indent, sort_keys=True) + "\n",
                encoding="utf-8",
            )

    return bundle


def verify_static_tile_checkpoint(
    bundle: Mapping[str, Any],
    *,
    expected_origin: Optional[str] = None,
    grid: Optional[NodeGrid] = None,
    regime: Optional[str] = None,
) -> bool:
    """Recompute the RFC 6962 Merkle root from exported Tessera tiles and verify integrity."""
    active_grid, resolved, merkle_cfg = _resolve_context(grid, regime)
    if not isinstance(bundle, Mapping):
        return False
    checkpoint = bundle.get("checkpoint")
    tiles = bundle.get("tiles")
    if not isinstance(checkpoint, Mapping) or not isinstance(tiles, Mapping):
        return False

    origin = checkpoint.get("origin")
    tree_size = checkpoint.get("tree_size")
    root_raw = checkpoint.get("root")
    tile_height = checkpoint.get("tile_height")
    if (
        not isinstance(origin, str)
        or not origin
        or not _is_strict_int(tree_size)
        or tree_size < 0
        or not isinstance(root_raw, str)
        or not _is_strict_int(tile_height)
    ):
        return False

    if expected_origin is not None and bool(resolved["merkle_require_origin_match"]):
        if origin != expected_origin:
            return False

    try:
        active_grid.bounds("merkle_tile_height").validate_value(tile_height)
    except ValueError:
        return False

    alg = str(merkle_cfg["digest_algorithm"])
    hex_len = int(resolved["sha256_hex_length"])
    allowed_hex = str(merkle_cfg["lowercase_hex_chars"])
    declared_alg = checkpoint.get("algorithm")
    if declared_alg is not None and declared_alg != alg:
        return False
    expected_root_bytes = _parse_tagged_root(root_raw, alg, hex_len, allowed_hex)
    if expected_root_bytes is None:
        return False

    if tree_size == 0:
        if tiles:
            return False
        return hmac.compare_digest(expected_root_bytes, _empty_root_bytes(merkle_cfg))

    tile_width = 1 << tile_height
    base_tile_count = (tree_size + tile_width - 1) // tile_width
    expected_tile_paths = set()
    leaf_hashes: List[bytes] = []
    for tile_index in range(base_tile_count):
        expected_width = min(tile_width, tree_size - tile_index * tile_width)
        relpath = _tile_relpath(0, tile_index, expected_width, tile_width, merkle_cfg)
        expected_tile_paths.add(relpath)
        tile_obj = tiles.get(relpath)
        if not isinstance(tile_obj, Mapping):
            return False
        raw_hashes = tile_obj.get("hashes")
        if not isinstance(raw_hashes, list) or len(raw_hashes) != expected_width:
            return False
        for item in raw_hashes:
            decoded = _validate_hex_digest(item, hex_len, allowed_hex)
            if decoded is None:
                return False
            leaf_hashes.append(decoded)

    if len(leaf_hashes) != tree_size:
        return False

    levels: List[Tuple[bytes, ...]] = [tuple(leaf_hashes)]
    step = int(merkle_cfg["binary_radix"])
    current = levels[0]
    while len(current) > 1:
        pair_count = len(current) // step
        next_level = tuple(
            _hash_node(current[idx * step], current[idx * step + 1], merkle_cfg)
            for idx in range(pair_count)
        )
        levels.append(next_level)
        current = next_level

    tile_level = 1
    while True:
        node_level = tile_level * tile_height
        if node_level >= len(levels):
            break
        level_nodes = levels[node_level]
        tile_count = (len(level_nodes) + tile_width - 1) // tile_width
        for tile_index in range(tile_count):
            start = tile_index * tile_width
            expected_width = min(tile_width, len(level_nodes) - start)
            relpath = _tile_relpath(tile_level, tile_index, expected_width, tile_width, merkle_cfg)
            expected_tile_paths.add(relpath)
            tile_obj = tiles.get(relpath)
            if not isinstance(tile_obj, Mapping):
                return False
            raw_hashes = tile_obj.get("hashes")
            if not isinstance(raw_hashes, list) or len(raw_hashes) != expected_width:
                return False
            for offset, item in enumerate(raw_hashes):
                decoded = _validate_hex_digest(item, hex_len, allowed_hex)
                if decoded is None or not hmac.compare_digest(decoded, level_nodes[start + offset]):
                    return False
        tile_level += 1

    if set(tiles.keys()) != expected_tile_paths:
        return False

    recomputed = _bag_peaks(levels, merkle_cfg)
    return hmac.compare_digest(recomputed, expected_root_bytes)


def _encode_ledger_leaves(entries: Sequence[Mapping[str, Any]]) -> List[bytes]:
    return [canonical_json(dict(entry)).encode("utf-8") for entry in entries]


def export_ledger_static_checkpoint(
    ledger_path: str | Path,
    *,
    origin: Optional[str] = None,
    tile_height: Optional[int] = None,
    out_dir: Optional[str | Path] = None,
    grid: Optional[NodeGrid] = None,
    regime: Optional[str] = None,
) -> Dict[str, Any]:
    """Verify a JSONL ledger and export a pure-stdlib static Merkle tile checkpoint."""
    entries = read_entries(ledger_path, grid=grid, regime=regime)
    leaves = _encode_ledger_leaves(entries)
    return export_static_tile_checkpoint(
        leaves,
        origin=origin,
        tile_height=tile_height,
        out_dir=out_dir,
        grid=grid,
        regime=regime,
    )


def verify_ledger_static_checkpoint(
    bundle: Mapping[str, Any],
    *,
    ledger_path: Optional[str | Path] = None,
    expected_origin: Optional[str] = None,
    grid: Optional[NodeGrid] = None,
    regime: Optional[str] = None,
) -> bool:
    """Verify a pure-stdlib static Merkle tile bundle and optional JSONL ledger cross-check."""
    if not verify_static_tile_checkpoint(
        bundle,
        expected_origin=expected_origin,
        grid=grid,
        regime=regime,
    ):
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
    if (
        not _is_strict_int(expected_size)
        or len(entries) != expected_size
        or not isinstance(expected_root, str)
    ):
        return False
    recomputed_root = compute_merkle_root(
        _encode_ledger_leaves(entries),
        grid=grid,
        regime=regime,
    )
    return hmac.compare_digest(recomputed_root, expected_root)
