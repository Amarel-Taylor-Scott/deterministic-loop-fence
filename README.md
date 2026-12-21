# deterministic-loop-fence

Pure-stdlib Python 3.10+ toolkit implementing six reusable deterministic harness safety primitives governed by a declarative Configuration Settings Grid (`config/loop_fence_grid.json`).

## Primitives

| Module | Capability | Key Guarantee |
| --- | --- | --- |
| `action_fence.py` | Canonical `(capability_ref, sorted JSON args)` SHA-256 fence | Blocks repeated identical failures after `identical_failures_before_fence`, clears on success, attaches last typed rejection |
| `rejections.py` | Closed 6-code typed rejection vocabulary and exception walker | Enforces closed codes, caps `admitted_values` with `total` and `truncated`, walks `__cause__`/`__context__` via `root_cause()` |
| `credential_leases.py` | Value-less opaque `Lease` broker | Never stores or returns secret values (`value_included: False`); enforces `read`/`write`/`act` scopes, expiry, `use_ceiling`, live-lease cap, and parent-ref revocation |
| `durable_ledger.py` | Hash-chained canonical JSONL ledger | Refuses symlinks (`O_NOFOLLOW`/`O_EXCL`), hardlinks (`st_nlink != 1`), and duplicate JSON keys; chains `previous_sha256` with atomic rename and `fsync_dir` |
| `mutant_protocol.py` | Closed 4-record cross-linked bundle protocol | Enforces exact set (`scenario`, `reference_observation`, `known_wrong_counterpart`, `case_work_proposal`), canonical output contrast, and `effects_authorized: []` |
| `check_tamper_guard.py` | Pre-apply diff and path tamper guard | Inspects unified diffs (including renames, copies, deletions) and paths to block edits to protected test, gate, and grader files before apply |
| `merkle_tiles.py` | Pure-stdlib Tessera-style static Merkle tile checkpoints and RFC 6962 proofs | Builds `0x00`/`0x01` domain-separated SHA-256 Merkle trees, exports static `tile/<level>/<idx>[.p/<w>].json` checkpoints, and verifies inclusion and append-only consistency proofs with zero external dependencies |

## Install

```bash
python3 -m pip install --no-build-isolation --no-deps -e .
```

## CLI Quickstart

```bash
deterministic-loop-fence grid-status --format json
deterministic-loop-fence action-digest --capability tool.fetch --args '{"b":2,"a":1}'
deterministic-loop-fence ledger-init --path /tmp/run.ledger.jsonl
deterministic-loop-fence ledger-append --path /tmp/run.ledger.jsonl --payload '{"step":1}'
deterministic-loop-fence ledger-verify --path /tmp/run.ledger.jsonl
deterministic-loop-fence mutant-verify --bundle /tmp/bundle.json
deterministic-loop-fence tamper-check --diff /tmp/patch.diff
deterministic-loop-fence merkle-checkpoint --ledger /tmp/run.ledger.jsonl --out-dir /tmp/tiles --out-bundle /tmp/bundle.json
deterministic-loop-fence merkle-verify --bundle /tmp/bundle.json --ledger /tmp/run.ledger.jsonl
deterministic-loop-fence conformance-check --root .
```

## Configuration Grid

All numeric thresholds, caps, TTL bounds, protected path rules, closed vocabularies, and conformance gate tokens live in `config/loop_fence_grid.json` (overridable via `DETERMINISTIC_LOOP_FENCE_GRID`).

Operational modules under `src/deterministic_loop_fence/` contain zero hardcoded numeric literals outside canonical identities `{0, 1, -1, 0.0, 1.0}`, enforced mechanically by `ZeroHardcodedValuesAstGate`.

## Verification

```bash
PYTHONPATH=src python3 -m pytest -q
```

## License

MIT License. See [LICENSE](LICENSE).
