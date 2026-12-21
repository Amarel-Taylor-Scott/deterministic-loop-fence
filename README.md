# deterministic-loop-fence

Pure-stdlib Python 3.10+ toolkit implementing deterministic agent harness and Computer-Use loop safety primitives governed by a declarative Configuration Settings Grid (`config/loop_fence_grid.json`), with continuous `0-100` analog loop-safety confidence scoring (`70/100` default usable floor) and tamper-evident **RFC 8785 JCS SHA-256 receipts**.

## Primitives (`v0.2.0`)

| Module | Capability | Key Guarantee |
| --- | --- | --- |
| `computer_use_fence.py` | Computer-Use repeated-click, stall-frame, and oscillation loop fence | Scores `0-100` loop-safety confidence (`70.0` default usable floor, `80.0` strict), fences repeated SoM/coordinate clicks and frozen frame hashes, fails closed to `halt_for_operator_handoff` on CAPTCHA/MFA/pause/stale fencing tokens, and seals RFC 8785 JCS receipts |
| `jcs.py` | Pure-stdlib RFC 8785 JCS canonicalizer & SHA-256 verifier | UTF-16 code-unit key sorting, ECMAScript number formatting, constant-time `verify_jcs_receipt()` |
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

## Computer-Use Loop Fencing Quickstart

```python
from deterministic_loop_fence import (
    evaluate_computer_use_episode,
    verify_computer_use_fence_receipt,
)

events = [
    {"action": "click", "som_mark_id": "12", "frame_sha256": "aaaa", "url": "https://app.example/form"},
    {"action": "click", "som_mark_id": "12", "frame_sha256": "aaaa", "url": "https://app.example/form"},
    {"action": "click", "som_mark_id": "12", "frame_sha256": "aaaa", "url": "https://app.example/form"},
]
receipt = evaluate_computer_use_episode(events)
assert receipt["repeated_click_fenced"] is True
assert receipt["stall_frame_fenced"] is True
assert receipt["fence_verdict"] == "fenced_loop_blocked"
assert receipt["usable_confidence_floor_0_100"] == 70.0
assert verify_computer_use_fence_receipt(receipt) is True
```

## CLI Quickstart

```bash
deterministic-loop-fence grid-status --format json
deterministic-loop-fence action-digest --capability tool.fetch --args '{"b":2,"a":1}'
deterministic-loop-fence cu-fence-eval --events /tmp/episode.json > /tmp/cu_receipt.json
deterministic-loop-fence cu-fence-verify --receipt /tmp/cu_receipt.json
deterministic-loop-fence ledger-init --path /tmp/run.ledger.jsonl
deterministic-loop-fence ledger-append --path /tmp/run.ledger.jsonl --payload '{"step":1}'
deterministic-loop-fence ledger-verify --path /tmp/run.ledger.jsonl
deterministic-loop-fence mutant-verify --bundle /tmp/bundle.json
deterministic-loop-fence tamper-check --diff /tmp/patch.diff
deterministic-loop-fence merkle-checkpoint --ledger /tmp/run.ledger.jsonl --out-dir /tmp/tiles --out-bundle /tmp/bundle.json
deterministic-loop-fence merkle-verify --bundle /tmp/bundle.json --ledger /tmp/run.ledger.jsonl
deterministic-loop-fence conformance-check --root .
```

## Configuration Grid & Mechanical Gates

All numeric thresholds, caps, TTL bounds, Computer-Use click/stall penalties, JCS limits, protected path rules, closed vocabularies, and conformance gate tokens live in `config/loop_fence_grid.json` (overridable via `DETERMINISTIC_LOOP_FENCE_GRID`).

Operational modules under `src/deterministic_loop_fence/` contain zero hardcoded numeric literals outside canonical identities `{0, 1, -1, 0.0, 1.0}`, enforced mechanically by `ZeroHardcodedValuesAstGate`.

## Verification

```bash
PYTHONPATH=src python3 -m pytest -q
```

## Ecosystem & Free Hosted Org Brain

- **Open-Core Analog Org Brain Generator:** [Amarel-Taylor-Scott/org-brain-generator](https://github.com/Amarel-Taylor-Scott/org-brain-generator)
- **Free Computer-Use Org Brain Overview:** [teleionlabs.com/computer-use](https://teleionlabs.com/computer-use)
- **Interactive Computer-Use Journey Studio Playground:** [amarel-taylor-scott.github.io/playgrounds/computer-use-journey-studio](https://amarel-taylor-scott.github.io/playgrounds/computer-use-journey-studio/)
- **Free One-Click Remote MCP Org Brain:** [app.teleionlabs.com/start](https://app.teleionlabs.com/start)
- **Reference Artifacts:** [SKILL.md](SKILL.md) | [llms.txt](llms.txt) | [ATTRIBUTION_AND_PRIOR_ART.md](ATTRIBUTION_AND_PRIOR_ART.md)

## License

MIT License. See [LICENSE](LICENSE).
