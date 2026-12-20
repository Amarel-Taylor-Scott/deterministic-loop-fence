---
name: deterministic-loop-fence
description: Pure-stdlib Python harness safety toolkit providing action fencing, closed-vocabulary typed rejections, value-less credential leases, safe JSONL ledgers, mutant bundles, and tamper guards.
---

# deterministic-loop-fence

Enforce six deterministic safety primitives governed by `config/loop_fence_grid.json` (overridable via `DETERMINISTIC_LOOP_FENCE_GRID`) with zero third-party runtime dependencies.

## Guardrails
- Never store or return secret values in `credential_leases.py` (`value_included: False`); enforce scopes, expiry, `use_ceiling`, live-lease caps, and parent revocation.
- Refuse symlinks (`O_NOFOLLOW`/`O_EXCL`), hardlinks (`st_nlink != 1`), and duplicate JSON keys in `durable_ledger.py`.
- Block edits to protected test, gate, and grader files via `check_tamper_guard.py` before applying diffs.
- Keep `src/deterministic_loop_fence/` free of numeric magic literals outside `{0, 1, -1, 0.0, 1.0}`, enforced by `ZeroHardcodedValuesAstGate`.

## Workflow
1. Install editable: `python3 -m pip install --no-build-isolation --no-deps -e .`.
2. Inspect grid settings or compute canonical action digests: `deterministic-loop-fence grid-status --format json` and `deterministic-loop-fence action-digest --capability tool.fetch --args '{"b":2,"a":1}'`.
3. Initialize, append, and verify a hash-chained ledger: `deterministic-loop-fence ledger-init --path /tmp/run.ledger.jsonl`, `ledger-append --path /tmp/run.ledger.jsonl --payload '{"step":1}'`, and `ledger-verify --path /tmp/run.ledger.jsonl`.
4. Verify a 4-record mutant bundle (`effects_authorized: []`): `deterministic-loop-fence mutant-verify --bundle /tmp/bundle.json`.
5. Run tamper and conformance checks: `deterministic-loop-fence tamper-check --diff /tmp/patch.diff` and `deterministic-loop-fence conformance-check --root .`.
6. Execute tests: `PYTHONPATH=src python3 -m pytest -q`.
