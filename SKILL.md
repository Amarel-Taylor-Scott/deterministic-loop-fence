---
name: deterministic-loop-fence
description: Pure-stdlib Python harness and Computer-Use loop safety toolkit providing repeated-click and stall-frame 0-100 analog loop fencing with RFC 8785 JCS receipts, action fencing, credential leases, safe JSONL ledgers, Merkle checkpoints, and tamper guards.
---

# deterministic-loop-fence

Enforce deterministic agent harness and Computer-Use loop safety primitives governed by `config/loop_fence_grid.json` (overridable via `DETERMINISTIC_LOOP_FENCE_GRID`) with zero third-party runtime dependencies.

## Guardrails
- Evaluate Computer-Use episodes via `evaluate_computer_use_episode()` against the `0-100` analog loop-safety confidence scale (`70.0` default usable floor, `80.0` strict) and fail closed to `halt_for_operator_handoff` on CAPTCHA/MFA prompts, `paused` latches, explicit `human_handoff_required` flags, or stale fencing tokens.
- Verify every emitted Computer-Use fence receipt offline with `verify_computer_use_fence_receipt()` (RFC 8785 JCS SHA-256).
- Never store or return secret values in `credential_leases.py` (`value_included: False`); enforce scopes, expiry, `use_ceiling`, live-lease caps, and parent revocation.
- Refuse symlinks (`O_NOFOLLOW`/`O_EXCL`), hardlinks (`st_nlink != 1`), and duplicate JSON keys in `durable_ledger.py`.
- Block edits to protected test, gate, and grader files via `check_tamper_guard.py` before applying diffs.
- Keep `src/deterministic_loop_fence/` free of numeric magic literals outside `{0, 1, -1, 0.0, 1.0}`, enforced by `ZeroHardcodedValuesAstGate`.

## Workflow
1. Install editable: `python3 -m pip install --no-build-isolation --no-deps -e .`.
2. Evaluate and verify Computer-Use repeated-click and stall-frame loops:
   - `deterministic-loop-fence cu-fence-eval --events /tmp/episode.json > /tmp/cu_receipt.json`
   - `deterministic-loop-fence cu-fence-verify --receipt /tmp/cu_receipt.json`
3. Inspect grid settings or compute canonical action digests: `deterministic-loop-fence grid-status --format json` and `deterministic-loop-fence action-digest --capability tool.fetch --args '{"b":2,"a":1}'`.
4. Initialize, append, and verify a hash-chained ledger: `deterministic-loop-fence ledger-init --path /tmp/run.ledger.jsonl`, `ledger-append --path /tmp/run.ledger.jsonl --payload '{"step":1}'`, and `ledger-verify --path /tmp/run.ledger.jsonl`.
5. Run tamper and conformance checks: `deterministic-loop-fence tamper-check --diff /tmp/patch.diff` and `deterministic-loop-fence conformance-check --root .`.
6. Execute tests: `PYTHONPATH=src python3 -m pytest -q`.
