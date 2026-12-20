# Attribution, Prior Art, and Originality Notice

This repository contains **original, clean-room Python standard library implementations** released under the MIT License (`LICENSE`). No third-party source code is copied or vendored into `src/` or `config/`.

| Concept Used | Foundational Author(s) / Standard | Reference | Our Implementation |
| :--- | :--- | :--- | :--- |
| Canonical JSON & SHA-256 Hash Chaining | A. Rundgren, B. Jordan, S. Erdtman; NIST | IETF RFC 8785 (JCS); NIST FIPS 180-4 | `action_fence.py` and `durable_ledger.py` canonicalized request fencing and append-only `previous_sha256` chains. |
| POSIX Safe File Creation & Symlink Resistance | POSIX / IEEE Std 1003.1 | `O_NOFOLLOW`, `O_EXCL`, `fsync` | Hardlink/symlink refusal and atomic rename durability inside `durable_ledger.py`. |
| Capability-Based Lease Discipline | J. H. Saltzer & M. D. Schroeder (1975) | *The Protection of Information in Computer Systems* | Value-less opaque scoped `Lease` broker with expiry and revocation in `credential_leases.py`. |
| Mutation Testing & Differential Oracles | R. A. DeMillo, R. J. Lipton, F. G. Sayward (1978) | *IEEE Computer* 11(4) | Closed 4-record contrast protocol inside `mutant_protocol.py`. |
| Unified Diff Format | GNU diffutils / POSIX convention | Unified diff (`---`/`+++`/`@@`) | Pre-apply protected-path tamper detection inside `check_tamper_guard.py`. |

Please report any missing attribution or license notice issue via the repository tracker.
