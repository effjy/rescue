# Rescue 0.7.4a Validation Record

## Scope

Narrow hotfix for the field-failed Rescue 0.7.4 Bounded Negative Claim Envelope v1. Derived from exact owner-approved Rescue 0.7.3; failed 0.7.4 is reference/history only and is not a parent.

Correction only:
- compute/refresh `persistenceSurfaceCoverage_` on the normal Watch cadence before BNC evaluation;
- refresh/emit persistence coverage before final report-time BNC evaluation;
- live regression requires BNC inventory/watcher completeness to agree with the archived Persistence Surface Coverage checkpoint.

No protocol, snapshot, Resource Meter schema, collector request, service sandbox, privilege, read/write class, BPF/LSM, nftables, key, remediation, authorization, enforcement, or malware-classification expansion.

## Qualification earned before freeze

- approved parent hashes verified: Rescue 0.7.3 ZIP `a3aedafa1b401b039c9cfe9ccd8c4a8f5381adafe3018d65dd03a5e303f9b5bd`, tar.gz `9421f185d7df62a2450518aa9fe97715fad3b6b81efc09dff975520b0b04f664`, external checksum file `334bbed799303c2bc94ceee6e82d604430ac0010ec3f8ad00eca70037cc165b2`;
- source tree reconstructed from exact approved0.7.3 and reviewed0.7.4 feature delta;
- focused Bounded Negative Claim evaluator PASS;
- production files compile under fatal warnings;
- full C++ matrix 41/41 PASS;
- live `integration_bounded_negative_claim.py` PASS with K/F gating and persistence BNC ↔ persistence coverage ledger freshness equality;
- version/stability contract included in full matrix PASS.

## Zero-credit / environment incidents

- several unchanged-tree full build/test invocations hit the execution runner ceiling before completion; they receive zero complete-build/matrix credit; later continuations on the same unchanged tree completed successfully.
- the first mechanical suffix edit produced textual `0.7.4aa` references; caught before release-contract qualification and corrected; no semantic production code effect.
- first package-check attempt failed because active Makefile still named the 0.7.4 validation/doc paths; corrected as hotfix bookkeeping before package qualification.
- reviewer environment lacks native ncurses development headers/linker symlink; external validation-only header `/mnt/data/r074_validation_ncurses/ncurses.h` and installed versioned runtime libraries are used for reviewer builds and must never be packaged.

## Additional release-facing qualification

- package contract PASS after hotfix filename/version bookkeeping correction;
- privileged-boundary audit PASS;
- collector systemd sandbox static policy contract PASS;
- collector sandbox runtime classifier self-test PASS;
- release-readiness integration PASS;
- systemd installation-integrity test PASS;
- operational Doctor integration PASS with collector protocol13/snapshot13;
- collector protocol integration PASS;
- pseudo-terminal/report/signed-baseline integration PASS;
- collector service policy remains byte-identical to approved parent (verified at freeze).

## Field requirement

Owner field approval remains required. Exact candidate bytes, once frozen, must be installed unchanged. The decisive field expectation is that the persistence BNC coverage facet reports the same current inventory/watcher completeness as the Persistence Surface Coverage ledger at the same evaluation point; F success must never override incomplete watcher coverage.
