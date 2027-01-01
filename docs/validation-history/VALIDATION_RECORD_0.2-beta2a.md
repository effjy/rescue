# Rescue 0.2-beta2a validation record

Date: 2026-08-02

## Scope

Focused correction of Beta2 ring-eviction accounting. No broad sensor was added. Archive, evidence, baseline, persistence, package, reconciliation, and correlation designs were preserved.

## Root-cause fixture

The field report showed 54,881 reported process ring overwrites with zero kernel sequence gaps, socket drops, and netlink overruns. The count matched normal turnover beyond a 65,536-entry ring. Beta2a changes eviction from loss to capacity telemetry and computes exact loss only from an actually stale client cursor.

## Normal validation completed

- clean C++17 GCC fatal-warning build;
- privileged-boundary audit;
- all 18 unit suites;
- process ring eviction with current cursor: zero loss;
- cursor zero: zero historical false loss;
- deliberately stale cursor: exact unavailable count;
- network ring eviction: zero loss;
- process-event schema v4 round trip;
- network-event schema v3 round trip;
- collector snapshot schema v7 round trip;
- protocol-v9 collector integration;
- ~919 KiB fragmented snapshot over 19 packets;
- Doctor pass/warn/fail integration;
- terminal, compact report, and archive integration;
- evidence rotation and chain verification;
- baseline diff and reviewed update;
- live collector restart/session resynchronization;
- bounded unattended soak;
- privileged collector remains shell/external-process free.

## Sanitizer validation

ASan, LeakSanitizer, and UBSan completed for all 18 unit suites. The following sanitizer-backed integrations passed:

- terminal/report/archive;
- evidence rotation;
- baseline review/update;
- protocol-v9 collector;
- fragmented transport;
- Doctor;
- live collector restart;
- bounded soak.

The combined sanitizer command reached the runner execution ceiling during compilation and later at the final soak. The same build was continued incrementally and every constituent above was run separately without sanitizer diagnostics.

## Build-environment caveat

The runner contains ncurses runtime libraries but not development headers/linker symlinks. Validation used a temporary compatibility declaration and runtime-library symlinks under `/mnt/data/beta2a-build-compat`, outside the Rescue source tree. This material must never be packaged. Normal Ubuntu/Debian builds require `libncurses-dev`.

## Packaging requirements

Before delivery:

- regenerate internal `SHA256SUMS` after this record is frozen;
- exclude binaries, build output, generated sessions, and private `RESTORE.md`;
- create matching ZIP and tar.gz source trees;
- freshly extract the exact final ZIP;
- verify internal hashes;
- rebuild and run all 18 units plus integration constituents;
- run staged installation and configuration-preservation checks;
- verify root `SAVEPOINT.md` and absence of `RESTORE.md`.
