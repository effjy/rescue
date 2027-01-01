# Rescue 0.2 validation record

Date: 2026-08-03

## Scope

Final stable-release promotion from the exact owner-approved `0.2-rc1` source. The slice changes versioning, current release documentation, package-contract metadata, and exact-version test fixtures only. It adds no runtime sensor, protocol/schema change, privilege expansion, remediation behavior, scoring change, or archive/evidence semantic change.

A source-tree comparison against the approved RC1 parent confirmed that changes are limited to version constants, the generated default-configuration heading, version-sensitive tests, release/package metadata, and current documentation. No collector, telemetry, archive, evidence, baseline, correlation, scoring, or report implementation logic changed.

## Parent qualification basis

The owner-approved RC1 parent completed attended and multi-hour unattended field qualification. The unattended run finalized 95,206 observations across 17 gzip segments and 16 rotations with exact contiguous sequence coverage 1–95,206, zero archive write failures, no storage-limit stop, and successful native archive verification.

## Normal GCC validation

Observed passing results:

- clean GCC 14.2 C++17 build with `-Werror`;
- both binaries report `Rescue 0.2`;
- privileged-boundary audit;
- all 18 unit suites;
- pseudo-terminal controls, compact report creation, signed-baseline workflow, archive inspect/query/verify, and private query export;
- periodic evidence rotation and chain verification;
- baseline diff, review, and unsigned update workflow;
- collector protocol integration;
- fragmented logical transport: 918,558 bytes across 19 sequence packets;
- `rescue doctor` pass/warn/fail behavior;
- live collector restart and session resynchronization;
- bounded unattended soak: 15 seconds;
- staged installation, existing-configuration preservation, and direct Doctor preflight;
- package/document contract.

One combined normal integration command reached the runner ceiling when the final soak began. That invocation was not classified as a pass or failure. The same build then ran the soak, staged-install, and package gates separately, and each passed.

A later clean aggregate `make check` invocation completed the build, audit, and all 18 unit suites, then reached the runner ceiling as terminal integration began. That aggregate invocation was likewise not classified as a pass or failure; the terminal and every remaining constituent integration had already passed separately on the same final source.

## Clang validation

Observed passing results:

- clean Clang 17 C++17 build with `-Werror`;
- all 18 unit suites;
- privileged-boundary audit;
- terminal/report/archive and signed-baseline integration;
- evidence rotation and chain verification;
- baseline review/update workflow;
- collector protocol integration;
- fragmented logical transport: 918,690 bytes across 19 sequence packets;
- Doctor behavior;
- collector restart/session resynchronization;
- bounded unattended soak: 15 seconds.

The runner lacks the normal ncurses development header and unversioned linker symlink. A temporary compatibility declaration and runtime-library links outside the source tree were used. The first external declaration produced Clang signedness warnings; correcting that validation-only declaration yielded the clean fatal-warning build. Rescue source was not weakened or changed to accommodate the environment.

## Sanitizer validation

A GCC AddressSanitizer/LeakSanitizer/UndefinedBehaviorSanitizer build was used with:

```text
ASAN_OPTIONS=detect_leaks=1:halt_on_error=1
UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1
```

Observed passing results:

- all 18 unit suites;
- terminal/report/archive and signed-baseline integration;
- evidence rotation and chain verification;
- baseline review/update workflow;
- collector protocol integration;
- fragmented logical transport: 918,237 bytes across 19 sequence packets;
- Doctor behavior;
- collector restart/session resynchronization;
- bounded unattended soak: 15 seconds.

The combined sanitizer compilation reached the command runner ceiling twice while compiling. Neither invocation was classified as a pass or failure. The same partially completed build was continued to completion, and every constituent gate passed without sanitizer diagnostics.

## Field-archive compatibility verification

The Rescue 0.2 verifier was run against the owner-approved RC1 unattended archive. It passed:

```text
State: finalized
Segments: 17
Observations: 95206
Sequence coverage: 1-95206 (contiguous)
Compressed bytes: 4409311
Uncompressed bytes: 54278387
Segment hashes, gzip streams, manifest metadata, and private modes: valid
```

The archive correctly retains its embedded producer version `0.2-rc1`; the final 0.2 verifier preserves schema-v1 backward compatibility.

## Packaging and exact-delivery contract

The frozen source tree contains 130 internally hashed files plus root-level `SHA256SUMS`. The final ZIP and tar.gz are required to contain identical 131-file trees and file content, with no binaries, objects, generated sessions, private keys, reports, build compatibility material, or private `RESTORE.md`.

Before handoff, the exact final ZIP is extracted into a fresh directory, internally hash-verified, rebuilt with fatal warnings, run through all 18 unit suites and the complete normal integration set, staged-installed, package-checked, and used to verify the approved 95,206-record field archive. The tar.gz file list and per-file hashes are compared against the ZIP tree.

## Build-environment caveat

The validation runner provides ncurses runtime libraries without the normal development header and linker symlink. Validation used temporary compatibility declarations and library links outside the source tree. They are not release content and must never be packaged. Normal Ubuntu/Debian builds require `libncurses-dev`.
