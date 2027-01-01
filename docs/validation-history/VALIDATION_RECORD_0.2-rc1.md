# Rescue 0.2-rc1 validation record

Date: 2026-08-03

## Scope

Release-candidate stabilization from the owner-approved `0.2-beta2a` source. Added bounded finalized-session archive verification, corrected evidence-rotation test output isolation, and synchronized current release documentation. No collector protocol/schema change and no broad sensor or privilege expansion was added.

## Field basis

The owner-approved Beta2a Watch 5 ran 3:59:05 and produced:

- 83,081 archived observations;
- 16 finalized gzip segments and 15 rotations;
- contiguous sequence coverage 1–83,081;
- 51,711 informational process-ring evictions;
- zero kernel sequence gaps, socket drops, cursor loss, netlink overruns, network loss, collector restart/reconnect, request failure, and unresolved process-reconciliation issues.

The RC1 command independently verified that exact finalized Watch 5 session: every manifest segment, compressed byte count, SHA-256 value, gzip stream, archive header, observation record, private mode, and sequence boundary passed.

## Functional and regression validation

Observed passing results from the RC1 source tree:

- clean GCC C++17 build with fatal warnings (`-Werror`);
- clean Clang 17 C++17 build with fatal warnings;
- privileged-boundary audit;
- all 18 unit suites under GCC and Clang;
- all 18 unit suites under AddressSanitizer, LeakSanitizer, and UndefinedBehaviorSanitizer;
- valid finalized multi-segment archive verification;
- Rescue-generated `\\uXXXX` JSON escape parsing;
- explicit rejection of duplicate segment entries;
- rejection of appended segment tampering;
- rejection of group/other-accessible segment mode;
- rejection of an active/non-finalized manifest;
- exact Watch 5 verification: 16 segments, 83,081 observations, contiguous sequences 1–83,081, all hashes/gzip/metadata/private modes valid;
- archive inspect/query behavior preserved;
- evidence-rotation output confined to its temporary directory with no generated session left in the source tree;
- protocol v9, snapshot v7, process-event v4, and network-event v3 unchanged.

## Integration validation

The following passed under normal GCC, normal Clang, and the sanitizer build unless otherwise noted:

- pseudo-terminal controls, compact report creation, signed-baseline workflow, archive inspect/query/verify, and private query export;
- periodic evidence rotation and chain verification;
- baseline diff, review, and unsigned update workflow;
- collector protocol integration;
- bounded fragmented logical transport (approximately 918–919 KiB across 19 sequence packets);
- `rescue doctor` pass/warn/fail behavior;
- live collector restart and session resynchronization;
- bounded unattended soak (15 seconds).

Normal GCC staged installation, existing-configuration preservation, package contract, and direct Doctor preflight passed.

## Sanitizer execution note

The first combined sanitizer compilation command reached this runner's per-command ceiling while compiling; it was not classified as a pass or failure. The same partially completed sanitizer build was continued. Every unit suite and every listed integration gate then completed successfully with leak detection enabled and UBSan configured to halt on the first diagnostic. No sanitizer diagnostic was observed.

## Packaging and exact-archive contract

Before delivery, the frozen release tree must be cleaned and internally hashed, then emitted as matching ZIP and tar.gz source trees with a separate external SHA-256 file. `RESTORE.md`, binaries, objects, generated sessions, compatibility shims, keys, reports, and private field data must remain outside both source archives.

The exact delivered archives must be independently listed and compared. The exact final ZIP must be extracted into a fresh directory, internally hash-verified, rebuilt with fatal warnings, run through all 18 unit suites and integration gates, and staged-installed. The tar.gz tree and exact content hashes must match the ZIP tree.

## Build-environment caveat

This runner has ncurses runtime libraries but lacks the normal ncurses development headers/linker symlinks. Validation used temporary compatibility declarations and runtime-library symlinks outside the source tree. They are not release content and must never be packaged. Normal Ubuntu/Debian builds require `libncurses-dev`.
