# Rescue 0.3-alpha2 validation record

## Candidate

- Version: `0.3-alpha2`
- Canonical parent: owner-approved immutable `0.3-alpha1b`
- Scope: bounded executable-memory metadata visibility
- Collector protocol/snapshot: v10 (`RSCA`) / v8
- Process/network/archive/baseline/observation/evidence schemas: v4 / v3 / v1 / v2 / v1 / v3
- Status at freeze: candidate awaiting owner runtime qualification and explicit approval

## Implemented behavior

Alpha2 inventories executable mappings from `/proc/<pid>/maps` without reading raw process memory. It distinguishes file-backed, anonymous, `memfd`, deleted file-backed, and special mappings; records W+X state; binds records to PID plus process start-time identity; reports bounded coverage; and adds deterministic finding/correlation behavior.

Protocol validation rejects malformed payloads, inconsistent counters, duplicate/out-of-order records, impossible classification totals, incorrect availability/truncation claims, and mapping records inconsistent with the process inventory.

## Build and unit validation

Observed passes:

- fortified GCC release build with C++17, `-D_FORTIFY_SOURCE=2`, full warning set, and `-Werror`;
- fortified Clang 17 release build with the same warning policy;
- all 20 unit suites under GCC;
- all 20 unit suites under Clang;
- all 20 unit suites under AddressSanitizer, LeakSanitizer, and UndefinedBehaviorSanitizer with halt-on-error enabled.

The validation runner lacks normal ncurses development headers. A temporary external compatibility declaration was used only for compilation against installed versioned ncurses runtime libraries. Its signedness declaration was corrected for Clang. It is not part of this source tree or either release archive and is not a replacement for the documented Ubuntu build dependency.

## Functional and integration validation

Observed passes under normal fortified GCC:

- pseudo-terminal controls, report generation, archive inspect/query/verify, and signed baseline workflow;
- evidence rotation and chain verification;
- baseline diff/review/update;
- collector protocol v10 / snapshot v8;
- fragmented collector transport, approximately 949–952 KB across 20 packets;
- Doctor pass/warn/fail behavior including executable-memory coverage;
- collector restart/session resynchronization;
- persistent detach, bare listing, exact-ID resume, redraw, report, stop, and finalization;
- live executable-memory fixture creating real anonymous W+X, executable `memfd`, and deleted executable-file mappings;
- correct distinction between `memfd` `(deleted)` text and a deleted disk-backed executable mapping;
- bounded unattended soak;
- privileged-boundary audit.

The same integration set passed under fortified Clang, including the 20-packet fragmented response, persistent resume, live executable-memory fixtures, soak, and privileged-boundary audit.

## Sanitizer validation

The aggregate sanitizer compilation reached the runner command ceiling while compiling and was not classified as pass or failure. The same build was continued. The large HTML report translation unit was compiled separately, the binaries completed, and all 20 unit suites passed.

Observed sanitizer integration passes:

- terminal/report/archive and signed baseline;
- evidence rotation;
- baseline review/update;
- collector protocol;
- fragmented transport across 20 packets;
- Doctor;
- collector restart/resynchronization;
- persistent detach/resume;
- live executable-memory fixtures;
- bounded soak.

No compiler, AddressSanitizer, LeakSanitizer, or UndefinedBehaviorSanitizer diagnostic was observed.

## Timeout and harness accounting

Several grouped invocations stalled or reached an external command ceiling. They were recorded as unfinished, not as passing or failing:

- one grouped GCC resume invocation left its intentionally persistent test watch alive;
- one grouped GCC memory integration encountered a stop-key timing race and left a detached test watch;
- one grouped Clang resume invocation similarly left a test watch;
- grouped sanitizer compilation reached the command ceiling;
- one grouped sanitizer collector invocation and one grouped sanitizer resume invocation did not complete.

Only the orphaned test processes and temporary runtime state were removed. Each affected constituent was rerun independently and passed. The memory fixture stop sequence was hardened with an explicit delay between `q` and `s`.

## Security review

Observed privileged-boundary audit result:

- no shell execution;
- no `popen`, `system`, `fork`, `exec*`, or `posix_spawn` in collector code;
- no external command/package-manager execution;
- no private signing keys in the collector;
- read-only `/proc` metadata access remains bounded;
- exact protocol/schema and peer validation remain enabled;
- truncation, unavailability, malformed input, and unreadable-process coverage remain explicit.

## Installation and packaging gates

Before final delivery, the frozen source archive must additionally pass:

- package contract;
- staged installation and existing-config preservation;
- source-tree hygiene and private-file exclusions;
- backward archive verification;
- deterministic ZIP/tar parity;
- exact delivered-ZIP extraction, internal checksum verification, rebuild, unit/integration tests, install/package checks, and backward archive verification.

The final values and external archive checksums are recorded in the delivered `SAVEPOINT.md`, checksum file, and separate private `RESTORE.md` after archive freeze.

## Owner field gate

Alpha2 remains non-canonical until the owner builds it, installs both binaries, runs Doctor, performs a normal watch with detach/resume, reviews executable-memory coverage/findings, finalizes and verifies the archive, and explicitly approves the release.

## Pre-package gates completed

Observed before source freeze:

- package contract passed;
- staged installation passed;
- existing configuration preservation passed;
- staged Doctor preflight passed;
- source-tree privileged-boundary audit passed;
- Alpha2 verified the approved RC1 field archive: 17 segments, 95,206 observations, exact contiguous sequence coverage 1–95,206, 4,409,311 compressed bytes, 54,278,387 uncompressed bytes, and valid hashes/gzip/manifest/private modes.

Exact archive checks, deterministic package parity, and exact delivered-ZIP results are appended only after those artifacts are frozen and observed.

## Frozen package and exact-archive result

The final deterministic release process normalized source directories to mode `0755`, preserved executable file modes, excluded build/runtime/private state, and generated an internal manifest that excludes itself. ZIP and tar extraction produced identical source trees, file modes, and per-file SHA-256 values.

The exact delivered ZIP was then extracted into a fresh directory and observed to pass:

- internal `SHA256SUMS` verification;
- fortified GCC clean rebuild;
- all 20 unit suites;
- terminal/report/archive and signed-baseline integration;
- evidence rotation and chain verification;
- baseline review/update;
- collector protocol v10 / snapshot v8;
- fragmented transport across 20 packets;
- Doctor;
- collector restart/resynchronization;
- persistent detach/list/exact-resume/redraw/report/finalization;
- live anonymous W+X, executable `memfd`, and deleted executable-file mappings;
- bounded soak;
- privileged-boundary audit;
- package contract;
- staged installation and configuration preservation;
- backward verification of the approved 95,206-record RC1 archive.

A preliminary package comparison caught inherited setgid bits on tar directories while ZIP directories were normalized. That preliminary package was rejected. The final package explicitly normalizes all staged directories before both archive formats are produced.
