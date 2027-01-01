# Rescue 0.3-alpha6 validation record

**Candidate:** Rescue 0.3-alpha6 — Finalized Investigation  
**Canonical parent:** owner-approved Rescue 0.3-alpha5  
**Date:** 2026-08-04  
**Status at record freeze:** complete pre-package validation; candidate not owner-approved

## Parent provenance and clean preflight

The exact supplied Alpha5 tar.gz matched external SHA-256
`07d93d2798ca29ad8b5d3e0ad12dab7e846f763d34d3e6ac10c10945fa258c14`.
All 170 entries in its internal `SHA256SUMS` matched. It had one safe top-level directory,
no unsafe path or link entry, and no private `RESTORE.md`.

Before editing, the unchanged parent passed:

- strict fatal-warning GCC build;
- privileged-boundary audit;
- all 23 Alpha5 unit suites;
- terminal/report/archive, evidence rotation, baseline review, collector protocol,
  fragmented transport, Doctor, collector restart, persistent resume, executable-memory,
  investigation, and 100,005-record evidence-index constituent gates.

Aggregate parent commands that reached the runner ceiling were not credited. Every
unfinished constituent was run separately and passed.

## Alpha6 implementation review

Alpha6 adds only unprivileged finalized-archive investigation. Review confirmed:

- archive mode never obtains a collector snapshot or direct fallback;
- finalized schema-v1 archive verification occurs before and after replay;
- canonical segment membership is bounded to 4,096 and records to 250,000;
- each encoded line is bounded to 2 MiB;
- `session.json` and every segment are byte-fingerprinted around replay;
- sequence continuity and verified record totals are rechecked during replay;
- historical attribution requires exact PID plus start-time ticks;
- incident proof uses the complete exact-identity sequence set even when displayed
  observations are bounded;
- mappings and sockets are labeled recorded contexts, not a final or current snapshot;
- missing or malformed state becomes an explicit omission;
- no collector field, protocol/schema, sensor, score, finding policy, remediation,
  raw-memory read, shell, external process, or privilege is added.

## GCC normal validation

Observed passes:

- fatal-warning fortified/default GCC build of `rescue` and `rescue-collector`;
- all 24 unit suites;
- privileged-boundary audit;
- pseudo-terminal controls, reports, signed baseline, archive inspect/query/verify, and
  signed/unsigned report evidence;
- periodic Evidence v3 rotation and chain verification;
- baseline diff and reviewed unsigned update;
- collector protocol integration;
- fragmented 963,415-byte collector response across 20 packets;
- Doctor pass/warn/fail behavior;
- collector restart/session resynchronization;
- persistent detach, exact-ID resume, resize/redraw, terminal-loss recovery, report, and
  finalization;
- live executable-memory fixtures;
- live and finalized process investigation;
- 100,005-record rotating report evidence split 50,000 / 50,000 / 5 with zero omissions;
- 15-second bounded unattended soak;
- package contract, staged installation, configuration preservation, and staged Doctor.

The first aggregate GCC compile/test command reached the runner ceiling while linking
remaining tests. It was not credited; continuation completed and all 24 suites passed.
A grouped normal integration command reached the ceiling as persistent-resume began. It
was not credited; only that test's own temporary processes/directories were cleaned, and
the gate plus every remaining constituent passed separately.

## Clang 17 validation

A strict Clang 17 build and all 24 unit suites passed. The runner lacks ncurses development
headers, so validation used a temporary compatibility declaration outside the source tree
and packages. Initial Clang diagnostics identified integer-width mismatches in that
external declaration. The shim was corrected to match the runtime ABI; no Rescue source,
warning option, or security check was weakened.

## ASan, LeakSanitizer, and UBSan

Clang 17 with AddressSanitizer and UndefinedBehaviorSanitizer, leak detection enabled,
passed:

- all 24 unit suites;
- terminal/report/archive and signed-baseline integration;
- periodic evidence rotation;
- baseline review/update;
- collector protocol and fragmented transport;
- Doctor and collector restart;
- persistent detach/exact resume/redraw/finalization;
- live executable-memory fixtures;
- live/finalized investigation;
- the 100,005-record evidence-index gate;
- bounded soak; and
- real Watch 26 finalized-archive investigation.

No sanitizer diagnostic was observed.

Several grouped GCC sanitizer compilation attempts reached the runner command ceiling,
most notably while compiling the large HTML report translation unit. They were not
classified as pass or failure. The complete sanitizer matrix was then built and run with
Clang 17, whose constituent results above are the credited sanitizer results.

## Real backward artifact

The normal Alpha6 binary verified the owner-approved Watch 26 Alpha5 archive:

- Rescue archive version 0.3-alpha5;
- 3 segments;
- 459 observations;
- exact contiguous sequence coverage 1–459;
- 28,516 compressed bytes and 291,130 uncompressed bytes;
- valid segment hashes, gzip streams, manifest metadata, and private modes.

Finalized investigation for PID 940 / start-time 1244 replayed all 459 records and
reconstructed the archived `systemd-resolved` identity plus three UDP socket contexts,
with correct historical/current-state and unsigned-archive trust language. The same
replay passed under sanitizers.

## Source/package freeze requirements

After this record is frozen:

- regenerate internal `SHA256SUMS` over every packaged regular source file except itself;
- clean all binaries and objects;
- create normalized deterministic ZIP and tar.gz packages with matching trees, modes, and
  per-file hashes;
- extract the exact final packages and verify the internal manifest;
- rebuild the exact delivered archive and repeat the complete normal unit/integration,
  package/install/audit, large-evidence, and Watch 26 gates.

Those package checksums and exact-package outcomes belong in the separate private
`RESTORE.md` and delivery note because editing this record afterward would alter the
validated package bytes.

## Owner field gate

Alpha5 remains the canonical checkpoint. Alpha6 remains an unapproved candidate until the
owner installs it, field-qualifies finalized investigation, supplies the qualification
bundle, and explicitly approves it after technical review.
