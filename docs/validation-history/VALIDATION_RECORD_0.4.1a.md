# Rescue 0.4.1a Validation Record

**Release:** Rescue 0.4.1a — Active Coverage Challenges field-build replacement  
**Date:** 2026-08-11, America/Montreal  
**Canonical parent:** exact owner-approved Rescue 0.4  
**Status:** fully implemented replacement candidate; owner approval pending

## Why 0.4.1a exists

The first delivered `Rescue 0.4.1` candidate is immutable, unapproved, and superseded after owner
field compilation on Ubuntu failed under the project's fatal-warning policy:

```text
src/coverage_challenge.cpp:214:22: error: ignoring return value of ‘ssize_t write(...)’
declared with attribute ‘warn_unused_result’ [-Werror=unused-result]
```

The failing source discarded the challenge child's one-byte status-pipe `write(2)` result with
`(void)::write(...)`. The owner did not approve 0.4.1.

0.4.1a was reconstructed from exact approved 0.4 plus the reviewed 0.4.1 Active Coverage Challenges
feature delta. It is not a patch-on-top development branch from the unapproved candidate.

## Focused correction

`src/coverage_challenge.cpp` now sends the generator-status byte through an explicit checked helper:

- every positive partial write advances the offset;
- `EINTR` is retried;
- zero or non-EINTR failure returns false;
- status-delivery failure closes the challenge socket and exits the child with code 113;
- the parent therefore cannot silently treat an ignored status-write failure as valid calibration.

The release contract adds `coverage-challenge-fortify-check`, which compiles the challenge runner
with `_FORTIFY_SOURCE=3` and `-Werror=unused-result`.

## Field failure reproduction

The delivered 0.4.1 source was independently compiled with:

```text
g++ -Iinclude -D_DEFAULT_SOURCE -D_XOPEN_SOURCE=600 -D_FORTIFY_SOURCE=3 \
  -std=c++17 -O2 -Wall -Wextra -Wpedantic -Wconversion -Wshadow \
  -D_XOPEN_SOURCE_EXTENDED -Werror -Werror=unused-result \
  -c src/coverage_challenge.cpp
```

That reproduces the owner's `warn_unused_result` failure on the discarded `(void)::write(...)` line.
The same regression command passes against 0.4.1a.

## Parent provenance

- Approved Rescue 0.4 tar.gz SHA-256 reverified before reconstruction:
  `d779c6ca6586097229a424215ffc2e6baef5824db6bcf4f734439cf08807e402`.
- The approved 0.4 internal manifest had previously verified 214/214 entries before 0.4.1 feature work.
- Delivered unapproved 0.4.1 tar.gz is retained reference-only at SHA-256
  `3b2013da9576de412ae24365f30bc88c7b101f4e9f21e4016425b72d50b99f6d`.
- Runtime behavior is reconstructed from approved 0.4 plus the reviewed Active Coverage Challenges
  delta, with the focused status-pipe correction described above.

## GCC validation

Using GCC 14.2 fatal-warning settings:

- the explicit `_FORTIFY_SOURCE=3` / `-Werror=unused-result` challenge compile regression passed;
- privileged-boundary audit passed;
- all 28 C++ unit suites passed;
- both binaries identified as `Rescue 0.4.1a`;
- systemd upgrade migration passed;
- tmpfiles/runtime-directory DAC regression passed;
- Release Readiness integration passed;
- terminal/report/signed-baseline integration passed;
- Evidence rotation integration passed;
- baseline diff/reviewed-update integration passed;
- collector protocol integration passed;
- collector watch-lease idle-exit/socket-reactivation integration passed;
- fragmented collector transport passed (950,399 bytes / 20 packets in this run);
- Doctor integration passed;
- collector restart/session resynchronization passed when rerun independently;
- detach/exact-ID resume passed;
- executable-memory live integration passed when rerun independently;
- Process Investigation integration passed;
- Coverage Ledger / Provable Answer CLI integration passed;
- Active Coverage Challenge live integration passed;
- 100,005-record rotating Evidence checkpoint test passed;
- 15-second bounded soak passed.

Two grouped runtime commands hit the execution-runner ceiling. Only constituents that completed before
the ceiling were credited. Collector restart and later unfinished tests were rerun independently; the
same rule was applied when a later grouped command stopped during executable-memory integration.
Stale test-watch processes left by runner termination were explicitly terminated before reruns.

## Clang validation

Clang 17 fatal-warning compilation passed after correcting only the external validation-only ncurses
compatibility shim's `attron/attroff` parameter type to `chtype`. No Rescue source change was made for
that shim issue.

- all 28 unit suites passed under Clang 17;
- the `_FORTIFY_SOURCE=3` / `-Werror=unused-result` challenge compile regression passed under Clang;
- no Rescue source warning/error remained.

## Sanitizer validation

A full Clang ASan/UBSan matrix build was started but hit the execution-runner ceiling before the full
28-suite matrix began; **no full sanitizer-matrix credit is claimed** for that interrupted run.

The changed risk surface was then built and exercised under Clang AddressSanitizer and
UndefinedBehaviorSanitizer with halting enabled:

- `rescue` and `rescue-collector` sanitizer binaries built;
- `test-coverage-challenge` passed;
- the live Active Coverage Challenge integration passed;
- leak detection was enabled for the targeted runs.

## Validation environment note

The validation runner provides versioned ncurses/tinfo runtime libraries but lacks the ncurses
development header and unversioned linker symlink. Builds therefore used an **external, non-packaged
ncurses compatibility header shim** plus direct paths to the installed versioned runtime libraries.
The shim is not Rescue source and must not appear in the release archives. Early shim-only compile
failures (missing ACS drawing constants and the Clang `chtype` parameter mismatch) were not credited;
only rerun successful gates are recorded above.

## Compatibility / security boundary

0.4.1a preserves the 0.4 / 0.4.1 feature contracts:

- collector protocol v11 (`RSCA`), snapshot v8, process v4, network v3, archive v1, baseline v2,
  observation v1, Evidence v3, evidence-index v1, watch descriptor v1, and RWS1 v1 unchanged;
- no persistent-schema migration;
- no new collector privilege;
- `rescue-collector` remains root, read-only, bounded, shell-free, external-process-free,
  `fork`/`exec`/`posix_spawn`-free, and private-key-free;
- challenge generation remains unprivileged and outside the collector;
- synthetic challenge telemetry remains excluded from entity suspicion and ordinary
  `no-remote-network` proof evidence;
- missed generated paths degrade sensor trust rather than score unrelated entities as malware.

## Packaging / exact-delivery status

The frozen source package contains 221 regular files plus 16 directory entries; 220 non-manifest
regular files are covered by root `SHA256SUMS`. `RESTORE.md`, compiler/linker outputs, Python cache
files, generated watch/session data, and the external ncurses validation shim are excluded. Two
independent deterministic ZIP builds and two independent deterministic tar.gz builds must be
byte-identical before delivery; ZIP/tar stored trees and both extracted internal manifests must
match. Exact external archive SHA-256 values and the exact-delivery retest are recorded in the
external checksum file and separate private `RESTORE.md`, avoiding a circular archive-hash claim
inside the archive itself.
