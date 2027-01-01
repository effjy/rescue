# Rescue 0.2-beta1 validation record

Date: 2026-08-01
Parent: owner-approved Rescue 0.2-alpha9

## Environment

- Linux x86_64 container
- GCC C++17
- OpenSSL runtime/development files available
- ncurses runtime available, but `libncurses-dev` headers/unversioned linker symlinks absent
- Temporary external compatibility declaration: `/mnt/data/ncurses-compat/ncurses.h`
- Temporary linker selection: `libncursesw.so.6` and `libtinfo.so.6`

The temporary ncurses material is outside the source tree and must not appear in release archives. Normal Ubuntu/Debian builds use `libncurses-dev`.

## Normal build and unit validation

A clean default build completed with the project's fatal-warning flags:

```text
-std=c++17 -O2 -Wall -Wextra -Wpedantic -Wconversion -Wshadow -Werror
```

All 17 suites passed:

1. parsers
2. observations
3. configuration
4. options/CLI, including doctor
5. signed baselines
6. collector protocol v7/snapshot v5/fragmentation
7. process events
8. process reconciliation
9. network attribution
10. persistence collection
11. network/conntrack events
12. evidence schema v3 and tamper detection
13. correlation and incident lifecycle
14. correlation replay
15. baseline diff
16. recursive inotify watches
17. package-integrity classification/scoring

New assertions include resolution interval parsing/bounds, incident resolution/reopen/occurrence behavior, collector session round-trip, and signed collector-session tamper rejection.

## Integration validation

Passed independently:

- pseudo-terminal controls, HTML report, signed baseline, and report evidence;
- periodic evidence rotation and ordered chain verification;
- reviewed baseline diff/update workflow;
- collector protocol v7 and process/socket attribution;
- fragmented snapshot: approximately 917–919 KiB across 19 packets;
- operational doctor:
  - healthy required collector exits 0;
  - missing optional collector exits 2 with WARN;
  - missing required collector exits 3 with FAIL;
  - direct mode exits 0;
- live collector restart:
  - session UUID changes;
  - restart count increments once;
  - event cursors are reset and snapshot state reseeded;
  - report contains the resynchronization observation;
- bounded unattended collector-backed soak:
  - default 15 seconds in normal build;
  - repeated client/server requests;
  - zero client request failures;
  - zero server response failures;
  - no collector restart;
  - clean report and exit.

The privileged-boundary audit passed: no shell or external-process execution path exists in collector code.

## Installation/upgrade validation

A staged install verified:

- both executable files;
- example configuration;
- systemd unit;
- second installation preserves an existing configuration sentinel;
- staged `rescue doctor --no-config --collector direct` exits successfully.

## Sanitizer validation

The tree was rebuilt with:

```text
-fsanitize=address,undefined -fno-omit-frame-pointer
ASAN_OPTIONS=detect_leaks=1:halt_on_error=1
UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1
```

Passed under ASan/LeakSanitizer/UBSan:

- all 17 unit suites;
- terminal/signed-report integration;
- evidence rotation;
- baseline review/update;
- collector integration;
- fragmented snapshot integration;
- doctor integration;
- live collector restart integration;
- 10-second bounded soak.

No sanitizer diagnostic occurred.

## Runner ceilings

The sanitizer compile required multiple incremental commands because the runner terminated long compilation commands at its execution ceiling. The combined normal `make check` also reached the ceiling after completing all preceding gates through doctor integration. The remaining restart and soak gates were rerun separately and passed. These were command-duration ceilings, not compiler/test/sanitizer failures.

## Preliminary exact-archive verification

A clean preliminary ZIP/tar release candidate was created with 116 internally hashed files and root-level `SAVEPOINT.md`. A fresh ZIP extraction passed:

- internal SHA-256 verification;
- clean default `-Werror` build;
- all 17 unit suites;
- doctor integration;
- live collector restart/resynchronization integration;
- 10-second bounded soak;
- approximately 918 KiB fragmented snapshot across 19 packets;
- staged installation, configuration preservation, and staged doctor preflight.

## Final archive note

This record is frozen before final archive byte-level checks to avoid a circular process in which recording the final hash changes the archive being hashed. After this file is frozen, the release process must regenerate the internal manifest and final ZIP/tar.gz, compare their file lists, verify external checksums, and freshly extract/build/test the exact final ZIP. The final delivery response must state the outcome honestly.
