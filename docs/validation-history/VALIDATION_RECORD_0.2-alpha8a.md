# Validation Record — Rescue 0.2-alpha8a

Date: 2026-08-01 (America/Montreal)

## Scope

Alpha8a is a focused correctness hotfix for package-state classification, finding generation, incident correlation, integrity scoring, and HTML report wording. It is built from the delivered Alpha8 candidate, which came from the owner-approved Alpha7 lineage.

Collector protocol v5, snapshot schema v3, baseline schema v2, observation schema v1, and evidence schema v2 are unchanged.

## Triggering runtime evidence

The owner-supplied Alpha8 report was parsed independently. It contained:

- package summary: `checked=106; mismatches=0; missing=0`
- 935 active findings
- 934 findings categorized as `package-integrity`
- all 934 used the misleading `failed verification` wording
- one separate `heuristic` process-view mismatch

The package map represented 106 verified entries, 434 `owned-unverified` entries, and 500 `unowned` entries. Alpha8 incorrectly treated the 934 coverage/inventory states as verification failures.

## Implemented corrections

- Added a typed package-state classifier for verified, mismatch, missing, owned-unverified, unowned, and unknown states.
- Restricted intrinsic package-integrity findings to checksum mismatch and missing/unreadable states.
- Kept owned-unverified and unowned states in the detailed inventory without findings, incidents, or score penalties.
- Separated signed policy drift into `package-policy` findings and `global:package-policy-drift` correlation.
- Prevented a signed baseline from suppressing a live checksum failure.
- Required `integrity_failure=true` before package-integrity correlation can create or extend an incident.
- Added aggregate LOW coverage findings only for unknown encodings or unavailable package metadata.
- Changed scoring to the highest active severity once per category.
- Added explicit report counters and interpretations for every package state.
- Removed the obsolete blanket `Package-managed persistence file failed verification` wording.

## Regression tests

### New package-state test

`tests/test_package_integrity.cpp` validates:

- every known state prefix
- mismatch/missing failure semantics
- owned-unverified/unowned non-failure semantics
- unknown-state handling
- a 1,040-entry fixture matching the owner report exactly:
  - 106 verified
  - 434 owned-unverified
  - 500 unowned
  - zero mismatch
  - zero missing
- category-bounded score behavior

### Updated tests

- `tests/test_persistence.cpp`: state-count and collector-counter coherence.
- `tests/test_correlation.cpp`: coverage-only states cannot create/extend a checksum incident; policy drift has a separate case.
- `tests/integration_terminal.py`: new package semantics must appear in reports and obsolete blanket failure wording must not appear.

Unit suite count: 16.

## Normal fatal-warning validation

Validation flags:

```text
-std=c++17 -O2 -Wall -Wextra -Wpedantic -Wconversion -Wshadow -Werror
```

Passed:

- both binaries compiled
- privileged-boundary source audit
- all 16 unit suites
- pseudo-terminal controls and HTML report generation
- signed baseline create/approve/verify/startup
- evidence signing and report-bound verification
- periodic evidence rotation and ordered verify-chain
- baseline diff and reviewed unsigned update candidate
- collector protocol-v5 integration
- fragmented collector snapshot integration
- fragmented snapshot size approximately 919 KiB across 19 packets

## Sanitizer validation

Flags:

```text
-fsanitize=address,undefined -fno-omit-frame-pointer
ASAN_OPTIONS=detect_leaks=1:halt_on_error=1
UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1
```

The initial sanitizer compilation exceeded one runner command window while compiling; it was continued incrementally without changing flags or sources.

Passed without sanitizer diagnostics:

- all 16 unit suites
- terminal/report integration
- evidence rotation integration
- baseline review/update integration
- collector integration
- fragmented collector integration

## Validation environment note

The validation container contained the runtime ncursesw/tinfo shared libraries but lacked the ncurses development header and unversioned linker symlink. Outbound apt repository access did not complete.

For validation only, compilation used:

- an external temporary ncurses declaration header outside the source tree
- direct paths to the installed versioned `libncursesw.so.6` and `libtinfo.so.6`

The temporary declaration is not part of the project tree, manifests, or archives. The delivered source retains the documented Ubuntu requirement for `libncurses-dev` and the normal Makefile linkage.

## Staged installation

Passed with a temporary `DESTDIR`. Verified:

- `/usr/local/bin/rescue`
- `/usr/local/bin/rescue-collector`
- `/etc/rescue/rescue.conf`
- `/usr/lib/systemd/system/rescue-collector.service`

The staged install did not enable or start the service and preserved the Makefile's existing configuration-file behavior.

## Archive verification

Completed on the clean source-only release tree:

- removed all binaries, objects, dependency files, generated reports, keys, and temporary files
- confirmed the validation-only ncurses declaration header is outside the source tree
- generated an internal `SHA256SUMS` manifest covering 104 source/documentation files
- verified every internal manifest entry
- confirmed `SAVEPOINT.md` at the root of ZIP and tar.gz
- confirmed ZIP and tar.gz contain matching 105-file trees, including the manifest
- extracted the release ZIP into a fresh directory
- verified the extracted internal manifest
- rebuilt both binaries from the extracted ZIP under default fatal warnings
- reran all 16 unit suites and every normal integration test from the extracted ZIP
- reran package checks, privileged-boundary audit, and staged installation from the extracted ZIP
- generated external SHA-256 checksums for both final archives
