# Validation record — Rescue 0.3-alpha2a

## Scope

Focused hotfix from the exact Alpha2 candidate source. Built-in executable-memory limits change from 8,192/128 to 16,384/512. Protocol v10, snapshot v8, collection/classification/findings/correlation, and all security boundaries remain unchanged.

## Owner field evidence motivating the hotfix

Observed Alpha2 Doctor results:

```text
processes=312/312, unreadable=0, retained=8123/8439, truncated=true
```

Observed after temporary 16,384/512 override:

```text
processes=315/315, unreadable=0, retained=8446/8446, truncated=false
Summary: failures=0 warnings=0
```

## Source regressions

- Default limit unit regression requires 16,384 total mappings and 512 mappings per process.
- The same regression confirms the 4,096-process, 250,000-line, and 5,000-ms defaults are unchanged.
- Collector help exposes both new defaults.

## Validation results

Results are appended only after observed execution. A timeout is neither a pass nor a failure; unfinished constituents are rerun separately.

## Observed compiler and unit validation

- GCC fatal-warning build passed with `-Werror`.
- Clang 17 fatal-warning build passed with `-Werror`.
- All 20 unit suites passed under GCC.
- All 20 unit suites passed under Clang.
- ASan/LeakSanitizer/UBSan compilation reached the external runner ceiling once without a diagnostic; continuing the same build completed cleanly.
- All 20 unit suites passed under ASan/LeakSanitizer/UBSan with leak detection and halt-on-error enabled.

The validation runner lacks ncurses development headers/linker symlinks. The same temporary external compatibility declaration used for prior releases was supplied outside the source tree together with the installed versioned ncurses/tinfo libraries. It is not part of either release archive.

## Observed normal integration validation

Under GCC and independently under Clang, the following passed:

- terminal controls, HTML report, archive inspect/query/verify, and signed-baseline workflow;
- evidence rotation and chain verification;
- baseline diff/review/update;
- collector protocol v10 / snapshot v8;
- fragmented collector response of approximately 954 KiB across 20 packets;
- Doctor pass/warn/fail behavior;
- collector restart/session resynchronization;
- persistent detach, bare listing, exact-ID resume, redraw, report, stop, and finalization;
- live anonymous W+X, executable `memfd`, and deleted executable-file mapping fixtures;
- bounded unattended soak;
- package contract, staged installation, existing-configuration preservation, and privileged-boundary audit.

## Observed sanitizer integration validation

The terminal/report/archive, evidence, baseline, collector, fragmentation, Doctor, collector-restart, persistent-resume, live executable-memory, and soak integrations passed under ASan/LeakSanitizer/UBSan. The first sanitizer live-memory invocation exceeded its explicit deadline without a diagnostic; an independently rerun constituent with a longer bounded deadline passed.

## Timeout and fixture accounting

- One grouped GCC command reached its external deadline while the live executable-memory fixture was running and left only the temporary fixture watch alive. The unfinished invocation was not credited; the isolated state was removed and the same test passed independently.
- One grouped Clang command reached its external deadline as the persistent-watch test began and left only its temporary fixture watch alive. The unfinished invocation was not credited; the isolated state was removed and the same test passed independently.
- Sanitizer compilation reached the external command ceiling once. It was neither a pass nor a failure; the same build was continued and all units/integrations were observed separately.
- The first bounded sanitizer memory-fixture run timed out. It was not credited; the standalone rerun passed with no sanitizer diagnostic.

## Backward compatibility

The normal Alpha2a binary verified the approved RC1 field archive:

```text
Segments: 17
Observations: 95,206
Sequence coverage: 1-95,206 contiguous
Compressed bytes: 4,409,311
Uncompressed bytes: 54,278,387
Result: valid
```

## Packaging and exact-delivery contract

Before delivery, the final source tree is cleaned of build/runtime/private state, an internal `SHA256SUMS` manifest is generated excluding itself, deterministic ZIP and tar.gz archives are produced with normalized modes/timestamps, and their extracted trees are compared path-for-path and hash-for-hash. The exact final ZIP is then freshly extracted, internally verified, rebuilt, and rerun through all 20 units, normal integrations, package/install/audit gates, and RC1 archive verification. Delivery occurs only if those checks pass.
