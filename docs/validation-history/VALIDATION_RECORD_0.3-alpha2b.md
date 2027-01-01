# Validation record — Rescue 0.3-alpha2b

## Scope

Focused JIT-aware classification correction from the Alpha2a field candidate. No protocol, schema, collection-limit, privilege, archive, evidence, resume, or remediation change.

## Field input

Alpha2a Watch 12 SHA-256:

```text
ee61e7b02c4f11cbcc6c8846e29ca54356305e5f7ac37a71b9ae9c053f5352cf
```

Observed field facts used as the regression specification:

- complete executable-memory coverage: 8,386/8,386 retained, zero unreadable, `truncated=false`;
- 13 MEDIUM memory findings;
- nine Firefox `[anon:js-executable-memory]` identities;
- two Discord `[anon:v8]` identities;
- two generic anonymous W+X identities;
- zero HIGH incidents, deleted executable mappings, executable memfd findings, collector failures, or archive gaps.

## Build and unit results

- GCC strict C++17 build with `-Werror`: passed.
- Clang 17 strict C++17 build with `-Werror`: passed.
- Twenty GCC unit suites: passed.
- Twenty Clang unit suites: passed.
- Twenty ASan/LeakSanitizer/UBSan unit suites: passed with halt-on-error enabled.
- JIT policy regressions passed for Firefox, Discord/V8, Python label spoofing, runtime mismatch, PID/start-time mismatch, non-W+X mappings, and retained expected/unexplained counts.

## Normal integration results

Passed independently:

- pseudo-terminal/report/archive and signed-baseline workflow;
- evidence rotation and chain verification;
- baseline diff/review/update;
- collector protocol v10 / snapshot v8;
- fragmented collector response (approximately 952–954 KB across 20 packets);
- Doctor pass/warn/fail behavior;
- collector restart/session resynchronization;
- persistent detach/list/exact-ID resume;
- live anonymous W+X, executable memfd, and deleted-file mapping fixture;
- bounded unattended soak;
- privileged-boundary audit.

GCC and Clang grouped commands each reached an outer deadline once while the persistent live-memory fixture was active. Those invocations were not credited. Their isolated test watches were removed and the same fixtures passed independently.

## Sanitizer results

The combined sanitizer compilation reached the execution ceiling once with no compiler or sanitizer diagnostic. The same partial build was continued to completion.

Passed under ASan, LeakSanitizer, and UBSan:

- all 20 unit suites;
- terminal/report/archive;
- evidence rotation;
- baseline review/update;
- collector protocol and fragmented transport;
- Doctor;
- collector restart;
- persistent resume;
- live executable-memory fixture under a longer explicit deadline;
- bounded soak.

No sanitizer diagnostic was observed.

## Security and compatibility

- Privileged collector audit passed: no shell or external-process execution.
- Collector remains read-only, bounded, key-free, and peer-credential validating.
- Collector protocol remains v10 (`RSCA`); snapshot remains v8.
- Process v4, network v3, archive v1, baseline v2, observation v1, evidence v3, watch descriptor v1, and RWS1 v1 remain unchanged.
- JIT path labels are not trusted alone; executable identity and PID/start-time must match.

## Package, installation, and backward-compatibility results

- Package contract: passed.
- Staged installation and existing-configuration preservation: passed.
- Privileged-boundary audit: passed.
- Alpha2b verified the approved 0.2-rc1 field archive: 17 segments, 95,206 observations, contiguous sequences 1–95,206, 4,409,311 compressed bytes, and 54,278,387 uncompressed bytes.

## Deterministic package and first-pass exact-archive results

A deterministic first-pass ZIP and tar.gz were built independently twice after normalizing source-directory modes, regular-file modes, script executability, ownership metadata, and timestamps.

Observed results:

- both independent ZIP builds were byte-identical;
- both independent tar.gz builds were byte-identical;
- ZIP and tar.gz extracted to identical trees with 150 regular files and 15 directories;
- 149 regular files were covered by the internal `SHA256SUMS` manifest;
- extracted paths, SHA-256 values, and normalized modes matched exactly;
- `RESTORE.md`, build output, binaries, runtime sockets, reports, and session archives were absent;
- an initial timestamp conversion error was caught before testing because it would have produced extraction clock-skew warnings; that preliminary package was rejected and rebuilt with a timestamp safely in the past.

The freshly extracted first-pass ZIP then passed:

- internal `SHA256SUMS` verification;
- strict fortified GCC rebuild with fatal warnings;
- version confirmation for both binaries;
- all 20 unit suites;
- terminal/report/archive and signed-baseline integration;
- evidence rotation and chain verification;
- baseline review/update;
- collector protocol v10 / snapshot v8;
- a 955,372-byte fragmented collector response across 20 packets;
- Doctor pass/warn/fail behavior;
- collector restart/session resynchronization;
- persistent detach/list/exact-ID resume;
- the live anonymous W+X, executable memfd, and deleted-file fixture;
- bounded soak;
- package contract;
- staged installation and configuration preservation;
- privileged-boundary audit;
- verification of the approved 95,206-record RC1 field archive.

One `make memory-map-integration-test` wrapper reached its explicit outer deadline after the Python fixture had printed success. That wrapper was not credited. The same fixture was rerun directly with a longer explicit deadline and exited successfully with status 0.

## Immutable final-package gate

This validation record is now frozen into the source tree. The final ZIP and tar.gz must be rebuilt deterministically from this exact tree, compared again, and the exact final ZIP must repeat internal verification, strict rebuild, all 20 units, the complete normal integration matrix, soak, package/staged-install checks, privileged-boundary audit, and RC1 archive verification before delivery. Because modifying this in-archive record after that post-freeze test would change the tested archive, the observed final-package checksums and post-freeze result are recorded in the separate private recovery file and delivery note.
