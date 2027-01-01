# Validation record — Rescue 0.3-alpha3

## Scope

Investigation Drill-Down from exact owner-approved Alpha2b. New unprivileged CLI/dashboard interpretation only; no collector protocol/schema, sensor, privilege, scoring, archive/evidence, JIT-policy, or remediation change.

## Build and unit results

- GCC strict C++17 fatal-warning build: passed.
- Clang 17 strict C++17 fatal-warning build: passed.
- 21 GCC unit suites: passed.
- 21 Clang unit suites: passed.
- 21 ASan/LeakSanitizer/UBSan suites: passed with halt-on-error enabled.
- New regressions cover exact process identity, start-time mismatch, ancestry cycles, package-map lookup, suspicious mapping priority, historical socket exclusion, exact-context findings, identity-proven incidents, PID-only observation omission, and bounded trust output.

The validation runner has ncurses runtime libraries but lacks development headers/linker metadata. As in prior releases, compilation used a minimal external compatibility declaration and installed versioned runtime libraries. The shim is outside the source tree and must not be packaged.

## Normal integration results

Passed independently under GCC:

- pseudo-terminal controls, `i` investigation panel, report/archive, and signed baseline;
- evidence rotation and chain verification;
- baseline diff/review/update;
- collector protocol v10 / snapshot v8;
- fragmented collector response across 20 packets;
- Doctor pass/warn/fail behavior;
- collector restart/session resynchronization;
- persistent detach/list/exact-ID resume;
- live anonymous W+X, executable `memfd`, and deleted-file fixture;
- live `investigate` current identity, exact start-time rejection, active-watch discovery/history, and archive references;
- bounded soak;
- privileged-boundary audit.

Passed independently under Clang as well. A grouped Clang tail reached its outer deadline while the live memory fixture was active. It was not credited; its isolated watch was removed, and memory, soak, and audit passed separately.

## Sanitizer results

The initial combined sanitizer compilation reached the runner ceiling while compiling large translation units. No compiler or sanitizer diagnostic appeared. The same partial build was continued to completion.

Passed under ASan, LeakSanitizer, and UBSan:

- all 21 unit suites;
- terminal/report/archive;
- evidence rotation;
- baseline review/update;
- collector and fragmented transport;
- Doctor;
- collector restart;
- persistent resume;
- investigation integration;
- live executable-memory fixture;
- bounded soak.

No sanitizer diagnostic was observed.

## Security and identity review

- Privileged-boundary audit passed: collector code contains no shell or external-process execution.
- Investigation adds no collector field, privilege, private key, raw-memory access, or state mutation.
- Historical facts require PID plus start-time.
- Historical/reused identities cannot inherit current PID-only sockets.
- Incidents require an identity-encoded ID or exact-identity evidence intersection.
- PID-only/mismatched observations are omitted and counted.
- Active archive enumeration is bounded and accepts only canonical regular non-symlink segment files.
- Replay line, record, segment, finding, correlation-history, and retained-observation limits are explicit.
- Incomplete active gzip tails are reported as partial flushed history.

## Package, installation, and compatibility gates

Observed before deterministic packaging:

- package contract: passed;
- staged installation and existing-configuration preservation: passed;
- staged installed `rescue doctor --no-config --collector direct`: passed;
- privileged-boundary audit: passed;
- Alpha3 verified the approved RC1 archive: 17 segments, 95,206 observations, contiguous sequences 1–95,206, 4,409,311 compressed bytes, and 54,278,387 uncompressed bytes;
- deterministic ZIP/tar parity and exact delivered-ZIP testing: pending.

The final source tree must be packaged deterministically, compared path/hash/mode-for-mode, and the exact final ZIP must repeat internal manifest verification, strict rebuild, all 21 units, every normal integration, soak, package/staged-install checks, privileged-boundary audit, and RC1 archive verification. Final checksums and post-freeze results are recorded in the separate private recovery file and delivery note because editing this in-archive record afterward would change the tested archive.
