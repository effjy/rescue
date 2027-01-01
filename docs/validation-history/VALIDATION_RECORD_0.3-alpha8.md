# Rescue 0.3-alpha8 validation record

**Release:** Rescue 0.3-alpha8 — Correlation Noise Reduction  
**Parent:** exact owner-approved Rescue 0.3-alpha7 source archive  
**Date:** 2026-08-07  
**Status:** fully source-validated immutable candidate; owner field qualification required

## Scope assertions

- Unprivileged correlation-layer change only.
- Collector protocol remains v11 and snapshot remains v8.
- Every persistent schema remains unchanged.
- Raw network observations are not suppressed, rewritten, or removed.
- Generic fan-out now requires exact PID plus process start-time identity.
- Repeated matching activity inside one rolling burst episode is coalesced.
- Narrow packaged-browser workload context affects only the standalone generic fan-out case.
- Browser-looking paths outside exact recognized package/vendor roots fail closed.
- Stronger suspicious-path and exact-identity executable-memory/network correlation remains unchanged.

## Parent and build provenance

Observed before the first source edit:

- exact Alpha7 tar.gz external SHA-256 matched the approved recovery record;
- all 186 Alpha7 internal manifest entries verified;
- the untouched Alpha7 tree rebuilt with fatal warnings enabled; and
- all 25 untouched-parent unit suites passed.

The validation runner lacks ncurses development headers. A temporary compatibility header and
versioned runtime libraries were supplied outside the source tree solely to compile/link the
terminal code. The compatibility shim is not part of Rescue, is not copied into release trees,
and no Rescue warning or security check was disabled.

## Focused correlation regressions

Observed PASS:

- exact-identity generic fan-out creates one deterministic case;
- PID reuse with different process start time cannot combine fan-out history;
- repeated connections inside one rolling window do not inflate occurrence count;
- a new episode after the quiet interval increments occurrence count;
- packaged Firefox fan-out is contextual and does not create the standalone generic case;
- a browser-looking executable under `/tmp` fails closed and retains the generic case;
- a packaged browser with active exact-identity unexplained W+X still produces the existing HIGH
  executable-memory/network correlation;
- deterministic correlation replay fixture preserves exact identity.

## Watch 27 production replay

The production Watch 27 archive was replayed through the Alpha8 correlation engine without
rewriting the archive. The packaged Firefox workload produced zero standalone generic burst
cases while non-browser exact-identity fan-out cases remained observable.

Backward compatibility checks also passed with the Alpha8 binary:

- finalized schema-v1 archive verification: 36,144 contiguous observations across eight
  segments, sequences 1–36,144, zero recorded write failures;
- report evidence-index verification: 36,142 records, sequences 1–36,142, zero omissions,
  report SHA-256 verified, unsigned/internal-valid trust state preserved; and
- finalized exact-identity investigation reconstructed the archived Firefox identity and
  bounded historical network contexts without claiming current state.

## GCC normal validation

Observed PASS:

- clean fatal-warning C++17 build;
- all 25 unit suites;
- privileged collector-boundary audit;
- systemd upgrade-integrity unit and integration fixtures;
- terminal/report/archive integration;
- evidence rotation and verification;
- baseline review/update workflow;
- collector protocol v11 integration;
- on-demand collector lease/idle lifecycle;
- fragmented collector transport (949,319-byte logical response across 20 packets);
- Doctor integration;
- collector restart/resynchronization;
- persistent detach/exact-ID resume/finalization;
- live executable-memory fixtures;
- live/finalized Investigation Drill-Down integration;
- production-path 100,005-record rotating-evidence checkpoint;
- bounded 15-second soak;
- package contract;
- staged installation and configuration preservation; and
- privileged-boundary/security audit.

## Clang 17 validation

Observed PASS:

- fatal-warning C++17 build;
- all 25 unit suites;
- systemd migration/Doctor paths;
- terminal/report/archive, evidence, baseline, collector protocol/lifecycle, restart,
  persistent-resume, memory, investigation, large-evidence, and soak integrations; and
- fragmented collector transport (953,747-byte logical response across 20 packets).

An initial Clang warning came only from integer types in the temporary external ncurses
compatibility header. The external shim was corrected to match the platform API; Rescue source
and warning policy were not changed.

## Sanitizer validation

Using Clang AddressSanitizer, LeakSanitizer, and UndefinedBehaviorSanitizer, observed PASS with
no sanitizer diagnostics:

- all 25 unit suites;
- systemd migration/Doctor paths;
- terminal/report/archive;
- evidence and baseline;
- collector protocol and on-demand lifecycle;
- fragmented collector transport (963,275-byte logical response across 20 packets);
- collector restart/resynchronization;
- persistent detach/exact-ID resume/finalization;
- executable-memory fixtures;
- live/finalized investigation;
- 100,005-record rotating evidence; and
- bounded 15-second soak.

## Runner-ceiling accounting

Several grouped compile/test commands reached the runner command ceiling. None was credited as a
pass or failure merely because of the timeout. The same partial build was continued where safe,
and every unfinished constituent gate was run separately and observed passing. No compiler or
sanitizer diagnostic was hidden by a timeout.

## Delivery verification rule

After this record is frozen into the source tree, release packaging must still prove:

- deterministic matching ZIP/tar source trees and normalized metadata;
- complete internal manifest verification;
- `RESTORE.md`, binaries, objects, private keys, and generated watch/report artifacts absent;
- exact delivered-archive fatal-warning rebuild and all 25 unit suites;
- exact delivered-archive normal runtime/integration contract;
- package/staged-install/privileged-boundary checks; and
- Watch 27 backward archive/evidence/finalized-investigation verification.

Those post-freeze checks are delivery observations and must not be retroactively claimed by this
frozen record before they occur.

## Approval state

Alpha7 remains the owner-approved canonical release. Alpha8 is not canonical until the owner
field-qualifies the exact delivered package and explicitly approves it.
