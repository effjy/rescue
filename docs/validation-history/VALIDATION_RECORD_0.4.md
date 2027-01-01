# Rescue 0.4 Validation Record

**Release:** Rescue 0.4 — Coverage Ledger v1 / Provable Answers v1  
**Status at record freeze:** fully implemented release candidate; owner approval pending  
**Canonical parent:** exact owner-approved Rescue 0.3  
**Validation date:** 2026-08-11

## 1. Scope validated

0.4 adds the first SICAR-directed proof substrate:

- `rescue coverage SESSION_DIR`;
- `rescue prove no-remote-network SESSION_DIR --pid PID --start-time TICKS` with optional sequence
  bounds;
- sequence-bounded `archive`, `process-identity`, and `network` coverage intervals;
- explicit `complete`, `reconciled`, `degraded`, `lost`, `unavailable`, and `indeterminate`
  coverage states;
- `PROVEN-WITHIN-COVERAGE`, `DISPROVEN`, and `INDETERMINATE` Provable Answer results;
- independent active coverage-condition tracking so resolution of one condition cannot erase a
  different unresolved blind spot.

The public v1 claim is deliberately narrow: whether one exact PID/start-time identity has any
**archived remote-endpoint network activity** in a selected finalized-archive sequence range. The
feature does not claim directionality that current socket/conntrack observations cannot prove.

## 2. Parent provenance

The development parent was the exact approved stable `rescue-0.3.tar.gz` with recorded SHA-256:

```text
398015704b1daaf6187b4c40098fb6d83d202649d758f13254a79ee41cf4719f
```

Before implementation:

- the external parent tar.gz digest was recomputed and matched;
- the parent root `SHA256SUMS` manifest verified;
- the parent package/security preflight was reviewed;
- development was performed from a fresh extraction of that approved archive rather than RC1 or a
  superseded branch.

## 3. Compatibility / security boundary

0.4 preserves:

- collector protocol v11 (`RSCA`);
- snapshot v8;
- process-event v4;
- network-event v3;
- archive v1;
- baseline v2;
- observation v1;
- Evidence v3;
- evidence-index v1;
- watch descriptor v1;
- RWS1 v1.

No collector protocol message, persistent schema, signing-key placement, remediation path, or
privileged action was added.

Coverage and proof analysis execute only in the unprivileged `rescue` process over an existing
finalized archive. `rescue-collector` remains root, read-only, bounded, shell-free,
fork/exec/posix_spawn-free, external-process-free, and private-key-free.

The privileged-boundary audit passed after the 0.4 implementation.

## 4. Proof-safety regressions

The new 27th C++ unit suite validates at least the following cases using real finalized
`ObservationArchive` fixtures:

1. healthy CN_PROC + reconciliation plus CONNTRACK + socket reconciliation, exact target identity,
   and only unrelated other-UID remote activity -> `PROVEN-WITHIN-COVERAGE`;
2. exact PID/start-time remote-endpoint evidence -> `DISPROVEN`, with the contradicting archive
   sequence retained;
3. active network-event loss -> `INDETERMINATE` with an explicit network-loss blocker;
4. relevant same-UID unattributed remote activity -> `INDETERMINATE`;
5. target PID network activity lacking start-time identity -> `INDETERMINATE`;
6. overlapping network-event-loss plus collector-health degradation -> resolving collector-health
   does **not** clear the independent active network-loss condition, and the claim remains
   `INDETERMINATE`.

The dedicated CLI integration creates finalized fixtures through Rescue's archive writer and then
executes the real `rescue` command. It verifies:

- Coverage Ledger output and verified-archive labeling;
- `PROVEN-WITHIN-COVERAGE` with no blockers;
- `DISPROVEN` with contradicting sequence attribution;
- `INDETERMINATE` with an explained loss blocker.

## 5. GCC fatal-warning validation

Final source was rebuilt cleanly with GCC 14.2.0 using the project's fatal-warning policy
(`-Werror`, `-Wall`, `-Wextra`, `-Wpedantic`, `-Wconversion`, `-Wshadow`).

All **27** unit suites passed:

- parsers;
- observations;
- configuration;
- options;
- baselines;
- collector protocol;
- process events;
- process reconciliation;
- network attribution;
- persistence;
- persistence semantics;
- network/conntrack events;
- Evidence;
- correlation;
- correlation replay;
- baseline diff;
- recursive inotify watcher;
- package integrity;
- observation archive;
- persistent watch session;
- executable-memory maps;
- Investigation;
- evidence index;
- Finalized Investigation;
- systemd integrity;
- release stability contract;
- Coverage Ledger / Provable Answers.

## 6. Final normal runtime / release validation

The final GCC implementation passed:

- systemd upgrade-integrity unit and integration;
- tmpfiles `/run/rescue` DAC regression;
- Release Readiness integration;
- pseudo-terminal/report/signed-baseline integration;
- Evidence rotation and chain verification;
- baseline diff/review/update integration;
- collector protocol integration;
- watch-lease idle-exit/socket-reactivation integration;
- fragmented collector transport (20 packets in the observed final run);
- operational Doctor integration;
- collector restart/session resynchronization;
- persistent detach/exact-ID resume;
- executable-memory live integration;
- Process Investigation integration;
- Coverage Ledger / Provable Answer CLI integration;
- 100,005-record rotating Evidence checkpoint test;
- 15-second bounded unattended soak;
- staged install/reinstall/uninstall/config-preservation coherence.

One grouped final GCC runtime invocation reached the runner ceiling while the collector-restart
constituent was executing. That incomplete invocation was **not credited**. The stale test processes
were removed and the collector-restart integration was rerun independently and passed. No timeout
was treated as a pass or failure of Rescue.

## 7. Clang 17 validation

Clang 17.0.0 fatal-warning compilation passed for the complete project after correcting the
**external validation-only ncurses compatibility shim** described below. All 27 unit suites passed
under Clang.

Clang runtime validation passed for:

- pseudo-terminal/report/signed-baseline;
- Evidence rotation;
- baseline review/update;
- collector protocol;
- collector lifecycle;
- fragmentation;
- Doctor;
- collector restart/resynchronization;
- detach/exact-ID resume;
- executable-memory integration;
- Investigation;
- 0.4 Coverage/Provable Answer CLI;
- 100,005-record Evidence;
- bounded soak.

Two grouped Clang runtime invocations hit the runner ceiling. Only completed constituents before the
ceiling were credited; collector restart and later unfinished constituents were rerun independently
and passed. One stale timed-out watch process was explicitly terminated before the independent
rerun.

## 8. Sanitizer validation

A Clang build with AddressSanitizer and UndefinedBehaviorSanitizer plus LeakSanitizer runtime checks
completed. All 27 unit suites passed with:

```text
ASAN_OPTIONS=detect_leaks=1:halt_on_error=1
UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1
```

Sanitizer runtime validation passed for:

- terminal/report/signed-baseline;
- Evidence rotation;
- baseline review/update;
- collector protocol;
- collector watch-lease lifecycle;
- fragmented transport;
- Doctor;
- collector restart/resynchronization;
- detach/exact-ID resume;
- executable-memory integration;
- Process Investigation;
- Coverage Ledger / Provable Answer CLI;
- 100,005-record Evidence;
- bounded soak.

The first sanitizer compilation command reached the runner ceiling before the complete target set
was linked. That interrupted compile was not credited as a complete build. Compilation was resumed
with the same flags; the final binaries/tests were linked, all 27 suites ran, and the sanitizer
runtime constituents above passed.

## 9. Validation-environment ncurses note

This execution environment has versioned ncurses/tinfo runtime libraries but lacks the ncurses
development header and unversioned linker symlink expected by the normal build environment.
Validation therefore used an **external, non-packaged compatibility header shim** at
`/tmp/rescue-ncurses-shim/ncurses.h` and linked directly to the installed versioned ncurses/tinfo
runtime libraries.

The shim is not Rescue source, is not listed in the internal manifest, and must not be packaged.
Its `attron`/`attroff` declaration was adjusted to the shim's `chtype` typedef after Clang correctly
reported a signedness conversion in the shim interface. The initial failed compile was not credited;
the corrected external shim was used for the successful Clang/sanitizer validation.

A normal Ubuntu/Debian development host with ncursesw development headers should use the documented
standard build rather than this runner workaround.

## 10. Semantic corrections made during validation

Validation review found and corrected two issues before release freeze:

1. **Overlapping coverage conditions:** the first implementation stored one overlay per domain.
   Independent active conditions could therefore overwrite each other. The final implementation
   keys conditions independently and chooses the effective worst state; a dedicated regression
   proves one resolution cannot erase another active loss.
2. **Network direction wording:** existing socket/conntrack evidence can establish archived
   remote-endpoint activity but cannot honestly establish connection direction for every observation.
   The public command/claim was tightened from an earlier internal `no-network`/"outbound" wording to
   `prove no-remote-network` / "remote-endpoint network activity" before freeze.

Neither pre-freeze issue exists in the candidate handed to the owner.

## 11. Packaging contract before immutable handoff

Before delivery, the frozen source tree must additionally satisfy:

- `package-check`;
- privileged-boundary audit;
- no `RESTORE.md` inside the source tree/archive;
- no `__pycache__`, `.pyc`, build outputs, binaries, or generated watch/archive residue;
- regenerated internal `SHA256SUMS` covering every non-manifest regular source file;
- independently repeated deterministic ZIP builds that are byte-identical;
- independently repeated deterministic tar.gz builds that are byte-identical;
- ZIP/tar path, type, permission-mode, and regular-file hash parity;
- fresh extraction and internal-manifest verification for both formats;
- exact delivered-ZIP final GCC rebuild, all 27 units, relevant runtime/release/install/security
  retest, and 0.4 Coverage CLI regression.

The final post-freeze archive checksums and exact-delivery results are recorded in the separately
returned private `RESTORE.md` and external checksum file. This validation record intentionally does
not self-modify after the immutable delivery archive gate.

## 12. Approval state

Successful implementation and validation do **not** imply owner approval. Rescue 0.4 remains an
immutable candidate after delivery until the owner explicitly approves the exact delivered bytes.
Until then, stable Rescue 0.3 remains canonical.
