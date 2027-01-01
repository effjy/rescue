# Rescue 0.3-rc1 validation record

**Scope:** 0.3 Release Freeze  
**Canonical parent:** exact owner-approved Rescue 0.3-beta3.

## Provenance and freeze contract

- Approved Beta3 ZIP SHA-256: `224a7108f02437bf3117997ad3cf42c64eb29f2b0ff47ec796198f0a8c7f5f93`.
- Approved Beta3 tar.gz SHA-256: `c7f82e6a981f0ad1766f27ea963ad4385526d53dfba8689d80915db306e6d112`.
- All 203 Beta3 internal manifest entries verified before the untouched-parent gate.
- Untouched Beta3 fatal-warning GCC build and all 26 unit suites passed before the first RC1 edit.
- Untouched Beta3 normal parent integrations passed: systemd migration, real tmpfiles recreation,
  Release Readiness, Doctor, terminal/report/archive, Evidence rotation, baseline review, collector
  protocol/lifecycle/fragmentation/restart, detach/exact-ID resume, executable-memory live integration,
  Investigation, 100,005-record Evidence, 15-second soak, staged install/config preservation,
  package contract, and privileged-boundary audit. A grouped tail reached the runner ceiling after
  resume; only resume was credited and every unfinished constituent was rerun independently.
- RC1 freeze rule: direct comparison with exact Beta3 must show zero `src/` implementation changes.

## Compatibility

Collector protocol v11, snapshot v8, process v4, network v3, archive v1, baseline v2, observation v1,
Evidence v3, evidence-index v1, watch descriptor v1, and RWS1 v1 are unchanged. No migration is
introduced.

## Candidate validation

Candidate compiler, sanitizer, runtime, backward-artifact, deterministic-package, and exact-final-ZIP
results are recorded below as they complete. No timeout-interrupted constituent is credited.

## RC test-harness stabilization

Sanitizer restart testing exposed a timing-dependent integration-test assumption, not a runtime
behavior change. The live restart can correctly report either `1/0` (new collector session observed
without first recording an unavailable interval) or `1/1` (the monitor first observes the outage,
then reconnects to the replacement session). Both paths emit `Collector session changed; event
cursors were safely resynchronized`. `tests/integration_collector_restart.py` was corrected to
require exactly one collector-session restart and no more than one reconnect, plus the existing
resynchronization/protocol evidence, instead of hard-coding `1/0`. No file under `src/` changed.

## Compiler and unit validation

- Fatal-warning GCC build passed; all 26 unit suites passed.
- Fatal-warning Clang 17 build passed; all 26 unit suites passed.
- The runner lacks ncurses development headers. Validation used an external `/tmp` compatibility
  header shim against the system's real `libncursesw.so.6`/`libtinfo.so.6`; the shim is not part of
  Rescue, does not alter warning flags, and must not be packaged.
- The first Clang shim declaration used an incorrect `chtype` width/signedness and produced
  `-Wconversion` diagnostics in the shim-facing compile. That invocation was uncredited; correcting
  only the external shim eliminated the diagnostics and the clean Clang gate then passed.
- Clang ASan/LeakSanitizer/UBSan build completed and all 26 unit suites passed with no sanitizer
  diagnostic. Timeout-interrupted build aggregates were uncredited and continued until the complete
  suites executed.

## Normal runtime and release-contract matrix

Normal GCC passed:

- privileged-boundary audit;
- systemd upgrade/parser/migration integration;
- real tmpfiles runtime-directory repair/recreation;
- installed-state Release Readiness staging;
- Doctor;
- terminal/report/archive and signed-baseline workflow;
- periodic Evidence rotation and baseline review/update;
- collector protocol v11 and watch-lease idle-exit/reactivation;
- fragmented collector response: 948,882 bytes across 20 packets;
- collector restart/session resynchronization;
- persistent detach/exact-ID resume;
- executable-memory live integration preserving Beta3 W+X context semantics;
- Process Investigation;
- 100,005-record rotating Evidence checkpoint;
- 15-second bounded soak;
- staged install/reinstall/uninstall coherence and configuration preservation;
- package contract and rendered `systemd-analyze verify`.

A grouped normal-runtime invocation reached the runner ceiling after detach/resume; only the completed
resume constituent was credited. Executable-memory and all unfinished constituents were rerun
independently and passed.

Normal Clang 17 passed systemd/tmpfiles/Release Readiness, Doctor, terminal/Evidence/baseline,
collector protocol/lifecycle, fragmented transport (953,366 bytes / 20 packets), restart,
detach/exact-ID resume, executable-memory integration, Investigation, 100,005-record Evidence, and
independently rerun soak.

## Sanitizer runtime matrix

Sanitizer-built binaries passed terminal/report, Evidence rotation, baseline review, Doctor,
collector protocol/lifecycle, fragmented transport (958,730 bytes / 20 packets), repeated collector
restart/session resynchronization, detach/exact-ID resume, executable-memory live integration,
Investigation, 100,005-record Evidence, and 15-second soak with no ASan/LeakSanitizer/UBSan
diagnostic. Timeout-interrupted constituents were never credited and were rerun independently.

The corrected restart integration was run repeatedly under sanitizers and passed both valid timing
paths (`1/0` and `1/1` restart/reconnect accounting) while requiring the session-change and safe
cursor-resynchronization evidence.

## Backward / field artifact verification

Using a clean normal GCC RC1 binary:

- Watch 26: archive v1 finalized, 3 segments, 459 contiguous observations, Evidence index 444 records
  / 0 omissions / report VERIFIED; strict archive query passed; Finalized Investigation PID 940/start
  1244 passed.
- Watch 27: archive v1 finalized, 8 segments, 36,144 contiguous observations, Evidence index 36,142
  records / 0 omissions / report VERIFIED; strict archive query passed; Finalized Investigation PID
  4148/start 3483 passed.
- Beta2 field watch: archive v1 finalized, 2 segments, 5,774 contiguous observations, Evidence index
  5,770 records / 0 omissions / report VERIFIED; strict archive queries passed; Finalized
  Investigation PID 1426/start 1255 and PID 2454/start 2292 passed.

## Source freeze result

Direct recursive comparison against a fresh extraction of exact approved Beta3 shows zero changes
under `src/`. Under public headers, only `include/rescue/version.hpp` changes release identity.
The additional RC1 behavioral-test change is confined to `tests/integration_collector_restart.py`
and corrects a timing-dependent assertion; it does not alter Rescue runtime behavior.

## Preliminary package qualification

The source-validation tree was cleaned of build products and private material, then re-manifested and
packaged deterministically. Preliminary package structure was 206 regular files, 16 source
subdirectories, 205 internal manifest entries, and 223 total archive entries (206 files plus 17
directories including the archive root). Two independent preliminary ZIP builds were byte-identical;
two independent preliminary tar.gz builds were byte-identical; normalized ZIP/tar names, modes, and
regular-file hashes were identical with zero differences. Both extracted formats verified 205/205
internal hashes. Preliminary hashes were:

- ZIP: `6baa041d01f1d1d9559bb902a4c6a015584ccdb90c251e9e992430643c8382c3`
- tar.gz: `d97d58f432a4d8b482218ffc14cc8a490e5120ab6031769ee69e76909a125656`

A fresh extraction of the exact preliminary ZIP then passed a fatal-warning GCC rebuild, both binary
identity checks (`Rescue 0.3-rc1`), and all 26 unit suites. It also passed privileged-boundary audit,
systemd parser/migration, real tmpfiles recreation, Release Readiness, Doctor, terminal/report/archive,
Evidence rotation, baseline review, collector protocol/lifecycle, fragmented transport (955,018 bytes
across 20 packets), collector restart/session resynchronization, detach/exact-ID resume, executable-
memory live integration, Investigation, 100,005-record rotating Evidence, 15-second soak, staged
install/reinstall/uninstall coherence, package contract, and rendered `systemd-analyze verify`. A
grouped call reached the runner ceiling only while soak was executing after Investigation and the
100,005-record Evidence constituent had completed; soak was uncredited and rerun independently, then
passed.

Using that same preliminary packaged binary, Watch 26 verified 459 contiguous observations / 3
segments with 444 Evidence records and zero omissions; Watch 27 verified 36,144 / 8 with 36,142
Evidence records and zero omissions; and the Beta2 field watch verified 5,774 / 2 with 5,770 Evidence
records and zero omissions. Strict archive queries and Finalized Investigation passed, including exact
field identities PID 1426/start 1255 and PID 2454/start 2292. Historical archives correctly retain
the observations recorded by their original versions and do not retroactively invent Beta3/RC1
runtime attribution.

These preliminary-package facts are now frozen into the validation record. Because this record update
changes source bytes, the internal manifest and delivery archives must be regenerated from scratch.
The final immutable delivery ZIP must then pass the complete normal release gate and backward/field
artifact replay again before delivery; no package byte may change afterward.
