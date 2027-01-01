# Rescue 0.3 validation record

Date: 2026-08-11

## Scope

Stable-release promotion from the exact owner-approved `0.3-rc1` source. The slice changes release
version identity, current-facing release documentation, package-contract metadata, and exact-version
test fixtures only. It adds no runtime sensor, detector, protocol/schema change, privilege expansion,
remediation behavior, scoring change, archive/Evidence semantic change, or persistent-data migration.

## Parent provenance

- Approved RC1 ZIP SHA-256: `3c22641ced1dad5fe2e655f71614801a8bfea9ec7af871b831c0b7b183d63396`.
- Approved RC1 tar.gz SHA-256: `ec7cd3843e3a82c96b1cf29019aa51a23513fdc0d638390110b7ad33893b0984`.
- The supplied RC1 tar.gz used for this promotion independently matched that recorded SHA-256.
- All 205 RC1 internal manifest entries verified before editing.
- An untouched-parent fatal-warning GCC build and all 26 unit suites passed using only an external
  validation ncurses compatibility header plus the system runtime ncurses/tinfo libraries; the first
  aggregate build hit the runner ceiling during compilation and was uncredited, then the same clean
  build was continued and all 26 suites passed.
- The owner explicitly approved RC1 after field testing on 2026-08-11.
- Stable freeze rule: direct recursive comparison with exact RC1 must show zero changes under `src/`.

## Compatibility

Collector protocol v11, snapshot v8, process v4, network v3, archive v1, baseline v2, observation v1,
Evidence v3, evidence-index v1, watch descriptor v1, and RWS1 v1 are unchanged. No migration is
introduced.

## Promotion changes

Expected differences from exact RC1 are confined to:

- `VERSION` and `include/rescue/version.hpp`;
- stable-release README/architecture/security/upgrade/config headings and current language;
- `SAVEPOINT.md`, `VALIDATION_RECORD_0.3.md`, `CHANGELOG.md`, documentation index, and
  `docs/0.3-final-release-promotion.md`;
- Makefile package/release-contract checks and stable release-gate wording; and
- exact-version unit/integration fixtures; and
- package-hygiene removal of the RC1-generated `tests/__pycache__/integration_memory_maps.cpython-313.pyc` bytecode artifact and its now-empty directory. This file was present in the approved RC1 archive/manifest but is generated Python cache material, not Rescue source or runtime logic.

Historical validation records and historical release notes are retained as historical facts and are
not rewritten merely to replace older producer-version strings.

## Build-environment caveat

The implementation runner has the real `libncursesw.so.6`/`libtinfo.so.6` runtime libraries but not
the normal ncurses development header or unversioned linker symlink. Validation therefore uses a
minimal external `/tmp` compatibility declaration header and links the real versioned runtime
libraries directly. The shim is outside the source tree, does not change Rescue warning flags or
source, and must never be packaged. The initial shim lacked key-code declarations and that failed
compile was uncredited; the corrected external shim then supported the parent gate and candidate
validation.

## Validation policy

Validation uses fatal warnings and the existing 26-unit/release-contract surface. No Rescue warning
flag, security boundary, or test is weakened to accommodate the runner. Timeout- or
runner-interrupted constituents are never credited; each incomplete constituent is rerun independently
or recorded as unavailable.

## Source-freeze requirement

Before packaging, a direct recursive comparison against a fresh extraction of the exact approved RC1
archive must prove zero `src/` changes. The package contract must reject private `RESTORE.md`, build
products, runtime sessions, and other non-source/private material.

## Package and exact-delivery requirement

After source validation, this record is frozen into the source tree, `SHA256SUMS` is regenerated, and
deterministic ZIP and tar.gz archives are built from scratch. Their normalized path/mode/content trees
must match. Both extracted formats must verify the internal manifest. The exact final delivery archive
must then be freshly extracted and rerun through the supported strict/unit/runtime/install/package
contract. Because editing this record after that gate would change the tested archive bytes, final
archive hashes and post-freeze exact-package observations are recorded in the separate private
`RESTORE.md` and delivery note.

## Post-0.3 boundary

No SICAR feature is included in stable 0.3. After explicit owner approval, feature development begins
on the SICAR-directed 0.4 line under the standing private recovery policy.

## Candidate compiler and unit validation

Observed on the stable source candidate before package freeze:

- fatal-warning GCC 14.2 build passed; all 26 unit suites passed;
- both GCC binaries reported `Rescue 0.3`;
- fatal-warning Clang 17 build passed after correcting only the external validation shim's
  ncurses attribute declaration; all 26 unit suites passed;
- the first Clang shim-facing invocation that exposed the signedness mismatch was uncredited;
- Clang ASan/LeakSanitizer/UBSan compilation completed after a runner-limited aggregate was
  continued, and all 26 unit suites passed with `detect_leaks=1`, `halt_on_error=1`, and UBSan
  halt/stacktrace settings; and
- no sanitizer diagnostic was observed in the credited suites.

## Normal GCC runtime/release-contract validation

The stable GCC candidate passed:

- privileged-boundary audit;
- package/document contract, including private `RESTORE.md` exclusion;
- systemd upgrade parser/migration integration;
- real tmpfiles runtime-directory ownership/recreation regression;
- Beta2 Release Readiness staged-state regression;
- operational Doctor integration;
- pseudo-terminal/report/archive and signed-baseline workflow;
- periodic Evidence rotation and chain verification;
- baseline diff/review/unsigned-update workflow;
- collector protocol v11 integration;
- watch-lease idle exit and socket reactivation;
- fragmented collector transport: 947,999 bytes across 20 packets;
- collector restart/session resynchronization;
- persistent detach/exact-ID resume;
- executable-memory live integration preserving Beta3 context semantics;
- Process Investigation integration;
- 100,005-record rotating Evidence checkpoint;
- 15-second bounded soak;
- staged install/reinstall/uninstall coherence and configuration preservation; and
- rendered `systemd-analyze verify` using the built collector path.

A combined executable-memory/Investigation/Evidence command reached no false pass state: the first
command completed executable-memory and Investigation before the missing large-test target caused a
nonzero shell result; those two observed passes were retained, and the 100,005-record target was then
built and run independently. No unrun constituent was credited.

## Clang runtime validation

Using the fatal-warning Clang 17 candidate, the following passed:

- terminal/report/signed-baseline integration;
- periodic Evidence rotation;
- baseline review/update;
- collector protocol integration;
- watch-lease lifecycle;
- fragmented collector transport: 949,399 bytes across 20 packets;
- collector restart/session resynchronization;
- persistent detach/exact-ID resume;
- executable-memory live integration;
- Process Investigation; and
- 100,005-record rotating Evidence.

One grouped Clang call reached the runner ceiling after collector restart and before detach/resume
finished; detach/resume was not credited from that call and was rerun independently. A later grouped
detach/resume + memory-map + Investigation call reached the runner ceiling after detach/resume;
memory-map and Investigation were separately rerun and passed.

## Sanitizer runtime validation

The Clang ASan/LeakSanitizer/UBSan candidate passed with no sanitizer diagnostic:

- terminal/report/signed-baseline integration;
- periodic Evidence rotation;
- baseline review/update;
- collector protocol integration;
- collector watch-lease lifecycle;
- fragmented collector transport: 958,791 bytes across 20 packets;
- collector restart/session resynchronization;
- persistent detach/exact-ID resume;
- executable-memory live integration;
- Process Investigation;
- 100,005-record rotating Evidence; and
- 15-second bounded soak.

## Source freeze result

A direct recursive comparison between `src/` in a fresh exact RC1 extraction and the stable candidate
showed zero differences. Runtime implementation is therefore byte-for-byte unchanged under `src/`.
Current changes are confined to the stable release/version/document/package-contract surfaces,
version-sensitive tests, and the explicitly documented removal of generated RC1 Python bytecode
package residue described above.

## Pre-package conclusion

No release-blocking defect was found in the stable-promotion candidate. The source is eligible for
manifest regeneration and deterministic package qualification. Final archive hashes, normalized
ZIP/tar equivalence, internal-manifest results, and exact-delivery retest results are intentionally
recorded outside this frozen file after final packaging so the tested archive bytes are not mutated.
