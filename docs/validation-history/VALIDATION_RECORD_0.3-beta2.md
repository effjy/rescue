# Rescue 0.3-beta2 validation record

**Release:** Rescue 0.3-beta2 — Release Readiness  
**Parent:** exact owner-approved Rescue 0.3-beta1a  
**Status:** source and preliminary exact-package validation complete; final immutable packaging/exact-delivery retest follows this record

## Provenance

- Parent ZIP SHA-256: `31e34bfbe941ca8a95fc3000815c10076dd45f52678d41162fd9a661d2db63e3`.
- Parent tar.gz SHA-256: `6561673410bcbb624456f7d65cd0301f22bb2b7ec955783e26f22d1786c750ee`.
- All 197 Beta1a parent internal manifest entries verified before work.
- Untouched Beta1a completed fatal-warning GCC build, all 26 units, systemd/tmpfiles/terminal/evidence/
  baseline/collector/lifecycle/fragmentation/Doctor/restart/resume/memory/Investigation, 100,005-record
  Evidence, soak, staged-install, package, and privileged-boundary gates before first edit. A grouped
  persistent-resume timeout was not credited; resume and remaining constituents were rerun separately.

## Scope and source delta

Beta2 adds no runtime sensor/protocol/schema behavior. A direct recursive comparison against approved
Beta1a found zero differences under `src/`; under `include/` only `include/rescue/version.hpp` changes
release identity. The behavioral delta is Makefile/release-operation hardening plus tests/docs:

- installed Rescue/collector payload type, root ownership, package mode, and exact release-version checks;
- staged install/reinstall/uninstall coherence with administrator config preservation;
- boot-style tmpfiles recreation of an absent runtime directory;
- system-aware live uninstall: socket disable/stop, service stop, daemon-reload, failure-state reset,
  and empty direct runtime-directory removal; and
- Beta Stability Contract coverage plus `tests/integration_release_readiness.py`.

## GCC validation

- Fatal-warning GCC build passed.
- All 26 unit suites passed.
- Beta2 release-readiness integration passed.
- Alpha7 systemd migration and Beta1a tmpfiles/Doctor regressions passed.
- Terminal/report/archive, periodic Evidence, baseline review, collector protocol v11, on-demand
  lifecycle, fragmentation, Doctor, restart/resynchronization, persistent exact-ID resume,
  executable-memory visibility and Investigation passed.
- Fragmented collector response observed 952,648 bytes across 20 packets in the normal GCC matrix.
- 100,005-record rotating Evidence checkpoint passed.
- 15-second bounded soak passed.
- Staged install/upgrade/uninstall coherence, package contract, rendered systemd-unit verification,
  and privileged-boundary audit passed.

## Clang 17 validation

- Fatal-warning Clang 17 build passed.
- All 26 unit suites passed.
- Release-readiness, systemd migration, tmpfiles, terminal/report/archive, Evidence, baseline,
  collector protocol/lifecycle, Doctor, restart/resynchronization, persistent resume, executable
  memory, Investigation, 100,005-record Evidence and soak passed.
- One fragmented-collector aggregate hit the runner ceiling and was uncredited; standalone rerun
  passed with 1,626,068 bytes across 34 packets.
- Persistent-resume and soak aggregates that hit runner ceilings were likewise rerun independently
  and passed.

## Sanitizer validation

Clang ASan/LeakSanitizer/UBSan with fatal warnings:

- all 26 unit suites passed with no sanitizer diagnostics;
- Beta2 release-readiness integration, Beta1a tmpfiles regression and Doctor passed;
- terminal/report/archive, periodic Evidence, baseline review, collector protocol/lifecycle,
  collector restart, persistent resume, executable-memory and Investigation passed;
- 100,005-record rotating Evidence passed;
- fragmented collector passed with 1,628,047 bytes across 34 packets; and
- bounded soak passed.

A grouped sanitizer tail timed out after persistent resume had completed. Memory and Investigation
were not credited from that wrapper and were rerun independently, both passing without diagnostics.

## Backward field artifacts

Using the normal Beta2 binary:

- Watch 26 finalized archive verified: 3 segments, 459 observations, contiguous sequences 1-459;
  Evidence index verified 444 records, sequences 1-444, omissions 0, report binding verified;
  strict query validated all three headers/continuity; Finalized Investigation reconstructed PID
  940/start-time 1244 as historical `systemd-resolved` context.
- Watch 27 finalized archive verified: 8 segments, 36,144 observations, contiguous sequences
  1-36,144; Evidence index verified 36,142 records, sequences 1-36,142, omissions 0, report binding
  verified; strict query validated all eight headers/continuity; Finalized Investigation
  reconstructed Firefox PID 4148/start-time 3483.

The wrapper used only to print selected backward-check lines ended status 141 because `grep | head`
received SIGPIPE after every archive/evidence/query/investigation command had already succeeded.
That wrapper status is not credited as a product result; the completed verification commands are.

## Environment and timeout accounting

The runner has ncurses runtime libraries but no ncurses development headers. Builds therefore used
an external `/tmp` compatibility header plus system `libncursesw.so.6`/`libtinfo.so.6`; no shim is
inside the source tree/package and no Rescue warning/security check was weakened.

Runner command ceilings are never pass/fail evidence. Every unfinished constituent named above was
rerun independently before being credited.

## Preliminary exact-package gate

A clean preliminary package freeze was created from the source-validated tree only to qualify the
packaging procedure before the final validation record was frozen. Two independent preliminary ZIP
builds were byte-identical and two independent preliminary tar.gz builds were byte-identical. ZIP
and tar each contained exactly 217 entries: 201 regular files plus 16 directory entries (archive root
plus 15 source subdirectories). Stored names, regular-file modes/hashes, and directory modes matched
with zero differences. Both extracted formats verified all 200 internal manifest entries.

A fresh extraction of the preliminary ZIP then passed:

- fatal-warning GCC rebuild and all 26 unit suites;
- systemd integrity/migration, the real tmpfiles runtime regression, Beta2 release-readiness, and Doctor;
- terminal/report/archive, periodic Evidence, baseline review, collector protocol/lifecycle,
  fragmentation, restart/resynchronization, persistent exact-ID resume, executable-memory visibility,
  Investigation, 100,005-record Evidence, and 15-second soak;
- staged install/upgrade/uninstall coherence, package contract, and privileged-boundary audit;
- rendered service/socket verification with `systemd-analyze verify`; and
- Watch 26 and Watch 27 archive verification, Evidence-index/report binding, strict archive query, and
  exact-identity Finalized Investigation.

The grouped preliminary runtime command reached the runner ceiling while collector-restart was
running. Restart was not credited from that invocation; test-owned processes were removed and restart
was rerun independently and passed. All later constituents were run separately.

## Final package gate

Frozen source-tree target: 201 regular files including `SHA256SUMS`, 15 source subdirectories, and 200
internal manifest entries; expected archive entries including root directory: 217.

After this record and `SAVEPOINT.md` are frozen, the tree must be cleaned and internally re-hashed,
then final ZIP and tar.gz archives must each be generated twice independently. Repeated archives must
be byte-identical, ZIP/tar stored names/modes/content hashes must match exactly, and both formats must
verify all internal manifest entries. A fresh extraction of the exact final delivery ZIP must then
complete a fatal-warning GCC build, all 26 units, the complete normal release-readiness/runtime/install/
package/audit contract, rendered systemd verification, and Watch 26/27 backward verification.
`RESTORE.md` and private audit material must remain absent. No package byte may change after that exact
delivery retest.
