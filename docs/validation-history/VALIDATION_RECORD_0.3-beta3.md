# Rescue 0.3-beta3 validation record

**Scope:** Executable Memory Context  
**Canonical parent:** exact owner-approved Rescue 0.3-beta1a; immutable unapproved Beta2 used only as reviewed Release Readiness delta reference.

## Provenance

- Approved Beta1a tar SHA-256: `6561673410bcbb624456f7d65cd0301f22bb2b7ec955783e26f22d1786c750ee`.
- All 197 Beta1a internal manifest entries verified before reconstruction.
- Beta2 Release Readiness files were reapplied as a reviewed delta rather than treating Beta2 as an approved parent.
- Beta3 runtime source differs from Beta2 only in executable-memory interpretation/presentation files: `memory_maps.cpp`, `app_scans.cpp`, report/Investigation presentation, plus the matching public header.

## Executable-memory regressions

- Unit tests require exact PID/start identity, anonymous private W+X, a nonzero <=64 KiB region, executable libffi mapping, and GLib-family or Python runtime context before `plausibleFfiTrampoline` is true.
- >64 KiB W+X, missing libffi, and mismatched start identity fail closed.
- Live integration creates two explicit mappings: a 128 KiB generic anonymous private W+X and a 4 KiB W+X process that maps libffi + GObject. Both remain MEDIUM.
- The 128 KiB fixture archives `runtime_attribution=not_attributed`; the 4 KiB fixture archives `runtime_attribution=plausible_not_proven` and `runtime_context=libffi_ffi_trampoline_candidate`.
- Finding key remains `memory-wx:<pid>:<start>` and existing executable-memory/network HIGH correlation is unchanged.
- Expected Firefox/V8 JIT policy and deleted-mapping policy remain unchanged.

## Compiler and unit validation

- Fatal-warning GCC build passed.
- All 26 unit suites passed under GCC.
- Fatal-warning Clang 17 build passed.
- All 26 unit suites passed under Clang 17.
- Clang ASan/LeakSanitizer/UBSan build completed and all 26 unit suites passed with no sanitizer diagnostic. The first grouped sanitizer build hit the runner ceiling during compilation and was not credited; the same build was continued and the complete suites executed afterward.

## Normal runtime matrix

Passed under normal GCC:

- systemd upgrade/migration;
- real tmpfiles runtime-directory repair/recreation;
- Beta2 Release Readiness install/reinstall/uninstall coherence;
- Doctor;
- privileged-boundary audit;
- terminal/report/archive and signed-baseline workflow;
- periodic Evidence rotation;
- baseline review/update;
- collector protocol v11;
- watch-lease idle exit/reactivation;
- fragmented collector response: 948,195 bytes across 20 packets;
- collector restart/resynchronization;
- persistent detach/exact-ID resume (rerun independently after a grouped runner ceiling);
- Beta3 executable-memory live integration;
- Process Investigation;
- 100,005-record rotating Evidence checkpoint;
- 15-second bounded soak;
- staged install/config preservation; package contract; rendered systemd verification.

## Clang / sanitizer runtime

Normal Clang 17 passed the same release-readiness, systemd/tmpfiles, Doctor, terminal/evidence/baseline, collector protocol/lifecycle, executable-memory context, Investigation, 100,005-record Evidence, fragmentation (948,331 bytes / 20 packets), restart, independently rerun resume, and soak paths.

Sanitizer-built binaries passed executable-memory context, terminal/report, Evidence rotation, baseline, collector protocol/lifecycle, fragmentation (959,171 bytes / 20 packets), Doctor, restart, independently rerun resume, Investigation, 100,005-record Evidence, and soak with no ASan/LeakSanitizer/UBSan diagnostic. Timeout-interrupted grouped constituents were never credited.

## Backward / field artifact verification

Using the normal Beta3 binary:

- Watch 26: archive v1 finalized, 3 segments, 459 contiguous observations, Evidence index 444 records / 0 omissions / report VERIFIED, strict archive query passed, Finalized Investigation PID 940/start 1244 passed.
- Watch 27: archive v1 finalized, 8 segments, 36,144 contiguous observations, Evidence index 36,142 records / 0 omissions / report VERIFIED, strict archive query passed, Finalized Investigation PID 4148/start 3483 passed.
- Supplied Beta2 field watch: 2 segments, 5,774 contiguous observations, Evidence index 5,770 records / 0 omissions / report VERIFIED, strict archive query passed; Finalized Investigation PID 1426/start 1255 and PID 2454/start 2292 passed. Historical output correctly retains the archived W+X fact without retroactively claiming runtime attribution that Beta2 did not record.

## Compatibility

Collector protocol v11, snapshot v8, process v4, network v3, archive v1, baseline v2, observation v1, Evidence v3, evidence-index v1, watch descriptor v1, and RWS1 v1 are unchanged. No sensor, collector privilege, raw-memory path, finding severity, finding key, or persistent-schema migration.

## Preliminary exact-package qualification

A deterministic preliminary package was produced only after source validation and a fresh complete internal manifest. The preliminary source tree contained 204 regular files including `SHA256SUMS`, 16 source subdirectories, and 203 manifest entries; ZIP and tar.gz each stored 221 entries including the archive root. Two independently generated preliminary ZIPs were byte-identical, two preliminary tarballs were byte-identical, and normalized ZIP/tar names, modes, and file hashes had zero differences. Both extracted formats verified all 203 internal hashes.

A fresh extraction of the preliminary ZIP passed fatal-warning GCC rebuild, all 26 unit suites, systemd upgrade/migration, real tmpfiles recreation, Beta2 Release Readiness, Doctor, privileged-boundary audit, terminal/report/archive, Evidence rotation, baseline review, collector protocol/lifecycle, fragmented transport (963,987 bytes / 20 packets), collector restart, persistent detach/exact-ID resume, Beta3 executable-memory context, Investigation, 100,005-record Evidence, 15-second soak, staged install/reinstall/uninstall coherence, package contract, and rendered-systemd verification. One grouped exact-package invocation hit the runner ceiling during executable-memory integration; that constituent was not credited, test-owned processes were cleaned up, and the integration was rerun alone and passed.

The same preliminary packaged binary backward-verified Watch 26 (459 observations / 3 segments; Evidence 444 / 0 omissions), Watch 27 (36,144 / 8; Evidence 36,142 / 0 omissions), and the supplied Beta2 field watch (5,774 / 2; Evidence 5,770 / 0 omissions), including strict archive query and Finalized Investigation of PID 940/start 1244, PID 4148/start 3483, PID 1426/start 1255, and PID 2454/start 2292.

## Packaging state

Preliminary exact-package qualification is complete. This validation record is now frozen into the source tree. A new complete `SHA256SUMS` must be generated from this finalized tree, final deterministic ZIP/tar.gz packages must be built twice independently and compared, and the exact final delivery ZIP must repeat the normal release gate before delivery. No package byte may change after that final exact-package retest.
