# Rescue 0.5 Validation Record

**Release:** Rescue 0.5 — Temporal Consistency Graph v1 + Executable Object Seam v1  
**Validation date:** 2026-08-12  
**Status at source freeze:** PRE-PACKAGE QUALIFIED CANDIDATE. Rescue 0.4.5 remains owner-approved/canonical until explicit owner approval of the exact delivered 0.5 archives.

## 1. Approved parent provenance

Development began only after the owner re-supplied the exact approved Rescue 0.4.5 tarball. The re-upload was necessary because the prior generated archive was no longer mounted in the working environment; no parent was reconstructed from RESTORE, field watches, binaries, snippets, or remembered source.

- approved 0.4.5 tar.gz SHA-256: `87af86f81f08cafd7b4fa3c11017c3b62116df8f737c1aa1d48ab3d5d9393020`
- parent internal root manifest: 244/244 non-manifest files verified
- parent layout: one current root validation record + 31 historical records
- parent version: 0.4.5

Before source editing, the untouched approved parent passed:

- strict C++17 fatal-warning GCC build;
- all 32 approved parent C++ unit suites;
- package contract;
- privileged collector-boundary audit;
- `_FORTIFY_SOURCE=3` ignored-result challenge regression;
- systemd upgrade/migration, tmpfiles/runtime DAC, Release Readiness, terminal/report, Evidence rotation, and baseline-review integrations;
- collector protocol/lifecycle, fragmentation, Doctor, restart/resynchronization, detach/exact-ID resume;
- executable-memory/Executable Identity Continuity, Investigation, Coverage, both Active Coverage Challenge classes/calibration, Proof Capsule, Trust Posture/Sensor Epoch;
- 100,005-record rotating Evidence regression.

A long aggregate parent `make check` reached the runner ceiling while collector integration was executing. Only already completed constituents were credited; collector and every unfinished later constituent were rerun independently. Fragmentation in the independently completed parent gate was 949,106 bytes / 20 packets.

## 2. 0.5 feature contract

0.5 adds `temporal-consistency-graph-v1`, graph schema 1, and the first reviewed invariant `executable-object-seam-v1`, invariant version 1.

For a bounded exact `(PID,start-time-ticks)` identity the graph can relate:

- process identity;
- collector `/proc/<pid>/exe` executable pathname;
- collector `/proc/<pid>/maps` retained executable device/inode object(s);
- current pathname device/inode from unprivileged `stat(2)`.

Witness language is deliberately constrained:

- `/proc/<pid>/exe` and `/proc/<pid>/maps` are `corroborating_procfs`, not independent roots of truth;
- pathname metadata is a separate filesystem-state view;
- all views remain inside the same in-guest/kernel trust ceiling.

Invariant states:

- `coherent`;
- `object-divergence` (underlying 0.4.5 `path-replaced`);
- `path-missing`;
- `mapping-conflict`;
- `indeterminate`.

Evidence-bearing transitions:

- `entered-seam`;
- `changed-seam`;
- `resolved-seam`;
- `seam-became-indeterminate`.

A same-state positive seam whose object relationship changes is explicitly `changed-seam`; an unchanged same-state positive seam does not repeat transition evidence.

Default graph bounds are 4,096 identities, 16,384 nodes, and 16,384 edges. Capacity is preflighted per identity: an identity that cannot fit is omitted atomically and increments `boundedOmitted`; no partial node/edge topology is left behind for that identity.

The graph is evidence/consistency structure, not a malware verdict. It adds no score change, malware probability, automatic incident, allowlist, or suppression.

## 3. Architecture and compatibility

No collector wire/schema or privilege expansion was introduced.

Unchanged contracts:

- collector protocol v11 / `RSCA`;
- snapshot v8;
- process event v4;
- network event v3;
- archive v1;
- baseline v2;
- observation v1;
- Evidence v3 / evidence-index v1;
- watch descriptor v1 / RWS1 v1;
- Proof Capsule historical schema v1 / current writer schema v2;
- `no-remote-network-v1` derivation.

`rescue-collector` remains root/read-only/bounded/shell-free/external-process-free/`fork`-`exec`-free/key-free. Temporal graph analysis is linked/executed only on the unprivileged `rescue` side.

## 4. GCC qualification

Observed before final semantic hardening:

- fatal-warning GCC build: PASS;
- all 33 C++ unit suites: PASS;
- package contract, privileged-boundary audit, and FORTIFY challenge regression: PASS;
- systemd upgrade/migration, tmpfiles, Release Readiness, terminal/report, Evidence rotation, baseline review: PASS;
- collector integration/lifecycle, fragmentation (953,502 bytes / 20 packets), Doctor, restart/resync, detach/resume: PASS;
- executable-memory + temporal enter->resolve graph integration: PASS;
- Investigation, Coverage, both challenge classes/calibration, Proof Capsule v2, Trust Posture/Sensor Epoch: PASS;
- 100,005-record Evidence: PASS;
- 15-second soak: PASS;
- staged install/reinstall/uninstall/config-preservation: PASS.

Grouped commands that reached the runner ceiling were not blanket-credited. In particular, detach/resume and Investigation were independently rerun after grouped invocations ended before those constituents completed.

After final semantic hardening (`relationshipChanged` transition classification plus atomic node/edge-bound regressions):

- fatal-warning incremental rebuild of affected source: PASS;
- all 33 C++ unit suites: PASS;
- live disposable executable replacement/restore temporal cycle: PASS.

## 5. Clang 17 qualification

The first Clang attempt was uncredited because the external validation-only ncurses compatibility shim used unsigned attribute macros that did not match the effective real ncurses call-site behavior and caused inherited `investigation_ui.cpp` sign-conversion diagnostics. Only the `/tmp` shim was corrected; no RESCUE source was changed for that environment false alarm.

A clean restarted Clang 17 qualification then passed:

- strict C++17 fatal-warning `rescue` + `rescue-collector` link;
- all 33 C++ unit suites;
- FORTIFY challenge compile gate;
- terminal/report;
- collector protocol/lifecycle;
- restart/resync;
- detach/exact-ID resume (independent rerun after a grouped runner-ceiling interruption);
- live executable-memory + temporal entered-seam/report/resolved-seam cycle;
- Investigation;
- Coverage;
- process/network and filesystem challenge/calibration;
- Proof Capsule v2;
- Trust Posture / Sensor Epoch.

The first foreground Clang memory/graph attempts reached the runner execution ceiling and left test-owned watches. Only the exact validation PIDs were terminated; those attempts were uncredited. A detached independently polled rerun completed with explicit PASS.

After final semantic hardening, the affected Clang objects rebuilt and all 33 C++ suites plus the live temporal enter->resolve cycle passed again.

## 6. Clang ASan + UBSan + LeakSanitizer qualification

Sanitizer settings:

- Clang C++17;
- `-O1 -g3 -fno-omit-frame-pointer`;
- `-fsanitize=address,undefined`;
- `ASAN_OPTIONS=detect_leaks=1:halt_on_error=1`;
- `UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1`.

One sanitizer work tree was deliberately discarded with zero credit: a container client error incorrectly appeared to reject a background build even though that build remained active; a fallback make then touched the same tree concurrently. The exact build process tree was terminated and the entire sanitizer tree was recreated from the master source before credited sanitizer work began.

Credited clean sanitizer qualification:

- complete `rescue` + `rescue-collector` link: PASS;
- all 33 C++ unit suites: PASS;
- terminal/report: PASS;
- collector restart/resync: PASS;
- detach/exact-ID resume: PASS;
- live executable-memory + temporal enter->resolve cycle: PASS;
- Investigation: PASS;
- Coverage: PASS;
- process/network challenge: PASS;
- filesystem challenge + robust calibration: PASS;
- Proof Capsule v2: PASS;
- Trust Posture / Sensor Epoch: PASS;
- 100,005-record rotating Evidence: PASS;
- 15-second soak: PASS.

The final semantic-hardening source was copied into the clean sanitizer tree. The aggregate all-33 test invocation reached the runner ceiling after the first 23 suites had passed; every unfinished suite was rerun independently. Final result: all 33 suites PASS. The live temporal enter->resolve integration also PASSed under the final sanitizer binary.

No ASan, UBSan, or leak diagnostic was observed in any credited sanitizer gate.

## 7. Temporal graph live regression

The disposable integration uses temporary fixture binaries only; no production/system executable is replaced.

For one exact process identity it exercises:

1. original object A mapped/running;
2. executable pathname atomically replaced by distinct object B;
3. raw 0.4.5 `executable-identity` emits `path-replaced`;
4. 0.5 graph emits `entered-seam / object-divergence` for the same PID/start identity;
5. operator report emits a bounded graph checkpoint before archive checkpoint sealing;
6. original hard-linked object A is atomically restored while the same process remains running;
7. continuity becomes coherent;
8. graph emits `resolved-seam / coherent` for the same exact identity.

The cycle passed under GCC, Clang, and sanitizers. Unit coverage additionally locks positive-state changes, same-state relationship changes, positive->indeterminate preservation, non-positive noise suppression, identity bounds, and atomic node/edge-bound omission.

## 8. Historical compatibility after final source hardening

Using the final GCC 0.5 binary:

Approved 0.4 field archive:

- Firefox PID272299/start10748159, seq1-248 -> `DISPROVEN`, contradicting evidence 13 and 16;
- Rescue PID554390/start18699428, seq1-248 -> `INDETERMINATE`;
- same Rescue identity, seq19-248 -> `PROVEN-WITHIN-COVERAGE`.

Historical 0.4.2 Proof Capsule schema v1:

- `SOURCE-REPLAY-VERIFIED`;
- payload SHA-256 `02eeee921b9c7467a5c3ec6e1b53aaab66e502afdacdc7461a21816a40905819`.

Real owner 0.4.4 Proof Capsule schema v2:

- `SOURCE-REPLAY-VERIFIED`;
- Trust Posture / Sensor Epoch context present;
- payload SHA-256 `efcef31690a0d6d9c2e83d6e9d3d3e3c5bb56967ade87991314a54d1ba6670c1`.

Approved 0.4.5 watch7:

- Sensor Epoch remains archive/start 1, process coverage 8, network 9, filesystem 10, posture 11, process/network challenge 444, filesystem challenge 556;
- `rescue archive query --source temporal-graph` matched **0 of 1,451** observations, confirming that 0.5 does not retroactively manufacture graph observations inside historical archives.

## 9. Validation environment notes

The runner lacks ncurses development headers/unversioned linker symlinks. Validation used an external, non-packaged `/tmp/rescue-ncurses-shim/ncurses.h` plus direct versioned runtime libraries:

- `/lib/x86_64-linux-gnu/libncursesw.so.6`
- `/lib/x86_64-linux-gnu/libtinfo.so.6`

The shim is validation-only and must not appear in source packages. Shim setup failures are not product failures and were not credited as validation passes.

Runner execution ceilings are treated as neither PASS nor FAIL. Only constituents with explicit completed outcomes are credited; unfinished work is rerun independently.

## 10. Pre-freeze package contract

The release archive must contain:

- exactly one current root `VALIDATION_RECORD_0.5.md`;
- approved `VALIDATION_RECORD_0.4.5.md` under `docs/validation-history/`;
- 32 historical validation records total;
- root `SAVEPOINT.md`;
- root internal `SHA256SUMS` generated only after source cleanup/freeze;
- `docs/0.5-temporal-consistency-graph.md`.

`RESTORE.md`, build products, object/dependency files, generated sessions/reports, Python caches, and the external ncurses shim must not be packaged.

Exact ZIP/tar hashes, deterministic duplicate-package results, fresh-extraction manifest verification, exact-delivery retest, install/systemd exact-package checks, and owner field qualification are intentionally **post-freeze facts**. They must not be written back into this in-archive record after package bytes are frozen; record them in the external checksum file and private hardened RESTORE instead.

## 11. Approval boundary

This validation record does not constitute owner approval. Exact Rescue 0.4.5 remains canonical until the owner explicitly approves the exact delivered Rescue 0.5 archive bytes after field qualification.
