# Rescue 0.5.4 Validation Record

**Candidate:** Rescue 0.5.4 — Execution Provenance Epoch v1  
**Approved parent:** exact owner-approved Rescue 0.5.3  
**Status:** implementation/compiler/runtime/sanitizer + post-ledger exact-package qualification complete; final deterministic delivery promotion/replay remains before owner handoff.

## Parent provenance

Exact approved Rescue 0.5.3 was the only development parent:

- parent tar.gz SHA-256 `a3207ef42f93cf46238987fd0dd36c3db1d7e346610ec6ab2954846ad780a2fd`;
- parent ZIP SHA-256 `8a9c247d0be21232462f8ba29f9a6b7af6cd953550936d0d8f79cfaa04187833`;
- parent checksum-file SHA-256 `2e28450143ac0191723875492c1fef60c0165aa3fc0b265cb4797aac59e0ca68`.

The parent archive hashes were verified before extraction. Approved Rescue 0.5.3 bytes were not modified or repacked.

## Implemented scope

Execution Provenance Epoch v1 is defined in `docs/0.5.4-execution-provenance-epoch.md`:

- model `execution-provenance-epoch-v1`, schema 1;
- invariant `exact-principal-provenance-epoch-v1`, version 1;
- exact principal key remains boot context plus `(PID,start-time-ticks)`;
- a watch-local monotonically increasing epoch ID and per-principal revision version the bounded set of currently defensible provenance facts;
- first binding is quiet; defining state changes rotate to a fresh epoch; old epochs are never resurrected;
- coverage degradation/indeterminacy and later recovery also rotate the epoch so a future authorization cannot silently survive an evidence-quality break;
- normal process exit retires current in-memory relation without per-process archive flooding;
- states are `bound`, `degraded`, `indeterminate`;
- provenance conditions are separately `coherent`, `divergent`, `indeterminate`;
- a `bound/divergent` epoch is valid: RESCUE knows which divergent state it is observing; it is not a trust or safety verdict;
- `epoch_interpretation=observer_version_not_complete_process_history`;
- `authorization_interpretation=binding_primitive_not_authorization`;
- `authorization_state=not_implemented`;
- `memory_absence_claimed=false`;
- max retained epoch relations 4096; report table max 250.

Observed epoch inputs use existing approved evidence only: boot ID, UID, tracer state, cgroup, network namespace, Executable Identity Continuity, retained Executable-Memory Provenance state/signature when present, and memory/context coverage quality.

No collector wire field, privilege, sensor, enforcement path, BPF/LSM program, ptrace/process manipulation, raw process-memory read, packet payload collection, or signing key was added. Collector protocol remains v12 and network-event schema remains v4.

## Compiler / reviewer environment

- strict GCC validation compiler: `g++ (Debian 14.2.0-19) 14.2.0`;
- strict Clang validation compiler: `clang version 17.0.0`;
- reviewer container lacks the native ncurses development header and unversioned linker metadata;
- full-app validation therefore used the isolated external header `/mnt/data/rescue-validation-ncurses/ncurses.h` and exact installed runtime libraries `libncursesw.so.6` + `libtinfo.so.6`;
- the shim/library workaround is validation-only, outside the source tree, and must never be packaged;
- ordinary owner Ubuntu compilation with native ncurses development headers remains part of field qualification.

## Validation incidents and non-credit accounting

The following attempts are deliberately **not** counted as PASS gates:

1. First strict full-app compile invocation hit the tool runner ceiling during ordinary compilation; no full-build PASS credited.
2. Continued strict compile completed source compilation, but a validation-only direct ncurses link initially omitted `libtinfo.so.6`; the environmental linker failure was uncredited. Re-linking with the exact installed `libncursesw.so.6` + `libtinfo.so.6` required no RESCUE source change.
3. First 0.5.4 memory integration accidentally exercised a stale pre-version-bump `rescue` executable because `make test` rebuilt objects/tests but did not relink the app; that run was uncredited. The actual 0.5.4 binary was relinked and the fixture rerun from scratch.
4. A validation shell used unsupported `./rescue --version` under `set -e`; Rescue correctly printed usage/nonzero and the shell stopped before the integration. No integration credit was taken from that invocation.
5. Moving the former 0.5.3 root validation record into `docs/validation-history` correctly increased historical records from 35 to 36; `package-check` caught the stale expected count. The package contract was corrected to 36 before any freeze.
6. `package-check` also caught the required literal release-hygiene rule for `RESTORE.md`; SAVEPOINT wording was tightened to `RESTORE.md must not ...` before freeze.
7. A combined normal runtime batch hit the runner ceiling during persistent/evidence testing. Any constituent not explicitly completed was uncredited and rerun independently.
8. The interrupted Evidence-rotation fixture left its own detached 0.5.4 test watch active; a clean rerun correctly refused a second watch. Only the exact interrupted test PIDs/session were cleaned up; the Evidence-rotation fixture was then rerun independently and passed.
9. Historical Evidence-index verification initially used the source-tree current directory while the index stored a relative report path. The stored report hash itself matched. Rerunning with the explicit moved report path independently verified the report binding; the failed path-resolution invocation was uncredited.
10. Fresh-tree strict Clang compilation required several runner-window continuations. No full Clang build credit was claimed until link plus all 37 suites were explicitly observed.
11. Fresh-tree sanitizer compilation likewise required several runner-window continuations. No sanitizer-suite credit was claimed until the sanitizer binaries were linked and every suite was explicitly observed.
12. The first sanitized real memory/epoch integration exceeded a single foreground runner window and was uncredited. It was rerun as one exact background job and polled to a recorded exit status 0.

13. The first exact-package FORTIFY+memory combined command hit the runner ceiling after the FORTIFY compilation line; memory integration from that chained invocation was uncredited. FORTIFY and the real memory/epoch integration were rerun independently and passed.
14. One exact-package systemd-upgrade command mistakenly passed the main `rescue` binary to `integration_systemd_upgrade.py`; Rescue correctly rejected the helper-only `preflight` subcommand. That chained systemd/tmpfiles/readiness invocation was uncredited. The script contract was inspected, the packaged `build/rescue-systemd-upgrade` helper was built, and systemd upgrade/tmpfiles/Release Readiness were rerun independently and passed.

No interrupted, timed-out, stale-binary, path-resolution, wrong-helper, or environment-workaround attempt is converted into a PASS.

## Strict GCC qualification

Using fatal warnings and the external ncurses validation workaround described above:

- full application and collector compile/link: PASS;
- all **37 C++ suites**: PASS;
- new `test_execution_provenance_epoch`: PASS;
- package contract after history/RESTORE wording corrections: PASS;
- privileged-boundary audit: PASS — no shell or external-process execution in collector code;
- `_FORTIFY_SOURCE=3` / ignored-result coverage-challenge gate: PASS.

### New real feature fixture

`tests/integration_memory_maps.py` with the actual 0.5.4 app/collector: PASS.

The real Linux fixture preserves the inherited executable-object/memory-provenance cycle and additionally proves fresh provenance-epoch rotation for the same exact process when its executable pathname object is atomically replaced and restored. The archive/report expose fresh epoch IDs, `changed_components` including executable identity, and `authorization_state=not_implemented`. Restoration produces another fresh epoch rather than resurrecting an older authorization identity.

### Normal runtime / release matrix

Independently completed PASS gates include:

- collector protocol integration;
- collector on-demand watch-lease lifecycle/socket reactivation;
- fragmented collector transport (948,852 bytes across 20 packets in the recorded normal run);
- Doctor;
- collector restart/session resynchronization;
- persistent watch detach/resume;
- PTY/report + signed baseline integration;
- periodic rotating Evidence;
- baseline diff/review;
- inherited Persistence Transition Coherence live enter/resolve fixture;
- process Investigation;
- Coverage Ledger / Provable Answer CLI;
- Active Coverage Challenge live integration;
- tmpfs filesystem challenge + robust calibration;
- Proof Capsule CLI;
- Trust Posture / Sensor Epoch synthetic + live integration;
- 100,005-record rotating Evidence checkpoint;
- 15-second unattended soak;
- systemd installation-integrity test;
- systemd upgrade integration;
- tmpfiles runtime integration;
- Release Readiness integration.

## Historical compatibility / non-retroactivity

Approved 0.5.3 positive-seam field artifact `watch5.2.tar.gz`, SHA-256 `58799a2b3ffc270ef07edc91667727c03437230db630759e68157d413485790d`, was replayed with the 0.5.4 binary:

- archive producer remains Rescue 0.5.3;
- 2 segments;
- 386 observations;
- sequences 1-386 contiguous;
- archive verification PASS;
- query for source `provenance-epoch`: **0 of 386** — no retroactive 0.5.4 evidence manufacture;
- Evidence index explicit-report verification: 1 segment, 371 records, sequences 1-371, omissions 0, report VERIFIED;
- final historical checkpoint remains `c71dc9859c7f0b54f51a9591c82cee9ebde024435b4ad85556d0f0ed9f298c94`.

This preserves the 0.5.3 Discord/Electron natural positive provenance regression without rewriting history into the new epoch model.

## Strict Clang 17 qualification

A fresh copy at `/mnt/data/rescue-0.5.4-clang` was byte-compared with the documented master before compilation: **271 copied source/config/document files were byte-identical** at that validation stage.

With strict Clang 17 fatal warnings and the same external ncurses validation workaround:

- full application and collector compile/link: PASS;
- all **37 C++ suites**: PASS.

No source warning suppression or product-source workaround was introduced for Clang.

## ASan + UBSan + LeakSanitizer qualification

A fresh copy at `/mnt/data/rescue-0.5.4-sanitize` used Clang with:

- AddressSanitizer;
- UndefinedBehaviorSanitizer;
- leak detection enabled;
- `halt_on_error=1` and `abort_on_error=1` for ASan runtime checks;
- `halt_on_error=1` for UBSan;
- frame pointers retained.

Completed sanitizer gates:

- all **37 C++ suites**: PASS, explicitly observed across two test chunks after sanitizer link completion;
- real executable-memory / Execution Provenance Epoch replacement-restoration fixture: PASS;
- collector protocol integration: PASS;
- collector restart/session resynchronization: PASS;
- persistent watch detach/resume: PASS;
- inherited Persistence Transition Coherence live enter/resolve fixture: PASS;
- Coverage Ledger / Provable Answer CLI: PASS;
- Active Coverage Challenge live integration: PASS;
- tmpfs filesystem challenge + robust calibration: PASS;
- Proof Capsule CLI: PASS;
- Trust Posture / Sensor Epoch synthetic + live integration: PASS;
- 15-second unattended soak: PASS.

No ASan, UBSan, or leak finding surfaced in the credited sanitizer qualification.

## Deterministic package-tree qualification

After the final documented-tree strict GCC/all-37 rebuild and package/audit/FORTIFY gates, build products were removed and the internal manifest regenerated over every non-manifest regular source-package file. The pre-final packaging qualification established:

- 271 regular files including `SHA256SUMS`;
- 270 non-manifest files covered by the internal manifest;
- 17 stored directories including the archive root;
- 288 stored ZIP/tar entries total;
- exactly one root current validation record (`VALIDATION_RECORD_0.5.4.md`);
- 36 historical validation records under `docs/validation-history`;
- no symlinks;
- no `RESTORE.md`, field bundle, root executable, collector executable, object/dependency file, or runtime session residue;
- independently built preliminary ZIP A/B were byte-identical;
- independently built preliminary tar.gz A/B were byte-identical;
- ZIP/tar stored path, type, mode, and regular-file SHA-256 maps were exactly equal across all 288 entries.

The preliminary package bytes are intentionally disposable: this validation ledger update changes package content, so the internal manifest must be regenerated and a new post-ledger archive pair must be built. Those post-ledger archives receive fresh extraction/rebuild/runtime/historical replay before immutable delivery.

## Post-ledger exact-package qualification

After the preliminary package-tree facts above were committed to this validation record and the internal manifest was regenerated, a new deterministic post-ledger package candidate was built twice in each format. The pair was deliberately treated as replay input rather than final delivery bytes.

Package candidate results:

- ZIP A/B byte-identical; provisional ZIP size 1,282,639 bytes / SHA-256 `c0fa62e4ed18845b170196c94ce9c9b6d733bf37e0b231da9bf3cbb7cc2b9d19`;
- tar.gz A/B byte-identical; provisional tar size 1,103,651 bytes / SHA-256 `4de3ea14da1d30aac69d4b2459149b2a90297f752a5596ff35bb9bee51d6406e`;
- fresh exact ZIP extraction: internal manifest 270/270 PASS; package contract PASS; privileged-boundary audit PASS;
- strict GCC full app/collector rebuild from that exact extracted ZIP: PASS;
- all 37 C++ suites from the exact extracted ZIP: PASS;
- exact-package FORTIFY gate: PASS;
- real executable-memory / provenance-epoch replacement-restoration integration: PASS;
- collector protocol, restart/resynchronization, Doctor, and persistent detach/resume: PASS;
- inherited persistence enter/resolve: PASS;
- Coverage Ledger, active K challenge, F/tmpfs robust calibration: PASS;
- Proof Capsule and Trust Posture/Sensor Epoch: PASS;
- 100,005-record rotating Evidence checkpoint: PASS;
- PTY/report + signed baseline, periodic Evidence rotation, baseline review: PASS;
- corrected systemd-upgrade helper integration: PASS;
- tmpfiles runtime: PASS;
- Release Readiness staged install/upgrade/uninstall: PASS;
- 15-second unattended soak: PASS;
- approved 0.5.3 `watch5.2` archive replay: producer0.5.3, 386 observations, seq1-386 contiguous, archive verification PASS;
- exact-package query for `provenance-epoch`: 0 of 386 historical observations;
- historical Evidence index: 371 records, seq1-371, omissions0, report VERIFIED, checkpoint `c71dc9859c7f0b54f51a9591c82cee9ebde024435b4ad85556d0f0ed9f298c94`.

The provisional package hashes above are **not delivery hashes** because this completion record changes package bytes. Final promotion must regenerate `SHA256SUMS`, rebuild ZIP/tar twice, prove determinism/parity again, verify a fresh final extraction, and prove that implementation/test/config payload bytes remain identical to this heavily replayed package candidate apart from the final validation/SAVEPOINT/manifest bookkeeping files.

## Pre-handoff conclusion

The implemented 0.5.4 feature satisfies its intended bounded observer semantics without adding authorization or privileged collection. It preserves 0.5.3 provenance/W+X boundaries, rotates epochs across material provenance and evidence-quality changes, and refuses to resurrect older epoch identities after recovery.

No product defect is known. The only remaining work is deterministic final-delivery promotion and final exact-byte verification. No implementation/source change is permitted during that promotion.
