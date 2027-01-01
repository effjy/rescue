# Rescue 0.5.1 Validation Record

**Release:** Rescue 0.5.1 — Persistence Transition Coherence v1  
**Validation date:** 2026-08-13  
**Status:** SOURCE-FREEZE QUALIFIED. Source semantics, cross-compiler/sanitizer qualification, historical replay, and the final documented-tree GCC/package/security gate are complete; exact package freeze/retest remains pending. Rescue 0.5 remains owner-approved/canonical until explicit approval of exact delivered 0.5.1 bytes.

## 1. Approved parent provenance

Development started only from exact approved Rescue 0.5.

- approved 0.5 ZIP SHA-256: `c570639196db1ce158f60153574a581119ab61f695279a9ef63e867e5edd797b`
- approved 0.5 tar.gz SHA-256: `1066802a3ff65fac466104559c17fa950664697f809aacb57ebe30c27bab7ae3`
- parent internal manifest: 249/249 non-manifest files verified
- parent layout: one current root validation record + 32 historical records
- parent version: 0.5

Before source editing the untouched parent passed:

- package contract and privileged-boundary audit;
- strict C++17 fatal-warning GCC build;
- all 33 approved parent C++ unit suites;
- FORTIFY ignored-result regression;
- terminal/report, Evidence rotation, baseline review;
- collector protocol/lifecycle, fragmentation (950,239 bytes / 20 packets), Doctor, restart/resync, independently rerun detach/exact-ID resume;
- executable-memory + 0.5 temporal graph integration, Investigation, Coverage, process/network and filesystem challenge/calibration, Proof Capsule v2, Trust Posture/Sensor Epoch.

Long aggregate invocations that reached the runner ceiling did not confer credit to unfinished constituents; those constituents were rerun independently.

## 2. Why the causal design was narrowed

The approved 0.5 source and long-duration field regression do not provide a trusted writer PID for filesystem/persistence mutation. The inotify path records path/action/mask context, and the long-night Chrome content-equivalent rewrite explicitly recorded `writer_identity_trusted=false`.

Therefore 0.5.1 rejects the stronger Causal Persistence Continuity claim. Temporal proximity, cgroup membership, names, and command-line/path equality are not writer proof. No causal actor edge is created.

## 3. Feature contract

Model `persistence-transition-coherence-v1` / schema 1; invariant `systemd-service-exec-coherence-v1` / version 1.

The unprivileged invariant conservatively relates:

- a supported simple systemd system-service `ExecStart` declaration;
- the current declared executable pathname object from unprivileged filesystem metadata;
- collector-observed service-cgroup context for an exact PID/start identity;
- existing Executable Identity Continuity mapped executable object(s).

Every relation/checkpoint carries:

- declaration witness `unprivileged-systemd-unit-file-parse`;
- target-object witness `unprivileged-filesystem-stat`;
- runtime witness `collector-/proc/<pid>/cgroup`;
- executable witness `executable-identity-v1`;
- `writer_identity_trusted=false`;
- `causal_attribution=not_claimed`;
- interpretation `coherence_evidence_not_causal_attribution`.

States: coherent, target-object-divergence, target-missing, mapping-conflict, no-running-target, unsupported-declaration, indeterminate. Only divergence/missing/conflict are positive seams.

Temporal transitions: entered-seam, changed-seam, resolved-seam, seam-became-indeterminate, seam-relation-ended. A relation ending after a positive seam is not silently counted as resolution.

Missing declared targets are positive only with an exact bound runtime relationship. Dormant missing-target declarations remain neutral context.

## 4. Parser/bounds contract

System roots are considered in `/etc`, `/run`, `/usr/local/lib`, `/usr/lib` precedence order. V1 rejects aliases/symlinks, visible drop-ins, multiple/reset commands, line continuations, RootDirectory/RootImage, nonabsolute/ambiguous executable tokens, quoting/escaping/specifiers/environment/traversal, unstable/nonregular files, and incomplete root visibility.

Default bounds: 2,048 units; 4,096 relations; 16,384 nodes; 16,384 edges; 256 service processes per unit; 256 KiB per unit file.

Per-relation topology capacity is preflighted atomically. Upstream Executable Identity Continuity truncation is reported separately as `executable_identity_omitted` rather than inflating this layer's `bounded_omitted`.

## 5. Development validation credited before source freeze

Final current source has passed:

- strict GCC C++17 fatal-warning full-tree build;
- all **34** C++ unit suites;
- FORTIFY ignored-result regression;
- package contract and privileged-boundary audit;
- systemd unit/integrity, upgrade/migration, tmpfiles/runtime DAC, Release Readiness;
- real pseudo-terminal/report integration, now requiring the 0.5.1 Persistence Transition Coherence report section and a finalized-archive `persistence-coherence` checkpoint with `writer_identity_trusted=false` and `causal_attribution=not_claimed`;
- Evidence rotation and baseline review;
- collector protocol/lifecycle, fragmentation (**954,323 bytes / 20 packets**), Doctor, restart/resynchronization, detach/exact-ID resume;
- Executable Identity Continuity + 0.5 Temporal Consistency Graph integration;
- live disposable Persistence Transition Coherence coherent -> target-object-divergence / entered-seam -> coherent / resolved-seam cycle;
- Investigation, Coverage Ledger / Provable Answers, process/network challenge, filesystem challenge + robust calibration, Proof Capsule v2, Trust Posture / Sensor Epoch;
- 100,005-record rotating Evidence;
- 15-second bounded soak;
- staged install/reinstall/uninstall/config preservation.

Clang 17 qualification:

- strict C++17 fatal-warning main + collector build;
- all **34** C++ unit suites;
- Clang FORTIFY regression;
- live persistence coherence cycle;
- PTY/report checkpoint;
- collector protocol/lifecycle/restart/resume;
- executable-memory / temporal graph;
- Investigation, Coverage, both challenge classes/calibration, Proof v2, Trust Posture.

Clang ASan + UBSan + leak-detection qualification:

- instrumented main + collector build;
- all **34** C++ unit suites with `ASAN_OPTIONS=detect_leaks=1:halt_on_error=1` and `UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1`;
- live persistence coherence cycle;
- executable-memory / temporal graph;
- detach/exact-ID resume;
- Investigation, Coverage, both challenge classes/calibration, Proof v2, Trust Posture;
- 100,005-record Evidence;
- 15-second soak.

Real-host conservative declaration parser smoke after the dormant-missing-target refinement:

- considered 134;
- supported 73;
- unsupported 61;
- parser truncated 0;
- unreadable roots 0;
- precedence visibility complete;
- positive seams 0 without a runtime binding;
- nodes 229 / edges 120.

The live fixture executes a real disposable binary and uses real `/proc/<pid>/maps` + Executable Identity Continuity while supplying a **synthetic service-cgroup label** and a temporary unit-root fixture. It proves the executable-object/coherence transition state machine without modifying real systemd and does **not** field-qualify systemd launch or writer causality.

Historical compatibility under final-source GCC:

- approved 0.4 Firefox exact identity seq1-248 remains `DISPROVEN`, contradicting evidence 13 and 16;
- approved 0.4 Rescue exact identity seq1-248 remains `INDETERMINATE`;
- same Rescue identity seq19-248 remains `PROVEN-WITHIN-COVERAGE`;
- historical schema-v1 Proof Capsule remains `SOURCE-REPLAY-VERIFIED`, payload `02eeee921b9c7467a5c3ec6e1b53aaab66e502afdacdc7461a21816a40905819`;
- real schema-v2 Proof Capsule remains `SOURCE-REPLAY-VERIFIED`, payload `efcef31690a0d6d9c2e83d6e9d3d3e3c5bb56967ade87991314a54d1ba6670c1`, Trust Posture/Sensor Epoch context present;
- historical approved 0.4.5 watch7 still contains **0 `temporal-graph` observations out of 1,451**;
- approved short 0.5 watch8 contains **0 `persistence-coherence` observations out of 1,055**;
- approved 0.5 long-night regression contains **0 `persistence-coherence` observations out of 94,735**.

This confirms that 0.5.1 adds new observations only to 0.5.1-era archives and does not retroactively manufacture evidence in historical archives.

## 6. Validation/development incidents preserved in the ledger

The runner lacks native ncurses development headers/unversioned link names. As during 0.5 qualification, validation uses an external `/tmp/rescue-ncurses-shim/ncurses.h` plus direct versioned `libncursesw.so.6` / `libtinfo.so.6`. The shim is validation-only and must never be packaged.

Preserve these non-credit or defect findings rather than smoothing them over:

1. Two pre-edit parent-build attempts exposed incomplete **external shim** declarations/macros, including a `clear()` macro collision with `std::vector::clear()`. They received zero parent-build credit; approved parent source was unchanged.
2. The first standalone new-module strict compile caught an unused helper parameter under `-Werror`; the 0.5.1 source was corrected before app integration and rerun.
3. The first real-host parser smoke exposed two dormant vendor quota units whose missing `/usr/sbin/quotaon` target would have produced noisy positive `target-missing` seams without any runtime binding. Semantics were tightened: target-missing is positive only with an exact runtime relationship; dormant missing declarations remain neutral `no-running-target`. Affected unit/live/real-host tests were rerun.
4. Release Readiness caught a real 0.5.1 version-consistency defect: `VERSION`/docs said 0.5.1 while `include/rescue/version.hpp` and current-version regressions still said 0.5. The display-version source and only current-version regressions were corrected; historical 0.5 fixtures remained unchanged. Final GCC/unit/runtime qualification was rerun afterward.
5. Independent watch-resume validation then caught one remaining stale current-version expectation in the descriptor integration. The produced descriptor was correct; the test expectation was updated to 0.5.1 and resume reran independently PASS.
6. Several long GCC/Clang/sanitizer integration commands reached the runner foreground ceiling. Only constituents that completed before termination were credited. Unfinished tests were rerun independently. Test-owned orphan PIDs from interrupted runs were identified and cleaned by exact PID rather than broad process matching.
7. The first Clang copy attempt used an overly broad `rsync --exclude rescue`, accidentally omitting `include/rescue/`. That malformed copy received zero Clang credit and was discarded; a fresh copy using root-anchored exclusions was byte-compared to master before qualification.
8. The first sanitizer continuation command mistakenly passed literal Make variables such as `$(PARSER_TEST)` as shell-generated targets. That command received zero sanitizer-suite credit. Qualification continued using canonical Make targets `all` and `test`.
9. One grouped sanitizer persistence+memory invocation completed the new persistence cycle but timed out during inherited memory-map integration. Only persistence was credited; exact remaining validation PIDs were killed and memory-map integration was rerun independently PASS.

Timeouts/tooling failures are never converted into PASS.

## 7. Remaining before candidate handoff

Source semantics are now pre-package qualified. Remaining release work is packaging/retest only:

- final documented-tree package contract + privileged audit + clean strict GCC build + all34 + FORTIFY;
- source freeze, residue cleanup, one current root validation record + 33 history, regenerated internal `SHA256SUMS`;
- deterministic duplicate ZIP/tar builds and exact stored path/type/mode/hash parity;
- fresh-extraction internal manifest verification;
- exact frozen ZIP rebuild/unit/FORTIFY/runtime/install/historical retest, including Persistence Transition Coherence live integration and zero-retroactive 0.5 queries;
- private cold-start-complete RESTORE handoff.

After source freeze, any defect requires preserving the frozen candidate and making an explicit replacement decision; no silent patch/repack. Rescue 0.5 remains canonical until explicit owner approval of exact 0.5.1 bytes.

