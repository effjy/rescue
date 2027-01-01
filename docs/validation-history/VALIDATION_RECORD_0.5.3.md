# Rescue 0.5.3 Validation Record

**Release:** Rescue 0.5.3 — Executable-Memory Provenance Continuity v1  
**Validation date:** 2026-08-14  
**Status:** DELIVERY-CANDIDATE QUALIFIED FOR FREEZE. Exact Rescue 0.5.2 remains OWNER-APPROVED/canonical until explicit owner field approval of the delivered 0.5.3 bytes. Final archive hashes and the final immutable-package replay are recorded in the separate private RESTORE handoff so this in-package ledger does not create a self-referential repack cycle.

## 1. Parent provenance

Development started only from exact approved Rescue 0.5.2 tar.gz SHA-256 `0b425ae195b2d80277e26d544e5f4a64329106027afc2d88f6269127989c8d6a` (1,074,888 bytes). The approved 0.5.2 ZIP SHA-256 is `807b37fd281e9fc42a70c64ea1043a8c3a3b71292e7711a3efdbe0ec49fd48e2`; the external checksum-file SHA-256 is `c0f2644dae12b2fb46c31f08f6b842c351c272d1a77a3ca5ea396d90869fb5a8`.

Formal 0.5.2 owner field artifact `watch2.tar.gz` is 119,337 bytes, SHA-256 `51cf9ba961ffa2f83244dec222ac821a7321fa5bab19c748e20e6dae616f6dbd`. The parent archive was independently hashed before edits and extracted separately for delta comparison.

## 2. Feature contract

Model `executable-memory-provenance-continuity-v1`, schema 1. Invariant `suspicious-executable-memory-principal-coherence-v1`, version 1.

Suspicious relation set:

- retained non-JIT writable+executable mappings;
- retained executable `memfd` mappings;
- retained deleted executable mappings.

Explicit expected-JIT W+X is excluded. Exact relation key is `(PID,start-time-ticks)`.

States:

- `coherent`;
- `principal-divergence`;
- `indeterminate`.

Only `principal-divergence` is positive.

Required interpretation contracts:

- `runtime_context_interpretation=context_only_not_allocation_origin_proof`;
- `memory_provenance_interpretation=provenance_coherence_evidence_not_benignity_verdict`;
- `allocation_origin_proven=false`;
- `benignity_verdict=not_claimed`.

Existing W+X severity, finding keys, and suppression semantics are unchanged. Libffi/GLib/Python context remains plausible context only and is not an allowlist or allocation-origin proof.

## 3. Coverage semantics and pre-freeze product correction

The first implementation globally converted every retained relation to `indeterminate` whenever any memory-map inventory coverage counter was incomplete. Real live integration exposed normal unrelated `/proc` churn, causing four fully retained exact relations to become indeterminate and preventing the intended divergence cycle.

The model was corrected before freeze to separate global inventory completeness from relation-local evaluability:

- the checkpoint/census still reports whether the whole executable-memory inventory was complete;
- a retained exact relation is evaluated from its own mapping evidence plus its exact principal witness;
- unrelated unreadable-process churn does not poison another retained relation;
- missing/indeterminate evidence for the exact relation still fails closed;
- directly retained positive principal divergence remains positive even if the global census is incomplete;
- incomplete global inventory prevents claims that no additional suspicious mappings exist;
- relation disappearance is not inferred from an incomplete current inventory.

The original failed live run is not credited as PASS. Post-correction unit and real live tests were rerun independently and passed.

## 4. Collector / compatibility boundary

0.5.3 adds no privileged sensor and no persistent or wire-format migration.

Unchanged:

- collector protocol v12 / `RSCA`;
- snapshot v8;
- process-event v4;
- network-event v4;
- archive v1;
- baseline v2;
- observation v1;
- Evidence v3 / evidence-index v1;
- watch descriptor v1 / RWS1 v1;
- Proof Capsule current writer v2 with historical v1 compatibility.

The collector remains root/read-only/bounded/shell-free/external-process-free/fork-exec-free/key-free. No enforcement, packet-payload capture, raw process-memory read, BPF/LSM program, ptrace/process manipulation, or signing-key placement is added.

## 5. Boundedness / temporal model

Default bounds:

- maximum relations: 4,096;
- maximum suspicious mappings per relation: 512;
- maximum suspicious mappings retained by the model: 16,384.

Capacity omissions are explicit via `bounded_omitted` and are never converted to absence.

Temporal transitions are:

- `context-changed`;
- `entered-principal-divergence`;
- `principal-divergence-changed`;
- `principal-divergence-resolved`;
- `became-indeterminate`;
- `relation-ended` only when a previously positive relation disappears under complete current inventory without observed coherent resolution.

Ordinary first coherent relations do not flood the archive. Every operator HTML report emits one aggregate `memory-provenance` checkpoint before report/Evidence sealing.

## 6. Real live invariant fixture

The inherited executable-memory live integration was extended instead of using a synthetic-only fixture. It exercises real anonymous non-JIT W+X, bounded libffi-context W+X, executable memfd/deleted mappings, and a real long-lived process. It atomically replaces the exact process's executable pathname object while `(PID,start)` remains alive and then restores it.

Required observed cycle passed after the coverage correction:

1. suspicious relation coherent;
2. object replacement -> `entered-principal-divergence` / `principal-divergence`;
3. object restoration -> `principal-divergence-resolved` and current `coherent`.

The original W+X evidence remains present; no benignity or allocation-origin proof is introduced.

## 7. Validation environment and uncredited attempts

The reviewer container lacks native ncurses development headers and the unversioned `libncursesw.so` development linker symlink. Full-application validation therefore used an external validation-only shim at `/mnt/data/rescue-validation-ncurses/ncurses.h` and direct links to installed runtime `/lib/x86_64-linux-gnu/libncursesw.so.6` plus `/lib/x86_64-linux-gnu/libtinfo.so.6`. The shim is outside the source tree and release packages. Owner native Ubuntu `make clean && make` remains the native-header field qualification.

The following attempts are explicitly uncredited rather than rewritten as PASS or product failure:

- initial shim compile missing `flushinp()`;
- later shim compile missing additional ncurses declarations/macros;
- ordinary `-lncursesw` link failure due absent development symlink;
- direct ncurses DSO link requiring explicit `libtinfo.so.6`;
- runner-ceiling/interrupted compile or combined runtime batches; incomplete constituents were rerun independently;
- initial live 0.5.3 invariant run exposed the real global-coverage semantic defect described above; only post-fix runs count;
- first historical Evidence `verify-index` invocation omitted the relocated `--report` path; it was rerun with the moved HTML path and passed;
- interrupted runtime batches could leave stale test-only persistent-watch state; stale fixtures were cleaned and affected constituents rerun independently;
- preliminary exact-package audit shell used a nonexistent Make target name after manifest/package checks; the privileged audit was rerun using the project `audit` target and passed;
- preliminary exact-package runtime batch was cut off when watch-resume began; only already-completed constituents were credited and resume/later constituents were rerun independently;
- preliminary direct persistence-live and 100,005-Evidence invocations initially found their explicit auxiliary test binaries absent because those targets are not in the ordinary 36-suite build; each target was built explicitly and then passed;
- first preliminary Release Readiness invocation nested `make install` without the external ncurses shim environment and failed on missing `ncurses.h`; a later run was runner-limited because deterministic fixed source timestamps triggered redundant rebuilds; the extracted validation tree's already-built output mtimes were then made newer than the fixed source timestamps solely for validation, and Release Readiness passed without altering archive bytes;
- the first external deterministic packer revision excluded any path whose basename was `rescue`, unintentionally omitting the explicit `include/rescue/` directory entry while retaining its files; those preliminary archives were discarded, the packer was narrowed to exclude only root binaries/RESTORE/build residue, and determinism/parity restarted from zero;
- system extraction inherited a setgid bit on some test directories from the sandbox parent despite stored ZIP/tar directory mode 0755; only the extracted validation tree was normalized. Stored archive metadata parity, not inherited filesystem directory mode, is authoritative.

## 8. Final documented-tree GCC qualification

After the coverage redesign and documentation/release-contract updates:

- strict C++17 GCC full application + collector link with fatal warnings: PASS;
- all 36 C++ suites: PASS, explicitly observed;
- FORTIFY ignored-result gate: PASS;
- `make package-check`: PASS;
- privileged boundary audit: PASS;
- 0.5.3 stability contract: PASS;
- main/collector current version/help identity: PASS.

Normal runtime/security/integration gates passed:

- systemd installation integrity;
- systemd upgrade integration;
- tmpfiles/runtime-directory regression;
- Release Readiness staged install/reinstall/uninstall and administrator-config preservation;
- PTY/report + signed baseline;
- Evidence rotation/chain;
- baseline review/update;
- collector protocol v12;
- on-demand watch-lease lifecycle;
- fragmented collector transport: 944,715 bytes / 20 packets in the documented-tree run;
- Doctor;
- collector restart/session resynchronization;
- persistent detach/exact-ID watch resume;
- executable-memory live 0.5.3 divergence/resolution cycle;
- inherited Persistence Transition Coherence live enter/resolve;
- Process Investigation;
- Coverage Ledger / Provable Answer CLI;
- Active Coverage Challenge;
- tmpfs/filesystem challenge + robust calibration;
- Proof Capsule;
- Trust Posture / Sensor Epoch;
- 100,005-record rotating Evidence;
- 15-second soak;
- staged install/reinstall/uninstall/config-preservation.

## 9. Clang and sanitizer qualification

A fresh source copy was byte-compared to the post-fix master before compiler qualification, excluding build outputs/root binaries.

Clang 17:

- strict fatal-warning application + collector build: PASS;
- all 36 C++ suites: PASS.

Clang ASan + UBSan + LeakSanitizer (`detect_leaks=1`, halting on sanitizer/UB findings):

- application + collector build: PASS;
- all 36 C++ suites: PASS;
- collector protocol/lifecycle/fragmentation/Doctor/restart: PASS;
- sanitized fragmented transport: 940,215 bytes / 20 packets;
- persistent watch detach/resume: PASS after independent background-polled rerun;
- real executable-memory provenance cycle: PASS;
- inherited persistence cycle: PASS;
- Investigation: PASS;
- Coverage Ledger: PASS;
- Active Coverage Challenge: PASS;
- robust filesystem calibration: PASS after independent rerun;
- Proof Capsule: PASS;
- Trust Posture: PASS;
- 15-second soak: PASS.

No sanitizer finding was observed in credited runs.

## 10. Historical/non-retroactivity qualification

Exact approved 0.5.2 `watch2.tar.gz` was replayed with the 0.5.3 binary:

- archive verification: PASS;
- producer remains Rescue 0.5.2;
- 2 segments;
- 265 observations;
- sequence 1-265 contiguous;
- compressed segment hashes/gzip/manifest/private modes valid;
- Evidence index with relocated HTML `--report`: UNSIGNED/INTERNALLY VALID, 1 segment, 237 records, sequence 1-237, omissions 0, report VERIFIED, final checkpoint `dd8e6194cbeebb941c93ea1ff8fcb6db9d85636dbf9443464e9b5116de1ed7d0`;
- archive query for source `memory-provenance`: matched 0 of 265.

Therefore 0.5.3 does not retroactively manufacture its new evidence in approved historical archives.

## 11. Preliminary deterministic exact-package qualification

After removing build residue/root binaries and regenerating the internal manifest, the package source contained 266 regular files including `SHA256SUMS`; the manifest covered 265 non-manifest regular files.

Corrected deterministic preliminary packaging produced independent A/B builds:

- ZIP A/B byte-identical; preliminary ZIP SHA-256 `ee3cbf349b7a754719c296bf2602c702ed78e0147e19689d9a8fec64419cbf12`;
- tar.gz A/B byte-identical; preliminary tar.gz SHA-256 `1473a52f400933084a1bd9c11fa465783105c6dfd1d88e741c2ec9d2178a8b5c`;
- stored ZIP/tar path/type/mode/regular-file-hash parity: PASS;
- 283 stored entries = 266 regular files + 17 directories;
- explicit `include/rescue/` directory entry present;
- `RESTORE.md` absent.

Fresh preliminary ZIP extraction then passed:

- internal manifest: 265/265;
- `package-check`;
- privileged audit;
- strict GCC full application + collector link;
- all 36 suites explicitly;
- FORTIFY;
- collector protocol v12;
- watch-lease lifecycle;
- fragmented transport: 947,007 bytes / 20 packets;
- Doctor;
- collector restart/resynchronization;
- watch detach/resume (independent rerun after an interrupted combined batch);
- real executable-memory provenance cycle;
- inherited persistence cycle;
- PTY/report;
- Coverage Ledger;
- Active Coverage Challenge;
- robust filesystem calibration;
- Proof Capsule;
- Trust Posture;
- 100,005-record rotating Evidence;
- 15-second soak;
- systemd installation integrity;
- systemd upgrade integration;
- tmpfiles/runtime-directory regression;
- Release Readiness staged install/upgrade/uninstall;
- exact 0.5.2 `watch2` archive replay + Evidence binding + `memory-provenance` 0/265 non-retroactivity.

This preliminary exact-package qualification is the freeze basis. Updating this validation ledger/SAVEPOINT necessarily changes package bytes, so the immutable final archives are rebuilt from the documented tree after this record is fixed. Their exact hashes and final fresh-extraction replay are recorded in the separate private RESTORE handoff without mutating the frozen candidate.

## 12. Research lineage / field qualification boundary

SICAR treats unexpected executable-memory/backing changes as provenance transitions and emphasizes revocation rather than permanent trust. STITCH treats executable mappings and backing provenance as an integrity evidence plane and requires lifecycle-consistent cross-view relationships. RIVET later uses executable-memory transitions as semantic context when resource costs are falsely charged to an apparently benign principal.

0.5.3 implements only this bounded provenance-coherence relation. It does not implement SICAR IntentCap enforcement, new STITCH eBPF/LSM sensors, or RIVET accounting.

Owner field qualification must use the exact delivered archive and normal Ubuntu development headers. A healthy watch with zero `principal-divergence` is valid qualification. Any positive seam is evidence to investigate, not an automatic malware verdict. A clean-Ubuntu-VM comparison of `networkd-dispatcher` / `mate-session` W+X behavior is useful research corpus but not an approval requirement.

## 13. Immutability / handoff rule

Once delivered, exact 0.5.3 candidate bytes are immutable. If field qualification discovers a defect, preserve exact 0.5.3 unchanged/unapproved and reconstruct a replacement from exact approved 0.5.2 plus the reviewed 0.5.3 delta. Never silently patch/repack.

Every implemented slice handoff must return tar.gz + ZIP + external SHA-256 file plus a separate maximally detailed private `RESTORE.md`. `RESTORE.md` must never be inside the release packages.
