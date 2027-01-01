# Rescue 0.5.2 Validation Record

**Release:** Rescue 0.5.2 — Process / Socket Ownership Continuity v1  
**Validation date:** 2026-08-13  
**Status:** DELIVERY-CANDIDATE QUALIFIED. Source semantics, cross-compiler/sanitizer qualification, deterministic package construction/parity, fresh-extraction verification, exact-package rebuild/runtime/historical replay, and handoff contracts are complete. Exact Rescue 0.5.1 remains owner-approved/canonical until explicit owner approval of exact delivered 0.5.2 bytes.

## 1. Approved parent provenance

Development starts only from exact owner-approved Rescue 0.5.1.

- approved 0.5.1 ZIP SHA-256: `1b3200fecdc534c8019540952c5430ac1b73afd32a23cc6ddf5235dd143821aa`
- approved 0.5.1 tar.gz SHA-256: `1374f7fc60ba7176716f17b97c29caefae94dc4779d2f2ef43cb0b31c9a7e73b`
- approved external checksum-file SHA-256: `f6e674e732b76b0f4cd0e26d58242bbc352b2d48f6448fa18f4eb4d007a277d7`
- formal owner field artifact `watch1.tar.gz`: 126,353 bytes, SHA-256 `ea08c4a21274fd720e8b964eface1bb29280df871233934c156c970ef8341518`
- parent package: 256 regular files + 17 directories = 273 stored entries; 255 non-manifest files; one current root validation record + 33 historical records

The 0.5.1 field watch was independently reviewed before this slice and exposed no field defect. It field-qualified the healthy/no-positive-seam Persistence Transition Coherence path while retaining the standing writer-causality refusal.

## 2. Engineering audit and rejected shortcut

The authorized feature was Process / Socket Ownership Continuity v1.

Source audit found that 0.5.1 network events preserved owner PID but not process start-time ticks. A future/delayed PID-only join is unsafe because Linux PIDs are reusable. The implementation therefore does **not** equate PID equality with exact process identity.

The first exact owner witness is bounded procfs evidence:

1. process inventory supplies nonzero `(PID,start-time-ticks)`;
2. `/proc/<pid>/stat` is re-read before FD enumeration and must match the inventory generation;
3. `/proc/<pid>/fd` is enumerated for `socket:[inode]` links only;
4. `/proc/<pid>/stat` is re-read after enumeration;
5. ownership is retained only if the same start-time ticks survive the whole window.

A later audit caught a second race: the app originally could compare a fresh socket snapshot against an older independently timed process map. That could manufacture a PID-reuse seam. Source was hardened so each ownership evaluation uses the process inventory **paired with that exact socket snapshot** in collector and direct modes.

An additional semantic audit rejected process name/executable/cgroup/namespace as identity keys. A same-generation process can legitimately change metadata (including `execve(2)`) without changing `(PID,start)`. A regression now proves metadata drift cannot manufacture an identity conflict.

## 3. Feature contract

Model: `process-socket-ownership-continuity-v1`, schema 1.  
Invariant: `exact-socket-owner-v1`, version 1.

Provenance/interpretation:

- socket witness `collector-/proc/net-socket-table`;
- ownership witness `collector-stable-/proc/<pid>/fd+stat`;
- procfs witness relationship `same-kernel-view_temporally-stability-checked`;
- interpretation `ownership_evidence_not_network_causality`;
- `network_activity_causal_attribution=not_claimed`.

Current states:

- `coherent`;
- `unattributed`;
- `identity-conflict`;
- `indeterminate`.

Only `identity-conflict` is a positive ownership seam. Shared ownership is separately counted and can be coherent.

Transitions:

- ownership-changed;
- became-unattributed;
- became-indeterminate;
- entered-identity-conflict;
- identity-conflict-changed;
- identity-conflict-resolved;
- relation-ended (positive relation ended without observed coherent resolution).

Report generation emits one aggregate `socket-ownership` checkpoint before report/archive Evidence sealing; ordinary first-seen coherent relations do not spam transition evidence.

## 4. Bounds / topology contract

Defaults:

- maximum sockets 8,192;
- maximum owners/socket 64;
- maximum nodes 32,768;
- maximum edges 32,768.

Per-relation topology admission is atomic. A relation that cannot fit the bounds is wholly omitted and increments `bounded_omitted`; no partial topology is retained.

## 5. Protocol / schema boundary

Intentional compatibility changes:

- collector protocol v11 -> **v12**, `RSCA` magic unchanged;
- network-event batch/record v3 -> **v4**;
- network-event v4 carries exact owner `start_time_ticks` and rejects owner records with invalid PID or zero start time;
- both binaries must be upgraded together; mixed protocol versions fail closed.

Snapshot remains v8 because socket-owner PID is decoded only against the same snapshot's exact process inventory. Process-event remains v4.

Unchanged persistent formats/contracts:

- archive v1;
- baseline v2;
- observation v1;
- Evidence v3 / evidence-index v1;
- watch descriptor v1 / RWS1 v1;
- Proof Capsule historical v1/current writer v2;
- `no-remote-network-v1` derivation.

## 6. Conntrack / network-causality boundary

Current conntrack messages expose endpoint-flow context but no trusted procfs socket inode/exact process owner. Conntrack-to-proc matching therefore remains endpoint correlation only, explicitly labelled as not kernel socket identity.

0.5.2 does not claim that an exact socket owner caused every packet/flow. `network_activity_causal_attribution=not_claimed` is preserved in event/report evidence.

## 7. Development validation credited before package freeze

### GCC / normal build and unit contracts

Observed PASS:

- strict C++17 fatal-warning GCC production-source compile/link using the external validation-only ncurses shim described in Section 10;
- collector compile/link with no ncurses shim dependency;
- all **35** C++ suites, with explicit terminal line `Process / Socket Ownership Continuity tests passed.`;
- feature unit states, transitions, bounds, atomic omission, shared ownership, duplicate/conflicting identities, metadata-drift non-identity semantics;
- live real TCP loopback owner fixture: real listener -> real socket inode -> self owner -> exact self `(PID,start)` -> `coherent` relation;
- network-event v4 encode/decode and negative zero-start owner decoder rejection;
- release stability contract, including current protocol/schema/model/invariant/design/current-validation-record and explicit `make test` execution of the 35th suite;
- FORTIFY ignored-result regression;
- privileged-boundary audit: no shell/external-process execution introduced in collector source.

### GCC / normal runtime and system integration

Observed PASS:

- collector protocol v12 integration;
- collector watch-lease idle exit/reactivation;
- fragmented collector transport: **948,047 bytes / 20 packets**;
- Doctor;
- collector restart/session resynchronization;
- persistent watch detach/exact-ID resume (independently rerun after an aggregate timeout);
- real PTY/report + signed baseline, including 0.5.2 ownership report/checkpoint path;
- Evidence rotation;
- baseline review;
- executable-memory live integration (independently rerun after an aggregate timeout);
- inherited Persistence Transition Coherence live enter->resolve cycle;
- Investigation;
- Coverage Ledger / Provable Answers;
- process/network Active Coverage Challenge;
- tmpfs filesystem challenge + robust calibration;
- Claim Dependency Graph / Proof Capsule;
- Trust Posture / Sensor Epoch;
- 100,005-record rotating Evidence;
- 15-second bounded soak;
- systemd unit/integrity;
- systemd upgrade/migration integration;
- tmpfiles/runtime DAC;
- Release Readiness with nested Make receiving the external validation header environment;
- staged install/upgrade/uninstall/config preservation.

### Clang 17 strict qualification

A fresh root-anchored source copy was byte-compared to the master tree before qualification: **259/259 then-current regular source files byte-identical** (excluding build outputs, binaries and stale internal manifest).

Observed PASS after discarding the failed external-shim attempt described in Section 10:

- strict Clang 17 C++17 fatal-warning main + collector build;
- all **35** C++ suites.

### Clang 17 ASan + UBSan + leak detection

A fresh root-anchored sanitizer copy was byte-compared to master before instrumented build: **259/259 then-current regular source files byte-identical**.

Flags include `-fno-omit-frame-pointer -fsanitize=address,undefined`, with `ASAN_OPTIONS=detect_leaks=1:halt_on_error=1` and `UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1`.

Observed PASS:

- instrumented main + collector build;
- all **35** C++ suites, including the real loopback exact-owner fixture;
- inherited Persistence Transition Coherence live cycle;
- 100,005-record Evidence;
- collector protocol integration;
- fragmented transport **955,483 bytes / 20 packets**;
- PTY/report signed-baseline integration;
- collector watch-lease lifecycle;
- Doctor;
- collector restart/resynchronization;
- persistent detach/exact-ID resume, independently rerun after aggregate timeout;
- executable-memory integration;
- Investigation, independently rerun after aggregate timeout;
- process/network Active Coverage Challenge;
- tmpfs filesystem challenge + robust calibration;
- Proof Capsule;
- Trust Posture / Sensor Epoch;
- 15-second bounded soak.

No sanitizer error, undefined-behavior abort, or leak failure was observed in credited gates.

## 8. Historical compatibility / non-retroactivity

Using the current 0.5.2 GCC binary against the formal approved 0.5.1 field bundle:

- finalized 0.5.1 archive verification PASS;
- producer remains `0.5.1`;
- 2 canonical segments;
- 262 observations;
- exact sequence coverage 1-262 contiguous;
- segment hashes/gzip/manifest/private modes valid;
- Evidence index: unsigned/internally valid, 1 segment, 254 records, sequences1-254, omitted0, report VERIFIED, final checkpoint `9427be8769130690f641d004d10c9d30ab0a263d33def89e83f8eb19bf10728f`;
- 0.5.2 query for source `socket-ownership` matches **0 of 262** historical observations.

Thus 0.5.2 reads the approved 0.5.1 archive without manufacturing new exact-owner observations into historical evidence.

## 9. Privileged boundary

No privilege expansion.

Collector remains root/read-only/bounded/shell-free/external-process-free/fork-exec-free/key-free. No BPF, ptrace, raw process-memory read, process signalling, socket mutation, packet interception, enforcement, or private key is added.

The feature improves precision of already-read procfs facts.

## 10. Validation/development incidents preserved honestly

This section is intentionally detailed. A timeout/tooling failure is neither PASS nor product FAIL unless it establishes a real source defect.

1. **Reviewer environment lacks native ncurses development headers.** A direct full app build stopped at missing `ncurses.h`. This is an environment limitation. Validation uses an external `/mnt/data/rescue-validation-shim/ncurses.h` with real versioned `libncursesw.so.6` / `libtinfo.so.6`. The shim is outside the source tree, receives no package inclusion, and does not weaken `-Werror`. Native Ubuntu owner build remains required field qualification.
2. The first Clang attempt exposed an **external shim model defect** around `attron/attroff` sign conversion. That run received zero Clang credit. Only the external shim was corrected to model the ncurses cast more faithfully; a fresh root-anchored source copy was re-byte-compared and Clang restarted from scratch.
3. Network protocol v12 runtime initially exposed stale **test-harness** v11 expectations/constants in collector/lifecycle/fragmentation/restart integrations. Production behavior was correctly v12. Harnesses were updated and affected integrations rerun PASS.
4. One combined GCC runtime batch timed out during watch-resume. Earlier completed constituents retained credit; watch-resume received zero credit from the interrupted batch and was rerun independently PASS.
5. Another combined GCC runtime batch timed out during executable-memory work. The incomplete constituent received zero credit and was rerun independently PASS.
6. Multiple Clang/sanitizer compile batches hit runner ceilings. Unfinished constituents received no blanket credit; continuation/re-execution used the exact verified source copy.
7. One sanitizer continuation command accidentally passed literal Make-variable names as shell targets and failed with `No rule to make target ...`. It received zero suite credit. Canonical `all`/`test` targets were used for the credited sanitizer matrix.
8. One sanitizer runtime batch completed persistence then reached its ceiling in later work; only completed constituents were credited and remaining tests were rerun independently.
9. A sanitizer batch completed executable-memory and timed out before Investigation; Investigation received zero credit from that batch and was rerun independently PASS. A separate sanitizer batch timed out during watch-resume after lifecycle/Doctor/restart had completed; resume was rerun independently PASS.
10. Release Readiness was first invoked after a Makefile update without exporting the validation-only ncurses include path to its nested Make. The nested build stopped at missing `ncurses.h`; zero readiness credit. It was rerun with `CPPFLAGS`/`LDLIBS` exported so nested Make saw the same external validation environment, and PASS was observed.
11. The final stale-current-contract sweep caught a real maintenance defect: `make release-check` still printed `Mandatory Rescue 0.5.1 validation passed.`. It was corrected to 0.5.2 and the stability suite gained a regression for the current banner; that regression independently passed before final documented-tree rebuild.
12. The first `package-check` after writing the new SAVEPOINT failed only because the contract requires a literal same-line `RESTORE.md ... must not` sentence; the SAVEPOINT already prohibited RESTORE semantically across adjacent lines. Wording was tightened to `RESTORE.md must not be packaged.` and package-check reran PASS.
13. The first ZIP/tar parity attempt compared filesystem modes after Python's `zipfile.extractall()`, which does not restore Unix external-attribute modes. That extraction-mode comparison received zero parity credit. Stored ZIP metadata was instead compared directly with tar metadata, and the archive root's inherited setgid bit from the shared validation filesystem was explicitly removed before deterministic rebuild; stored parity then passed across all entries.
14. The first exact-ZIP clean build reached the runner ceiling during compilation. It received no full-build credit; continuation in the same exact extraction completed linking and all35 explicitly.
15. The first exact-ZIP fragmented-transport invocation supplied the main binary as an extra argument and exited with usage status. It received zero fragmentation credit; the canonical one-argument harness was rerun and passed 958,207 bytes / 20 packets.
16. One exact-ZIP batch completed watch-resume and then reached its runner ceiling before later constituents. Only resume was credited; executable-memory, persistence, and PTY/report were rerun independently.
17. The first exact-ZIP attempt to execute the 100,005 Evidence binary referenced it before its non-default target was built. It received zero credit; the target was explicitly built and then passed.

No interrupted/malformed validation invocation is counted as PASS.

## 11. Package freeze / exact-package qualification

The documented source tree then completed the final clean GCC fatal-warning build + all35, FORTIFY, privileged audit, Release Readiness, staged install lifecycle, and package contract before residue removal.

Pre-final-ledger deterministic package qualification established the release construction method and exact source payload:

- 261 regular files including root `SHA256SUMS`;
- 17 directories including archive root;
- 278 stored entries total;
- 260 non-manifest regular files covered by root `SHA256SUMS`;
- exactly one current root validation record and 34 historical validation records;
- no symlinks, RESTORE, field bundles, build products, object/dependency files, Python caches, or generated watch sessions;
- independently constructed ZIP A/B byte-identical;
- independently constructed tar.gz A/B byte-identical;
- stored ZIP/tar path, type, mode, and regular-file SHA-256 parity exact across all 278 entries;
- fresh extraction verified 260/260 internal hashes and package contract.

The exact extracted ZIP payload then passed:

- strict fatal-warning GCC rebuild and all **35** C++ suites;
- FORTIFY ignored-result regression;
- collector protocol v12 and on-demand lease lifecycle;
- fragmented collector transport **958,207 bytes / 20 packets**;
- Doctor and collector restart/resynchronization;
- detach/exact-ID watch resume;
- executable-memory integration;
- Persistence Transition Coherence live enter->resolve;
- real PTY/report + signed baseline, exercising the 0.5.2 ownership checkpoint/report contract;
- Coverage Ledger, process/network challenge, filesystem challenge + robust calibration;
- Proof Capsule and Trust Posture / Sensor Epoch;
- 100,005-record rotating Evidence;
- 15-second soak;
- staged install/reinstall/uninstall/config preservation;
- approved 0.5.1 `watch1` archive verification (262 contiguous observations / 2 segments) and historical query proving **0 `socket-ownership` observations of 262**.

The current validation ledger is intentionally finalized before the final external archive hashes are known. After this ledger update, the internal manifest and deterministic archives are regenerated and the final archive receives a last fresh-extraction manifest/package/rebuild test. Outer ZIP/tar hashes belong in the private RESTORE/external checksum handoff rather than inside this file, avoiding a circular package-hash dependency.

After exact package bytes are handed off, they are immutable. Rescue 0.5.1 remains canonical until explicit owner approval of those exact 0.5.2 bytes.
