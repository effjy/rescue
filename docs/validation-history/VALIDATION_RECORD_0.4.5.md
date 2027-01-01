# Rescue 0.4.5 validation record

**Release:** Rescue 0.4.5 — Executable Identity Continuity v1  
**Parent:** exact owner-approved Rescue 0.4.4  
**Pre-freeze status:** implementation and credited source qualification complete; exact deterministic package construction/retest occurs only after this record is frozen  

This file is intentionally the **sole current root validation record**. Approved 0.4.4 and all earlier records are preserved under `docs/validation-history/` and are not rewritten.

## 1. Exact parent provenance

Development began only from the exact approved 0.4.4 source tarball:

- parent tar.gz SHA-256: `77af824ca105ca2745dcf73652cea71e1438fa87dda45de9bb1ea3b35e08118c`;
- parent ZIP SHA-256: `7f3b5b8cf066d5a490adfd0622c2db46dd9a360a8b1ff527a80723fc9c410dfb`;
- parent external checksum-file SHA-256: `079d39833a80d07b4773cb8b0b1f9ab7e90cc7133895aed86d2f24de244d736f`;
- all 236 parent non-manifest files verified against the approved root `SHA256SUMS` before editing;
- no unapproved 0.4.x candidate was used as a development parent.

## 2. Feature contract

0.4.5 adds bounded **Executable Identity Continuity v1** on the unprivileged analysis side. For exact `(PID, /proc start-time ticks)` identity it combines:

1. the collector-observed `/proc/<pid>/exe` target path;
2. the collector-observed executable `/proc/<pid>/maps` device/inode object for the exact identity and normalized exact executable path;
3. an unprivileged metadata-only `stat(2)` of the current filesystem object reachable at that pathname.

The `/proc/<pid>/exe` and `/proc/<pid>/maps` representations are explicitly **corroborating, not independent**. Both remain inside the same guest/kernel trust ceiling. The filesystem pathname is a separate current-state view, not a separate root of trust.

States are:

- `coherent`;
- `path-replaced`;
- `path-missing`;
- `mapping-conflict`;
- `indeterminate`.

Exact identity is mandatory. PID-only matches cannot satisfy continuity. Multiple executable map segments for the same device/inode are not a conflict. The standard ` (deleted)` suffix is stripped only for current-path lookup and remains present in archived/presented observation context.

### 2.1 Fail-closed truncation rule

A late semantic review hardened incomplete-map behavior:

- directly observed mapping object != current pathname object remains positive `path-replaced` evidence even when unrelated executable-map coverage is globally truncated;
- a retained mapped object with a missing pathname remains `path-missing`;
- multiple retained object identities remain `mapping-conflict`;
- **apparent mapping/current-path agreement under a truncated executable-map snapshot becomes `indeterminate`, not `coherent`, because unique continuity was not fully established.**

This preserves the Rescue rule that incomplete visibility may block reassurance without erasing a directly observed contradiction.

### 2.2 Evidence behavior

The scan is bounded to 4,096 exact process identities per evaluation and runs on the existing mismatch-analysis cadence rather than every terminal refresh.

To avoid evidence flood:

- initial ordinary `coherent` and ordinary `indeterminate` states are current/report state only;
- `path-replaced`, `path-missing`, and `mapping-conflict` emit MEDIUM `executable-identity` observations on first sight or meaningful state/object change;
- recovery from prior drift/conflict to `coherent` emits INFO;
- transition from prior drift/conflict to `indeterminate` emits INFO so visibility loss cannot silently erase prior drift context.

Every emitted continuity observation carries exact PID/start identity plus `continuity_interpretation=evidence_not_verdict` and `procfs_independence=corroborating_not_independent`.

0.4.5 adds **no integrity-score penalty, no malware probability, no new incident rule, and no automatic benign/malicious verdict** for executable path drift. Atomic package replacement can produce the same primitive relationship as malicious replacement; later temporal/causal analysis is expected to interpret it.

## 3. Owner-reported help correction

The owner reported that the live `h` help panel did not advertise the already-functional manual `F` filesystem challenge key.

0.4.5 now renders both challenge controls:

- `K` — `process-loopback-udp-v1`;
- `F` — `tmpfs-file-lifecycle-v1`.

A dedicated unit contract and the real pseudo-terminal integration assert both lines/template names. Challenge generation, coverage, calibration, and entity-suspicion semantics are unchanged.

## 4. Compatibility / privileged boundary

0.4.5 requires **no collector or persistent telemetry migration**:

- collector protocol v11 (`RSCA`);
- snapshot v8;
- process event v4;
- network event v3;
- archive v1;
- baseline v2;
- observation v1;
- Evidence v3;
- evidence-index v1;
- watch descriptor v1;
- RWS1 v1;
- historical Proof Capsule schema v1 support;
- current Proof Capsule writer schema v2;
- `no-remote-network-v1` unchanged.

`rescue-collector` remains root/read-only/bounded/shell-free/external-process-free/`fork`-`exec`-free/private-key-free. A final privileged-boundary audit passed after the final continuity semantics were in place.

Executable Identity Continuity uses existing collector snapshot data plus unprivileged pathname metadata. It adds no shell command, external helper, file-content read, raw process-memory read, `ptrace`, enforcement, or collector write path.

## 5. New tests / integrations

New unit suites:

- `test-executable-identity`;
- `test-ui-help`.

The executable-identity suite covers:

- coherent exact-object agreement;
- atomic pathname replacement with a distinct concurrently-created inode;
- missing pathname;
- mapping conflict;
- exact-identity requirement;
- duplicate executable segments of the same object;
- deleted-suffix pathname lookup;
- process-evaluation bounds;
- unavailable/truncated mapping evidence;
- truncated apparent agreement failing closed to `indeterminate`;
- positive path-replacement evidence surviving globally truncated map coverage.

The existing executable-memory live integration now also performs an atomic replacement of a running fixture executable pathname and requires:

- HTML `Executable identity continuity` presentation;
- the exact fixture PID;
- `path-replaced` state/reason;
- a finalized archive `executable-identity` observation;
- exact PID/start identity;
- `procfs_independence=corroborating_not_independent`.

The terminal integration now requires the rendered `h` panel to advertise both `K` and `F` challenge entries.

The total ordinary C++ unit suite count is now **32**.

## 6. Development defects / hardening discoveries

The following attempts were intentionally **not credited** as release passes.

### 6.1 Missing/incomplete external ncurses validation shim

This validation runner has versioned ncurses/tinfo runtime libraries but no development headers or unversioned linker symlinks. The external `/tmp/rescue-ncurses-shim/ncurses.h` used in previous releases was absent at the start of 0.4.5 validation. The first build therefore failed before source qualification.

Several recreated-shim iterations then lacked declarations/macros or used incorrect attribute widths. Those are validation-environment defects and were not credited. The final external shim was corrected to emulate the needed ncurses declarations closely enough for GCC/Clang validation. It is **not RESCUE source and must not enter either release archive**.

### 6.2 Test fixture inode reuse

The first path-replacement unit fixture unlinked and immediately recreated one pathname, and the filesystem legally reused the old inode. The test assumption that replacement must numerically change inode was invalid.

The fixture was corrected to create a second file object while the first still existed and atomically rename the distinct object over the pathname. No detector rule was weakened.

### 6.3 Clang C++17 portability defect

The first real Clang 17 source build found that new `app_scans.cpp` code iterated `current.witnesses` with a structured binding and then captured the structured-binding variable inside a lambda. GCC accepted the construct, but Clang correctly diagnosed capture of a structured binding as a C++20 extension under the project's strict C++17 build.

The failed Clang build was not credited. The loop was rewritten to use an ordinary map entry plus explicit references, preserving behavior while remaining valid C++17. GCC affected tests/integrations were rerun, and clean Clang qualification was restarted from a fresh source copy.

### 6.4 Runner-ceiling orphaned validation watches

A few grouped PTY/runtime commands reached the execution ceiling while a watch was still active. Subsequent terminal tests correctly refused to start a duplicate watch for the same user. These refusal attempts were not product failures or passes. Only the exact orphaned validation PIDs were terminated; RESCUE cleaned its watch descriptor; the affected terminal/resume tests were rerun independently and passed.

### 6.5 Late fail-closed truncation hardening

After the main sanitizer matrix, semantic review found that global executable-map truncation could otherwise permit a reassuring `coherent` state from one retained matching object even though an omitted conflicting object could not be excluded.

The final rule described in Section 2.1 was added, regression-tested, and then the affected GCC/Clang/sanitizer unit and live replacement paths were rerun on the final semantics. A final sanitizer high-value sweep was also rerun.

## 7. Credited GCC qualification

Using strict fatal-warning C++17 GCC with the external validation-only ncurses shim:

- full 0.4.5 main + collector build/link: PASS;
- all 32 unit suites: PASS;
- `_FORTIFY_SOURCE=3` / `-Werror=unused-result` challenge portability gate: PASS;
- privileged collector boundary audit: PASS;
- pseudo-terminal/report/signed-baseline integration, including `K` + `F` help: PASS;
- executable-memory + live executable-path replacement/continuity integration: PASS;
- systemd integrity/migration integration: PASS;
- tmpfiles/runtime DAC regression: PASS;
- Release Readiness integration: PASS;
- Evidence rotation/chain verification: PASS;
- baseline review/update integration: PASS;
- collector protocol integration: PASS;
- watch-lease lifecycle / idle exit / socket reactivation: PASS;
- fragmented collector transport: PASS — **949,287 bytes / 20 packets** in the credited normal run;
- Doctor integration: PASS;
- collector restart/session resynchronization: PASS;
- persistent watch detach/exact-ID resume: PASS;
- Process Investigation: PASS;
- Coverage Ledger / Provable Answer CLI: PASS;
- process/network Active Coverage Challenge: PASS;
- tmpfs/filesystem challenge + robust calibration: PASS;
- Claim Dependency Graph / Proof Capsule integration: PASS;
- Trust Posture / Sensor Epoch synthetic + live integration: PASS;
- 100,005-record rotating Evidence checkpoint: PASS;
- 15-second bounded soak: PASS;
- staged install/reinstall/uninstall + administrator-config preservation: PASS;
- correctly rendered `systemd-analyze verify`: PASS.

After the final truncation hardening, all 32 GCC units plus the live replacement continuity integration and terminal/help integration were rerun and passed again.

## 8. Credited Clang 17 qualification

After the C++17 structured-binding fix and corrected external ncurses validation shim:

- clean fatal-warning Clang 17 main + collector build/link: PASS;
- all 32 unit suites: PASS;
- inherited FORTIFY challenge gate: PASS;
- terminal/help integration: PASS;
- collector protocol/lifecycle: PASS;
- collector restart/session resynchronization: PASS;
- persistent watch detach/exact-ID resume: PASS;
- executable-memory + live executable identity path-replacement integration: PASS;
- Process Investigation: PASS;
- Coverage Ledger / Provable Answers: PASS;
- both Active Coverage Challenge classes: PASS;
- robust calibration: PASS;
- Proof Capsule: PASS;
- Trust Posture / Sensor Epoch: PASS.

One grouped Clang command reached the runner ceiling after detach/resume had printed PASS while executable-memory integration was still unfinished. Memory/Investigation received no credit from that invocation and were rerun independently. A later final-semantics unit+memory+terminal group reached the ceiling after all 32 units and memory integration passed; terminal was uncredited there, an orphaned timed-out watch was cleaned by exact PID, and terminal was rerun alone to PASS.

After the late truncation hardening, a fresh clean Clang source copy again built successfully, all 32 units passed, the live replacement integration passed, terminal/help passed independently, and the FORTIFY gate passed.

## 9. Credited Clang ASan/UBSan/LeakSanitizer qualification

Sanitizer flags:

- `-fno-omit-frame-pointer -fsanitize=address,undefined`;
- `ASAN_OPTIONS=detect_leaks=1:halt_on_error=1`;
- `UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1`.

The first sanitizer compilation command reached the runner ceiling before linking and received no complete-build credit. The same clean object graph was continued and linked successfully.

Credited sanitizer results:

- all 32 unit suites: PASS;
- terminal/report/help: PASS;
- collector protocol/lifecycle/Doctor: PASS;
- collector restart/session resynchronization: PASS;
- persistent watch detach/resume: PASS;
- executable-memory + live executable path replacement/continuity: PASS;
- Investigation: PASS;
- Coverage Ledger / Provable Answers: PASS;
- both Active Coverage Challenge classes: PASS;
- robust calibration: PASS;
- Proof Capsule: PASS;
- Trust Posture / Sensor Epoch: PASS;
- 100,005-record Evidence: PASS;
- 15-second soak: PASS.

A grouped sanitizer large-Evidence/soak invocation reached the runner ceiling after the 100,005-record test printed PASS while soak was unfinished; soak was rerun alone and passed. After the final truncation hardening, all 32 sanitizer units plus live replacement were rerun; a final high-value sweep again passed terminal/help, restart, independently rerun resume, Investigation, Coverage, both challenges, calibration, Proof Capsule, Trust Posture, 100,005 Evidence, and soak.

No ASan, UBSan, or leak diagnostic was observed in the final continuity implementation.

## 10. Historical field regressions on final source semantics

Using the final GCC-linked 0.4.5 source behavior after all semantic fixes:

### Approved 0.4 Provable Answer watch

- Firefox PID 272299/start 10748159, sequences 1-248 -> `DISPROVEN`, contradicting evidence **13, 16**;
- Rescue PID 554390/start 18699428, sequences 1-248 -> `INDETERMINATE`;
- same Rescue exact identity, sequences 19-248 -> `PROVEN-WITHIN-COVERAGE`.

### Approved 0.4.4 Trust Posture / Sensor Epoch watch6

Historical archive producer remains 0.4.4 and replay retains:

- archive/watch start sequence 1;
- process coverage sequence 8;
- network coverage sequence 9;
- filesystem-watch coverage sequence 10;
- Trust Posture sequence 11;
- first process/network challenge success sequence 89;
- first filesystem challenge success sequence 101.

### Real schema-v2 Proof Capsule

`proof-v2.jsonl` source replay: PASS / `SOURCE-REPLAY-VERIFIED`.

Payload SHA-256 remains exactly:

`efcef31690a0d6d9c2e83d6e9d3d3e3c5bb56967ade87991314a54d1ba6670c1`

### Historical schema-v1 Proof Capsule

Approved 0.4.2 field capsule source replay: PASS / `SOURCE-REPLAY-VERIFIED`.

Historical payload SHA-256 remains exactly:

`02eeee921b9c7467a5c3ec6e1b53aaab66e502afdacdc7461a21816a40905819`

Executable Identity Continuity therefore does not retroactively rewrite old claim derivations, posture epochs, or Proof Capsules.

## 11. Package-layout contract before freeze

The source tree is prepared for:

- exactly one current root validation record: `VALIDATION_RECORD_0.4.5.md`;
- **31** historical `VALIDATION_RECORD_*.md` files under `docs/validation-history/`, including approved 0.4.4;
- root `SAVEPOINT.md`;
- root internal `SHA256SUMS` regenerated only after build/cache/generated residue is removed;
- new design note `docs/0.4.5-executable-identity-continuity.md`;
- no private `RESTORE.md` in either release archive;
- no validation-only ncurses shim in either release archive.

The deterministic ZIP/tar construction, ZIP/tar metadata/content parity, fresh-extraction internal-manifest verification, and exact-delivery operational retest occur **after this record is frozen**. Those post-package facts and external package hashes are recorded in the separate hardened private `RESTORE.md`, avoiding circular edits to the already-packaged source record.

## 12. Interpretation / remaining limits

Executable Identity Continuity v1 establishes a bounded object-identity seam, not a root-of-trust proof:

- proc-exe and proc-maps remain corroborating views of the same kernel;
- the scan is not an atomic transaction across all views, so a legitimate concurrent replacement may be observed as path drift;
- `coherent` is point-in-time agreement within retained complete mapping evidence, **not proof of tamper absence**;
- `path-replaced`/`path-missing`/`mapping-conflict` are evidence, not malware verdicts;
- root/kernel compromise can fabricate the underlying in-guest views;
- current path metadata may become unavailable and must then fail to `indeterminate`;
- current 0.4.5 does not yet reconstruct the causal package/process/persistence event that produced a replacement.

The planned 0.5 Temporal Consistency / Cross-View work can consume this object-identity primitive with explicit provenance, coverage epochs, causal edges, and stronger witness-independence analysis.

## 13. Release-state rule

Completing this validation record does **not** owner-approve 0.4.5. After deterministic archives are handed to the owner, those exact candidate bytes become immutable. Rescue 0.4.4 remains canonical until the owner explicitly approves the exact 0.4.5 candidate. A field defect must produce a new replacement version from exact approved 0.4.4 plus the reviewed delta; delivered 0.4.5 bytes must never be silently replaced.
