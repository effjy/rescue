# Rescue 0.5.5 Validation Record

**Candidate:** Rescue 0.5.5 — Sensor-to-Principal Continuity v1  
**Parent:** exact owner-approved Rescue 0.5.4 only  
**Status:** fully validated release tree; final deterministic delivery rebuild from this exact ledger/SAVEPOINT state is the freeze operation. Owner field approval remains pending.

## 1. Scope contract

Model `sensor-to-principal-continuity-v1`, schema 1.  
Invariant `pipewire-capture-principal-epoch-v1`, version 1.

This slice begins SICAR's observer-first sensor plane. It is deliberately **observation only**:

- no authorization or IntentCap;
- no enforcement, PipeWire policy mutation, LSM/eBPF, ptrace, raw process memory, or media-content capture;
- no collector privilege or wire-schema expansion;
- collector protocol remains v12 and network-event schema remains v4.

A retained PipeWire capture relation requires a RUNNING capture source, RUNNING input stream, ACTIVE link, and stable nonzero `object.serial` identities for source/stream/link. Exact principal attribution further requires protocol-set `pipewire.sec.pid`, stable `/proc/<pid>/stat` start ticks across the snapshot window, exact process-inventory `(PID,start)` agreement, and the current Execution Provenance Epoch. `application.process.id` is application context only; if present and different from the protocol-set secure PID, exact attribution fails closed.

States: `coherent`, `principal-unresolved`, `epoch-unavailable`, `indeterminate`.

Transition records: `sensor-entered`, `sensor-principal-changed`, `sensor-became-indeterminate`, `sensor-reestablished`, `sensor-ended`.

A graph-blind interval does not manufacture `sensor-ended`; prior active relations survive only as explicit indeterminate continuity hypotheses until a complete graph can re-establish or end them.

Direct-device observation is separate bounded context:

- `/dev/snd/pcmC*D*c` → ALSA capture-handle context;
- `/dev/videoN` → V4L2 video-handle context.

An open handle is **not** streaming/content proof, and v1 does not claim exact causal process identity for the direct FD scan.

Two independent Coverage Ledger domains are added: `sensor-media-graph` and `sensor-direct-device`.

No negative sensor-use proof is introduced. Permanent boundary: `sensor_absence_claimed=false`.

Required no-overclaim/privacy semantics include:

- `sensor_interpretation=active_pipewire_graph_relation_not_media_content_proof`;
- `pipewire_registry_visibility=observer_permitted_view_not_global_guarantee`;
- `application_pid_interpretation=context_only_not_exact_principal_witness`;
- `pipewire_secure_pid_interpretation=protocol_set_principal_witness_requiring_pid_start_reconciliation`;
- `audio_capture_subtype=microphone_vs_monitor_not_claimed_without_explicit_source_evidence`;
- `direct_device_interpretation=open_handle_not_streaming_or_content_proof`;
- `direct_handle_exact_identity=not_claimed`;
- `intent_attribution=not_claimed`;
- `authorization_state=not_implemented`;
- `sensor_absence_claimed=false`;
- `media_content_captured=false`;
- `direct_device_bypass_excluded=false`.

Bounds:

- PipeWire globals8192, clients4096, nodes4096, links8192, retained graph relations4096;
- total PipeWire snapshot deadline500ms;
- direct processes4096, FDs/process2048, direct handles8192;
- report graph table250, direct handles100.

## 2. Exact parent / development lineage

Implementation started only from exact owner-approved Rescue0.5.4.

Approved parent artifacts:

- ZIP SHA `c8ce2cf4bd10bcf387d92fe9ea5680cd9c697d12f9304c0eafd7ed40b8a7f9c5`;
- tar.gz SHA `98ac84b8608e6d06522bb948f11896be8c30de9b2381d53460627fa86d78abcb`;
- checksum-file SHA `f77627dcd9566cecef6760d29004a2d0b61e3ac80397e9bfedc4c2347d26dfdc`.

0.5.4 root validation moved unchanged to `docs/validation-history/VALIDATION_RECORD_0.5.4.md`; current history count becomes37.

Collector implementation files and the protocol header were byte-compared against exact0.5.4 during source audit; collector implementation parity passed. The 0.5.5 feature lives in the unprivileged app/analysis path.

## 3. Native PipeWire witness / API contract

New normal Ubuntu build dependency: `libpipewire-0.3-dev`.

The native observer:

1. connects as the unprivileged desktop user;
2. observes registry Client/Node/Link globals;
3. binds Client/Node/Link objects read-only and receives their info events;
4. performs one `pw_core_sync` roundtrip to delimit the initial registry burst;
5. performs a second `pw_core_sync` roundtrip to flush info events from objects bound during that burst;
6. treats graph as complete only when both syncs finish within the shared deadline and no bounded omission/fatal error occurred.

`object.serial` is retained as graph-object identity rather than reusable registry object IDs.

### Principal-property correction found during API review

Initial design considered registry properties sufficient. Official PipeWire API/tutorial review showed client properties should also be obtained from bound `pw_client` info events. Before freeze, observer was corrected to bind Client objects and merge `pw_client_info.props`.

The review also clarified that `pipewire.sec.pid` is protocol-set security identity whereas ordinary application PID is application metadata. Exact binding therefore requires secure PID; application PID remains context and mismatch becomes `principal-unresolved`. Proxy/compatibility-mediated clients may consequently remain unresolved rather than guessed.

All release-authority compiler/test runs below are post-correction.

## 4. Reviewer environment qualification boundary

Reviewer container lacks native PipeWire development headers and normal ncurses development linker metadata.

Runtime libraries available include `/lib/x86_64-linux-gnu/libpipewire-0.3.so.0`, `/lib/x86_64-linux-gnu/libncursesw.so.6`, and `/lib/x86_64-linux-gnu/libtinfo.so.6`.

External validation-only headers live outside release tree:

- `/mnt/data/rescue-validation-pipewire/...`;
- `/mnt/data/rescue-validation-ncurses/ncurses.h`.

PipeWire validation shim supplies API surface needed to compile native observer but deliberately makes `pw_main_loop_new()` unavailable at reviewer runtime. Reviewer runtime therefore qualifies **fail-closed observer-unavailable behavior**, not native PipeWire session/distro ABI.

Reviewer build overrides:

```text
CPPFLAGS=-Iinclude -I/mnt/data/rescue-validation-pipewire -I/mnt/data/rescue-validation-ncurses
LDLIBS=/lib/x86_64-linux-gnu/libncursesw.so.6 /lib/x86_64-linux-gnu/libtinfo.so.6 -lssl -lcrypto -lz
```

Shims are never packaged. Native owner-host Ubuntu `libpipewire-0.3-dev` build/link plus live PipeWire-session observation remains mandatory field qualification.

An attempt to obtain native Ubuntu/source headers inside reviewer environment was unsuccessful through available container/web path. No native ABI claim is manufactured.

## 5. Unit and compiler qualification

### Strict GCC

Post-client-correction strict GCC app/collector compiled/linked under fatal-warning policy.

After correcting the Makefile test-runner contract described in Section10, canonical `make test` executed **all38 C++ suites** and exited0. Final target `test-sensor-principal` printed `All Rescue sensor-to-principal continuity tests passed.`

New model suite covers active capture graph classification; stable object serials; protocol secure PID vs application PID separation; exact `(PID,start)+epoch` binding; PID-reuse race rejection; proxy/mismatch fail-closed behavior; missing epoch; epoch-change transition; graph blind/recovery; no fake ended transition; direct ALSA/V4L2 handle context; direct-handle non-causality; bounds/incomplete graph.

Coverage tests independently exercise both new sensor domains.

### Fresh Clang17

Fresh authoritative post-correction/post-test-runner-fix tree `/mnt/data/rescue-0.5.5-clang3` was copied excluding build/root binaries. **277 regular files byte-compared identical** at copy time.

Strict Clang17 clean build + canonical `make test` completed status0 and executed **38/38**, including sensor suite. No compiler-specific source relaxation.

### Fresh Clang ASan + UBSan + LeakSanitizer

Fresh authoritative tree `/mnt/data/rescue-0.5.5-sanitize3` was byte-compared across same277 files.

Flags:

```text
CXX=clang++
CXXFLAGS=-std=c++17 -O1 -g -Wall -Wextra -Wpedantic -Wconversion -Wshadow -D_XOPEN_SOURCE_EXTENDED -MMD -MP -Werror -fsanitize=address,undefined -fno-omit-frame-pointer
LDFLAGS=-fsanitize=address,undefined
ASAN_OPTIONS=detect_leaks=1:halt_on_error=1
UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1
```

Clean build + canonical `make test` completed status0 and executed **38/38**, including sensor suite. No sanitizer finding surfaced.

## 6. Post-correction normal runtime qualification

Authoritative optimized 0.5.5 tree passed:

- pseudo-terminal/report/baseline integration including Sensor-to-Principal report and reviewer-backend unavailable semantics;
- collector protocol integration;
- collector restart/session resynchronization;
- persistent detach/resume with detached status exit0;
- real executable-memory/provenance fixture with detached status exit0;
- package contract;
- privileged-boundary audit;
- `_FORTIFY_SOURCE=3` coverage-challenge gate.

Reviewer-backend report behavior is fail-closed:

- backend unavailable visible;
- zero active relations manufactured;
- `sensor_absence_claimed=false` visible;
- sensor graph/direct coverage remain independent.

Earlier pre-client-correction broad optimized runtime also passed collector lifecycle, fragmentation, Doctor, Evidence rotation, baseline review, inherited persistence live cycle, Investigation, Coverage, K/F challenge/calibration, Proof Capsule, Trust Posture/Sensor Epoch, 100,005-record Evidence,15s soak, systemd upgrade,tmpfiles,Release Readiness. These remain supporting evidence; exact-package replay will requalify final package where required.

## 7. Post-correction sanitizer runtime qualification

Post-correction `sanitize3` high-value runtime:

- pseudo-terminal/report: PASS;
- collector protocol: PASS;
- collector restart/resynchronization: isolated rerun exit0 / PASS;
- persistent detach/resume: detached status exit0 / PASS;
- real executable-memory/provenance fixture: detached status exit0 / PASS;
- Persistence Transition Coherence compiled live enter→resolve fixture: PASS;
- Coverage Ledger CLI: PASS;
- Active Coverage Challenge live: PASS;
- filesystem challenge + robust calibration: PASS;
- Claim Dependency Graph / Proof Capsule: PASS;
- Trust Posture / Sensor Epoch synthetic+live: PASS;
- bounded unattended soak: PASS, 15 seconds.

No ASan/UBSan/leak finding surfaced in these credited runs.

Two orchestration attempts are deliberately **not** credited: an initial sanitizer restart overlapped another persistent-watch fixture and correctly refused because an active watch existed; a first high-value batch invoked a nonexistent persistence Python filename even though the project uses a compiled persistence live target. Both were corrected and rerun with the actual isolated entry points above.

## 8. Historical non-retroactivity

### Approved0.5.4 field artifact

`watch0.5.4.tar.gz` SHA `577425c65ecd3afd12ae9c0a503a7224ea328662e67235ec81fecd9d27ec90a4`.

0.5.5 replay:
- archive PASS; producer0.5.4;2 segments;1550 observations;1-1550 contiguous;
- Evidence1548 / sequences1-1548 / omissions0 / report VERIFIED;
- `--source sensor-principal` matched **0/1550**.

### Approved0.5.3 positive provenance artifact

`watch5.2.tar.gz` SHA `58799a2b3ffc270ef07edc91667727c03437230db630759e68157d413485790d`.

0.5.5 replay:
- archive PASS; producer0.5.3;386 contiguous;
- Evidence371 / omissions0 / report VERIFIED;
- sensor-principal **0/386**.

No historical sensor evidence manufactured.

## 9. Native-field boundary

Reviewer does **not** claim successful connection to owner native PipeWire session, actual microphone/camera graph visibility, exact attribution rate for native/proxy applications, or native Ubuntu PipeWire ABI/header qualification.

Owner field must include native Ubuntu build with `libpipewire-0.3-dev` and fresh watch/report. A normal watch with zero active sensor relation is valid; exercising mic/camera once is useful if convenient. Proxy-mediated relation may legitimately remain `principal-unresolved`.

## 10. Packaging/release gates

Documented-tree pre-package gate completed:

- clean strict GCC application + collector rebuild: PASS;
- canonical `make test`: **38/38 executed**, status0, sensor suite visibly executed;
- `package-check`: PASS;
- privileged-boundary audit: PASS;
- `_FORTIFY_SOURCE=3` coverage-challenge compile: PASS.

The complete combined documented-tree job exited0. Its log contains exactly38 `./build/test-*` executions and the sensor PASS line.

Preliminary package-tree qualification completed from a clean tree:

- internal manifest entries: **276/276**;
- package regular files including manifest: **277**;
- directories including archive root: **17**;
- total stored entries: **294**;
- preliminary internal manifest SHA-256: `b41baeab074544190c77c0181c2273d5a3374bac56aa01bb88d5bbc5f9bb294b`;
- exactly one root current validation record and37 historical validation records;
- preliminary ZIP A/B byte-identical;
- preliminary tar.gz A/B byte-identical;
- exact ZIP/tar stored path/type/mode/hash parity: PASS;
- archive root mode0755;
- `RESTORE.md`: absent;
- fresh extracted preliminary ZIP: 276/276 manifest PASS, `package-check` PASS, privileged audit PASS.

Preliminary archive hashes were `b5c0d198a6e265692cef32836fc189b328aac1f4c59a1305fb9f65989bdefffd` (ZIP) and `ef2e00da5066caac0e830a6f5477e2f51d8e41446093abea25e46195805194e7` (tar.gz). They are **discarded/non-candidate** because recording these facts changes the validation ledger bytes.

Post-ledger exact-package candidate qualification completed.

Post-ledger deterministic package pair:

- ZIP A/B byte-identical; candidate ZIP size1313291 bytes, SHA `1ac1ea666a4de9e94ee781b27f3dec26e0e13430c7de36aba6bfc3066d68b1fb`;
- tar.gz A/B byte-identical; candidate tar size1129868 bytes, SHA `6ffd30ba8266f7f82edd324aa1112cd1c03357741e214c583853fe800f9a5fce`;
- 277 regular files +17 directories =294 stored entries;
- internal manifest 276/276, SHA `51391d691c8fd4c15b6d7978df7c0c0eff67747bd0a247d6806dd2b96b61f72e`;
- ZIP/tar stored path/type/mode/hash parity exact;
- fresh ZIP and tar independently: manifest PASS, package-check PASS, privileged audit PASS.

Fresh extracted **exact candidate ZIP** then passed:

- clean strict GCC application/collector rebuild;
- canonical `make test` true **38/38** including sensor suite;
- FORTIFY gate;
- pseudo-terminal/report;
- collector protocol;
- collector restart/session resynchronization;
- persistent detach/resume;
- real executable-memory/provenance live integration;
- Doctor;
- collector lifecycle;
- fragmentation: **952700 bytes /20 packets**;
- periodic Evidence rotation;
- baseline reviewed-update;
- Persistence Transition Coherence live enter→resolve;
- Investigation;
- Coverage Ledger CLI;
- Active Coverage Challenge;
- filesystem challenge + robust calibration;
- Claim Dependency Graph / Proof Capsule;
- Trust Posture / Sensor Epoch;
- **100005-record** Evidence;
- 15-second bounded soak;
- systemd upgrade integration;
- tmpfiles runtime;
- Release Readiness.

Exact candidate historical replay:

- approved0.5.4 `watch0.5.4`: archive1550 contiguous / Evidence1548 / omissions0 / report VERIFIED / `sensor-principal` **0/1550**;
- approved0.5.3 `watch5.2`: archive386 contiguous / Evidence371 / omissions0 / report VERIFIED / `sensor-principal` **0/386**.

The post-ledger candidate is not delivered because promoting this exact-package evidence into the validation ledger changes bookkeeping bytes. Implementation/test/config payload is now runtime-qualified; final delivery will be rebuilt after this promotion.

Final-promotion qualification completed before this ledger was frozen:

- deterministic promoted ZIP A/B: byte-identical;
- deterministic promoted tar A/B: byte-identical;
- promoted ZIP/tar parity exact across277 regular files +17 directories =294 entries;
- promoted package differed from the heavily runtime-tested post-ledger candidate in **only**:
  - `SAVEPOINT.md`;
  - `VALIDATION_RECORD_0.5.5.md`;
  - `SHA256SUMS`.
- every implementation/test/config payload byte was identical;
- fresh promoted ZIP: 276/276 internal manifest PASS, package-check PASS, privileged audit PASS;
- fresh promoted tar: 276/276 internal manifest PASS, package-check PASS, privileged audit PASS;
- fresh promoted ZIP clean strict GCC build + canonical `make test` **38/38** + FORTIFY: PASS;
- fresh promoted ZIP terminal/report integration: PASS;
- fresh promoted ZIP historical0.5.4: archive1550 contiguous / Evidence1548 / omissions0 / report VERIFIED / sensor-principal0/1550;
- fresh promoted ZIP historical0.5.3 `watch5.2`: archive386 contiguous / Evidence371 / omissions0 / report VERIFIED / sensor-principal0/386.

This record is now frozen. Because changing this record necessarily changes its own package payload, the **actual delivery** is rebuilt once from this final record + final SAVEPOINT, with a freshly regenerated internal manifest. No implementation/test/config file changes are permitted after this point.

Post-freeze external steps only:

1. build delivery ZIP/tar twice and require byte-identical A/B plus exact stored-tree parity;
2. fresh verify delivery ZIP/tar internal manifest/package/privacy contracts;
3. final exact delivery ZIP strict rebuild/38-suite + sensor/report/history smoke replay;
4. issue external `rescue-0.5.5-SHA256SUMS.txt`;
5. issue separate private RESTORE.

## 11. Uncredited attempts, corrections, and release-engineering incidents

No item here is silently counted as PASS.

1. Initial pure sensor compile failed `-Werror` on unused helper; removed; failed run uncredited.
2. Native PipeWire dev headers unavailable; validation-only external headers used; no native ABI claim.
3. Container git clone/source retrieval failed; no claim based on unavailable source.
4. Multiple long GCC/Clang/sanitizer compile windows ended before completion; incomplete windows uncredited.
5. Initial test-linker environment tried unavailable reviewer dev symlinks; invocation uncredited; exact runtime library paths used on complete rerun.
6. Secure-PID semantic correction: application PID demoted to context; exact witness requires secure PID + PID/start reconciliation.
7. Graph blind correction: temporary blindness no longer emits fake ended.
8. Two-sync snapshot correction added to flush bound-object info before completeness.
9. SAVEPOINT machine-contract mismatch made package-check fail; wording strengthened; failed invocation uncredited; rerun PASS.
10. Client-info binding correction after official PipeWire review; pre-correction matrices are not sole release authority.
11. Makefile runner defect: 38 test binaries listed but recipe executed37 and only built sensor. Separate sensor PASS existed but did not justify “make test38”. Recipe fixed; fresh GCC/Clang/sanitizer canonical `make test` runs execute38/38.
12. One optimized resume invocation printed PASS but outer runner timed out; uncredited. Detached status rerun exit0 credited.
13. Earlier optimized/sanitized memory wrappers timed out after their own PASS; outer runs uncredited. Detached status reruns required/credited only on exit0.
14. Combined runtime windows: only fully completed constituents before interruption retained; interrupted/later ones rerun.

## 12. Internal freeze rule and external handoff boundary

This validation record is the **internal package freeze record**. The implementation/test/config payload is complete and no further source change is permitted after this point.

The final delivery archives cannot truthfully embed their own final archive SHA-256 values inside this file: editing this in-package record to add those hashes would itself change the archive bytes and therefore change the hashes. For the same reason, post-freeze delivery replay cannot be written back into this record without creating another package generation.

Therefore the release contract is deliberately split:

- this in-package record fixes the implementation, tests, semantics, package structure, native-field boundary, and all pre-freeze/exact-package qualification;
- the **external** `rescue-0.5.5-SHA256SUMS.txt` records the final ZIP/tar hashes;
- the separate private handoff `RESTORE.md` records those hashes plus the post-freeze final-delivery replay and exact candidate state;
- if any post-freeze check fails, those bytes are not handed off and are not an owner-approvable candidate.

A previous pre-handoff 0.5.5 delivery pair was generated before the owner received any 0.5.5 handoff, with ZIP SHA `854663bc87950975a016b33b866594c424b39601bc03c99f2386b02bafea5452` and tar.gz SHA `657e0c0093959384aa254365a737d4b3da41003969719b417e0e74c62e7920a3`. During handoff re-verification, this stale wording was discovered before owner delivery/approval. Those bytes are **discarded pre-handoff artifacts**, never canonical and never owner-approvable. This bookkeeping correction changes only `SAVEPOINT.md`, this validation record, and the regenerated internal `SHA256SUMS`; implementation/test/config payload remains byte-identical to the fully qualified payload documented above.

After this corrected record is frozen, the external release procedure is:

1. regenerate internal `SHA256SUMS`;
2. build ZIP and tar.gz twice independently and require byte-identical A/B outputs plus exact stored path/type/mode/hash parity;
3. freshly extract final ZIP and tar.gz and verify every internal manifest entry, package/privacy contract, and privileged-boundary audit;
4. on the exact final ZIP, run a strict clean build, canonical `make test` with all **38** suites, FORTIFY, sensor/report smoke, and historical non-retroactivity smoke;
5. issue external archive checksum file and separate private RESTORE;
6. only then freeze those exact bytes as Rescue0.5.5 OWNER FIELD APPROVAL PENDING.

No implementation/test/config file may change during those external steps.
