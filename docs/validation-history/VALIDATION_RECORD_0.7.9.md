# Rescue 0.7.9 Validation Record

## Release identity / lineage

Rescue0.7.9 — **Critical File Integrity Explanation Obligation v1**. Derived only from exact OWNER-APPROVED Rescue0.7.8. The earlier proposed Persistence Effect Principal Witness v1 was stopped during mechanism audit before any0.7.9 source mutation because defensible causal writer identity would require a new privileged observation prerequisite. This release identifier is therefore instantiated only for the critical-file scope authorized by the owner.

Approved parent identities independently reverified before extraction:

- `rescue-0.7.8.zip`: 1,531,432 bytes / SHA-256 `42e8f9c06f763cc2a992e2a51e01df7bef45c2701babc47f2eb7ace550395bfe`
- `rescue-0.7.8.tar.gz`: 1,289,333 bytes / SHA-256 `3f45b352bf52cedc1cf620e7919e2a84e8b38ab4de5ee9c8a501624f899fe2c5`
- external checksum-file SHA-256 `ce268f68a09288db810673ffc772e13fa7faf5022ec5df5cdaaebd0fa75a7e17`
- approved parent internal manifest verified 345/345 before source mutation.

The exact0.7.8 validation record is preserved as `docs/validation-history/VALIDATION_RECORD_0.7.8.md`; owner approval evidence is summarized in `docs/validation-history/FIELD_REVIEW_0.7.8.md`.

## Scope / semantic contract

0.7.9 maps only existing active `file:<path>` approved-fingerprint drift findings for the four paths already classified HIGH by Rescue integrity logic: `/etc/ld.so.preload`, `/etc/passwd`, `/etc/shadow`, `/usr/bin/sudo`.

Contract: domain `critical-file-integrity`; effect class `critical-file-integrity-drift`; identity `critical-file-integrity|<path>`; principal `writer-unattributed`; required `critical-file-baseline-expectation=failed`; required `critical-file-writer-attribution=unsupported`; interpretation `critical-file-drift-not-writer-identity-maliciousness-or-authorization`.

The current fingerprint mismatch is already a completed integrity-state effect. Current Rescue telemetry does not establish a causal writer, so no artificial grace is added. Drift becomes sticky unexplainedness immediately. Source disappearance after a return to baseline does not erase the unexplained historical effect; generic sticky retention preserves `current=false` unresolved history.

Effect debt remains unexplainedness, not malware probability. Writer identity, malware probability, entity guilt, administrator/user intent, trusted-writer status, authorization, host cleanliness, remediation provenance and automatic enforcement are not claimed.

## Compatibility / privilege boundary

Collector protocol13, Snapshot13, Resource Meter4, BNC1, Effect Obligation Ledger1 and archive/Evidence/baseline/Proof/watch formats remain unchanged. No collector request/read class, capability, fanotify/BPF/LSM/perf, write path, shell/external process, key, nftables authority, remediation, quarantine, process control or enforcement is introduced. Collector service policy must remain byte-identical to exact approved0.7.8.

## Qualification ledger

- Exact approved0.7.8 parent manifest345/345 PASS before work.
- First direct parent build attempt without native ncurses development headers stopped at missing `ncurses.h` and receives zero build credit. The established external validation-only ncurses compatibility method was then used. A grouped parent rebuild reached the reviewer execution ceiling and receives no complete-build credit; continuation of the unchanged extraction exposed only missing declarations in the external shim, which was corrected outside the source tree. The unchanged parent then completed strict/fatal-warning app+collector build and **42/42 C++ PASS**. Nothing from the shim is release content.
- Current-source qualification, integration, sanitizer, package and exact-package replay results are appended below as earned. Interrupted or incorrect invocations receive no PASS credit.

## Final freeze status

Pending qualification.

## Current-source qualification earned before preliminary packaging

On the changed semantic tree, using the established external validation-only ncurses header and fallback PipeWire profile in this reviewer container:

- strict/fatal-warning application+collector build completed after one reviewer execution-ceiling continuation of unchanged bytes;
- complete **42/42 C++ unit PASS**;
- privileged-boundary audit PASS; collector sandbox policy/classifier PASS; collector service policy SHA-256 remains `7f4ced1c1e2237ec6fd9a65c2aaff83be26fe2f1eae80e8e57758acbb2b9aad4`;
- operational Doctor PASS; collector protocol integration PASS; collector restart/resynchronization PASS;
- BNC live prerequisite-gating PASS; inherited Effect Obligation Ledger PASS; inherited Unexpected Listener PASS; inherited Unexpected Kernel Module PASS;
- new Critical File Integrity Explanation Obligation full-app live integration PASS after the validation-fixture correction recorded below;
- executable-memory live integration PASS; Persistence Transition Coherence live enter/resolve PASS; Watch detach/resume PASS;
- Evidence rotation PASS; baseline review PASS; collector lifecycle PASS; fragmented transport PASS at 981,920 bytes /20 packets;
- pseudo-terminal/signed-baseline PASS; investigation PASS; Coverage Ledger PASS; active K/F challenge PASS; filesystem challenge calibration PASS; Proof Capsule PASS; Trust Posture/Sensor Epoch PASS;
- systemd-upgrade integration PASS; staged install/upgrade/uninstall coherence PASS; release-readiness PASS; 100,005-record rotating Evidence checkpoint PASS;
- focused ASan+UBSan production-object compilation PASS for `effect_obligation_ledger.cpp`, `effect_obligation_ledger_app.cpp`, and `html_report.cpp`; sanitized Effect Obligation Ledger unit regression PASS. The first grouped sanitizer invocation reached the reviewer execution ceiling after compiling the first two objects and receives no complete grouped PASS credit; unchanged remaining targets were run individually.

### Validation discrepancies preserved

1. The first new critical-file full-app integration restored the synthetic `/etc/ld.so.preload` contents but not its original `mtime`. Rescue critical-file fingerprints intentionally include mode/uid/gid/size/mtime plus content hash, so the source finding correctly remained active and the test's expected `current=false` sticky transition did not occur. That invocation receives zero feature-integration PASS credit. Only the validation fixture was corrected to restore its recorded nanosecond timestamp together with the approved contents; unchanged production code then PASSed the complete baseline-drift/restoration/sticky-retention lifecycle.
2. One grouped adjacent-validation command invoked `tests/integration_systemd_upgrade.py` with `./rescue` instead of the dedicated `build/rescue-systemd-upgrade` helper. It correctly failed with `Unknown runtime option: preflight` and receives zero systemd-upgrade PASS credit. The proper Makefile target was then run unchanged and PASSed.
3. Reviewer environment lacks native ncurses/PipeWire development headers. Full-app qualification uses only an external ncurses compatibility header plus installed versioned ncurses/tinfo runtime libraries and fallback PipeWire. None of that validation infrastructure is release content; owner native Ubuntu remains the native-header field gate.

## Preliminary deterministic package / exact replay

A cleaned preliminary semantic package contained **350 regular files +16 child directories =367 stored entries including root**, with internal **349/349** non-manifest SHA-256 coverage. Deterministic A/B packaging was performed only with explicit output paths (no suffix inference from dotted semantic versions):

- preliminary ZIP: 1,545,222 bytes / SHA-256 `562bd53e15c8606bc3bedf6572d6f002ceea0bd2e5ce5f1400627fef54252a5a`;
- preliminary tar.gz: 1,295,249 bytes / SHA-256 `796fe87cb0115845ac1a1e589d26d86dfb0e9e02da13da184e4d5904aa02efb3`.

ZIP A/B and tar A/B were byte-identical. ZIP↔tar path/type/mode/content parity was **367/367 exact**. `RESTORE.md`, private `DESIGN_AUDIT_0.7.9.md`, reviewer ncurses shim, validation-only critical-file interposer, binaries/build products, cache/bytecode and runtime sessions were absent.

Fresh extraction of the exact preliminary ZIP verified manifest349/349, package contract, privileged-boundary audit and collector sandbox policy. Its first parallel strict rebuild reached the reviewer execution ceiling after compiling most objects and terminated with the runner's `wait: No child processes`; it receives zero complete-build credit. Continuation of the unchanged extraction completed the strict/fatal-warning build. The same exact preliminary extraction then completed **42/42 C++ PASS**, Doctor PASS, BNC live prerequisite-gating PASS, inherited Effect Obligation Ledger PASS, inherited Unexpected Listener PASS, inherited Unexpected Kernel Module PASS, and new Critical File Integrity Explanation Obligation PASS.

## Final validation-ledger-only freeze

After the exact preliminary semantic replay, the only permitted source-tree mutation is this validation record plus regenerated internal `SHA256SUMS`. No production, test, version, Makefile, SAVEPOINT, design, architecture, security, service/sandbox, protocol/schema or feature-semantic byte changes are permitted after this point.

The final delivered archives will be generated deterministically from those frozen bytes, statically reverified for manifest/package/audit/sandbox/parity/leakage, and then freshly extracted for an external exact-delivery strict rebuild +42/42 + key live replay without mutating the delivered package afterward.

**Status: FROZEN / reviewer-qualified candidate — OWNER FIELD APPROVAL PENDING.**
