# Rescue 0.4.4 validation record

**Release:** Rescue 0.4.4 — Trust Posture / Sensor Epoch  
**Parent:** exact owner-approved Rescue 0.4.3 tar.gz SHA-256 `5b90494e935eea07bcd8778f5f24d62812142cff9e99ffc333857aaa5dc66e15`  
**Validation state at source freeze:** complete pre-package qualification; deterministic package construction and exact-delivery retesting are recorded outside the immutable source tree in the private release handoff/RESTORE to avoid circular archive self-hashes.

## Scope

Rescue 0.4.4 adds an unprivileged, evidence-linked **Trust Posture / Sensor Epoch** layer while preserving the privileged collector boundary and existing claim semantics.

The slice includes:

- one bounded startup `trust-posture` archive observation;
- offline `rescue posture SESSION_DIR` reconstruction;
- explicit `observed`, `degraded`, `unavailable`, and `unknown` posture-fact states;
- Sensor Epoch milestones derived only when an archive actually establishes them;
- bounded host posture facts including boot ID, kernel taint, LSM/lockdown/Secure Boot/IMA-interface/security-label availability where observable;
- bounded RESCUE self-integrity context including the running `/proc/self/exe` digest, collector session/protocol identity, packaged systemd lifecycle coherence, runtime directory/socket metadata, and explicit unavailable/unknown states;
- Proof Capsule **schema v2** writer records for Sensor Epoch, Trust Posture facts, and collector epochs;
- continued historical **schema-v1** verification/source replay;
- no change to `no-remote-network-v1` claim semantics merely because posture context exists;
- no collector protocol, privilege, enforcement, scoring, or persistent-telemetry schema migration.

## Parent/provenance gate

Before editing:

- exact approved Rescue 0.4.3 tar.gz external SHA-256 matched `5b90494e935eea07bcd8778f5f24d62812142cff9e99ffc333857aaa5dc66e15`;
- all 230 parent internal `SHA256SUMS` entries verified;
- the 0.4.3 source-package layout contained exactly one current root validation record and the expected historical validation directory;
- development began only from the exact approved 0.4.3 tree.

## Security and semantic review corrections before freeze

The following issues were found and corrected before source freeze. None exists in the frozen candidate:

1. **Running executable identity:** an early self-integrity implementation resolved `/proc/self/exe` to a pathname before hashing. Final code hashes `/proc/self/exe` itself, so replacement of the installed pathname cannot substitute different bytes for the currently executing image.
2. **Bounded kernel-text reads:** posture text interfaces use `open(O_RDONLY|O_CLOEXEC|O_NOFOLLOW)`, regular-file checks, fixed 16 KiB+1 reads, EINTR handling, and explicit truncation/degradation semantics instead of an unbounded line read.
3. **NUL sanitization:** `/proc/self/attr/current` on the validation host included a NUL terminator. The final bounded reader treats NUL as end-of-value so archived posture text remains canonical and printable.
4. **Secure Boot bounded parsing:** the standard SecureBoot efivar is opened without following symlinks and bounded to the expected small representation; the implementation accounts for the efivarfs attribute prefix rather than treating the first byte as the variable value.
5. **IMA boundedness:** Rescue records availability/readability of the standard IMA measurement interface only; it does not ingest an unbounded runtime-measurement list into Trust Posture.
6. **Archive mutation resistance:** posture replay now verifies the finalized archive, fingerprints `session.json` and the exact canonical segment set, replays under existing archive bounds, then re-verifies membership/content and fingerprints after replay. Concurrent mutation fails closed.
7. **Epoch fail-closed behavior:** the first live integration expected a short direct-mode watch to establish process/network reconciled epochs. The product correctly omitted milestones that were never defensibly established; the regression was corrected instead of weakening Sensor Epoch semantics.
8. **Challenge lifecycle fixture:** an early synthetic fixture contained a challenge result without the corresponding issue record. Coverage correctly refused to invent a completed challenge epoch; the fixture now preserves issue/result lifecycle.
9. **Proof Capsule compatibility:** current writer schema is v2, but historical v1 source replay is mandatory. Replay uses the capsule's historical schema/producer context while recomputing claim/dependency/source commitments; posture context is never injected into a v1 capsule.
10. **Trust semantics:** posture facts are descriptive evidence/context, not entity scoring and not a circular claim that Rescue proves Rescue trustworthy. Unknown/unavailable values remain explicit and do not silently become good/bad defaults.

## Protocol/schema compatibility

Unchanged:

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
- claim derivation `no-remote-network-v1`.

Proof Capsule compatibility:

- schema v1 remains supported for historical verification/source replay;
- the Rescue 0.4.4 writer uses schema v2 to carry Sensor Epoch / Trust Posture / collector-epoch records;
- a v1 capsule cannot silently gain v2 context during replay.

## GCC fatal-warning validation

Validation used the project fatal-warning policy. The first clean compile invocation reached the execution-runner ceiling before final linking; it received no complete-build credit. The remaining objects/link were completed separately, after which:

- Rescue 0.4.4 main binary linked successfully;
- Rescue 0.4.4 collector binary linked successfully;
- **all 30 C++ unit suites passed**;
- the inherited `_FORTIFY_SOURCE=3` + `-Werror=unused-result` Active Coverage Challenge portability regression passed;
- package-contract and privileged-boundary audits passed.

Normal runtime/release validation passed:

- systemd integrity/unit tests;
- systemd upgrade/migration integration;
- tmpfiles/runtime-directory DAC integration;
- Release Readiness;
- PTY terminal/report/signed-baseline integration;
- Evidence rotation;
- baseline review/update;
- collector protocol;
- collector watch-lease idle/socket lifecycle;
- fragmented collector transport (`951607` bytes / 20 packets in the pre-freeze GCC run);
- Doctor;
- collector restart/session resynchronization;
- persistent watch detach/exact-ID resume;
- executable-memory live integration;
- Process Investigation;
- Coverage Ledger / Provable Answers;
- live `process-loopback-udp-v1` Active Coverage Challenge;
- live `tmpfs-file-lifecycle-v1` challenge plus three-sample robust calibration;
- Claim Dependency Graph / Proof Capsule schema-v2 CLI integration;
- Trust Posture / Sensor Epoch synthetic + live writer/replay integration;
- 100,005-record rotating Evidence;
- 15-second bounded soak;
- staged install/reinstall/uninstall/config-preservation (`make install-check`);
- correctly rendered `systemd-analyze verify`.

One ad-hoc systemd verification attempt rendered an unstaged `/usr/local/bin/rescue-collector` and correctly failed because that executable was absent. It was not credited. The unit was rerendered to the actual built executable and verification passed.

## Clang 17 fatal-warning validation

An independent clean Clang 17 tree was used. The initial compile invocation reached the runner ceiling near final UI/report objects and received no complete-build credit. Remaining compilation/linking completed successfully.

- all **30 C++ unit suites passed** under Clang 17 fatal warnings;
- the FORTIFY/unused-result challenge regression passed;
- collector protocol/lifecycle passed;
- collector restart/resynchronization passed;
- detach/resume passed independently after a grouped command ceiling;
- executable-memory integration passed independently after a grouped command ceiling;
- Investigation passed;
- Coverage/Provable Answers passed;
- process/network Active Coverage Challenge passed;
- filesystem challenge + robust calibration passed;
- Proof Capsule v2 integration passed;
- Trust Posture / Sensor Epoch integration passed.

Only explicitly completed constituents are credited. Tests active when a grouped invocation reached the runner ceiling were rerun independently.

## Clang ASan/UBSan/LeakSanitizer validation

An independent sanitized tree used Clang with AddressSanitizer and UndefinedBehaviorSanitizer plus leak detection/error/UB halting during execution. Initial sanitizer build commands reached the runner ceiling during compilation and received no blanket pass credit. The same clean object graph was completed before test execution.

- **all 30 C++ unit suites passed** under sanitizer instrumentation;
- terminal/report/signed-baseline passed;
- Evidence rotation passed;
- baseline review passed;
- collector protocol/lifecycle passed;
- fragmented transport passed (`961251` bytes / 20 packets in this sanitizer run);
- Doctor passed;
- collector restart/resynchronization passed;
- watch detach/resume was uncredited from a timed-out grouped command and rerun independently to PASS;
- executable-memory integration passed;
- Investigation passed;
- Coverage/Provable Answers passed;
- process/network Active Coverage Challenge passed;
- filesystem challenge + robust calibration passed;
- Proof Capsule v2 integration passed;
- Trust Posture / Sensor Epoch synthetic + live integration passed;
- 100,005-record Evidence passed;
- 15-second soak passed.

No sanitizer finding was observed in the new bounded posture readers, archive mutation checks, executable hashing, epoch reconstruction, schema-v2 serialization/parsing, or historical v1 replay path.

## Approved-field backward regressions

The Rescue 0.4.4 pre-freeze binary was exercised against approved historical owner artifacts.

### Approved Rescue 0.4 field watch

The original exact proof outcomes remain unchanged:

- Firefox PID `272299`, start ticks `10748159`, sequences 1-248 -> `DISPROVEN`, contradicting evidence sequences **13 and 16**;
- Rescue PID `554390`, start ticks `18699428`, sequences 1-248 -> `INDETERMINATE` because early process/network coverage and attribution clarity are blocked;
- the same Rescue exact identity, sequences 19-248 -> `PROVEN-WITHIN-COVERAGE`, with all six dependencies satisfied.

### Approved Rescue 0.4.1a field watch

The historical archive has no Trust Posture snapshot and is reported explicitly as such. Sensor Epoch reconstruction still derives defensible historical milestones from archived evidence, including archive/process/network/filesystem coverage and the successful process/network challenge, without inventing posture facts.

### Approved Rescue 0.4.2 Proof Capsule

Historical `proof.jsonl` remains byte-semantically compatible:

- whole-file SHA-256 remains `a8002a852139b6824cbc0dc8bd41f64d21085b668d8e7e1fc5af01553c6a5cfd`;
- canonical payload SHA-256 remains `02eeee921b9c7467a5c3ec6e1b53aaab66e502afdacdc7461a21816a40905819`;
- standalone Rescue 0.4.4 verification reports historical **schema v1**, Trust Posture context absent, result `INDETERMINATE`, source replay not requested;
- Rescue 0.4.4 source replay against the approved 0.4.2 archive returns `SOURCE-REPLAY-VERIFIED` with the exact same payload SHA-256 and result.

### Approved Rescue 0.4.3 field watch

Because 0.4.3 predates Trust Posture snapshots, Rescue 0.4.4 reports `Recorded posture snapshot: no` and one explicit unavailable `trust_posture_recorded` fact. It nevertheless reconstructs the historical Sensor Epoch from the archived Coverage Ledger and challenge lifecycle, including process/network/filesystem coverage and both successful challenge classes. No posture state is retroactively fabricated.

## Validation environment caveat

The validation runner provides versioned ncurses/tinfo runtime libraries but lacks the ncurses development header and unversioned linker symlinks. Full binary validation therefore used an **external, non-packaged** `/tmp/rescue-ncurses-shim/ncurses.h` compatibility header plus direct paths to the installed versioned runtime libraries. Shim-only failures are not product validation. The shim is absent from release source and must remain absent from all release archives.

## Source-freeze/package contract

Before source freeze, the package contract requires:

- exactly one current root `VALIDATION_RECORD_0.4.4.md`;
- exactly 30 historical validation records under `docs/validation-history/`;
- root `SAVEPOINT.md` and `SHA256SUMS`;
- the 0.4.4 Trust Posture design note and new source/unit/integration files;
- no private `RESTORE.md` inside release archives;
- no build binaries/objects/dependency files, Python cache, generated watches/sessions, or external validation shim.

External ZIP/tar.gz hashes and deterministic-package/exact-delivery retest results are intentionally recorded in the **separate private RESTORE/handoff after packaging**, not inside this source record, to avoid a circular archive containing a record that claims the archive's own hash.
