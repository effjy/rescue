# Rescue 0.7.7 Validation Record

## Release identity / lineage

Rescue 0.7.7 — **Unexpected Listener Explanation Obligation v1**. Derived only from exact OWNER-APPROVED Rescue 0.7.5. The parent tar was independently reverified before development at **1,262,623 bytes / SHA-256 `c087c481bf6f1115cb5836e659b4ef2a2cd631afd1b52e25b3d84988b89b3fc7`**.

Owner reports historical 0.7.6 and 0.7.6a both failed. Their exact bytes/root causes are not present in the recovered conversation, so they are not used as parents and no facts about their implementation are invented here. 0.7.7 skips those identifiers deliberately and starts again from exact approved0.7.5.

## Parent pre-change gate

Before modifying source, exact 0.7.5 was freshly extracted and validated in the reviewer container. Native ncurses development headers are absent here, so the same external validation-only ncurses compatibility-header method documented by 0.7.5 was used; it remains outside the source tree and must not be packaged. PipeWire uses the existing fallback profile because native development headers are unavailable.

Observed parent results:

- fatal-warning build completed with the external ncurses validation shim and explicit installed versioned ncurses/tinfo runtime libraries;
- complete C++ unit matrix PASS, including Effect Obligation Ledger v1;
- privileged-boundary audit and static collector sandbox policy/classifier PASS;
- release-readiness, terminal, evidence rotation, baseline review, collector protocol/lifecycle/fragmentation, Doctor, collector restart/resynchronization, persistent watch detach/resume, executable-memory live integration, persistence-coherence live enter/resolve, investigation, Coverage, challenge/calibration, Proof Capsule, Trust Posture, BNC, Effect Ledger and 100,005-record evidence-index tests PASS when completed serially;
- one parallel `make check` attempt reproduced the already-documented watch-producing integration collision (`An active Rescue watch already exists for this user`) and receives zero PASS/FAIL credit;
- one serial whole-check invocation hit the runner ceiling during later integrations and receives zero complete-check credit; unfinished components were rerun individually and observed PASS.

These facts establish the recovered 0.7.5 bytes as a clean development baseline in this environment without weakening product warnings or security boundaries.

## 0.7.7 narrow implementation

0.7.7 adds one application-side obligation only: when the existing network scanner already marks a TCP listener outside the approved runtime baseline, Effect Obligation Ledger v1 derives `unexpected-listener-outside-baseline`.

Required semantics:

- `listener-baseline-expectation=failed` remains explicit while the source finding is active;
- stable socket-object identity and exact socket ownership describe current object/principal evidence but do not authorize or benignify the listener;
- evaluable unexpected listeners get a 5,000 ms grace window, then soft debt if still active;
- incomplete/indeterminate required socket evidence produces `suspended` with debt inactive;
- explicit source disappearance can close retained soft listener debt, with a reason that denies retrospective benignity, authorization and user-intent claims;
- inherited mandatory non-claims remain `effect_debt=unexplainedness-not-malware-probability`, `malware_probability=not_claimed`, `entity_guilt=not_claimed`, `authorization_state=not_implemented`, `automatic_enforcement=none`.

No generic socket-obligation semantics were weakened or replaced. The new obligation is separate specifically to avoid conflating exact ownership with expected/authorized exposure.

## Focused qualification earned before release bookkeeping

- modified `effect_obligation_ledger_app.cpp` compiles under the inherited fatal-warning policy;
- Effect Obligation Ledger unit regression PASS, including deterministic unexpected-listener grace -> soft-debt and degraded -> suspended/no-debt cases;
- new harmless live loopback regression PASS: listener opened only after calibration, outside-baseline obligation archived, baseline-expectation facet preserved, mandatory non-claims preserved, and evaluable source closure resolved soft debt. The test also accepts only the explicit suspended/no-debt path when stable socket-object coverage is unavailable.

## Compatibility / privilege boundary

Collector protocol13, Snapshot13, Resource Meter4, BNC1, Effect Obligation Ledger schema1, process/network event schemas and archive/Evidence/baseline/Proof/watch formats remain unchanged. No new collector request/field/read class, capability, filesystem writer, shell/external process, private key, BPF/LSM/perf, nftables, TETHER/CausaWall authority, quarantine, remediation or enforcement is introduced.

The packaged collector service policy must remain byte-identical to exact approved0.7.5.

## Current-version source qualification before packaging

Completed on the 0.7.7 source tree after version/documentation wiring:

- fatal-warning full application + collector build PASS using the external reviewer-only ncurses header shim;
- complete C++ unit matrix **42/42 PASS**;
- package contract PASS; privileged-boundary audit PASS; collector sandbox static/unit contract PASS; FORTIFY challenge compile PASS; systemd integrity + upgrade integration PASS; release-readiness PASS;
- Doctor PASS; collector protocol PASS; collector restart/resynchronization PASS; persistent watch detach/resume PASS;
- terminal/signed-baseline, periodic Evidence rotation, baseline review, collector watch-lease lifecycle and fragmented collector transport PASS; fragmented snapshot was **983,692 bytes across 21 packets**;
- executable-memory live integration, persistence-coherence live enter/resolve, process investigation, Coverage CLI, active challenge, tmpfs calibration, Proof Capsule and Trust Posture live integrations PASS;
- Bounded Negative Claim live prerequisite gating PASS; inherited Effect Obligation Ledger live observer-only integration PASS; new Unexpected Listener Explanation Obligation live integration PASS;
- 100,005-record rotating Evidence checkpoint PASS; staged install/upgrade/uninstall coherence and config-preservation PASS;
- collector service file SHA-256 is **`7f4ced1c1e2237ec6fd9a65c2aaff83be26fe2f1eae80e8e57758acbb2b9aad4`**, byte-identical to approved 0.7.5.

Runner discipline: a grouped live invocation reached its ceiling after Doctor/collector/restart had already completed; the interrupted watch-resume and later components received no credit from that invocation and were rerun separately. A later grouped ledger invocation completed BNC and inherited Effect Ledger before reaching its ceiling during the new listener test; the new listener test was rerun alone and PASS. A broader live group reached its ceiling while compiling the persistence live fixture after executable-memory had completed; persistence was rerun alone and PASS.

Sanitizer qualification: a full ASan/UBSan build attempt reached the reviewer runner ceiling during compilation and receives **zero full-sanitizer PASS credit**. A focused ASan+UBSan compile of the changed `effect_obligation_ledger_app.cpp` plus the Effect Obligation Ledger unit binary completed, and the unit regression PASSed with leak/UB sanitizers enabled. No full sanitizer marathon or long soak is claimed.

## Remaining freeze qualification

Before handoff, the exact release package still requires fresh internal-manifest verification, deterministic ZIP/tar reproduction, exact ZIP/tar path/type/mode/content parity and leakage checks, followed by semantic replay from an extracted package. Final validation-ledger-only bookkeeping, if needed to record replay, must receive fresh static/manifest/package/parity checks and must not be described as a semantic recompile of changed validation bytes.

## Preliminary deterministic package semantic replay

A deterministic preliminary package was created from the clean source tree after the source qualification above. It contained **336 regular files + 17 directory entries = 353 stored entries**, with an internal **335/335** manifest. A/B tarballs were byte-identical; A/B ZIPs were byte-identical; direct ZIP↔tar path/type/mode/content parity was **353/353 exact**. Preliminary semantic-package identities were:

- tar.gz: SHA-256 `d19e5cf75a1cf11d321c6c37ffaac9942f88cd051ec5f05995068c9ce7741afe`;
- ZIP: SHA-256 `bfcce031551f80e799f71e1ec5204338383246a7f180ee2930d42590f80d4b7b`.

The preliminary ZIP was extracted into a fresh directory. Its internal manifest verified **335/335**, package contract PASSed, and a fatal-warning package rebuild/test continuation completed **42/42 C++ PASS**. The extracted package then earned Doctor PASS, collector protocol PASS, BNC live PASS, inherited Effect Obligation Ledger live PASS, and the new Unexpected Listener Explanation Obligation live PASS. A grouped semantic-live invocation reached the runner ceiling only after Doctor/collector/BNC/inherited Effect Ledger had completed and while the listener test was in progress; the interrupted listener test received no credit from that invocation and was rerun alone from the same extracted package and PASSed.

This validation record is being updated only to preserve those already-observed package-replay facts. The resulting final delivered package therefore receives fresh manifest/package/audit/sandbox/determinism/parity/leakage validation, but no semantic recompile PASS is falsely attributed to this validation-ledger-only byte change.

## Status

**0.7.7 is an owner-authorized development slice derived from exact approved0.7.5. It is not owner-approved until exact frozen package bytes are field-qualified and the owner explicitly APPROVES or reports DEFECT.**
