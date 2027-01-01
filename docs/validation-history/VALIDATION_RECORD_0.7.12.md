# Rescue 0.7.12 Validation Record

Release: **0.7.12 — Assessment Validity v1**  
State at freeze: **reviewer-qualified candidate / OWNER FIELD APPROVAL PENDING**

## Scope

This is one deliberately narrow refinement slice derived from exact approved Rescue0.7.11. It addresses only the reviewer's highest-priority assessment-interpretation concern: a visually reassuring numeric score must not outrank degraded epistemic conditions.

Rescue0.7.12 therefore adds **Assessment Validity v1**, a top-level state independent of the existing finding-derived numeric score:

- `VALIDATED` — the selected v1 assessment prerequisites are satisfied;
- `DEGRADED` — the assessment window exists, but one or more required prerequisites are not satisfied;
- `INADMISSIBLE` — the assessment window itself is not yet established (calibration in v1).

The existing visible label **Integrity score** becomes **Triage signal score**. The score calculation itself is unchanged. Neither a low triage signal score nor `VALIDATED` is a host-cleanliness probability or malware probability.

No reviewer item concerning descriptor-bound fingerprinting/TOCTOU, collector client scheduling, compiler/linker hardening, documentation/schema synchronization, executable-origin posture, persistence profiles, IMA consumption, JSON consolidation, fuzzing, or translation-unit refactoring is implemented in this slice.

## Parent / lineage

Derived only from exact OWNER-APPROVED Rescue0.7.11:

- tar.gz: 1,305,008 bytes / SHA-256 `30b11dc5438943ae70279f6ce9e37f6c360743b3d97d5bed1969bff300b1980b`;
- approved parent internal manifest: 355/355 / SHA-256 `cae0a6ba62e2e7e867214f7b01b6ec776003e9f55e7f8e13582383cd79b1ed24`;
- collector systemd service SHA-256 `7f4ced1c1e2237ec6fd9a65c2aaff83be26fe2f1eae80e8e57758acbb2b9aad4`.

The supplied parent archive identity and internal manifest were independently verified before mutation.

## Assessment Validity v1 semantics

The evaluator is implemented in `include/rescue/assessment_validity.hpp` and `src/assessment_validity.cpp`. It records explicit required facets and a reason for every state instead of collapsing validity into the numeric score.

The initial required facets are:

1. **trusted-baseline** — an active operator-approved signed persistent baseline is required; ephemeral/runtime fallback and rejected persistent state do not satisfy this facet;
2. **privileged-observation-path** — socket/auto operation requires an active verified root collector peer; explicit direct mode is privileged only when Rescue itself is effective UID 0;
3. **event-continuity** — required process/network event health and zero relevant loss/restart/reconnect conditions;
4. **evidence-continuity** — observation archive is enabled, active, not stopped by limit, has no write failure and no archive error;
5. **selected-core-coverage** — the selected v1 persistence, executable-memory and socket/ownership bounded coverage prerequisites are complete.

If calibration is still active, v1 reports `INADMISSIBLE`. Once the assessment window exists, a failed required facet reports `DEGRADED` and names the failed facet(s). Only satisfaction of all required v1 facets reports `VALIDATED`.

`lowTriageScoreAdmissibleAsCleanHostEvidence` is deliberately fixed false. `VALIDATED` means the selected assessment prerequisites were satisfied; it does not mean the host is clean.

## Presentation changes

Terminal UI:

- `Integrity score` is replaced by `Triage signal`;
- the assessment state is displayed independently and prominently;
- calibration explicitly renders `ASSESSMENT INADMISSIBLE`;
- an established but insufficient assessment renders `ASSESSMENT DEGRADED` rather than allowing the numeric score to imply validity.

HTML report:

- an Assessment Validity card precedes the score card;
- the score card is named `Triage signal score` and states that it is not a cleanliness probability;
- the system/configuration summary records Assessment Validity schema/model/interpretation, the overall reason, and every facet with required/context and satisfied/not-satisfied status.

The approved0.7.10 report section priority inherited by0.7.11 remains unchanged.

## Production delta / unchanged security boundaries

Production behavior changes are confined to:

- `include/rescue/assessment_validity.hpp` (new);
- `src/assessment_validity.cpp` (new);
- `include/rescue/app.hpp` and `src/app.cpp` (derive current facet inputs);
- `src/ui/terminal_ui.cpp` (presentation);
- `src/reports/html_report.cpp` (presentation/report evidence).

Release version, tests, Makefile registration, design documentation and release bookkeeping are updated accordingly.

Important byte-identity checks against exact0.7.11:

- `src/types.cpp` (existing numeric score algorithm): SHA-256 `111e56c572a395b64e2942ad612e6bd41ec00d5795a61e3771ef4dede9847e32` in both parent and candidate;
- `src/collector_protocol.cpp`: SHA-256 `9e961a01d5542306b775e3cff1639eadeafc1b66414951b9ef6e5e21b86fbed3` in both parent and candidate;
- `packaging/systemd/rescue-collector.service`: SHA-256 `7f4ced1c1e2237ec6fd9a65c2aaff83be26fe2f1eae80e8e57758acbb2b9aad4` in both parent and candidate.

Collector protocol13, snapshot13, Resource Meter4, BNC1, Effect Obligation Ledger1, persistent archive/Evidence/baseline/Proof/watch formats, collector capabilities, collector read classes and collector systemd sandbox policy remain unchanged. No write/remediation/quarantine/enforcement authority, shell/external-process path, BPF/LSM/perf, nftables or new private-key authority is added.

## Reviewer qualification earned before validation-ledger freeze

Environment limitation: the reviewer runner has installed versioned ncurses/tinfo runtime libraries but no native ncurses development header. Qualification therefore uses the established **external validation-only ncurses compatibility header**, with `RESCUE_HAVE_PIPEWIRE=0` fallback in this environment. This external header is not part of the release tree and no native-ncurses/PipeWire qualification is claimed here.

Observed qualification on the unchanged semantic candidate tree:

- clean strict/fatal-warning application + collector compilation with `-Wall -Wextra -Wpedantic -Wconversion -Wshadow -Werror` PASS;
  - the first clean aggregate invocation hit the execution ceiling before completion and receives zero complete-build PASS credit;
  - continuation on the unchanged tree completed application + collector PASS;
- full C++ matrix **43/43 PASS**, including new `Assessment Validity v1` deterministic tests;
- pseudo-terminal + signed-baseline integration PASS with 0.7.12 version identity;
  - report contains Assessment Validity v1 model/interpretation and every v1 facet;
  - degraded ephemeral assessment visibly reports `DEGRADED`;
  - terminal reports `ASSESSMENT DEGRADED` and `Triage signal`;
  - legacy visible `Integrity score` wording is absent from the generated report;
- collector protocol integration PASS;
- operational Doctor integration PASS;
- privileged-boundary audit PASS: no shell or external-process execution introduced in collector code;
- collector systemd sandbox policy/static unit verification PASS;
- collector sandbox runtime-classifier self-test PASS.
- package/current-version contract PASS;
- staged install/upgrade/uninstall coherence and configuration preservation PASS;
- release-readiness integration PASS.

No full sanitizer marathon, long soak, native systemd PID1 runtime sandbox requalification, native ncurses build, native PipeWire build, or owner field Watch is claimed by this record.

## Owner field gate

**Pending.** Exact delivered 0.7.12 remains a candidate until explicit owner approval.

For this narrow UI/report semantics slice, the owner should build/install on the normal Ubuntu host, run a fresh Watch/report under the usual signed persistent-baseline + root-collector configuration, and confirm:

- the terminal prominently reports `ASSESSMENT VALIDATED`, `DEGRADED`, or `INADMISSIBLE` independently of the numeric triage score;
- deliberately absent/insufficient prerequisites do not yield a visually clean/validated assessment;
- the HTML report places Assessment Validity ahead of the score and exposes the failed/satisfied facets;
- ordinary collector/report/archive/BNC/Effect Ledger behavior remains healthy.

A short functional field gate is sufficient for this slice; a long soak is not required unless the owner prefers one.

## Freeze / delivery rule

After this validation record is frozen, the only permitted bookkeeping mutation is regeneration of root `SHA256SUMS` to cover this final record. No implementation, test, version, Makefile, service/sandbox, design-note, README, BUILDING, CHANGELOG or SAVEPOINT byte may change without invalidating the semantic qualification above.

Final delivery archives must be built from a clean tree, exclude `RESTORE.md`, external validation shims, build outputs, binaries, cache/bytecode and runtime material, verify the complete internal manifest, preserve exact ZIP/tar path/type/mode/content parity, and pass fresh package/audit/static-sandbox checks. Final outer archive hashes are external release identities and are not self-recorded inside this file.
