# Rescue 0.7.15a validation record — Baseline Collector Lifecycle Hotfix

## Release state

- Parent: exact owner-approved/canonical/immutable Rescue 0.7.15 tar.gz, 1,344,187 bytes, SHA-256 `d0b471615e7f5c2034bc06ece33639cbb49fc935a157e509f7695ec36f886603`.
- Candidate: Rescue 0.7.15a — Baseline Collector Lifecycle Hotfix.
- State at record freeze: reviewer-qualified frozen candidate; owner native Ubuntu field approval pending.
- Exact 0.7.15 remains the sole approved development parent until explicit owner approval of exact 0.7.15a bytes.

## Confirmed post-approval 0.7.15 defect

Owner journal evidence from 2026-09-03 showed repeated socket-activated collector starts during baseline generation. Each collector logged `exiting after idle watch-lease timeout` and systemd logged `Deactivated successfully`; after several closely spaced activations systemd reported `Start request repeated too quickly`, `Failed with result 'start-limit-hit'`, and the baseline workflow subsequently observed `/run/rescue/collector.sock` unavailable.

This was not a collector crash, segfault, OOM kill or assertion failure. It was an availability/lifecycle defect: one logical multi-request baseline calibration could cause multiple normal collector exits/reactivations until systemd rate limiting prevented another activation. Baseline creation itself still failed closed rather than falling back to an unprivileged observation plane.

## Narrow corrective scope

`collectCandidate()` now opens the existing authenticated collector lease before the first privileged baseline snapshot and retains that lease for the lifetime of its local `CollectorClient`. All repeated calibration snapshots therefore execute while one verified collector instance is intentionally pinned. When candidate capture returns, normal client destruction closes the lease and the collector can take its ordinary configured idle-exit path.

The hotfix does **not** increase the packaged `--idle-exit-ms 1000` value, disable systemd start limiting, make the collector permanently resident, add threads/forks, or change Watch lease wire semantics.

No collector protocol/schema value, collector read class, capability, systemd sandbox authority, filesystem write authority, shell/external process, BPF/LSM/perf, remediation, quarantine, scoring mathematics, Evidence format, persistence semantics or enforcement authority changes.

## Compatibility invariants

- Descriptor-bound regular-file and symlink fingerprint behavior is inherited unchanged from exact 0.7.15.
- Healthy existing signed 0.7.15 baselines remain compatible.
- Collector protocol13 / snapshot13; process/network event schema4; Resource Meter4; BNC1; Effect Ledger1; Assessment Validity1; baseline2; Evidence3/index1; archive1 unchanged.
- `packaging/systemd/rescue-collector.service` remains SHA-256 `7f4ced1c1e2237ec6fd9a65c2aaff83be26fe2f1eae80e8e57758acbb2b9aad4`, byte-identical to exact 0.7.15; packaged idle policy remains 1000 ms.
- `src/collector_protocol.cpp` remains SHA-256 `9e961a01d5542306b775e3cff1639eadeafc1b66414951b9ef6e5e21b86fbed3`, byte-identical to exact 0.7.15.
- Production runtime source changes relative to exact 0.7.15 are limited to `src/baseline_commands.cpp` plus version plumbing in `include/rescue/version.hpp`.

## Focused lifecycle regression

`tests/integration_baseline_collector_lease.py` starts a standalone UID-0 collector with a deliberately hostile 100 ms idle timeout and no process/network event streams, then asks Rescue to capture a one-second baseline calibration through that collector.

The baseline client spaces calibration attempts by 250 ms. Without an active transaction lease, a 100 ms collector is free to exit between requests; with 0.7.15a the candidate must be captured successfully against one collector instance. After baseline capture returns and the lease closes, the same collector must exit successfully through its normal idle-watch-lease timeout.

Focused regression result: PASS. Baseline candidate written; one collector listening instance; normal post-lease idle exit observed; no stderr.

## Build and unit qualification

Reviewer environment lacks native ncurses and PipeWire development headers. Validation therefore used an external reviewer-only ncurses compatibility header plus installed ncurses runtime libraries, and the supported `RESCUE_HAVE_PIPEWIRE=0` fallback. The shim remains outside the source tree and is not packaged. This is not native-ncurses/native-PipeWire qualification; owner Ubuntu field build remains required.

Strict source compilation uses the project's fatal warning policy: `-std=c++17 -O2 -Wall -Wextra -Wpedantic -Wconversion -Wshadow -Werror`.

Completed fatal-warning application + collector build: PASS.

Full C++ unit suite: **45/45 PASS**, including descriptor-bound file/symlink fingerprinting, Assessment Validity, Effect Ledger, BNC, Resource Meter, Evidence/index, archive, process/network events, baseline, Watch session, executable-memory, exact identity, persistence and all inherited suites.

Zero-credit attempts preserved:
- first native dependency build failed because `ncurses.h` is absent in the reviewer environment;
- early external-shim attempts exposed missing reviewer-only declarations and receive zero PASS credit;
- several long compile/test invocations hit the runner execution ceiling and were continued only on the exact untouched build tree; incomplete invocations receive zero completion credit;
- an initial direct invocation of `integration_baseline_review.py` lacked its fixture helper; the proper Makefile target built the helper, and the live collector-backed half was subsequently rerun with an explicit temporary UID-0 collector and PASSed;
- a grouped executable-memory/Effect-Ledger/Critical-File invocation hit the runner ceiling after executable-memory completed; no credit was inferred for the interrupted later tests, which were rerun individually;
- the interrupted Effect-Ledger test left a reviewer test Watch alive; only that test residue was removed, and the unchanged candidate then PASSed;
- full ASan+UBSan application build repeatedly exceeded the runner compiler ceiling in the large `app.cpp`/`app_scans.cpp` translation units and therefore receives **zero sanitizer PASS credit**. No sanitizer failure diagnostic was produced; this is recorded as an incomplete qualification attempt, not a PASS.

## Static/security gates

- Privileged-boundary audit: PASS — no shell or external-process execution in collector code.
- Collector systemd sandbox static contract: PASS.
- Collector sandbox runtime classifier self-test: PASS.
- Documentation/schema consistency gate: PASS at Rescue0.7.15a / protocol13 / snapshot13 / Resource Meter4 / BNC1 / Effect Ledger1 / Assessment Validity1.
- Package contract before freeze: PASS.
- Systemd installation-integrity unit: PASS.
- Systemd-upgrade integration: PASS.
- Release-readiness integration: PASS.
- Staged install/upgrade/uninstall coherence and config preservation: PASS.

## Integration qualification

Completed PASS gates include:
- baseline collector-lease / short-idle lifecycle regression;
- baseline signing/verification plus collector-backed diff/update with a temporary verified UID-0 collector;
- collector watch-lease idle exit/reactivation;
- collector protocol integration;
- operational Doctor;
- collector restart/session resynchronization;
- fragmented collector transport: 980,856-byte snapshot across 20 packets;
- periodic Evidence rotation and chain verification;
- persistent Watch detach/resume;
- executable-memory live integration;
- Effect Obligation Ledger live observer-only integration;
- Critical File Integrity Explanation Obligation live integration;
- Bounded Negative Claim live prerequisite gating.

All unchanged broader 0.7.15 functionality remains covered by the inherited 0.7.15 qualification/field evidence; this hotfix qualification intentionally concentrates new live testing on collector lifecycle and baseline capture rather than claiming a new exhaustive adversarial audit.

## Historical provenance additions

Exact 0.7.15's original validation record is copied unchanged into `docs/validation-history/VALIDATION_RECORD_0.7.15.md`. `docs/validation-history/FIELD_REVIEW_0.7.15.md` records the later owner-observed start-limit lifecycle defect and corrective disposition. Historical 0.7.14/earlier validation/field records remain unchanged.

## Nonclaims / owner field gate

This qualification does not prove the absence of all availability defects, slow-client denial-of-service opportunities, malicious kernel behavior, malware or compromise. The separately queued slow-authorized-client hardening remains a distinct future slice.

Owner native Ubuntu gate: install/build exact packaged 0.7.15a bytes, run `rescue baseline setup` with a normal calibration, and inspect the collector journal. The baseline transaction should remain on one collector instance rather than repeatedly starting/exiting, should not trigger `start-limit-hit`, and should still fail closed if the verified collector is genuinely unavailable. A short Watch/report may additionally confirm ordinary runtime continuity. Then explicitly APPROVE or DEFECT. No later slice is authorized while this gate is pending.
