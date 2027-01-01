# Rescue 0.7.15 validation record — Descriptor-Bound Symlink Inspection v1

## Release state

- Parent: exact owner-approved/canonical/immutable Rescue 0.7.14 tar.gz, 1,338,207 bytes, SHA-256 `c127cda4eed0d813790347bb75a23beeb054c73fb67b5b35de247236f99aee51`.
- Candidate: Rescue 0.7.15 — Descriptor-Bound Symlink Inspection v1.
- State at record freeze: reviewer-qualified frozen candidate; owner native Ubuntu field approval pending.
- Exact 0.7.14 remains the sole approved development parent until explicit owner approval of exact 0.7.15 bytes.

## Narrow scope

0.7.15 closes the symlink metadata/target pathname race in `fileFingerprint()` without changing the stable fingerprint representation. Symlinks are opened as link objects with Linux `O_PATH|O_NOFOLLOW|O_CLOEXEC`; descriptor metadata is checked against the initial no-follow pathname observation, target text is read with `readlinkat(fd, "", ...)`, descriptor metadata is checked again, and a final no-follow pathname observation must still identify the same object. Failure of any binding/stability condition emits `target=unstable`.

`fileFingerprintUnstable()` now recognizes both regular-file `sha256=unstable` and symlink `target=unstable`, so existing fail-closed policy applies: runtime stronger drift claims are suspended/indeterminate and final authoritative baseline capture refuses unstable fingerprints.

No collector protocol/schema value, collector read class, capability, systemd sandbox authority, filesystem write authority, shell/external process, BPF/LSM/perf, remediation, quarantine, scoring mathematics, Evidence format or enforcement authority changes.

## Compatibility invariants

- Stable symlink fingerprint format is unchanged: `mode=...;uid=...;gid=...;size=...;mtime=...;target=...`.
- Healthy existing signed 0.7.14 baselines remain comparable.
- Collector protocol13 / snapshot13; process/network event schema4; Resource Meter4; BNC1; Effect Ledger1; Assessment Validity1; baseline2; Evidence3/index1; archive1 unchanged.
- `packaging/systemd/rescue-collector.service` SHA-256 remains `7f4ced1c1e2237ec6fd9a65c2aaff83be26fe2f1eae80e8e57758acbb2b9aad4`, byte-identical to exact 0.7.14.
- `include/rescue/collector_protocol.hpp` SHA-256 remains `fb5e489f32a6e21aa8044839589ce8ee85d2d06158229363c8ffb172a36a1873`, byte-identical to exact 0.7.14.
- `src/types.cpp` SHA-256 remains `111e56c572a395b64e2942ad612e6bd41ec00d5795a61e3771ef4dede9847e32`, byte-identical to exact 0.7.14.
- Production runtime source changes relative to exact 0.7.14 are limited to `src/util.cpp`, the wording-only instability explanation in `src/app_scans.cpp`, and version plumbing in `include/rescue/version.hpp`.

## Focused symlink regression

The existing descriptor-bound fingerprint unit suite was extended with a live concurrent pathname-replacement stress test. One thread repeatedly removes/recreates the same symlink pathname with two target strings of materially different lengths while the test performs 10,000 fingerprints. Every non-indeterminate result must bind metadata size to the exact returned target and must represent one complete fixture object; detected races become `target=unstable`. The focused test was repeated 20/20 times successfully before the full qualification build.

Focused ASan+UBSan build/run of `tests/test_file_fingerprint.cpp` + `src/util.cpp`: PASS with leak detection/halt-on-error and undefined-behavior halt-on-error.

## Build and unit qualification

Reviewer environment lacks native ncurses and PipeWire development headers. Validation therefore used an external reviewer-only ncurses compatibility header plus the installed ncurses runtime libraries, and the supported `RESCUE_HAVE_PIPEWIRE=0` fallback. The shim is outside the release tree and is not packaged. This is not a native-ncurses/native-PipeWire qualification; owner Ubuntu field build remains required.

Strict source compilation used the project's fatal warning policy: `-std=c++17 -O2 -Wall -Wextra -Wpedantic -Wconversion -Wshadow -Werror`.

Completed fatal-warning application + collector build: PASS.

Full C++ unit suite: **45/45 PASS**, including Descriptor-bound file/symlink fingerprint, Assessment Validity, Effect Ledger, BNC, Resource Meter, Evidence/index, archive, process/network events, baseline, Watch session, executable-memory, exact identity, persistence and all inherited suites.

Zero-credit attempts preserved:
- first native dependency build failed because `ncurses.h` is absent in the reviewer environment;
- first external-shim build invocation hit the runner execution ceiling before completion;
- subsequent shim attempts exposed missing reviewer-only ncurses declarations/linker runtime details and receive zero PASS credit;
- first unit-suite invocation hit the runner ceiling before completion;
- an intermediate unit run exposed stale 0.7.14 current-version/package assertions and receives zero PASS credit; current version plumbing was corrected and the complete suite rerun;
- a grouped Evidence/Watch/memory integration invocation timed out after Evidence rotation + Watch resume had individually completed; no credit is inferred for the interrupted memory test, which was rerun separately;
- an initial Unexpected Kernel Module integration could not create an authoritative baseline without a verified root collector; a second attempt used a collector without the validation `/proc/modules` interposer and therefore produced the wrong synthetic module baseline. Both receive zero PASS credit. The validation harness was corrected to start a temporary UID-0 collector with the same validation-only interposer via a temporary collector-socket config, preserving the product's root-collector-only baseline rule; the unchanged product then PASSed.

## Static/security gates

- Privileged-boundary audit: PASS — no shell or external-process execution in collector code.
- Collector systemd sandbox static contract: PASS.
- Collector sandbox runtime classifier self-test: PASS.
- `systemd-analyze verify` rendered sandbox unit: PASS through the packaged Makefile target.
- Documentation/schema consistency gate: PASS at Rescue0.7.15 / protocol13 / snapshot13 / Resource Meter4 / BNC1 / Effect Ledger1 / Assessment Validity1.

## Integration qualification

Completed PASS gates:
- pseudo-terminal + signed-baseline/report integration;
- collector protocol integration;
- operational Doctor;
- fragmented collector transport: 983,144-byte snapshot across 21 packets;
- baseline signing/verification; collector-backed diff/update portion SKIPPED because no installed verified root collector was available to that specific harness;
- Critical File Integrity Explanation Obligation;
- Persistence Transition Coherence live enter/resolve;
- periodic Evidence rotation and chain verification;
- persistent Watch detach/resume;
- executable-memory live integration;
- Effect Obligation Ledger live observer-only integration;
- Unexpected Listener Explanation Obligation;
- Unexpected Kernel Module Explanation Obligation after validation-harness correction described above;
- collector watch-lease lifecycle/idle exit;
- collector restart/session resynchronization;
- process investigation;
- Coverage Ledger / Provable Answer CLI;
- Bounded Negative Claim prerequisite gating;
- Active Coverage Challenge;
- filesystem challenge/calibration;
- Proof Capsule CLI;
- Trust Posture / Sensor Epoch;
- release-readiness;
- quiet-build progress/V=2/failure diagnostic contract;
- staged install/upgrade/uninstall coherence and config preservation;
- systemd installation-integrity unit + systemd-upgrade integration;
- 100,005-record rotating Evidence-index checkpoint test.

## Historical provenance additions

Exact 0.7.14's validation record is copied unchanged into `docs/validation-history/VALIDATION_RECORD_0.7.14.md`. `docs/validation-history/FIELD_REVIEW_0.7.14.md` records the owner-approved 10h33m field watch and subsequent Ed25519 public-key verification closure. These are historical records and are not rewritten to advertise 0.7.15 semantics.

## Nonclaims / owner field gate

This qualification does not prove the absence of all filesystem races, malicious kernel behavior, malware or compromise. `target=unstable` is uncertainty, not guilt. Stable descriptor-bound symlink inspection proves only that the recorded metadata and target text were defensibly bound to the same symlink object under the stated endpoint checks.

Owner native Ubuntu gate: build/install exact packaged bytes, use the existing signed baseline, run a short Watch/report, verify no unexpected `target=unstable`/fingerprint-indeterminate noise or bogus persistence/critical-file drift on a stable host, and then explicitly APPROVE or DEFECT. No later slice is authorized while this gate is pending.
