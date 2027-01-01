# Rescue 0.7.13 Validation Record

Release: **0.7.13 — Descriptor-Bound File Fingerprinting v1**  
Parent: **exact owner-approved/canonical Rescue 0.7.12a**  
Candidate state: **reviewer-qualified frozen candidate; owner field approval pending**

## Scope

This release implements only the reviewer-identified privileged file-fingerprinting TOCTOU correction. It does not bundle slow-client collector scheduling, compiler/linker hardening, documentation/schema synchronization, executable-origin posture, persistence profiles, IMA evidence, JSON consolidation, fuzzing, or translation-unit refactoring.

## Security correction

Prior `fileFingerprint()` behavior used `lstat(path)` for metadata and `sha256File(path)` for content, requiring two pathname resolutions. 0.7.13 keeps symlink/non-regular semantics but for regular files opens a no-follow descriptor with `O_RDONLY|O_CLOEXEC|O_NOFOLLOW|O_NONBLOCK`, obtains authoritative metadata with `fstat()`, hashes only that descriptor, `fstat()`s it again, and accepts the digest only when device/inode/mode/UID/GID/link-count/size/mtime/ctime remain stable.

Stable fingerprint serialization remains unchanged. Existing healthy 0.7.12a baselines therefore remain comparable.

A path/object race or in-place metadata/content mutation becomes `sha256=unstable`. Critical-file baseline drift is suspended for that object/scan and represented as a separate LOW indeterminate fingerprint finding. Persistence surface coverage maps it to indeterminate. Baseline creation refuses to sign/install a final privileged policy snapshot containing an unstable critical-file or persistence fingerprint.

## Nonclaims

`sha256=unstable` does not identify a writer, prove malware, establish intent/authorization, or prove that persistent content changed relative to the baseline. It records only that one bounded descriptor read could not establish a stable fingerprint.

## Compatibility / privilege boundary

Collector protocol13, Snapshot13, Resource Meter4, BNC1, Effect Ledger1 and persistent baseline/archive/Evidence formats are unchanged. No collector request/read class, capability, address family, write path, shell/external process, BPF/LSM/perf/nftables authority, remediation or enforcement is added. The collector service sandbox is intended to remain byte-identical to approved 0.7.12a.

Assessment Validity v1, baseline observation-plane symmetry, `rescue baseline setup`, bare `rescue` default profile, Evidence key preflight, report ordering and numeric triage scoring are unchanged except that an unstable fingerprint is no longer misrepresented as established critical-file drift.

## Focused validation already completed

- Fatal-warning compile of changed `src/util.cpp`, `src/app_scans.cpp`, `src/baseline_commands.cpp`, and `src/collectors/persistence_collector.cpp`: PASS.
- Existing parser suite: PASS.
- Existing persistence collector suite: PASS.
- New descriptor-bound file-fingerprint suite: PASS, including stable regular fingerprint, symlink no-follow, and concurrent metadata mutation -> `sha256=unstable`.
- New fingerprint suite repeated 10 consecutive times: PASS.

Full candidate/package qualification is recorded below only after it is actually run. Runner/environment interruptions receive no PASS credit.

## Owner field gate

**PENDING.** Owner should upgrade exact 0.7.13 on native Ubuntu, keep the existing signed 0.7.12a baseline or run `rescue baseline setup`, start a normal signed Watch with `rescue`, generate a report, and confirm ordinary critical-file/persistence state does not produce new false drift. A short normal Watch is sufficient unless an instability finding appears. Owner must explicitly APPROVE or report DEFECT before promotion.

## Completed reviewer qualification

- Full fallback build under `-Wall -Wextra -Wpedantic -Wconversion -Wshadow -Werror`: PASS after external validation-only ncurses shim correction; the first incomplete shim attempts receive zero PASS credit.
- **45/45 C++ suites PASS**, including Descriptor-Bound File Fingerprinting v1.
- Fingerprint race suite repeated 10/10 consecutive times: PASS.
- Focused ASan+UBSan descriptor-bound fingerprint suite: PASS.
- Package contract: PASS.
- Privileged-boundary audit: PASS.
- Collector systemd sandbox policy + classifier self-test: PASS.
- Pseudo-terminal + signed-baseline integration: PASS.
- Baseline signing/verification: PASS; collector-backed diff/update skipped in this runner because no installed verified root collector socket was available.
- Collector protocol integration: PASS.
- Operational Doctor integration: PASS.
- Evidence rotation/signature-chain integration: PASS.
- Critical File Integrity Explanation Obligation live integration: PASS after a validation-harness-only correction that uses the packaged unsigned fixture helper rather than weakening the 0.7.12a root-collector-only baseline-creation invariant.
- Release-readiness integration: PASS.
- Quiet build progress/color/spinner/V=2/failure diagnostics: PASS.
- Staged install/upgrade/uninstall coherence and config preservation: PASS.
- Fragmented collector transport: PASS at 1,011,292 bytes across 21 packets.
- Executable-memory live integration: PASS.
- Watch-resume and one broad Effect-Ledger invocation exceeded the reviewer runner window and receive no PASS credit; they are not represented as failures.

### Environment boundary

The reviewer environment has the ncurses runtime library but no native ncurses development header and no PipeWire development interface. Full compilation therefore used an **external validation-only ncurses compatibility header** plus the supported PipeWire fallback. The shim is outside the release tree and must not be packaged. No native-ncurses, native-PipeWire, live systemd-PID1 sandbox requalification, full sanitizer marathon, or long soak is claimed here.

### Unchanged security invariants

Compared with exact approved 0.7.12a, `src/types.cpp` remains SHA-256 `111e56c572a395b64e2942ad612e6bd41ec00d5795a61e3771ef4dede9847e32`, `src/collector_protocol.cpp` remains `9e961a01d5542306b775e3cff1639eadeafc1b66414951b9ef6e5e21b86fbed3`, and `packaging/systemd/rescue-collector.service` remains `7f4ced1c1e2237ec6fd9a65c2aaff83be26fe2f1eae80e8e57758acbb2b9aad4`. Numeric score mathematics, collector wire protocol and the installed privilege/sandbox policy are therefore not changed by this slice.

## Packaging handoff rule

This validation record is frozen before the internal manifest is generated and therefore does not self-embed final archive hashes. Deterministic ZIP/tar identities and exact-package replay results are recorded in the separate private `RESTORE.md` handoff and external checksum file. No post-manifest semantic source mutation is permitted; any such change requires regeneration and requalification.
