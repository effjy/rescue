# Rescue 0.7.16 validation record — Production Binary Hardening + deterministic ELF verification

## Release state

- Parent: exact owner-approved/canonical/immutable Rescue 0.7.15a tar.gz, 1,349,901 bytes, SHA-256 `004ce094443201bfd46b5cd075564a3109372c927a956bf5dde8bb217a91bf79`.
- Candidate: Rescue 0.7.16 — Production Binary Hardening + deterministic ELF verification.
- State at record freeze: reviewer-qualified frozen candidate; owner native-Ubuntu field approval pending.
- Exact 0.7.15a remains the sole approved development parent until explicit owner approval of exact 0.7.16 bytes.

## Narrow scope

0.7.16 is a build-security slice only. The complete `src/` runtime implementation tree is byte-identical to exact approved 0.7.15a. Under `include/`, only `include/rescue/version.hpp` changes for release-version plumbing.

The production build contract for the two shipped binaries now applies. Target-specific GNU Make `override` assignments ensure ordinary command-line `CPPFLAGS`/`CXXFLAGS` values used by strict/sanitizer validation cannot silently suppress the mandatory mitigations:

- `_FORTIFY_SOURCE=3`;
- `-fstack-protector-strong`;
- `-fPIE` with `-pie`;
- `-Wl,-z,relro,-z,now` for full RELRO/immediate binding;
- `-Wl,-z,noexecstack`;
- `-fstack-clash-protection` when the active C++ compiler accepts it;
- `-fcf-protection=full` when the active C++ compiler accepts it.

No collector protocol/schema/read class/capability/sandbox, baseline lifecycle/content, persistence, Evidence, scoring, correlation, report, detector, remediation or enforcement behavior changes.

## Deterministic final-ELF verification

`tests/check_elf_hardening.py` inspects the linked production executables with `readelf` and `objdump`. Qualification fails unless each shipped binary is a PIE ELF, has a non-executable GNU stack, has GNU RELRO and immediate binding, has no writable+executable PT_LOAD segment, and references `__stack_chk_fail`. The ordinary `rescue` application must also expose observable FORTIFY `_chk` references. The collector does not manufacture an artificial libc operation merely to emit a FORTIFY marker. When compiler capability detection enables `-fcf-protection=full`, observable ENDBR instructions are mandatory.

Completed positive verification in the reviewer environment:

- `rescue`: PASS — PIE; NX stack; GNU RELRO+BIND_NOW; no W+X LOAD; stack canary; FORTIFY references `__memcpy_chk`, `__read_chk`; control-flow protection ENDBR observed.
- `rescue-collector`: PASS — PIE; NX stack; GNU RELRO+BIND_NOW; no W+X LOAD; stack canary; no eligible/observable FORTIFY `_chk` reference was required or artificially introduced; control-flow protection ENDBR observed.
- Negative control: intentionally compiled weak non-PIE/no-stack-protector/execstack executable was rejected by the checker: PASS.
- Build-contract override check: a dry-run object compile with command-line `CPPFLAGS`/`CXXFLAGS` still contains `_FORTIFY_SOURCE=3`, strong stack protector, PIE and supported optional hardening flags: PASS.

The checker verifies resulting ELF properties; it is not satisfied by merely finding hardening flags in the Makefile.

## Build and unit qualification

Reviewer environment lacks native ncurses development headers/linker symlink and native PipeWire development headers. Validation therefore used an external reviewer-only ncurses compatibility header plus the exact installed runtime libraries `/lib/x86_64-linux-gnu/libncursesw.so.6` and `/lib/x86_64-linux-gnu/libtinfo.so.6`, and the supported `RESCUE_HAVE_PIPEWIRE=0` fallback. The shim remains outside the source tree and is not packaged. This is not native-ncurses/native-PipeWire qualification; owner Ubuntu field build remains required.

Fatal-warning production build uses the inherited policy `-std=c++17 -O2 -Wall -Wextra -Wpedantic -Wconversion -Wshadow -Werror` plus the new hardening contract. Completed application + collector build: PASS.

Full C++ unit suite: **45/45 PASS**, including descriptor-bound regular-file/symlink fingerprints, collector protocol, process/network events, Evidence/index/archive, Assessment Validity, BNC, Effect Ledger, Resource Meter, persistence, Watch session, executable memory, exact identities and all inherited suites.

Zero-credit/incomplete attempts preserved:

- a preliminary pre-handoff package was intentionally discarded after a dry-run proved ordinary GNU Make command-line `CPPFLAGS`/`CXXFLAGS` could suppress non-`override` target-specific hardening assignments. No owner handoff used those bytes. The Makefile was corrected to target-specific `override` assignments, the stability contract was tightened, and build/unit/package qualification restarted on the corrected tree; all preliminary package identities are non-authoritative.
- first full hardened build invocation hit the runner ceiling mid-compile; zero completion credit; the exact untouched build tree was continued;
- a subsequent link attempt exposed only the reviewer environment's missing `libncursesw.so` development symlink (`cannot find -lncursesw`); zero link credit; validation was continued with the exact installed runtime `.so.6` paths without changing candidate source;
- one grouped runtime batch hit the runner ceiling during Watch resume after all preceding targets completed; Watch resume was rerun alone and passed;
- one grouped semantic batch hit the runner ceiling during executable-memory integration after terminal/signed-baseline completed; later executable-memory retries also exceeded the runner ceiling and receive zero PASS credit. No product diagnostic was emitted. The unchanged executable-memory unit suite remains PASS and 0.7.16 changes no runtime code.

No full-project sanitizer claim is made by this build-only slice; exact approved 0.7.15a already preserved the reviewer compiler-ceiling limitation for full ASan+UBSan, and no runtime C++ source changes exist in 0.7.16.

## Static/security gates

- Documentation/schema consistency: PASS at Rescue0.7.16 / protocol13 / snapshot13 / Resource Meter4 / BNC1 / Effect Ledger1 / Assessment Validity1.
- Package contract before freeze: PASS.
- Privileged-boundary audit: PASS — no shell/external-process execution added to collector code.
- Collector systemd sandbox policy: PASS.
- Collector sandbox runtime classifier self-test: PASS.
- Collector sandbox static/unit contract: PASS.
- Production hardening final-ELF gate: PASS for both shipped binaries.
- `packaging/systemd/rescue-collector.service`: SHA-256 `7f4ced1c1e2237ec6fd9a65c2aaff83be26fe2f1eae80e8e57758acbb2b9aad4`, byte-identical to exact0.7.15a.
- `src/collector_protocol.cpp`: SHA-256 `9e961a01d5542306b775e3cff1639eadeafc1b66414951b9ef6e5e21b86fbed3`, byte-identical to exact0.7.15a.
- `src/types.cpp` (triage score implementation): SHA-256 `111e56c572a395b64e2942ad612e6bd41ec00d5795a61e3771ef4dede9847e32`, byte-identical to exact0.7.15a.

## Targeted runtime/install non-regression gates

Because 0.7.16 changes build/link properties rather than runtime logic, live qualification intentionally concentrates on core lifecycle/evidence/install surfaces rather than reopening every detector slice.

Completed PASS:

- baseline collector-lease / short-idle lifecycle regression (preserves0.7.15a field fix);
- collector protocol integration;
- collector watch-lease idle exit/reactivation;
- fragmented collector transport: 984,216-byte snapshot across21 packets;
- operational Doctor;
- collector restart/session resynchronization;
- periodic Evidence rotation and chain verification;
- persistent Watch detach/resume;
- pseudo-terminal + signed-baseline integration;
- Effect Obligation Ledger live observer-only integration;
- Critical File Integrity Explanation Obligation live integration;
- systemd installation-integrity unit;
- systemd upgrade integration;
- release-readiness integration;
- staged install/upgrade/uninstall coherence and configuration preservation.

## Compatibility / nonclaims

- Collector protocol13 / snapshot13; process/network event schema4; Resource Meter4; BNC1; Effect Ledger1; Assessment Validity1; baseline2; Evidence3/index1; archive1 unchanged.
- Healthy0.7.15a signed baselines remain compatible.
- The0.7.15a collector lifecycle hotfix is inherited unchanged and its focused regression passes under the hardened binary build.
- ELF hardening reduces exploitability; it does not prove memory safety, absence of vulnerabilities, absence of malware or host cleanliness.
- Stack-clash protection has no universal final-ELF metadata bit; compiler capability/flag application is recorded, while final-ELF verification asserts only properties that can be defensibly inspected.
- FORTIFY instrumentation exists only where compiler/libc object-size information yields checked calls; no artificial collector code was added solely to create a marker.
- No claim of native ncurses, native PipeWire, exhaustive adversarial audit, full-project sanitizer marathon or long soak is made by this reviewer environment.

## Owner field gate

Owner native-Ubuntu gate should build/install the exact frozen0.7.16 package under native development headers, run `make production-hardening-test`, verify both `rescue` and `rescue-collector` pass the final-ELF checker, and run a short ordinary signed Watch or baseline/Doctor smoke check. Then explicitly APPROVE or report DEFECT. No0.7.17/later source mutation is authorized while this candidate is field-pending.
