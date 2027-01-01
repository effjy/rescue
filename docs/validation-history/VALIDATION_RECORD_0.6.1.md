# Rescue 0.6.1 Validation Record — Collector Runtime Sandbox v1

Status: **FROZEN RELEASE CANDIDATE / OWNER FIELD APPROVAL PENDING**. No owner approval is implied by this record.

Parent: exact OWNER-APPROVED Rescue0.6 — Exact Identity & Release-Contract Hardening v1. Parent tar.gz SHA-256 `dafded28fa5c235d1f60953dcac9d0bcee12722b5b77bf99b73b403b0c557b23`.

## Trigger and scope

Post-approval architecture review finding F-02 correctly observed that the privileged collector's read-only boundary was primarily a source-code convention: the packaged systemd unit ran as UID0 with useful but incomplete hardening and no materially narrow capability/filesystem/syscall envelope. 0.6 intentionally deferred that work so exact-identity/release-contract fixes could be field-qualified independently. The owner explicitly authorized this separate follow-up slice on 2026-08-17.

0.6.1 changes only the installed collector systemd runtime boundary plus regression/docs/release bookkeeping. Collector protocol remains13, snapshot schema9, process/network event versions unchanged, all persistent evidence formats unchanged, and existing collector read classes unchanged. No RIVET accounting, TETHER lease/enforcement, new sensor, write/remediation path, BPF/LSM program, ptrace syscall, raw memory, shell/external process, fork/exec implementation path or key is added.

## Runtime sandbox contract

- Service identity remains root:rescue; UID0 alone is not the policy.
- `CapabilityBoundingSet` is exactly `CAP_DAC_READ_SEARCH CAP_SYS_PTRACE CAP_NET_ADMIN`.
- `CAP_DAC_OVERRIDE`, `CAP_SYS_ADMIN`, module/BPF/perf/boot/raw-I/O/time, ownership and identity-changing capabilities are excluded.
- `CAP_DAC_READ_SEARCH` preserves protected metadata search/read without granting DAC write bypass; `CAP_SYS_PTRACE` is retained for cross-user procfs access checks while actual ptrace/process-vm syscalls are denied; `CAP_NET_ADMIN` supports the existing privileged netlink/conntrack observer path.
- `ProtectSystem=strict`; `ProtectHome=read-only`; kernel tunables/modules/control groups/logs/clock/hostname protected; private devices.
- No `ProtectProc`, `ProcSubset`, or `InaccessiblePaths` restriction is added because cross-user procfs visibility is required evidence.
- Namespaces, SUID/SGID creation and realtime escalation are restricted; address families remain only AF_UNIX+AF_NETLINK.
- Process-creation/namespace-transition and foreign-process-control syscalls are denied; mount/module/reboot/swap/clock/raw-I/O/BPF/perf/kexec control classes are denied.
- Existing `NoNewPrivileges`, `MemoryDenyWriteExecute`, `LockPersonality`, native syscall architecture and socket activation remain.
- No writable host path exception is added.

`systemd-analyze security` is supporting feedback only, never the security specification. In this reviewer environment, the rendered exact0.6 unit scored exposure8.3 and the rendered0.6.1 policy3.0; this does not prove either security or observer compatibility.

## Credited validation

Completed on the unchanged candidate source unless explicitly identified as exact-package replay later:

- exact approved0.6 parent tar SHA-256 verified before development: PASS;
- Python syntax for new static/live sandbox regressions: PASS;
- collector sandbox static policy contract: PASS;
- rendered service/socket `systemd-analyze verify`: PASS;
- privileged-boundary audit: PASS; active collector source still contains no shell/external-process execution path;
- clean fatal-warning fallback app+collector build (`-std=c++17 -Wall -Wextra -Wpedantic -Wconversion -Wshadow -Werror`, PipeWire fallback selected in reviewer environment): PASS;
- full C++ matrix: **39/39 PASS**;
- release stability/version contract at0.6.1: PASS;
- systemd installation-integrity unit test: PASS;
- systemd upgrade integration: PASS;
- staged install/upgrade/uninstall coherence + config preservation: PASS;
- Doctor integration through collector protocol13/snapshot9: PASS;
- real collector protocol integration: PASS;
- executable-memory/live memory-map integration: PASS;
- release-readiness integration: PASS;
- root tmpfiles ownership/repair regression: PASS;
- historical exact0.6 field archive replay under0.6.1: PASS — 2,905 observations, sequence1-2905 contiguous,2 segments, private/hash/gzip/manifest checks valid;
- historical exact0.6 Evidence-index replay under0.6.1: PASS — 2,903 records,0 omissions, report binding VERIFIED, unsigned/internally-valid semantics preserved;
- package contract checks prior to freeze: PASS.
- preliminary deterministic package A/B generation: PASS — ZIP A/B byte-identical; tar.gz A/B byte-identical;304 regular files +17 directories =321 stored entries; internal manifest303/303; ZIP/tar path/type/mode/file-SHA parity exact; private RESTORE absent;
- preliminary exact ZIP extraction: manifest/package/audit/static-sandbox PASS; strict app+collector rebuild completed; after one runner-ceiling continuation the unchanged extraction completed **39/39 C++ PASS**, live Doctor PASS and collector protocol integration PASS;
- preliminary exact tar extraction: manifest/package/audit/static-sandbox PASS;
- final release promotion is permitted to change only this validation record plus the internal `SHA256SUMS` bookkeeping from the heavily runtime-tested preliminary package. Implementation, tests, Makefile, service policy, version, docs other than this validation record, and all runtime semantics must remain byte-identical; final exact-package replay is performed after self-referential package bookkeeping is frozen and recorded in the private recovery handoff.

## Explicitly uncredited / corrected attempts

No incomplete or wrong attempt is promoted into PASS credit:

1. The first development copy inherited exact0.6 `build/` objects. After the VERSION file was changed, a stability run correctly rejected compiled0.6/version0.6.1 divergence. No PASS credit; inherited products were removed with `make clean`.
2. A subsequent stability attempt correctly rejected the still-unmodified compiled version constant `RESCUE_VERSION_STRING "0.6"`. The planned version bump was completed; failed attempt receives no credit.
3. The next stability attempt correctly rejected hard-coded0.6 expectations in `test_beta_stability_contract.cpp`. Those release-contract expectations were updated to0.6.1 and the clean rerun passed; failed attempt receives no credit.
4. The first draft static sandbox test reported `missing syscall denial: clone` because its parser did not normalize the leading systemd deny-list `~`. The test parser was corrected and rerun; first attempt receives no policy/product credit.
5. The first full-app validation build using the external reviewer-only ncurses compatibility header failed because that header omitted several `ACS_*` drawing declarations/macros. Release source was unchanged; the external shim was corrected and the clean build rerun. Failed attempt receives no build credit.
6. One combined runtime batch completed privileged audit, static sandbox, Doctor, and collector integration, then hit the runner ceiling during `integration_memory_maps.py`. Only the completed constituents receive credit from that invocation. Memory-map, staged-install, and root checks were rerun independently.
7. A pre-freeze `package-check` run rejected the finalized SAVEPOINT because its private-RESTORE sentence said “must never be included” rather than the release-contract grep wording “must not”. No package PASS credit from that attempt; wording was corrected without changing implementation/security semantics and the manifest/package check was regenerated/rerun.
8. The first preliminary exact-ZIP test-matrix invocation hit the runner ceiling while compiling tests. No39/39 credit from that invocation. The same unchanged extracted ZIP was continued with higher parallelism and then completed39/39 plus sandbox-static, Doctor, and collector integration PASS.

## Reviewer-environment limitations

The current container is UID0 but is **not booted with systemd as PID1**. Therefore `tests/integration_collector_sandbox_runtime.py` reports an explicit SKIP and **there is no local live systemd sandbox-enforcement PASS credit**. `make check-root` in this environment has root tmpfiles PASS plus sandbox runtime SKIP.

The container also lacks native ncurses development headers/unversioned linker metadata and PipeWire development headers. Full-app qualification used the same external validation-only ncurses compatibility header approach as earlier reviewed releases plus installed versioned ncurses/tinfo libraries; nothing from that shim is packaged. The fallback PipeWire profile was used locally. Owner native Ubuntu compilation is required.

No new sanitizer/100k-Evidence/long-soak PASS is claimed for this narrow service-policy slice. Earlier approved results remain historical evidence only.

## Mandatory owner/native field gate

Before approval, a real Ubuntu/systemd host must use the exact frozen candidate and:

1. verify external package SHA-256 values and build natively (`make clean && make`);
2. run `sudo make check-root` and require **both** the tmpfiles test and `Collector sandbox runtime negative/positive probe passed` / `Live systemd sandbox enforcement passed` — a sandbox SKIP is not sufficient for field approval;
3. install both binaries/service files together and run Doctor;
4. run a fresh watch/report long enough to exercise ordinary host activity and inspect collector/session health;
5. confirm expected procfs/maps, protected persistence/package/home, CN_PROC, conntrack/netlink/socket and other existing observer coverage do not acquire new unexplained degradation;
6. optionally inspect `systemd-analyze security rescue-collector.service` as supporting feedback only;
7. explicitly APPROVE or report DEFECT.

A lower hardening score with weaker evidence coverage is a defect. Never weaken evidence semantics or conceal coverage loss merely to satisfy sandbox hardening.
