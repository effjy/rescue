# Changelog

**On main since [v0.7.18](https://github.com/effjy/rescue/releases/tag/v0.7.18)**

- Keep the Netlink byte count signed until checking its range and mark the GNU expressions in the PipeWire API at the call sites for Clang.
- Check symlink replacement errors in the file tests. Use the runner's actual group for temporary sockets and isolate terminal tests in separate runtime directories.
- Build both integration helpers after the sanitizer clean step and wait for evidence files before stopping the test watch.
- Order test evidence by segment number, check the loopback fixture’s own sockets, and allow space for per-process records before the aggregate checkpoint.
- Add a first watch guide and checkout checksums. The published 0.7.18 tarball and its original manifest remain unchanged.

## 0.7.18 — Configuration Upgrade Consistency v1

- Makes `rescue.conf.example` the single authoritative default-config source and embeds its exact bytes into `rescue --dump-default-config`; removes stale hard-coded 0.4.x config labels.
- Preserves administrator-owned `/etc/rescue/rescue.conf` during upgrades while refreshing package-owned `/etc/rescue/rescue.conf.defaults` and printing an explicit diff path when an existing config is kept.
- Adds `configuration-consistency-test` plus staged install/upgrade regressions locking byte parity, preservation, current-default sidecar refresh and uninstall ownership.
- Makes Doctor apply the same complete default operator profile as bare Monitor when the default signed profile is present.
- Changes no collector protocol/schema, privileges/sandbox, observation semantics, baseline/Evidence format, scoring/detection/remediation logic, 0.7.17 availability hardening or 0.7.16 ELF hardening.

## 0.7.17 — Collector Slow-Client / Request Availability Hardening

- Replaces synchronous blocking collector client request/response I/O with bounded nonblocking client states in the existing single-process `poll()` loop.
- Preserves the historical30-second tolerance as an absolute per-client I/O deadline, preventing repeated fragment waits from extending it indefinitely.
- Bounds pending client state globally and per UID; a single silent, paused-fragment, or non-reading authorized client no longer monopolizes unrelated requests.
- Adds `integration_collector_availability.py`, reproducing the0.7.16 silent-client timeout and locking concurrent availability for silent, delayed-fragment and response-backpressure cases.
- Preserves collector protocol13/snapshot13, privileges/sandbox, baseline/Evidence/scoring semantics and0.7.16 ELF hardening.

## 0.7.16 — Production Binary Hardening + deterministic ELF verification

- Applies an explicit production hardening contract to the shipped `rescue` and `rescue-collector` ELF binaries: `_FORTIFY_SOURCE=3`, strong stack protector, PIE, full RELRO/immediate binding, and non-executable stack; stack-clash and control-flow protection are enabled when the compiler supports them.
- Adds `tests/check_elf_hardening.py` and `make production-hardening-test`, which inspect the final ELF binaries rather than assuming compiler/linker flags took effect.
- Does not change collector protocol/schema, privileges, observation semantics, Evidence, scoring, persistence, baseline contents, detector logic, or remediation authority.

## 0.7.15a — Baseline Collector Lifecycle Hotfix

- Keep the verified root collector alive across the multi-request baseline calibration transaction by holding the existing authenticated collector lease.
- Prevent normal 1000 ms idle exits between calibration snapshots from causing repeated socket activations and eventual systemd `start-limit-hit`.
- Preserve the existing fail-closed verified-root baseline requirement, collector protocol/schema, privileges, signed-baseline semantics, descriptor-bound fingerprinting, scoring and Evidence behavior.
- Add a focused short-idle collector lifecycle regression for baseline creation.

## 0.7.15 — Descriptor-Bound Symlink Inspection v1

- Builds from exact owner-approved/canonical Rescue 0.7.14.
- Binds symlink metadata and target text to one `O_PATH|O_NOFOLLOW|O_CLOEXEC` descriptor and reads the target with descriptor-relative `readlinkat(fd, "", ...)`.
- Verifies the descriptor denotes the same symlink seen by the initial `lstat()`, checks object/security-relevant metadata before/after target acquisition, and confirms the final pathname still denotes the same object.
- Emits `target=unstable` when a symlink race or unverifiable transition prevents a defensible fingerprint; generic instability handling suspends stronger drift claims and prevents unstable baseline approval.
- Preserves the stable symlink fingerprint representation and existing healthy signed-baseline compatibility.
- Extends the descriptor-bound fingerprint regression with repeated concurrent symlink replacement and metadata/target coherence checks.
- Changes no collector protocol/schema, privilege, scoring, Evidence semantics, remediation or enforcement behavior.

## 0.7.14 — Documentation & Schema Consistency v1

- Builds from exact owner-approved/canonical Rescue 0.7.13.
- Synchronizes current `ARCHITECTURE.md`, `SECURITY.md`, documentation index and collector-protocol/schema documentation with the actual current release contract.
- Adds `docs/current-contract.md` as a compact machine-checked current release/schema summary while explicitly preserving historical versioned documents unchanged.
- Adds `tests/check_documentation_consistency.py`; `make check`, `package-check` and `release-check` fail when current documentation drifts from `VERSION` or source schema constants.
- Corrects the current collector documentation to protocol v13 / snapshot v13 / Resource Meter v4 and records snapshot v9→v13 evolution.
- Changes no runtime detector, collector protocol/schema value, privilege, baseline/Evidence semantics, scoring, remediation or enforcement behavior.

## 0.7.13 — Descriptor-Bound File Fingerprinting v1

- Builds from exact owner-approved/canonical Rescue 0.7.12a.
- Replaces the regular-file `lstat(path)` + later pathname reopen hashing pattern with one `O_NOFOLLOW|O_CLOEXEC` descriptor and descriptor-only SHA-256.
- Verifies device/inode/mode/UID/GID/link-count/size/mtime/ctime stability with `fstat()` before and after hashing.
- Emits `sha256=unstable` when the file object or relevant metadata changes during the read; runtime suspends the drift claim instead of asserting baseline change.
- Treats unstable persistence fingerprints as indeterminate and refuses to sign a baseline containing an unstable final privileged policy fingerprint.
- Adds a dedicated descriptor-bound fingerprint regression suite, including concurrent metadata mutation.
- Stable fingerprint format, existing 0.7.12a baselines, default operator workflow, scoring, protocol/schema, privilege/sandbox and no-enforcement boundaries are unchanged.

## 0.7.12a — Baseline Observation-Plane Symmetry + Default Operator Workflow

- Reconstructed from exact owner-approved Rescue 0.7.11; exact 0.7.12 remains field-failed and never-parent.
- Reapplies Assessment Validity v1 and the Triage signal score presentation.
- Baseline create/update and live baseline diff now require the verified UID-0 collector so privileged runtime state is compared with a baseline from the same observation plane.
- Adds deterministic baseline-capture regression covering replacement of `sha256=unreadable` with the collector-provided privileged fingerprint.
- Adds `rescue baseline setup` with fixed default files in `~/` and explicit interactive `APPROVE` before signing/installing.
- Bare `rescue` auto-uses the complete readable default baseline/public-key/evidence-private-key profile; incomplete profiles are never partially applied.
- Evidence private-key path is checked for readability before monitoring; HTML no longer claims signing success before the Evidence index exists.
- No collector protocol/schema/capability/read-class/write-authority/remediation/enforcement change.

## 0.7.11 — Quiet Build Progress UX v1

- Replaces normal interactive `make` compiler-command walls with concise compilation percentages and a colored live `| / — \` spinner.
- Adds `make V=2` as the explicit full-command debugging mode, using the same underlying compiler/linker invocations.
- Preserves failure transparency: quiet mode prints captured diagnostics plus the exact failed command before returning failure.
- Suppresses animation/color in non-interactive output and honors `NO_COLOR`; build flags, `-Werror`, binaries, protocol/schema/privilege and runtime semantics are unchanged.
- Adds a PTY regression for percentage/color/all four spinner frames, a V=2 command-echo regression, and a synthetic failure-diagnostic regression.

## 0.7.10 — Report Priority Ordering v1

- Restores operator-first HTML report ordering: Active findings, Bounded incident correlation, then Process reconciliation diagnostics.
- Places those sections immediately after the report hero cards, ahead of the system summary and growing ledger/detail sections.
- Adds an integration regression locking the relative section order.
- Changes presentation only; no report data, security semantics, collector/protocol/schema/privilege, Evidence, scoring, authorization or enforcement behavior changes.

## 0.7.9 — Critical File Integrity Explanation Obligation v1

- Maps existing `file:<path>` baseline drift for the four already-HIGH critical paths into a separate Effect Obligation Ledger item.
- Adds failed `critical-file-baseline-expectation` and explicitly unsupported `critical-file-writer-attribution` facets.
- Uses immediate sticky unexplainedness; source disappearance does not erase unexplained historical drift.
- Adds no writer-attribution guess, collector/schema/privilege change, malware verdict, authorization or enforcement.

## 0.7.8 — Unexpected Kernel Module Explanation Obligation v1

- Reuses the existing outside-baseline `module:<name>` finding; adds no module detector or collector field.
- Adds a `kernel-module` Effect Obligation Ledger row with `module-baseline-expectation=failed` and explicit `module-load-provenance=unsupported`.
- Uses immediate sticky unexplainedness for the already-observed kernel-state effect; later module disappearance does not erase the retained unexplained effect.
- Adds deterministic unit coverage plus a full-app validation-only synthetic `/proc/modules` regression, including sticky retention after disappearance.
- Preserves effect-debt nonclaims and adds no malware score, loader/intent/authorization claim, module control, BPF/LSM/nftables, privilege, remediation or enforcement.
- Preserves protocol13, Snapshot13, Resource Meter4, BNC1, Effect Obligation Ledger1 and the approved collector sandbox boundary.

## 0.7.7b — Observation-Degradation Semantics Hotfix

- Reconstructs the observation-degradation correction from exact approved 0.7.7; failed 0.7.7a is never a parent.
- Excludes bounded process/network retention-ring turnover from true event loss.
- Keeps ring turnover alone from poisoning Effect Ledger process-stream health.
- Suspends executable-memory obligations with debt inactive under incomplete/bounded observation coverage.
- Counts aggregate `droppedEvents` plus client cursor loss exactly once; no component double-count.
- Adds exact field regression: 141,050 process ring evictions + 4 genuine gaps + 0 cursor loss => loss exactly 4.
- No collector/protocol/schema/privilege/enforcement expansion.

## 0.7.7 — Unexpected Listener Explanation Obligation v1

- Adds one separate Effect Obligation Ledger row for TCP listeners already detected outside the approved runtime baseline.
- Requires the failed baseline-expectation facet to remain visible even when stable socket object and exact owner identity are coherent.
- Uses a five-second reconciliation grace window and soft unexplainedness debt; degraded socket evidence suspends instead of manufacturing debt.
- Allows explicit source disappearance to close retained soft listener debt without claiming prior benignity, authorization, user intent, or malware absence.
- Adds deterministic unit and live post-calibration loopback regressions.
- Preserves collector protocol13, snapshot13, Resource Meter4, BNC1, Effect Obligation Ledger schema1 and the exact collector privilege/sandbox boundary; adds no BPF/LSM/nftables, TETHER/CausaWall authority, remediation or enforcement.

## 0.7.5 — Effect Obligation Ledger v1

- Adds observer-only explanation obligations over process-lifecycle contradictions, socket object/owner identity, suspicious executable-memory provenance, and persistence effects.
- Adds `reconciled`, `grace`, `unresolved-debt`, and `suspended` states plus explicit soft/sticky debt semantics.
- Defines effect debt as unexplainedness rather than malware probability, guilt, trust, authorization or enforcement.
- Retains sticky debt across relation disappearance unless explicit source resolution/remediation evidence exists; BNC bounded absence is context only and cannot erase debt.
- Bounds the ledger to 4,096 retained records with deterministic debt-first retention and explicit omissions.
- Preserves protocol13/snapshot13/Resource Meter schema4/BNC schema1 and the exact collector privilege boundary; no BPF/LSM/nftables, TETHER/CausaWall authority, remediation or enforcement.

## 0.7.4a — Bounded Negative Claim Envelope v1

- Added application-side bounded negative claim envelopes for persistence changes, executable-memory principal divergence, and socket-ownership identity conflicts.
- Added explicit required/context facets and `admissible-absence`, `evidence-present`, and `suspended` dispositions.
- Bound claims to a post-calibration window with window-local loss/transition baselines and K/F challenge evidence.
- Preserved protocol13/snapshot13/Resource Meter schema4 and the exact collector privilege boundary; no enforcement or host-clean probability.

# Rescue 0.7.3 — RIVET Stable Accounting-Scope Delta Binding v1

- Advances Resource Meter schema v3 -> v4 and SnapshotResponse v12 -> v13 while preserving collector protocol v13.
- Classifies cgroup meter delta windows as `stable-exact`, `no-live-at-both-ends`, `principal-set-changed`, `attribution-unavailable`, `not-applicable`, or `not-comparable`.
- Requires the same exact PID/start/UID membership set at both endpoints before binding the shared cgroup-scope delta to that set.
- Preserves explicit non-claims: no per-principal delta allocation, resource causality, BPF semantic attribution, reconciliation/residual score, malware classification or accounting-trust score.
- Adds no collector privilege, capability, dependency, write path, shell/external process, TETHER/CausaWall authority or enforcement.

# Rescue 0.7.1 — RIVET Meter Delta Windows & Watch Uptime v1

- Advances Resource Meter schema v1 -> v2 and SnapshotResponse v10 -> v11 while preserving collector protocol v13.
- Adds bounded consecutive-sample counter deltas, legitimate gauge direction, explicit reset-or-wrap ambiguity, sample freshness, and overlong-window non-comparability.
- Emits delta-window/reset Evidence without assigning entity suspicion, residual guilt, malware classification or accounting trust.
- Adds the owner-requested persistent Watch uptime counter on the **same top-right line** as current date/time, anchored to descriptor `started_unix_ms` and detach/reattach-safe.
- Preserves the approved collector sandbox byte-for-byte and adds no new privilege, write path, dependency, BPF/perf facility, TETHER or enforcement.
- Repairs a stale inherited watch-resume test assertion that still expected producer0.5.6; historical0.7 bytes remain immutable.

# Rescue 0.7 — RIVET Resource Meter Inventory & Coverage v1

- Adds bounded Resource Meter Inventory schema v1 over cgroup v2 CPU/I/O/memory, taskstats self-sample capability, rtnetlink interface counters, block statistics, and CPU/memory/I/O PSI.
- Adds explicit observed/supported/inaccessible/unsupported/bounded/indeterminate meter coverage with reasons, omissions, sample timestamp and bounded numeric values.
- Advances CollectorSnapshot schema v9 -> v10 while keeping collector protocol v13; mixed binaries fail closed.
- Caches meter collection for 5 seconds so ordinary high-frequency snapshots do not reread every meter surface; sample time remains explicit.
- Adds Evidence/report checkpoints and an HTML RIVET Phase 1 table while locking `resource_reconciliation`, residual calculation, malware classification and accounting trust as not implemented.
- Adds no classifier, guilt/residual score, Deferred-Accounting Escrow, TETHER lease/enforcement, collector capability, write path, shell/external process, BPF/perf dependency or sensor family.

# Rescue 0.6.1a — Sandbox Runtime Probe Semantics Hotfix

- Supersedes the unapproved0.6.1 field candidate after owner-native `sudo make check-root` exposed an empty-output runtime-probe failure.
- Preserves the exact0.6.1 collector systemd sandbox policy byte-for-byte.
- Separates non-fatal sandbox checks from the intentionally forbidden `fork()` syscall so fatal seccomp enforcement cannot kill the result-reporting process.
- Requires an armed marker before accepting fatal fork-probe termination, while also accepting explicit EPERM/EACCES denial where applicable.
- Adds a deterministic classifier self-test to the ordinary sandbox policy gate.
- Adds no protocol/schema/read-class/research/enforcement capability change.

# Rescue 0.6.1 — Collector Runtime Sandbox v1

- Narrows the installed root collector to exactly `CAP_DAC_READ_SEARCH`, `CAP_SYS_PTRACE`, and `CAP_NET_ADMIN`; broad write/control capabilities such as `CAP_DAC_OVERRIDE`, `CAP_SYS_ADMIN`, module/BPF/perf/boot/raw-I/O/time and ownership/identity-changing capabilities are absent.
- Makes the host filesystem and home directories read-only to the collector with `ProtectSystem=strict` and `ProtectHome=read-only`, while deliberately preserving cross-user `/proc` and home visibility needed by existing evidence.
- Protects kernel tunables/modules/control groups/logs/clock/hostname, uses private devices, restricts namespaces/SUID/SGID/realtime escalation, and keeps address families limited to AF_UNIX + AF_NETLINK.
- Denies process-creation, namespace-transition, ptrace/process-vm, mount/module/reboot/swap/clock/raw-I/O/BPF/perf/kexec syscall classes; `CAP_SYS_PTRACE` is retained only for procfs permission checks, not for ptrace operations.
- Adds a static packaged-unit contract and a root/live-systemd negative/positive enforcement probe. The live probe proves prohibited host/root/kernel-control writes, AF_INET creation and child creation fail while AF_UNIX/AF_NETLINK and representative protected metadata reads remain available.
- Adds no collector read class, protocol/schema/persistent-format change, RIVET/TETHER feature, BPF/LSM program, remediation, shell/external-process path, or new sensor.
- Native Ubuntu field qualification must show the live sandbox probe PASS and normal Doctor/watch observer coverage before owner approval.

# Rescue 0.6 — Exact Identity & Release-Contract Hardening v1

- Brackets process metadata collection with same-generation `/proc/<pid>/stat` start-time checks; raced generations are retained only as identity-incomplete coverage, never chimeric exact identity.
- Brackets `/proc/<pid>/maps` enumeration with the same generation check; stale/raced mappings are discarded atomically and counted through existing unreadable/incomplete coverage.
- Centralizes snapshot schema v9, repairs Pong `snapshot_schema`, parses/validates live Pong semantics, and makes Doctor cross-check Pong and SnapshotResponse identity/schema.
- Locks release version coherence at 0.6 across package, compiled/display/UI and producer contracts.
- Makes ordinary `make check` non-root reproducible and separates root-only tmpfiles validation as `check-root`.
- Adds explicit native-PipeWire GCC/Clang CI profiles plus a fallback build profile.
- Adds no RIVET accounting, TETHER enforcement, new sensor, protocol/schema bump, or collector privilege expansion. Collector runtime sandbox hardening remains a separate follow-up.

# Rescue 0.5.9a — Persistence Coverage Checkpoint Contract Hotfix

- Corrects the archived Persistence Surface Coverage Ledger checkpoint key from `negative_claim_complete` to the documented `negative_claim_prerequisites_complete`.
- Adds an integration regression that queries a real generated archive, requires the corrected key and `persistence_absence_claimed=false`, and rejects the obsolete key.
- Preserves the underlying completeness conjunction and all 0.5.9 coverage semantics.
- Preserves collector protocol v13, snapshot schema v9, historical 0.5.9 archive/Evidence readability, and every collector privilege/security boundary.
- Adds no new research feature or evidence family.

# Rescue 0.5.9 — Persistence Surface Coverage Ledger v1

- Adds `persistence-surface-coverage-ledger-v1` / `explicit-persistence-surface-coverage-v1` over persistence surfaces RESCUE already attempts.
- Adds explicit `observed`, `supported`, `inaccessible`, `unsupported`, `bounded`, and `indeterminate` coverage states.
- Separates privileged inventory coverage from unprivileged inotify watcher coverage and archives concrete watch-add failures as path-level evidence.
- Preserves `persistence_absence_claimed=false` and `coverage_interpretation=surface_access_evidence_not_persistence_absence`.
- Advances collector protocol v12 -> v13 and snapshot v8 -> v9 only to transport bounded typed persistence-surface coverage records and omission count; mixed binaries fail closed.
- Adds no new persistence discovery, dependency, request type, collector privilege/read class, write/remediation/enforcement, shell/external process, key, BPF/LSM, ptrace, or raw-memory capability.

# Rescue 0.5.8 — Stable Socket Object Continuity v1

- Added bounded unprivileged `NETLINK_SOCK_DIAG` IPv4/IPv6 TCP/UDP observation.
- Added `stable-socket-object-continuity-v1` schema1 and `kernel-socket-cookie-object-identity-v1`.
- Exact join requires protocol + inode + local/remote endpoints + usable kernel cookie.
- Missing/ambiguous/collided/incomplete diagnostic evidence fails closed.
- Added neutral `tuple-rebound` and `object-tuple-changed` continuity facts.
- Added report checkpoint/HTML section; no collector/protocol/privilege/dependency change.

# Rescue 0.5.7 — Provenance-Bound Proof Capsules v1

- Advances the current Proof Capsule writer from schema v2 to v3 while retaining historical v1/v2 verification and source-replay compatibility.
- Adds exactly one `principal-provenance-epoch` record to each v3 capsule: exact epoch ID/revision/state/condition when one archived observed epoch covers the complete claim interval, otherwise explicit `binding=unavailable`.
- Adds bounded report-time `execution-provenance-epoch-relation-checkpoint-v1` observations plus an epoch observer-start sequence boundary; Execution Provenance Epoch itself remains schema v2.
- Refuses retroactive epoch inference when the archive lacks a spanning checkpoint or when the epoch is indeterminate.
- Keeps epoch identity separate from trust/authorization/benignity/causality/complete-history claims.
- Changes no collector protocol, network schema, privilege, dependency, sensor, enforcement, archive, Evidence, or claim-derivation semantics.

# Rescue 0.5.5c — Epoch Local Memory-Coverage Hotfix

- Fixes approved-0.5.5b long-watch epoch churn caused by treating global executable-memory inventory completeness as an epoch-defining fact for every exact principal.
- Execution Provenance Epoch schema v2 separates relation-local observed-memory evaluability from context-only global inventory completeness.
- Preserves fail-closed exact executable identity and retained-memory-provenance indeterminacy, plus real relation-local coverage degradation/recovery rotation.
- No PipeWire, Sensor-to-Principal, collector protocol, privilege, scoring, authorization, or enforcement change.

# Rescue 0.5.5b — PipeWire system-header integration hotfix

- Fixes the owner-reported 0.5.5a native build failure after installing `libpipewire-0.3-dev`.
- PipeWire/SPA pkg-config include paths are now passed as compiler system includes so upstream GNU C header extensions do not become Rescue `-Werror` failures.
- Rescue-owned source retains the unchanged `-std=c++17 -Wall -Wextra -Wpedantic -Wconversion -Wshadow -Werror` policy.
- Preserves 0.5.5a optional/fail-closed behavior when PipeWire development files are absent.
- No Sensor-to-Principal, collector, protocol/schema, scoring, authorization, enforcement, or media-capture semantic change.

# Rescue 0.5.5a — Sensor-to-Principal build portability hotfix

- Fixes the owner-reported 0.5.5 native build failure when `libpipewire-0.3-dev` is absent.
- Full native PipeWire observer is selected only when `pkg-config` resolves `libpipewire-0.3`.
- Otherwise RESCUE compiles without PipeWire development headers/library and explicitly reports the sensor-media-graph observer/coverage unavailable.
- Sensor-to-Principal semantics, collector protocol/privilege, scoring, schemas, and enforcement state are unchanged.

# Rescue 0.5.5 — Sensor-to-Principal Continuity v1

- Added observer-only native PipeWire capture-graph visibility bound to exact process generation and Execution Provenance Epoch where protocol security identity can be reconciled.
- Exact graph attribution requires protocol-set `pipewire.sec.pid`, stable `/proc` start-time across graph synchronization, exact process-inventory agreement, stable PipeWire `object.serial` identities, RUNNING source/stream nodes, and ACTIVE links.
- Ordinary `application.process.id` is context only; protocol/application PID mismatch (including compatibility proxies) fails closed as `principal-unresolved`.
- Added separate bounded direct ALSA-capture and V4L2 open-handle context; an open device handle is not streaming/content proof and direct exact identity is not claimed from the unprivileged FD scan.
- Added independent Coverage Ledger domains `sensor-media-graph` and `sensor-direct-device`; incomplete/unavailable visibility never becomes a sensor-absence claim.
- Added graph blind/recovery continuity semantics: prior active relations become indeterminate during observer loss and are re-established or ended only after a complete graph returns.
- Added no-content/no-intent/no-authorization boundaries and no automatic sensor finding severity.
- Added the 38th C++ suite. Collector protocol remains v12/network-event v4; no collector privilege, enforcement, BPF/LSM, raw-media, packet-payload, or key-placement expansion.

# Rescue 0.5.4 — Execution Provenance Epoch v1

- Added boot-scoped, exact `(PID,start-time)` provenance epochs with watch-local monotonic epoch IDs and per-principal revisions.
- Epoch-defining observed components include UID, cgroup, network namespace, tracer state, Executable Identity Continuity, and retained suspicious executable-memory provenance.
- Coverage degradation/indeterminacy rotates the epoch; evidence recovery creates another fresh epoch rather than resurrecting an older binding.
- Added `provenance-epoch` transition/checkpoint evidence and a bounded HTML report section.
- Preserved `authorization_state=not_implemented`, `binding_primitive_not_authorization`, and `observer_version_not_complete_process_history`.
- No collector privilege, protocol, persistent schema, enforcement, BPF/LSM, ptrace, raw-memory, packet-payload, or key-placement expansion.

## 0.5.3 — Executable-Memory Provenance Continuity v1 — 2026-08-14

- Adds bounded `executable-memory-provenance-continuity-v1` with invariant `suspicious-executable-memory-principal-coherence-v1`.
- Relates retained non-JIT W+X, executable memfd, and deleted executable mappings to exact `(PID,start-time-ticks)` execution principals through existing `executable-identity-v1` evidence.
- Adds `coherent`, `principal-divergence`, and `indeterminate` relation states; only principal divergence is positive.
- Adds bounded `context-changed`, divergence enter/change/resolve, became-indeterminate, and positive relation-ended temporal evidence plus one report-time `memory-provenance` checkpoint.
- Keeps explicit expected-JIT W+X outside the suspicious provenance relation set while leaving all existing W+X finding severity/suppression semantics unchanged.
- Preserves libffi/GLib/Python context as `context_only_not_allocation_origin_proof`; coherent provenance is explicitly `provenance_coherence_evidence_not_benignity_verdict`, with `allocation_origin_proven=false` and `benignity_verdict=not_claimed`.
- Separates global executable-memory inventory completeness from relation-local evaluability so unrelated `/proc` churn cannot poison a retained exact relation; incomplete global coverage still blocks negative census/relation-disappearance conclusions.
- Extends the real executable-memory integration to prove coherent -> principal-divergence -> coherent/resolved behavior by atomically replacing/restoring the live process executable pathname object.
- Adds the 36th C++ unit suite and report/archive regression coverage for the new invariant.
- Preserves collector protocol v12, network-event v4, every persistent schema, existing W+X severity, and the read-only collector privilege boundary.

## 0.5.2 — Process / Socket Ownership Continuity v1 — 2026-08-13

- Adds bounded `process-socket-ownership-continuity-v1` with invariant `exact-socket-owner-v1`.
- Upgrades socket ownership from PID-only context to exact `(PID,start-time-ticks)` process generation identity.
- Stability-checks `/proc/<pid>/stat` before and after bounded FD enumeration before retaining `socket:[inode]` ownership.
- Evaluates ownership against the process inventory paired with the same socket snapshot, preventing scan-cadence PID-reuse false seams.
- Treats executable/name/cgroup/network-namespace metadata as context rather than identity keys, so legitimate same-generation `execve()`/metadata drift does not manufacture an identity conflict.
- Adds coherent/unattributed/identity-conflict/indeterminate states, neutral shared ownership, bounded temporal ownership transitions, and one report-time `socket-ownership` checkpoint.
- Advances network-event schema v3 -> v4 so event owners carry exact start-time identity and fail closed when it is absent.
- Advances collector protocol v11 -> v12 as an intentional mixed-version compatibility boundary; snapshot v8 and process-event v4 remain unchanged.
- Separates direct procfs socket ownership from conntrack endpoint correlation; `network_activity_causal_attribution=not_claimed` remains explicit.
- Adds the 35th C++ unit suite plus real loopback exact-owner/invariant qualification and malformed-v4 identity rejection.
- Adds no privileged write, enforcement, shell/external process, BPF, ptrace, raw-memory, or key capability; collector remains root/read-only/bounded.

## 0.5.1 — Persistence Transition Coherence v1 — 2026-08-13

- Adds bounded `persistence-transition-coherence-v1` with reviewed invariant `systemd-service-exec-coherence-v1`.
- Conservatively parses only simple absolute systemd service `ExecStart` declarations; aliases, drop-ins, specifiers/environment expansion, multiple commands, root-image/root-directory reinterpretation, and other ambiguity fail to unsupported/indeterminate.
- Relates declaration state, current target device/inode, exact service-cgroup PID/start identity, and mapped executable object continuity without claiming writer or launch causality.
- Adds `coherent`, `target-object-divergence`, `target-missing`, `mapping-conflict`, `no-running-target`, `unsupported-declaration`, and `indeterminate` states.
- Archives bounded `entered-seam`, `changed-seam`, `resolved-seam`, `seam-became-indeterminate`, and `seam-relation-ended` evidence, plus one report-time aggregate checkpoint.
- Requires an exact runtime binding before a missing declaration target becomes a positive seam; dormant missing-target declarations remain neutral context.
- Adds atomic per-relation node/edge bounds and reports upstream executable-identity omission separately from relation/topology omission.
- Explicitly records `writer_identity_trusted=false`, `causal_attribution=not_claimed`, and `coherence_evidence_not_causal_attribution`.
- Adds the 34th C++ unit suite and a disposable live coherent -> target replacement -> restored exact-identity integration.
- Preserves collector protocol v11, all persistent schemas, scoring/correlation semantics, Proof Capsule v1/v2 compatibility, and the collector privilege boundary.

## 0.5 — Temporal Consistency Graph v1 + Executable Object Seam v1 — 2026-08-12

- Adds bounded `temporal-consistency-graph-v1` over exact process identity, executable path, mapped object identity, and current filesystem object.
- Adds first reviewed invariant `executable-object-seam-v1` with coherent/object-divergence/path-missing/mapping-conflict/indeterminate states.
- Archives entered/changed/resolved/became-indeterminate graph transitions without coherent-event flooding.
- Treats a changed object relationship inside the same positive seam state as an explicit `changed-seam`, with direct unit coverage.
- Preflights node/edge graph bounds per exact identity so bounded omission is atomic rather than leaving partial topology.
- Adds one aggregate graph checkpoint before each HTML report Evidence checkpoint.
- Preserves raw `executable-identity` evidence as the graph dependency; graph observations are not independent sensor claims.
- Extends mapping-conflict continuity state to preserve all distinct retained executable objects.
- Preserves collector protocol v11, all persistent schemas, score/correlation semantics, and Proof Capsule v1/v2 compatibility.

## 0.4.5 — Executable Identity Continuity v1 — 2026-08-12

- Added bounded exact PID/start executable identity continuity across collector `/proc/<pid>/exe` path, retained executable mapping device/inode, and current filesystem pathname object.
- Added explicit `coherent`, `path-replaced`, `path-missing`, `mapping-conflict`, and `indeterminate` states with evidence-only interpretation.
- Added report counters/details and archive transition observations without a new score or correlation rule.
- Fixed the owner-reported live `h` help omission so both `K` and `F` Active Coverage Challenge keys are discoverable and regression-locked.
- Preserved collector protocol v11, snapshot v8, all existing persistent schemas, Proof Capsule v1/v2 compatibility, and collector privilege boundaries.

## 0.4.4 — Trust Posture / Sensor Epoch — 2026-08-11

- Added one bounded startup `trust-posture` observation with explicit `observed` / `degraded` / `unavailable` / `unknown` fact states.
- Added `rescue posture SESSION_DIR` and Sensor Epoch reconstruction for first defensible coverage, collector-session transitions, posture snapshot, and successful challenge epochs.
- Added bounded host context for boot ID, kernel taint, active LSMs, lockdown, Secure Boot, IMA-interface availability, and process security-label context where observable.
- Added bounded RESCUE self-integrity context: running executable SHA-256 via `/proc/self/exe`, systemd lifecycle coherence, runtime/socket DAC metadata, collector identity/peer context, and protocol version.
- Hardened posture replay with no-follow bounded kernel/security reads and before/after finalized-archive verification plus byte-state comparison.
- Added Proof Capsule schema v2 with deterministic Sensor Epoch / Trust Posture / collector-epoch context while preserving historical schema-v1 replay and unchanged `no-remote-network-v1` derivation semantics.
- Added the 30th C++ unit suite plus synthetic and live Trust Posture / Sensor Epoch CLI integration.
- Preserves collector protocol v11, all existing persistent telemetry schemas, scoring semantics, and the root/read-only/bounded collector security boundary.

## 0.4.3 — Filesystem Challenge / Robust Calibration — 2026-08-11

- Added unprivileged `tmpfs-file-lifecycle-v1` Active Coverage Challenge with detector-owned `/dev/shm` create/write/rename/unlink lifecycle and exact inotify-stage observation.
- Added independent `filesystem-watch` Coverage Ledger domain with watcher availability/truncation/overflow and challenge-miss semantics.
- Added per-template/per-path bounded robust latency calibration; clean healthy samples report median/MAD and, after three samples, `median + max(250 ms, 4*MAD)` grace capped at 60 seconds.
- Treats observed sub-millisecond filesystem completion (`0 ms` integer latency) as a valid sample instead of missing data.
- Keeps calibration separate from entity suspicion and rejects samples collected under degraded/lost/unavailable relevant coverage.
- Preserves Proof Capsule schema v1 and historical `no-remote-network-v1` canonical replay despite the new Coverage Ledger domain.
- Changes package layout so only the current validation record remains at archive root; historical records live under `docs/validation-history/`.
- Preserves collector protocol v11, all persistent schemas, and the read-only privileged collector boundary.

## 0.4.2 — Claim Dependency Graph / Proof Capsules — 2026-08-11

- Added structured Provable Answer dependency nodes with `satisfied`, `blocked`, and `contradicted`
  states and bounded evidence-sequence references.
- Added deterministic Proof Capsule v1 JSONL export with claim/root graph, coverage/challenge context,
  blockers/notes, archive segment/session SHA-256 commitments, optional verified Evidence-index
  binding, and a canonical payload SHA-256 trailer.
- Added `rescue proof verify CAPSULE [--archive SESSION_DIR]` with explicit standalone
  self-consistency versus full source-replay verification semantics.
- Added optional `--evidence-index` / `--evidence-key` binding and relocated-bundle report override
  handling through the existing Evidence-index verifier.
- Added the 29th C++ unit suite and a dedicated Claim Dependency Graph / Proof Capsule CLI integration.
- Preserves collector protocol v11, snapshot v8, process-event v4, network-event v3, archive v1,
  baseline v2, observation v1, Evidence v3/index v1, watch descriptor v1, RWS1 v1, Active Coverage
  Challenge behavior, and all collector privilege/security boundaries.

## 0.4.1a - 2026-08-11

- Reconstructed the 0.4.1 Active Coverage Challenges feature delta from exact owner-approved Rescue 0.4 after the delivered 0.4.1 candidate failed to build on the owner's Ubuntu host.
- Fixed the challenge child's status-pipe write so `write(2)` return values are checked, `EINTR` is retried, short writes are completed, and status-delivery failure exits the child with a distinct generator-error path.
- Added a `_FORTIFY_SOURCE=3` + `-Werror=unused-result` compile regression for `src/coverage_challenge.cpp`, reproducing and permanently guarding the owner's field build failure class.
- Preserves the complete 0.4.1 Active Coverage Challenges feature semantics and all 0.4 protocol/schema/collector boundaries.

# Changelog

## 0.4.1a — Active Coverage Challenges — 2026-08-11

- Added opt-in unprivileged `process-loopback-udp-v1` Active Coverage Challenges for process and
  network observation-path calibration.
- Added manual `K` challenge and bounded randomized automatic scheduling, disabled by default.
- Added exact PID/start-time + expected-endpoint challenge telemetry tagging and evidence-bearing
  issued/result lifecycle records.
- Challenge telemetry is excluded from entity-suspicion correlation and ordinary
  `no-remote-network` proof evidence/ambiguity evaluation.
- Coverage Ledger replay consumes challenge results: missed generated paths apply bounded degraded
  coverage; unresolved/malformed lifecycle fails closed; generator error/abort do not invent a
  sensor failure; successful challenges never erase independently worse coverage.
- Added median/MAD process/network challenge latency as calibration context only.
- Hardened forked challenge child to close unrelated inherited RESCUE descriptors before generation.
- Added the 28th unit suite and a live Active Coverage Challenge integration.
- Preserved collector protocol v11 and every persistent schema; no new privileged collector action.

## 0.4 — Coverage Ledger / Provable Answers — 2026-08-11

- Added `rescue coverage SESSION_DIR` with bounded pre/post-verified replay and sequence-bounded
  archive, process-identity, and network coverage states.
- Added `rescue prove no-remote-network SESSION_DIR --pid PID --start-time TICKS` with optional sequence
  range.
- Added explicit `PROVEN-WITHIN-COVERAGE`, `DISPROVEN`, and `INDETERMINATE` results.
- Negative no-remote-network proofs fail closed on degraded/lost coverage, missing exact identity, PID-only
  attribution, relevant unattributed network activity, and summarized network bursts.
- Exact PID/start-time remote-endpoint network evidence disproves the negative claim and cites the
  contradicting observation sequence.
- Coverage degradations are independently keyed so resolving one condition cannot erase a different
  active blind spot.
- Added the 27th unit suite plus end-to-end Coverage/Provable Answer CLI integration.
- Preserved collector protocol v11 and every persistent schema; no new privileged behavior.

## 0.3 — Stable Release — 2026-08-11

- Promotes the exact owner-approved `0.3-rc1` runtime to stable Rescue 0.3.
- Contains zero `src/` implementation changes from RC1.
- Changes release/version identity, current release documentation, package-contract wording, and exact-version test fixtures only.
- Removes the generated RC1 `tests/__pycache__/integration_memory_maps.cpython-313.pyc` package residue; no Rescue runtime source changes.
- Preserves collector protocol v11 and every persistent schema/security invariant.
- Preserves Beta3 non-JIT W+X MEDIUM semantics and `plausible_not_proven` libffi/GLib/Python context without suppression.
- Marks completion of the 0.3 stabilization line; post-0.3 feature development moves to the SICAR-directed 0.4 line after owner approval.


## 0.3-rc1 — 0.3 Release Candidate — 2026-08-11

- Promotes exact owner-approved 0.3-beta3 behavior into the 0.3 release-candidate freeze.
- Adds no sensor, protocol, schema, finding, scoring, privilege, archive/evidence, or installer behavior.
- Freezes Beta3 Executable Memory Context and all prior release-readiness/integrity semantics.
- Adds RC1 release-freeze documentation, validation record, synchronized version fixtures, and package contract.
- Deferred Coverage Ledger / Provable Answers / STITCH-derived work remains intentionally outside 0.3.

## 0.3-beta3 — Executable Memory Context — 2026-08-10

- Keep every non-JIT writable+executable mapping as a MEDIUM hardening finding; no suppression or severity downgrade.
- Add exact-identity bounded libffi/GLib/Python runtime context for small anonymous private W+X mappings, explicitly marked plausible-not-proven.
- Record root/user privilege, W^X hardening effect, loaded-runtime signals, and comparable-scan mapping history in finding evidence.
- Clarify report/Investigation language as confirmed W+X versus expected JIT and show UID/root context.
- Preserve the stronger executable-memory/network correlation and all raw observations.
- Reapply Beta2 Release Readiness from the exact approved Beta1a parent; preserve protocol v11 and every persistent schema.

## 0.3-beta2 — Release Readiness — 2026-08-10

- Verify installed Rescue/collector payload type, root ownership, package modes, and exact release identity.
- Add staged install/reinstall/uninstall coherence with configuration preservation checks.
- Add boot-style tmpfiles recreation coverage for an absent `/run/rescue`.
- Make live uninstall stop/disable systemd socket/service state, daemon-reload, clear stale failure state, and remove only an empty direct runtime directory.
- Preserve collector protocol v11 and every persistent schema; no sensor/detector/correlation change.

## 0.3-beta1a — Runtime Directory Permissions Hotfix — 2026-08-10

- Fix Beta1 field failure where `/run/rescue` could be `root:root 0750`, blocking intended `rescue`-group users from reaching a `root:rescue 0660` collector socket.
- Package a tmpfiles rule establishing `/run/rescue` as `root:rescue 0750` and order socket activation after tmpfiles setup.
- Apply and verify runtime-directory/socket ownership and modes during install, repair, and verify-install.
- Add Doctor diagnostics for rescue-group membership, runtime-directory metadata/searchability, and socket metadata.
- Add a real `systemd-tmpfiles` field-regression integration and extend the Beta Stability Contract.
- Preserve protocol v11 and every persistent schema; Beta1 remains immutable, unapproved, and superseded.

## 0.3-beta1 — Stabilization Beta — 2026-08-10

- Promote exact owner-approved Alpha9 behavior into the first 0.3 beta without a runtime feature change.
- Add a beta stability-contract suite locking protocol/schema versions and critical lifecycle/resource defaults.
- Synchronize current release, upgrade, architecture, security, validation, and package contracts for beta qualification.
- Preserve collector protocol v11 and every persistent schema unchanged.
- Superseded unapproved after field testing exposed incorrect `/run/rescue` group ownership on socket-directory creation.

## 0.3-alpha9 — Integrity Hardening — 2026-08-08

- Harden signed Evidence verification against unauthenticated trailing bytes and outer/inner sequence mismatch.
- Add regular-file, byte, line, record, and stable-size bounds to evidence verification.
- Bind suspicious executable-path/network correlation to PID plus start-time and resolve safe re-exec immediately.
- Validate canonical archive-query segment headers, session identity, and contiguous sequence coverage.
- Create archive-query exports atomically with exclusive no-follow mode-0600 descriptors and failure cleanup.
- Preserve collector protocol v11 and all persistent schemas.

## 0.3-alpha8 — Correlation Noise Reduction — 2026-08-07

- Bind generic conntrack fan-out correlation to PID plus process start-time identity.
- Coalesce sustained same-window fan-out into one occurrence episode.
- Suppress only the standalone generic case for narrowly recognized packaged browser workloads.
- Preserve raw network evidence and all stronger suspicious-path/executable-memory correlations.
- Keep collector protocol v11 and every persistent schema unchanged.

## 0.3-alpha7 — Systemd Upgrade Integrity — 2026-08-04

- Detects effective service/drop-in `ExecStart` replacement during installation and Doctor.
- Backs up and migrates only exact known Rescue legacy overrides.
- Preserves unrelated administrator hardening and fails closed on unknown conflicts.
- Adds `verify-install` and `repair-systemd`; real root install reloads/enables/verifies socket activation.
- Minimizes packaged service `ExecStart`; protocol v11 and all persistent schemas remain unchanged.

## 0.3-alpha6a — On-Demand Collector Lifecycle Hotfix — 2026-08-04

- Replaced the always-running collector service with systemd `SOCK_SEQPACKET` socket activation.
- Added protocol-v11 watch lease messages 5/105, held for the watch-engine lifetime and bounded to 64 peers.
- Disabled periodic `/proc/net` reconciliation when no watch lease exists.
- Added clean 1,000 ms idle exit after the last watch/request, leaving only the kernel-held activation socket.
- Added automatic lease reacquisition after collector restart before normal client transactions continue.
- Added inherited-listener validation for activation PID/count, type, listening state, Unix family, and exact path.
- Added collector lifecycle integration covering lease retention, idle exit, manager-owned socket preservation, queued connection, and reactivation.
- Preserved Alpha6 Finalized Investigation and every persistent schema, sensor, finding, score, archive, evidence, and privilege boundary.

## 0.3-alpha6 — Finalized Investigation — 2026-08-04

- Added read-only `rescue investigate --archive SESSION_DIR --pid PID --start-time TICKS`.
- Verifies finalized schema-v1 archives before and after bounded replay and requires a stable byte-level archive fingerprint.
- Reconstructs only exact-identity historical process, executable-mapping, socket, finding, incident, and observation context.
- Preserves a complete identity sequence proof set independently of bounded displayed history.
- Reports omissions and never presents archived contexts as current state or unsigned archive sequences as signed evidence.
- Adds the twenty-fourth unit suite and finalized-watch CLI integration without collector, protocol, schema, scoring, or privilege changes.

## 0.3-alpha5 — Content-Aware Persistence Classification — 2026-08-04

- Added strict semantic comparison of existing persistence fingerprints.
- Classifies complete same-content/same-security-metadata mtime-only rewrites as INFO.
- Prevents equivalent rewrites from creating findings or integrity-score penalties.
- Preserves findings for content, type, owner/group, mode, size, setuid/setgid,
  capability, symlink-target, category, appeared/removed, and incomplete changes.
- Fails closed on malformed, unreadable, duplicate, and unknown future fields.
- Added bounded `Peq` dashboard telemetry and report classification table.
- Added the 23rd unit suite for persistence semantic policy.
- Preserved collector v10/snapshot v8 and every existing archive/evidence schema.

## 0.3-alpha4 — Rotating Evidence Checkpoints — 2026-08-04

### Added

- Full-session segmented evidence bundles for every HTML report when the observation
  archive is available.
- Evidence-index schema v1 with canonical segment membership, SHA-256, exact sequence
  totals, report/collector binding, cross-segment checkpoints, and optional Ed25519
  authentication.
- `rescue evidence verify-index INDEX [--key PUBLIC_KEY] [--report FILE]
  [--no-report-check]`.
- Exact missing/extra/reordered/altered/gapped/overlapping/non-private bundle rejection.
- 100,005-record production-bound stress gate with repeated reports from one active
  archive.

### Changed

- Report generation seals the current archive segment after recording the report request,
  then replays all sealed observations into 50,000-record Evidence v3 segments.
- Default long-report evidence now retains complete checkpoint coverage with zero omitted
  records instead of retaining only the final bounded window.
- Unsigned index verification is explicitly labeled internal integrity only.

### Field basis

- Owner Watch 22 retained 145,873 contiguous archive observations over 10:19:19, while
  its valid single report sidecar reached 50,000 records and explicitly omitted 95,849
  earlier observations.

### Unchanged

- Collector protocol v10, snapshot v8, every existing event/file schema version, sensors,
  findings, scoring, investigation, persistent watch, archive v1, and Evidence v3.
- Alpha3a detach-input hardening and all privileged collector boundaries.

## 0.3-alpha3a — Detach input-boundary hardening — 2026-08-03

### Fixed

- Made terminal detachment an idempotent hard input boundary in the unprivileged watch engine.
- Flushed pending typeahead at detach and before accepting a fresh attachment.
- Ignored every key while detached except the broker's existing private Ctrl-L redraw marker.
- Added a same-packet `dRccddR` plus arrow-sequence regression proving queued commands cannot execute headlessly.

### Field basis

- Watch 16 recorded an intermittent post-detach command burst without archive/evidence loss.
- Controlled Watch 20 did not reproduce with one clean byte; source review nevertheless confirmed the queued-input boundary.

### Unchanged

- Investigation Drill-Down, collector protocol v10/snapshot v8, all schemas, scoring, collection, privilege, archive/evidence, and RWS1 packet format.

## 0.3-alpha3 — Investigation Drill-Down — 2026-08-03

### Added

- `rescue investigate --pid PID` with optional exact start-time, active-watch session, and bounded history controls.
- In-dashboard `i` process investigation view with bounded next/previous cycling.
- Exact-identity dossier covering process metadata, ancestry, existing package-map coverage, sockets, executable mappings, active findings/incidents, and observation/archive references.
- Bounded streaming replay of canonical regular gzip segments from an active watch.
- Twenty-first unit suite and a live collector/watch investigation integration.

### Identity and trust rules

- Historical attribution requires PID plus `/proc` start-time ticks.
- Current PID-only sockets are joined only while the requested identity remains current in the same snapshot.
- PID-related incidents require an identity-encoded ID or evidence sequences tied to exact-identity observations.
- PID-only or mismatched observations are omitted and counted rather than attributed across PID reuse.
- Mapping rows prioritize deleted and unexplained W+X state before ordinary executable mappings.
- Package text describes Rescue's existing package-integrity-map coverage, not a new complete package ownership query.

### Unchanged

- Collector protocol v10 (`RSCA`) and snapshot schema v8.
- All event/file schemas, collector collection behavior, JIT-aware classification, persistent-watch semantics, privilege boundary, scoring, archive/evidence semantics, and remediation policy.

## 0.3-alpha2b — JIT-aware executable-memory classification — 2026-08-03

### Fixed

- Reclassified process-bound Firefox `[anon:js-executable-memory]` and explicit V8-runtime `[anon:v8]` W+X mappings as bounded INFO telemetry rather than MEDIUM findings.
- Required exact PID/start-time identity and an explicit executable-basename policy; a path label alone cannot suppress an unexplained-W+X finding.
- Kept generic anonymous W+X, unknown/mismatched JIT labels, and deleted file-backed executable mappings at their existing finding severities.
- Prevented expected JIT W+X from creating an executable-memory/network HIGH incident by itself.
- Added dashboard, Doctor, HTML summary, table assessment, and archive attributes separating expected-JIT W+X from unexplained W+X.
- Added regressions for Firefox, Discord/V8, spoofed Python labels, identity mismatches, and retained policy counts.

### Field basis

- Alpha2a Watch 12 completed 8,386/8,386 mapping coverage with no truncation, but produced 13 MEDIUM memory findings.
- Nine were Firefox `[anon:js-executable-memory]`, two were Discord `[anon:v8]`, and two were generic anonymous W+X mappings.
- Watch 12 contained zero HIGH incidents, deleted executable mappings, executable memfd findings, collector failures, or archive gaps.
- Bundle SHA-256: `ee61e7b02c4f11cbcc6c8846e29ca54356305e5f7ac37a71b9ae9c053f5352cf`.

### Unchanged

- Collector protocol v10 (`RSCA`) and snapshot schema v8.
- Collection limits, parser, file/event schemas, read-only privilege boundary, resume behavior, archive/evidence semantics, and remediation policy.

## 0.3-alpha2a — Executable-memory retention default hotfix — 2026-08-03

### Fixed

- Raised the built-in global executable-mapping retention limit from 8,192 to 16,384 records.
- Raised the built-in per-process executable-mapping retention limit from 128 to 512 records.
- Added a regression that locks both field-qualified defaults while confirming unrelated bounds remain unchanged.
- Made the collector help text state the two defaults explicitly.

### Field basis

- Alpha2 Doctor scanned every process on the owner's host with zero unreadable processes, but retained only 8,123 of 8,439 mappings because mapping-heavy processes reached the 128-per-process bound.
- A temporary 16,384/512 service override produced complete coverage: 315/315 processes, 8,446/8,446 retained mappings, zero unreadable processes, `truncated=false`, and no Doctor warnings.

### Unchanged

- Collector protocol v10 (`RSCA`) and snapshot schema v8.
- Mapping collection, classification, findings, correlation, archive, evidence, watch-resume, and security semantics.
- All other executable-memory and product limits.

## 0.3-alpha2 — Executable Memory Visibility — 2026-08-03

### Added

- Bounded read-only `/proc/<pid>/maps` executable-mapping inventory in the privileged collector.
- Mapping records bound to PID plus process start-time ticks, with range, permissions, offset, device, inode, path, deletion metadata, and deterministic kind.
- Explicit process/line/record coverage, unreadable, malformed, oversized, skipped, and truncation counters.
- Dashboard, Doctor, HTML report, structured observation/archive, and configuration surfaces for executable-memory visibility.
- Twentieth unit suite with real anonymous W+X, executable `memfd`, and deleted-file mapping fixtures.
- Socket-backed executable-memory integration covering report/archive preservation and finalized verification.

### Detection policy

- New anonymous or executable `memfd` mappings are LOW contextual observations.
- Writable+executable memory creates one MEDIUM finding per PID/start-time identity.
- Deleted file-backed executable mappings create one MEDIUM finding per PID/start-time identity.
- Network activity by the same process identity while either finding is active creates one bounded HIGH incident.
- Normal `memfd` paths carrying `(deleted)` remain `memfd` and are not promoted as deleted disk files.
- Findings are held rather than falsely resolved while the same process identity remains and mapping coverage is incomplete.

### Protocol and validation

- Collector protocol v10 (`RSCA`) and snapshot schema v8.
- Exact validation of mapping classification, PID/start-time binding, canonical ordering, availability/truncation claims, and counter arithmetic.
- Process-event v4, network-event v3, archive v1, watch descriptor/RWS1 v1, baseline v2, observation v1, and evidence v3 remain unchanged.

### Deliberately deferred

- Raw memory reads/dumps, `ptrace`, YARA, eBPF, remediation, container policy, and automatic allowlisting.

## 0.3-alpha1b — Resume EINTR and terminal-redraw hotfix — 2026-08-03

### Fixed

- Retry collector `send(2)` and `recvmsg(2)` on `EINTR` so terminal resize signals cannot become false collector failures or direct fallback.
- Remove duplicate explicit `SIGWINCH` delivery after `TIOCSWINSZ`.
- Reinitialize ncurses and force a complete redraw whenever a fresh terminal attaches, eliminating resumed-screen corruption caused by incremental output without the original terminal initialization.
- Add deterministic interrupted-receive coverage and socket-backed detach/resume/resize regression testing.

### Status

- `0.3-alpha1` remains superseded by the owner-build portability defect.
- `0.3-alpha1a` is superseded by the owner-observed resume/EINTR and visual-redraw defect.
- `0.3-alpha1b` is the focused replacement candidate.

## 0.3-alpha1 — Persistent watch sessions and reattachable UI — 2026-08-03

### Added

- Unprivileged persistent watch broker and PTY-hosted authoritative watch engine.
- `rescue --resume` active-session listing.
- `rescue --resume SESSION_ID` exact active-watch attachment.
- Explicit detach (`d`) and quit prompt for detach versus stop/finalize.
- Private schema-v1 watch descriptors and bounded local RWS1 attachment transport.
- Same-UID `SO_PEERCRED` enforcement, secure runtime modes, stale-session cleanup, and one active watch per user.
- Doctor and HTML report visibility for persistent watch identity/lifecycle.
- Nineteenth unit suite plus detach/resume integration retaining activity and contiguous archive history across UI absence.

### Preserved

- Collector protocol v9, snapshot v7, process v4, network v3, archive v1, baseline v2, observation v1, and evidence v3.
- Read-only shell-free collector boundary and all field-qualified loss/package/scoring semantics.

### Deliberately deferred

- Resume after reboot or watch-engine crash, remote attachment, multiple simultaneous watches, and reopening finalized sessions.


## 0.2 — Stable 0.2 release promotion — 2026-08-03

### Final release

- Promoted the exact owner-approved `0.2-rc1` behavior to stable `0.2`.
- Changed program, collector, configuration, documentation, package-contract, and exact-version fixture labels to `0.2`.
- Added the final release savepoint, validation record, and promotion design note.
- Preserved collector protocol v9, snapshot schema v7, process-event schema v4, network-event schema v3, archive schema v1, baseline schema v2, observation schema v1, and evidence schema v3.
- Added no new sensor, privilege, remediation, scoring, or runtime detection behavior.
- Kept RC1 as the owner-approved rollback checkpoint.

### Qualification basis

- RC1 completed attended and multi-hour unattended owner qualification.
- The unattended archive finalized 95,206 observations across 17 segments with contiguous sequence coverage and passed native archive verification.
- No release-blocking RC1 defect was recorded.

## 0.2-rc1 — Finalized archive verification and release-candidate synchronization — 2026-08-03

### Added

- `rescue archive verify SESSION_DIR`, a bounded unprivileged verifier for finalized full-session archives.
- Validation of private modes, symlink rejection, exact segment membership, canonical indexes, compressed sizes, SHA-256 values, gzip streams, archive headers, observation JSON, record totals, and contiguous sequence coverage.
- Regression fixtures for JSON Unicode escapes, duplicate segment entries, segment tampering, exposed archive permissions, and non-finalized manifests.

### Fixed

- Periodic evidence-rotation integration now places its report and observation archive in the test temporary directory instead of leaving a `rescue-session-*` directory in the source tree.
- Current architecture/build/security documentation now consistently reports protocol v9, snapshot v7, process-event v4, and network-event v3.

### Field basis

- Promoted from owner-approved Beta2a after a 3:59:05 qualification watch produced 83,081 contiguous archived observations across 16 finalized segments, 51,711 informational process-ring evictions, and zero kernel, socket, cursor, overrun, network, or reconciliation loss.

### Compatibility

- Collector protocol remains v9 (`RSC9`); snapshot v7, process-event v4, network-event v3, archive v1, baseline v2, observation v1, and evidence v3 remain unchanged.
- Replace both binaries together and do not treat mixed Beta2a/RC1 releases as a supported installation.

## 0.2-beta2 — Tiered retention and field hardening — 2026-08-02

### Added

- Private full-session observation archives using rotated gzip JSONL segments and an atomic schema-v1 session manifest.
- Streaming `rescue archive inspect/query` commands with severity, type, source, PID, sequence-range, limit, and output filters.
- Compact-report priority history plus recent-window selection and bounded persistence detail.
- Source-specific process-event loss counters: per-CPU kernel sequence gaps, socket drops, ring overwrites, netlink overruns, and effective receive-buffer size.
- Bounded per-path inotify watch-add failure diagnostics with errno, occurrences, and last-seen time.
- Archive rotation, private-permission, ordering, manifest, query, and compact-report regressions; unit suite count is now 18.

### Changed

- Collector protocol is v8 (`RSC8`), snapshot schema is v6, and process-event schema is v3.
- Default process-event polling is 100 ms with batches up to 2,048; collector ring default is 65,536 and the collector requests a larger receive buffer.
- Historical cumulative process loss remains visible but its active finding resolves after counters remain stable for the configured interval.
- HTML reports no longer embed the full raw observation ring or full persistence inventory.
- `rescue doctor` checks the full-session archive destination and reports source-specific process continuity.

### Fixed

- Temporary directories are no longer classified as executable files solely because directory search bits are set.
- Ephemeral unconnected UDP sockets are no longer promoted like TCP service listeners.
- Intentional option-parser rejection diagnostics are visibly bracketed during tests.

### Field basis

- Driven by an owner Beta1 watch lasting 4:19:45 that remained stable but produced an approximately 91 MiB HTML report, trimmed early raw history, reported 86,105 undifferentiated process-event drops, and exposed 156 unexplained watch-add failures.

### Compatibility

- Beta1 protocol-v7 and Beta2 protocol-v8 binaries must not be mixed.
- Baseline schema v2 and evidence schema v3 remain unchanged, with their documented backward verification compatibility.

## 0.2-beta1 — First beta — 2026-08-01

### Added

- Cryptographic per-boot collector session UUID, start time, uptime, request count, and response-failure count.
- Restart-safe process/network cursor resynchronization keyed by session identity rather than daemon PID.
- Read-only `rescue doctor` preflight with stable exit codes.
- Active/resolved incident lifecycle, occurrence counts, resolution reasons, and configurable resolution interval.
- Evidence schema v3 collector-session/restart binding with v1/v2 verification compatibility.
- Bounded unattended soak, live collector-restart, and doctor integration gates.
- Explicit upgrade/rollback documentation.

### Changed

- Collector protocol is v7 (`RSC7`) and snapshot schema is v5.
- Reports separate active incidents from retained cases and expose client/server health and lifetime observation trimming.
- The first beta freezes the major 0.2 sensor architecture; work shifts to stability and false-positive qualification.

### Preserved

- Alpha9 task-aware CN_PROC handling and PID/start-time reconciliation.
- Alpha8a package-integrity semantics.
- Signed baseline policy, recursive persistence monitoring, conntrack fallback, bounded correlation, and chained evidence.

## 0.2-alpha9 — Task-aware process reconciliation — 2026-08-01

### Fixed

- Corrected CN_PROC task/process semantics: worker-thread fork/exit records no longer add or erase a process TGID.
- Only a process-leader exit removes event-derived process state.
- Added PID plus `/proc/<pid>/stat` start-time identity to prevent ordinary PID-reuse confusion.
- Replaced the opaque persistent process-view mismatch with metadata-rich, bounded reconciliation diagnostics.
- Pre-existing processes are seeded from a synchronized `/proc` snapshot and CN_PROC watermark.
- Readable snapshot-only processes begin LOW and can escalate only to MEDIUM; HIGH requires persistent incomplete metadata under healthy privileged telemetry.
- Stale event-only identities are pruned informationally.

### Protocol and reporting

- Collector protocol v6 (`RSC6`), snapshot schema v4, and process-event schema v2.
- Process events preserve task PID/TGID, start-time ticks, command line, cgroup, and network namespace.
- Snapshots carry process-event subscription boot ticks, watermark, and loss counters.
- Reports include process-reconciliation health, counters, policy explanation, and per-process diagnostics.
- Dashboard health displays ignored thread lifecycle events and active reconciliation issues.

### Regression coverage

- Added field-shaped sentinel/Firefox multithreaded lifecycle tests.
- Added process-stat parsing, protocol watermark/enrichment, severity, PID reuse, pre-existing restore, and stale-prune tests.
- Increased the unit suite count from 16 to 17.

### Compatibility

- Protocol-v5 and protocol-v6 binaries must not be mixed; reinstall/restart both components.
- Baseline schema v2, evidence schema v2, network-event schema v2, and existing approved signed baselines remain compatible.
- Alpha8a package-state/scoring semantics are preserved.

## 0.2-alpha8a — Package classification and scoring hotfix — 2026-08-01

### Fixed

- Correctly separates `ok`, `mismatch`, `missing`, `owned-unverified`, `unowned`, and unknown package states.
- Only checksum `mismatch` and `missing`/unreadable states create package-integrity findings.
- `owned-unverified` and `unowned` remain visible coverage/inventory states without becoming verification failures.
- Signed package-policy drift now uses a separate `package-policy` finding category and incident case.
- A signed baseline can no longer suppress a live checksum mismatch or missing file.
- Package correlation now requires explicit `integrity_failure=true` metadata.
- Integrity scoring is category-bounded: repeated files in one finding category do not multiply the score penalty.
- HTML reports now show explicit package-state counts and explain their security meaning.
- Replaced the misleading “failed verification” wording with state-specific messages.

### Regression coverage

- Added a 1,040-entry fixture matching the reported `106 verified + 434 owned-unverified + 500 unowned` distribution and proving it contains zero checksum failures.
- Added package-state parser, counter, category-bounded score, correlation, and collector-counter coherence tests.
- Increased the unit suite count from 15 to 16.

### Compatibility

- Collector protocol remains v5 and snapshot schema remains v3.
- Baseline schema v2, evidence schema v2, and existing Alpha8 signed baselines remain compatible.
- No automatic policy approval, package-manager execution, or remediation was added.

## 0.2-alpha8 — Reviewable policy and evidence rotation — 2026-08-01

### Added

- Bounded recursive inotify watch trees for persistence, package-policy, user-startup, and selected writable-execution paths.
- Automatic enrollment of newly created subdirectories.
- Explicit queue-overflow, ignored-watch, add-failure, truncation, and rebuild health.
- `baseline diff` with signed-source verification, policy-only default, optional full-inventory scope, and JSON output.
- `baseline update`, which creates a new unsigned candidate plus mandatory reviewable diff and never accesses the private approval key.
- Evidence schema v2 with segment index and previous-checkpoint links.
- Periodic signed evidence export/rotation and ordered `evidence verify-chain` verification.
- Direct dpkg `.conffiles` and `.list` ownership metadata in addition to `.md5sums`, version, architecture, and status.
- Dedicated baseline-diff, recursive-inotify, evidence-rotation, and reviewed-update regressions.

### Preserved

- Collector protocol v5 and fragmentation.
- Baseline schema-v2 signed policy and schema-v1 compatibility.
- Conntrack with proc-net fallback, CN_PROC, process/socket attribution, bounded correlation, report-bound evidence, and keyboard controls.
- Zero shell/external-process execution in the privileged collector.

### Limitations

- Inotify is bounded and lossy; snapshot reconciliation remains required.
- Baseline updates remain manual and unsigned until a separate approval action.
- Dpkg MD5/ownership metadata is consistency evidence, not upstream signature validation.
- Alpha8 does not add eBPF.
## 0.2-alpha6b1 — Collector transport hotfix — 2026-08-01

### Fixed

- Replaced one-packet large collector responses with protocol-v4 logical-frame fragmentation over bounded 48 KiB `SOCK_SEQPACKET` packets.
- Fixed `EMSGSIZE` / `Message too long` failures that appeared to clients as `collector peer closed connection` on hosts with larger persistence inventories.
- Added strict fragment offset, identity, length, ordering, and logical-size validation.
- Increased snapshot transaction timeout to 30 seconds while keeping ping/event requests short.
- Converts logical responses exceeding `collector.max_frame_bytes` into explicit `ErrorResponse` messages instead of silent peer closure.

### Validation

- Added a 900,000-byte socketpair transport unit regression.
- Added a real collector integration that creates a large persistence fixture and verifies a multi-packet schema-v3 snapshot.
- Preserved signed-baseline schema v1, snapshot schema v3, observation schema v1, evidence schema v1, and reviewer-hardening features.

## 0.2-alpha6b — Reviewer hardening — 2026-08-01

### Security boundary

- Rebuilt from the owner-approved alpha6 source, independently of the alternate alpha6a archive.
- Removed the collector's external `/usr/bin/ps` execution path entirely.
- Active collector code contains no `popen`, `system`, `posix_spawn`, `fork`, `exec*`, or shell invocation.
- Replaced the process-view heuristic with `/proc` versus CN_PROC-derived state reconciliation.
- Added an automated privileged-boundary audit to normal checks and CI.

### Project/release hardening

- Added MIT `LICENSE`, `CONTRIBUTING.md`, and `BUILDING.md`.
- Made `-Werror` part of the default build.
- Added sequential `make release-check` covering strict checks, staged installation, and ASan/UBSan.
- Added GitHub Actions GCC release-gate and Clang check jobs.
- Added reviewer-response, validation, architecture, security, and handover documentation.

### Persistence and package integrity

- Added bounded inventory for systemd, cron, SSH/authorized keys, shell startup, desktop autostart, dynamic loader, PAM/NSS, setuid/setgid, and file capabilities.
- Added system and per-user persistence paths.
- Added direct Debian/Ubuntu `/var/lib/dpkg/info/*.md5sums` consistency checks for monitored paths without launching package utilities.
- Added protocol-v3 persistence transport, runtime findings, dashboard/report summaries, and tests.

### Evidence/report integrity

- Added bounded SHA-256 chained observation records.
- Added retained-chain anchors and explicit dropped-record accounting.
- Added optional Ed25519 checkpoint signing with host/version/baseline/report commitments.
- Added atomic mode-0600 HTML and evidence writes.
- Added `rescue evidence verify`, report relocation override, report SHA-256 verification, and explicit evidence-only mode.
- Added chain, eviction-anchor, evidence tamper, and report tamper tests.

### Network events and correlation

- Added collector protocol version 3 and snapshot schema version 3.
- Added bounded cursor-based `proc-net-delta` listener/connection opened/closed batches with overwrite counters.
- Added transparent bounded incident cases linking exact observation sequences.
- Added rules for suspicious-path network activity, persistence following recent high signals, and package-integrity failure.
- Documented that `proc-net-delta` is near-real-time snapshot-delta telemetry, not yet an eBPF/kernel-originated backend.

### Preserved

- Signed baseline schema-v1 compatibility.
- Process/socket attribution, CN_PROC telemetry, privilege separation, direct fallback, ncurses controls, structured observations, and HTML workflow.

## 0.2-alpha5 — Slice 5 — 2026-08-01

### Added

- Event-driven process telemetry in `rescue-collector` through Linux CN_PROC / `NETLINK_CONNECTOR`.
- Bounded collector-side process-event ring with configurable capacity.
- Cursor-based protocol request/response message types 3 and 103.
- Binary schema-v1 process-event batches with strict size, count, kind, string, and trailing-byte validation.
- Immediate exec/exit handling plus fork, UID/GID, comm, ptrace, and coredump support.
- Best-effort `/proc` enrichment of live kernel records.
- Rescue sequence, kernel timestamp, CPU, and raw per-CPU connector sequence metadata.
- Per-CPU kernel sequence-gap tracking, ring overwrite accounting, netlink overrun accounting, and visible continuity findings.
- Periodic `/proc` reconciliation while event telemetry is active.
- Explicit `CN_PROC`, `POLLING FALLBACK`, and direct `POLLING` runtime states.
- Monitor configuration/CLI controls for event poll interval and batch size.
- Collector CLI controls for ring capacity and snapshot-only mode.
- Process-event health, sequence, applied-record, and loss fields in the dashboard and HTML report.
- `docs/process-event-telemetry.md` and expanded protocol documentation.
- Synthetic CN_PROC datagram/parser and multicore sequence tests.

### Fixed

- CN_PROC `NLMSG_DONE` data frames are now parsed instead of being mistaken for empty netlink control terminators.
- Connector loss accounting now follows the kernel's per-CPU sequence model instead of incorrectly assuming one global sequence.
- Malformed process-event responses mark the client connection unhealthy.
- Process-event backend state is re-announced after collector disconnect/reconnect transitions.
- Direct mode reports normal polling as informational rather than as a degraded event-backend warning.
- The packaged systemd unit now permits `AF_NETLINK` in addition to `AF_UNIX`.
- Collector and monitor help include the new event options.

### Preserved

- Periodic process snapshots as reconciliation and fallback.
- Privilege separation, peer verification, signed baseline workflow, structured observations, reports, and keyboard controls.
- Direct collection compatibility mode.

### Deferred

- Process-to-socket attribution and connection ownership.
- Event-driven network flow telemetry.
- Namespace/container identity.
- Capability-minimized collector profile.
- Signed append-only evidence and report signatures.
- Package/persistence verification and incident correlation.

## 0.2-alpha4 — Slice 4 — 2026-07-31

### Added

- Separate `rescue-collector` executable.
- Local Unix `SOCK_SEQPACKET` protocol version 1.
- Fixed 24-byte frame header with magic, version, type, sequence, payload length, and reserved flags.
- Bounded exact-shape JSON snapshot envelope with base64 binary inventories.
- Process, socket, module, mount, critical-file, sysctl, and kernel-taint snapshot transport.
- Kernel-provided `SO_PEERCRED` checks on client and server.
- Root-server verification with an explicit development-only override.
- Collector modes `auto`, `direct`, and `socket`.
- Required-collector startup policy and exit code 4.
- Collector health observations/findings, peer identity, request/failure counters, and report fields.
- Runtime reconnection and visible direct fallback.
- Socket I/O deadlines.
- `rescue-collector.service` systemd template and dual-binary install/uninstall support.
- `docs/collector-protocol.md`.
- Collector protocol unit tests and end-to-end daemon/client pseudo-terminal integration test.

### Fixed

- Replaced ignored `std::system()` cleanup in `tests/test_baseline.cpp` with checked `std::filesystem::remove_all()`, eliminating `-Wunused-result` warnings.
- Collector daemon shutdown no longer waits indefinitely in a restarted `accept()`; it polls with a bounded interval.

### Preserved

- Observation schema version 1.
- Signed baseline schema and Ed25519 workflow.
- Existing heuristics, scan intervals, calibration behavior, dashboard layout, report workflow, and keyboard controls.
- Direct collection compatibility mode.

### Deferred

- eBPF/audit event telemetry.
- Process-to-socket attribution.
- Capability-minimized collector profile.
- Multi-client concurrency.
- Signed append-only evidence and reports.
- Package/persistence verification and incident correlation.

## 0.2-alpha3 — Slice 3 — 2026-07-31

- Added persistent, host-bound Ed25519-signed baselines and strict validation/fallback behavior.

## 0.2-alpha2 — Slice 2 — 2026-07-31

- Added structured observation schema version 1, bounded JSON, strict configuration, configurable intervals/retention, and structured report metadata.

## 0.2-alpha1 — Slice 1 — 2026-07-31

- Modularized the Rescue 0.1 monolith and added parser tests and the mandatory savepoint.


0.7.4a hotfix: refresh persistence surface coverage before each BNC evaluation and before final report-time BNC construction; field-failed 0.7.4 remains historical/unapproved and is not a parent.
