# Rescue 0.7.18 architecture

## Status and normative scope

This document describes the **current** architecture of Rescue 0.7.18. Historical release-specific design notes under `docs/` intentionally retain the version and schema statements that were true when those releases were produced. `docs/current-contract.md` is the machine-checked current release/schema summary; `docs/collector-protocol.md` is the current wire-contract reference.

Rescue 0.7.18 is a narrow configuration lifecycle/upgrade consistency slice built from exact owner-approved Rescue 0.7.17. The packaged `rescue.conf.example` is the single authoritative default-config source and is embedded into the application at build time; `rescue --dump-default-config` must therefore be byte-identical to that packaged file. Upgrades preserve the administrator-owned `/etc/rescue/rescue.conf` while refreshing a package-owned `/etc/rescue/rescue.conf.defaults` comparison surface. Doctor and Monitor share the same complete default operator-profile selection. Collector scheduling, protocol/schema, read authority, sandbox, baseline/Evidence semantics, scoring, remediation boundaries and inherited production hardening remain unchanged.

## Process and privilege split

The interactive `rescue` application runs unprivileged. It owns presentation, baseline policy, correlation, Evidence/report generation, Assessment Validity, Watch/session handling and investigation workflows.

The packaged `rescue-collector` runs as a separately confined read-only root service. Its systemd policy deliberately restricts capabilities, address families, filesystems and syscall classes while retaining the observation access required by the current collector contract. The application authenticates collector peer credentials and refuses mixed or incompatible protocol/snapshot contracts.

Collector protocol **v13** and collector snapshot schema **v13** are the current live compatibility boundary. Upgrade application and collector together.

## Evidence and claim layers

Rescue deliberately separates several layers that must not be collapsed into one another:

1. **Observation** — bounded facts acquired from collectors, event sources and local readers.
2. **Coverage and continuity** — whether the required observation plane was available, complete enough and loss-accounted.
3. **Correlation** — relationships among exact process generations, network activity, executable memory, persistence state and other evidence.
4. **Explanation obligations** — retained unexplained effects whose causal provenance is unsupported or incomplete.
5. **Assessment Validity** — whether the prerequisites for interpreting the current triage result are satisfied.
6. **Triage signal score** — a prioritization signal derived from findings, explicitly not a host-cleanliness probability.
7. **Proof/Evidence artifacts** — integrity-protected records, signed indexes, archive verification and bounded proof capsules.

`VALIDATED` means the selected assessment prerequisites are satisfied. It does **not** mean the host is clean, benign or uncompromised.

## Exact identity and provenance

Process identity is generation-aware: PID-only attribution is not treated as sufficient when start-time evidence is required. Process/socket ownership, executable-memory provenance, execution provenance epochs and stable accounting-scope bindings all preserve explicit exact-identity or unavailable/indeterminate semantics.

Resource Meter schema **v4** binds comparable cgroup-scoped deltas to stable exact membership at both endpoints where defensible. It does not allocate a quantitative delta to individual processes and does not claim resource causality.

## Baselines and file integrity

Normal operator setup uses a signed persistent baseline captured through the verified UID-0 collector so baseline and runtime policy-sensitive observations share the same privileged observation plane. Bare `rescue` can use the complete default profile created by `rescue baseline setup`.

Regular-file fingerprints are descriptor-bound: one `O_NOFOLLOW|O_CLOEXEC` descriptor supplies metadata and content hashing, with before/after `fstat()` stability checks. A moving object becomes `sha256=unstable`; that uncertainty suspends the stronger drift claim instead of manufacturing an authoritative fingerprint.

Symlink fingerprints remain descriptor-bound as introduced in 0.7.15. Rescue opens the link object itself with Linux `O_PATH|O_NOFOLLOW|O_CLOEXEC`, verifies the descriptor still denotes the same symlink observed by `lstat()`, reads the target through `readlinkat(fd, "", ...)`, checks descriptor metadata before/after, and verifies the final pathname still denotes the same object. If these checks fail, the fingerprint carries `target=unstable`; the stronger drift comparison is suspended rather than guessing.

## Current schema contract

The current machine-checked contract is:

- collector protocol: **13**
- collector snapshot schema: **13**
- process-event schema: **4**
- network-event schema: **4**
- Resource Meter schema: **4**
- Bounded Negative Claim schema: **1**
- Effect Obligation Ledger schema: **1**
- Assessment Validity schema: **1**
- baseline schema: **2**
- Evidence schema: **3**
- Evidence-index schema: **1**
- observation archive schema: **1**

These values are mirrored in `docs/current-contract.md` and are checked automatically against the source constants by `tests/check_documentation_consistency.py` through the Makefile documentation-consistency gate.

## Security/nonclaim boundary

The collector remains read-only. Rescue does not automatically kill processes, quarantine files, rewrite persistence, manipulate routes/firewalls, load BPF programs, remediate findings or convert correlation into malware guilt. Effect debt is unexplainedness, not malware probability. Missing observation or attribution remains missing/unsupported/indeterminate rather than being guessed.

Release-specific rationale and historical schema evolution remain in the versioned files under `docs/` and `docs/validation-history/`.
