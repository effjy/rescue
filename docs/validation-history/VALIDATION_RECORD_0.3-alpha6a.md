# Rescue 0.3-alpha6a validation record

**Candidate:** Rescue 0.3-alpha6a — On-Demand Collector Lifecycle Hotfix  
**Canonical approved parent:** owner-approved Rescue 0.3-alpha5  
**Immediate corrective source:** exact delivered unapproved Rescue 0.3-alpha6 candidate  
**Date:** 2026-08-04  
**Status at record freeze:** fully validated candidate; not owner-approved

## Defect confirmation

The owner observed approximately 15% CPU from `rescue-collector` after a watch had been
stopped and finalized. Source inspection confirmed that Alpha6 installed the collector as
an always-running service. `runCollectorServer()` invoked
`NetworkEventMonitor::sample()` every 250 ms without regard to watch presence, causing a
fresh process inventory and `/proc/net` socket reconciliation. CN_PROC and conntrack
subscriptions also remained open. Stop/finalize ended the unprivileged watch engine but
there was no watch-lifetime signal capable of releasing the privileged process.

## Implemented correction

- Added systemd `SOCK_SEQPACKET` socket activation.
- Added collector protocol-v11 watch lease message types 5/105.
- Added one persistent root-peer-verified lease for each watch-engine lifetime.
- Retained the lease across UI detach and exact-ID resume.
- Added automatic lease reacquisition after collector restart before ordinary requests.
- Bounded server lease retention to 64 peer-credential-attributed descriptors.
- Disabled periodic `/proc/net` reconciliation when no watch lease exists.
- Added clean configurable idle exit; the packaged service uses 1,000 ms.
- Validated the inherited listener's activation PID/count, socket type, listening state,
  Unix family, bounded pathname, and exact configured path.
- Preserved manual self-bound operation for development and tests.
- Preserved Alpha6 Finalized Investigation and every persistent schema.

## Compatibility and security boundary

Collector protocol advances deliberately from v10 to v11; both binaries must be upgraded
together. Snapshot v8, process-event v4, network-event v3, archive v1, baseline v2,
observation v1, Evidence v3, evidence-index v1, watch descriptor v1, and RWS1 v1 remain
unchanged.

No sensor, collector snapshot field, finding, score, correlation rule, remediation path,
raw-memory access, shell, fork, exec, external process, private key, archive semantic, or
evidence semantic was added. The collector remains read-only, bounded, peer-credential
validating, shell-free, external-process-free, and key-free.

## Build and unit validation

Observed before packaging:

- strict fatal-warning GCC C++17 build of `rescue` and `rescue-collector`;
- strict fatal-warning Clang 17 build of both binaries;
- all 24 unit suites under GCC;
- all 24 unit suites under Clang 17;
- all 24 unit suites under Clang AddressSanitizer, LeakSanitizer, and
  UndefinedBehaviorSanitizer; and
- protocol unit regressions for message types 5/105, sequence/payload preservation, and
  unchanged fragmentation bounds.

The first grouped Clang unit command reached the runner ceiling after 22 suites had
passed. It was not credited; the remaining evidence-index and finalized-investigation
suites were run independently and passed. The first sanitizer compilation invocation
also reached the runner ceiling while compiling and was not credited; compilation was
continued without cleaning and every completed binary and constituent gate passed.

## Normal integration validation

Observed passes:

- pseudo-terminal controls, report generation, archive inspection/query/verification,
  and signed-baseline workflow;
- periodic evidence rotation and chain verification;
- reviewed baseline diff/update with unsigned output;
- collector protocol integration;
- self-bound watch lease retained beyond the idle deadline;
- last-lease close produced a zero-status exit and removed the self-owned socket;
- simulated systemd listener remained present after collector exit;
- a connection queued with no collector process was served after fresh reactivation;
- fragmented 959,496-byte and 967,088-byte protocol-v11 snapshots across 20 packets;
- Doctor protocol-v11/snapshot-v8 compatibility and pass/warn/fail behavior;
- live collector restart with automatic lease reacquisition and safe cursor/session
  resynchronization;
- persistent watch detach kept the collector alive beyond its idle deadline;
- exact-ID resume, report, stop/finalize closed the final lease, followed by clean
  collector exit and self-owned socket removal;
- executable-memory live fixtures;
- live and finalized process investigation;
- the 100,005-record rotating-evidence gate split exactly 50,000 / 50,000 / 5 with zero
  omissions;
- bounded unattended soak;
- privileged-boundary audit;
- package contract;
- staged installation and configuration preservation; and
- `systemd-analyze verify` acceptance of the rendered service and socket units.

Grouped commands that reached the runner ceiling during soak or persistent-resume startup
were not credited. Their unfinished constituents were run independently and passed.

## Sanitizer integration validation

The full runtime matrix passed with Clang ASan/LeakSanitizer/UBSan enabled:

- terminal/report/archive;
- evidence rotation;
- baseline review/update;
- collector protocol;
- watch-lease idle exit and reactivation;
- fragmented transport;
- Doctor;
- collector restart and lease reacquisition;
- persistent detach/resume/finalization and post-finalization collector exit;
- executable-memory fixtures;
- process investigation;
- 100,005-record rotating evidence; and
- bounded soak.

No sanitizer diagnostic was observed. Grouped invocations that reached the command ceiling
were not credited; the unfinished constituent was rerun separately.

## Backward verification

The Alpha6a binary verified the real owner Watch 26 Alpha5 archive:

- finalized schema-v1 archive;
- 3 segments;
- 459 contiguous observations, sequences 1–459;
- valid segment hashes, gzip streams, manifest metadata, and private modes;
- unsigned evidence index internally valid with 444 records, sequences 1–444, zero
  omissions, and exact HTML report binding when the relocated report path was supplied;
- exact finalized identity PID 940 / start-time 1244 reconstructed with three archived
  DNS socket contexts; and
- wrong start-time identity rejected.

## Package and exact-archive validation

The final package set contains 180 regular source files including root `SHA256SUMS`, 14
source subdirectories, and an internal manifest covering the other 179 files. ZIP and
tar.gz contain the same normalized regular-file and directory tree, no symlinks or special
entries, and no binaries, object files, generated sessions, private keys, external build
shim, or `RESTORE.md`.

The exact delivered ZIP was freshly extracted and passed all 179 internal hashes, strict
GCC rebuild, both version checks, all 24 unit suites, the complete normal integration
matrix, lifecycle/restart/detach-finalize gates, package and staged-install contracts,
privileged-boundary audit, systemd unit verification, the 100,005-record evidence gate,
and Watch 26 backward archive/evidence/finalized-investigation verification. The exact
delivered tar.gz independently passed all internal hashes and tree parity checks.

## Qualification status

Alpha6a is immutable after delivery and remains unapproved. Alpha5 remains the only
owner-approved canonical release. Alpha6 is immutable and superseded for qualification by
Alpha6a. Promotion requires the owner's field proof that the socket stays active while the
service/process is inactive at rest, a watch activates the service, detach retains it,
stop/finalize removes it and its CPU use, and a subsequent watch reactivates it without
sudo.
