# Rescue 0.3-alpha7 validation record

**Candidate:** Rescue 0.3-alpha7 — Systemd Upgrade Integrity  
**Canonical approved parent:** owner-approved Rescue 0.3-alpha6a  
**Date:** 2026-08-04  
**Status at record freeze:** fully validated candidate; not owner-approved

## Field basis

Alpha6a correctly implemented on-demand collector lifetime, but the owner's first field
check found an older local
`/etc/systemd/system/rescue-collector.service.d/override.conf`. That drop-in replaced the
packaged `ExecStart` and omitted `--idle-exit-ms 1000`, so systemd continued to launch the
old always-running command. The same collector PID remained active despite there being no
resumable watch. Removing the stale drop-in, reloading systemd, and enabling the socket
proved Alpha6a's lease/idle implementation worked and led to owner approval.

Alpha7 closes the installation and diagnosis gap that allowed the effective unit to differ
silently from the newly installed vendor unit.

## Implemented scope

- Added one shared bounded systemd unit/drop-in parser used by the installer helper and
  Doctor.
- Implemented correct unit-directory precedence and same-basename drop-in masking across
  `/lib`, `/usr/lib`, `/usr/local/lib`, `/run`, and `/etc`.
- Bounded parsing to 64 KiB per line and 10,000 lines per file.
- Recognized only exact historical Rescue `ExecStart` command forms as safely migratable.
- Backed up recognized legacy drop-ins to timestamped non-`.conf` files.
- Atomically removed only `ExecStart` directives while preserving comments and unrelated
  administrator hardening in the same file.
- Made migration idempotent.
- Rejected unknown commands, wrappers, unreadable files, symlinks, non-regular files, and
  lifecycle-conflicting administrator units without modifying them.
- Hardened real-host `sudo make install` with preflight before copying, safe migration,
  `daemon-reload`, socket activation, effective `systemctl show` command verification,
  active-socket verification, and an at-rest inactive-service requirement.
- Kept `DESTDIR` staging host-safe and configuration-preserving.
- Added read-only `make verify-install` and explicit `make repair-systemd` targets.
- Added Doctor diagnostics that name the exact effective conflicting file and missing
  lifecycle requirement.
- Reduced the packaged service command to the stable collector binary and
  `--idle-exit-ms 1000`; ordinary collector settings retain built-in/configuration paths.

## Compatibility and security boundary

Collector protocol v11 (`RSCA`), collector snapshot v8, process-event v4, network-event
v3, archive v1, baseline v2, observation v1, Evidence segment v3, evidence-index v1,
watch descriptor v1, and RWS1 v1 remain unchanged. Both installed binaries must still
match.

Alpha7 adds no sensor, collector field, privileged collection behavior, finding, score,
correlation rule, remediation path, raw-memory access, archive/evidence semantic, or
Finalized Investigation semantic. The privileged collector remains read-only, bounded,
peer-credential validating, shell-free, external-process-free, and key-free. The
unprivileged installer helper edits only explicitly selected systemd metadata during a
root-authorized installation or repair.

## Build and unit validation

Observed before packaging:

- strict fatal-warning GCC C++17 build of `rescue`, `rescue-collector`, and the installer
  helper;
- strict fatal-warning Clang 17 build;
- all 25 unit suites under GCC;
- all 25 unit suites under Clang 17;
- all 25 unit suites under Clang AddressSanitizer, LeakSanitizer, and
  UndefinedBehaviorSanitizer during the full pre-freeze matrix;
- final post-precedence-change ASan/LeakSanitizer/UBSan reruns of the systemd-integrity
  unit, migration integration, and Doctor integration; and
- privileged-boundary audit confirming no shell or external-process execution in
  collector code.

Grouped compiler/test invocations that reached the runner command ceiling were not
credited. Compilation was continued or affected constituents were run independently.
No compiler or sanitizer diagnostic was observed.

## Systemd integrity validation

Deterministic fixtures proved:

- exact known Alpha6a-era legacy commands are recognized;
- a recognized override receives a timestamped backup and loses only its `ExecStart`
  directives;
- comments and unrelated hardening survive byte-for-byte except for removed command
  lines;
- a second migration is idempotent and creates no additional backup;
- an unknown wrapper or collector command fails preflight and remains unmodified;
- symlinked, non-regular, unreadable, oversized, and malformed inputs fail closed;
- higher-precedence same-basename drop-ins mask lower-precedence files correctly;
- full administrator replacement units are diagnosed and never silently overwritten;
- Doctor names the effective conflicting path and required missing lifecycle option; and
- the valid packaged lifecycle passes both helper and Doctor verification.

The staged-install contract proved that `DESTDIR` installation never reads or mutates host
systemd state, preserves an existing `/etc/rescue/rescue.conf`, and installs the rendered
service/socket units and both binaries.

## Normal integration validation

Observed passes under the final GCC source tree:

- pseudo-terminal controls, HTML report generation, archive inspect/query/verify, and
  signed-baseline workflow;
- periodic evidence rotation and chain verification;
- reviewed baseline diff/update with unsigned output;
- collector protocol-v11 integration;
- watch-lease idle exit and socket reactivation;
- fragmented 959,491-byte collector response across 20 packets;
- Doctor pass/warn/fail behavior and Alpha7 effective-unit diagnostics;
- collector restart, lease reacquisition, cursor reset, and safe session
  resynchronization;
- persistent detach, exact-ID resume, report, stop/finalize, and collector release;
- executable-memory live fixtures;
- live and finalized process investigation;
- the 100,005-record rotating-evidence gate split exactly 50,000 / 50,000 / 5 with zero
  omissions;
- bounded unattended soak;
- package contract, staged installation/configuration preservation, and systemd unit
  validation; and
- privileged-boundary audit.

One grouped command reached the runner ceiling as the live executable-memory fixture
started. It was not credited; test-owned processes were cleaned up and that fixture plus
every unfinished constituent passed independently.

## Clang and sanitizer integration validation

The independent Clang 17 normal matrix passed all 25 suites and every runtime constituent.
The full Clang ASan/LeakSanitizer/UBSan matrix passed all 25 suites and:

- terminal/report/archive;
- evidence rotation;
- baseline review/update;
- collector protocol;
- idle exit/reactivation and restart lease reacquisition;
- fragmented transport;
- Doctor and systemd migration;
- persistent detach/resume/finalization;
- executable-memory fixtures;
- live/finalized investigation;
- 100,005-record evidence rotation; and
- bounded soak.

After the final drop-in-precedence hardening, the affected parser, migration, and Doctor
paths were rebuilt and rerun under Clang ASan/LeakSanitizer/UBSan. No sanitizer diagnostic
was observed.

## Backward verification

The Alpha7 binary verified the real owner Watch 26 Alpha5 qualification bundle:

- finalized schema-v1 archive;
- 3 segments;
- 459 contiguous observations, sequences 1–459;
- valid segment hashes, gzip streams, manifest metadata, and private modes;
- unsigned evidence index internally valid with 444 records, sequences 1–444, zero
  omissions, and exact HTML report binding;
- exact finalized identity PID 940 / start-time 1244 reconstructed with three archived
  DNS socket contexts; and
- wrong start-time identity rejected.

## Package and exact-archive validation

The final package set contains 187 regular source files including root `SHA256SUMS`, 14
source subdirectories, and an internal manifest covering the other 186 files. ZIP and
tar.gz contain the same normalized regular-file/directory tree and per-file hashes, no
symlinks or special entries, and no binaries, object files, generated sessions, private
keys, external compatibility shim, or `RESTORE.md`.

The exact delivered ZIP was freshly extracted and passed all 186 internal hashes, strict
GCC rebuild, both version checks, all 25 unit suites, the complete normal integration
matrix, Alpha7 migration/Doctor fixtures, collector lifecycle and restart gates, package
and staged-install contracts, privileged-boundary audit, rendered systemd-unit
verification, the 100,005-record evidence gate, and Watch 26 backward
archive/evidence/finalized-investigation verification. The exact delivered tar.gz
independently passed every internal hash and ZIP/tar tree parity check.

## Qualification status

Alpha7 is immutable after delivery and remains unapproved. Alpha6a remains the only
owner-approved canonical release. Promotion requires owner field proof of known-legacy
migration with preserved hardening and backup, idempotent reinstall, fail-closed unknown
override handling, exact Doctor diagnostics, and unchanged start/detach/resume/finalize
collector lifecycle.
