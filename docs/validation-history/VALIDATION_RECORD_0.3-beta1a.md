# Rescue 0.3-beta1a validation record

**Release:** Rescue 0.3-beta1a — Runtime Directory Permissions Hotfix  
**Parent:** exact owner-approved Rescue 0.3-alpha9 source archive  
**Reference-only predecessor:** immutable unapproved Rescue 0.3-beta1  
**Date:** 2026-08-10  
**Status:** source and preliminary exact-package validation complete; record frozen for final delivery-byte gate

## Field defect and root cause

Owner Beta1 field preflight reproduced `Permission denied` connecting to
`/run/rescue/collector.sock`. `id` confirmed current-user membership in `rescue`, while `namei` and
`stat` confirmed `/run/rescue` was `root:root 0750`. The socket path therefore could not be traversed
by the intended group. The owner applied the temporary workaround `chown root:rescue /run/rescue`
with mode `0750` and confirmed Rescue worked afterward.

## Scope assertions

- Beta1a is derived only from exact approved Alpha9.
- Beta1's reviewed stabilization-only version/docs/test delta is reapplied as reference material;
  unapproved Beta1 is not used as a parent.
- New behavior is limited to tmpfiles-based runtime-directory ownership, install/repair/verify
  enforcement, Doctor runtime DAC diagnostics, and regressions for the field defect.
- No collector protocol, persistent schema, detector/correlation/scoring policy, remediation, or
  privileged collection behavior changes.

## Parent provenance observed before first edit

- Alpha9 tar.gz SHA-256 matched
  `c6c2be5255771365dca1a531386257a56f5ddcae98bf73120cb8ed1ac4e007af`.
- All 190 Alpha9 internal manifest entries verified.
- Untouched Alpha9 rebuilt under fatal warnings with only the external runner ncurses compatibility
  header because the environment lacks ncurses development headers.
- All 25 untouched-parent unit suites passed before Beta1/Beta1a changes were reapplied.

## New regression coverage observed

- `test-beta-stability-contract` requires:
  - `DirectoryMode=0750`;
  - socket activation ordered after `systemd-tmpfiles-setup.service`; and
  - `d /run/rescue 0750 root rescue -` in the packaged tmpfiles rule.
- `integration_doctor.py` accepts correct runtime-directory/socket metadata and rejects an incorrect
  runtime-directory fixture with an explicit runtime-directory failure.
- `integration_tmpfiles_runtime.py` starts from fake-root `/run/rescue = root:root 0750`, executes
  the real `systemd-tmpfiles`, verifies repair to root:rescue `0750`, and verifies idempotence.
- staged install ships `/usr/lib/tmpfiles.d/rescue.conf` and preserves existing Rescue config.

## GCC normal validation observed so far

- Fatal-warning GCC build passed.
- All 26 unit suites passed.
- Systemd integrity and migration integration passed.
- Runtime tmpfiles field regression passed.
- Doctor integration passed.
- Privileged-boundary audit passed.
- Terminal/report/archive integration passed.
- Periodic Evidence rotation passed.
- Baseline review/update integration passed.
- Collector protocol v11 integration passed.
- Watch-lease idle exit/reactivation passed.
- Fragmented transport passed: 948,154 bytes across 20 packets.
- Collector restart/resynchronization passed.
- Persistent detach/exact-ID resume passed.
- Executable-memory live integration passed independently after a grouped runner ceiling.
- Process Investigation integration passed independently.
- 100,005-record rotating Evidence checkpoint passed.
- Bounded unattended soak passed for 15 seconds.
- Staged installation/config preservation including the tmpfiles rule passed.

One grouped normal command reached the runner ceiling after collector restart and persistent resume;
no unfinished constituent was credited. Memory, Investigation, large-evidence, and soak were rerun
independently as required.

## Clang 17 normal validation observed

- Fatal-warning Clang 17 build passed with only the external runner ncurses compatibility header.
- All 26 unit suites passed in a standalone complete execution after an earlier compile+test runner
  ceiling interrupted the first aggregate.
- Systemd migration and the real tmpfiles field regression passed.
- Terminal/report/archive, periodic Evidence, and baseline review/update passed.
- Collector protocol v11, watch-lease idle exit/reactivation, Doctor, and restart/resynchronization
  passed.
- Fragmented transport passed: 949,571 bytes across 20 packets.
- Persistent detach/exact-ID resume passed.
- Executable-memory and Investigation passed independently after a grouped tail reached the runner
  ceiling.
- 100,005-record rotating Evidence checkpoint passed.
- 15-second bounded soak passed independently after the grouped tail ceiling.

## Clang ASan / LeakSanitizer / UBSan observed

- All 26 unit suites passed under Clang AddressSanitizer, LeakSanitizer, and
  UndefinedBehaviorSanitizer.
- Sanitized systemd migration, real tmpfiles repair/idempotence, terminal/report/archive, periodic
  Evidence, baseline, collector protocol/lifecycle, Doctor, and collector restart passed.
- Sanitized fragmented transport passed: 959,263 bytes across 20 packets.
- Sanitized persistent detach/exact-ID resume passed.
- Sanitized executable-memory and Investigation passed independently after the grouped tail reached
  the runner ceiling.
- Sanitized 100,005-record Evidence and 15-second soak passed independently.
- No ASan, LeakSanitizer, or UBSan diagnostic was observed.

Runner-ceiling invocations were never credited as complete passes; every unfinished constituent was
rerun independently.

## Backward field artifacts

Using the Beta1a sanitizer-validated binary:

### Watch 26

- Input bundle SHA-256: `3b08b77b8726d350fcab6bed4453bf9989a44ce7835b0d9d8ed700bea6bb9fcb`.
- Finalized archive verified: 459 contiguous observations across 3 segments, sequences 1-459.
- Unsigned evidence index verified: 444 records, sequences 1-444, zero omissions, report binding
  verified.
- Strict `archive query` validated all 3 canonical headers and contiguous coverage.
- Finalized Investigation reconstructed PID 940 / start-time 1244 (`systemd-resolved`) and archived
  DNS contexts.

### Watch 27

- Input bundle SHA-256: `88b34b7e1a0a2281e99b9ed0cdce235ec1b06781402264d911b5a1861ea8cd44`.
- Finalized archive verified: 36,144 contiguous observations across 8 segments, sequences 1-36,144.
- Unsigned evidence index verified: 36,142 records, sequences 1-36,142, zero omissions, report
  binding verified.
- Strict `archive query` validated all 8 canonical headers and contiguous coverage.
- Finalized Investigation reconstructed Firefox PID 4148 / start-time 3483 and archived network
  contexts.

## Systemd/package pre-freeze checks

- Package contract passed with both Beta1 historical and Beta1a current records present.
- Rendered service/socket units passed `systemd-analyze verify` when rendered against the actual
  built collector path.
- Staged installation ships `/usr/lib/tmpfiles.d/rescue.conf`, preserves existing Rescue config,
  and does not mutate host systemd or `/run`.
- Privileged-boundary audit passed; collector code remains shell-free and external-process-free.

## Preliminary deterministic package and exact-package validation

- Frozen tree shape: 198 regular files and 15 source subdirectories.
- Root `SHA256SUMS` covers all 197 non-manifest regular files.
- Two independently generated preliminary ZIPs were byte-identical; two independently generated
  preliminary tar.gz archives were byte-identical.
- ZIP and tar each contained 214 entries: 198 regular files plus 16 directory entries including the
  release root.
- ZIP/tar stored names, regular-file hashes, and permission modes matched exactly with zero
  differences.
- Both extracted formats verified 197/197 internal manifest entries.
- `RESTORE.md`, private `HARDEN.md`, build products, release binaries, symlinks, and special files
  were absent.
- A freshly extracted preliminary ZIP rebuilt under fatal-warning GCC and both binaries reported
  `Rescue 0.3-beta1a`.
- All 26 unit suites passed from the preliminary packaged bytes.
- Preliminary exact-package runtime/install/security gates passed: systemd integrity/migration, real
  tmpfiles repair/idempotence, Doctor, privileged-boundary audit, package contract, staged install
  with tmpfiles/config preservation, terminal/report/archive, Evidence, baseline, collector
  protocol/lifecycle, fragmentation, restart, persistent resume, executable-memory, Investigation,
  100,005-record Evidence, and 15-second soak.
- Preliminary exact-package fragmented transport passed: 963,903 bytes across 20 packets.
- One grouped preliminary tail reached the runner ceiling after persistent resume; memory,
  Investigation, 100,005-record Evidence, and soak were rerun independently and passed. The timeout
  was not credited.
- Rendered preliminary package service/socket units passed `systemd-analyze verify` against the
  packaged collector binary.
- Preliminary packaged Beta1a reverified Watch 26 and Watch 27 archive/evidence/query/finalized-
  investigation compatibility with the same counts and identities recorded above.

## Final delivery-byte rule

This validation record is now frozen. Delivery archives must be regenerated deterministically from
this exact source tree and fresh internal manifest. The final ZIP/tar must repeat reproducibility,
parity, and internal-manifest checks. A fresh extraction of the **final delivered ZIP bytes** must
then repeat the complete normal rebuild/unit/runtime/install/security/backward-compatibility gate.
If any constituent fails or is interrupted without an independent rerun, the archives must not be
delivered. No file inside the release archive may change after that final gate; any later defect
requires a new immutable version.
