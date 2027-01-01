# Rescue 0.3-beta1 validation record

**Release:** Rescue 0.3-beta1 — Stabilization Beta  
**Parent:** exact owner-approved Rescue 0.3-alpha9 source archive  
**Date:** 2026-08-10  
**Status:** fully validated immutable release candidate; owner beta qualification pending

## Scope assertions

- Beta1 is a behavior-preserving stabilization promotion from exact approved Alpha9.
- No runtime `src/` implementation file differs from Alpha9.
- The only public-header runtime-tree difference is `include/rescue/version.hpp` release identity.
- No detector, collector behavior, score, finding policy, remediation, protocol, or persistent schema
  is intentionally changed.
- A new beta stability-contract suite locks current compatibility/security/lifecycle defaults.

## Parent provenance observed before first edit

- Alpha9 tar.gz SHA-256 matched the approved package checksum
  `c6c2be5255771365dca1a531386257a56f5ddcae98bf73120cb8ed1ac4e007af`.
- All 190 Alpha9 parent internal manifest entries verified.
- The untouched Alpha9 parent rebuilt under fatal warnings using only an external ncurses
  compatibility header and installed runtime libraries because this runner lacks ncurses development
  headers.
- All 25 untouched-parent unit suites passed before the first Beta1 edit.

The external compatibility shim is outside the source tree and is not eligible for packaging.

## Beta stability-contract coverage

The new twenty-sixth unit suite verifies:

- release identity `0.3-beta1`;
- collector protocol v11 and collector snapshot v8;
- process v4 and network v3 event/batch schemas;
- archive v1, baseline v2/minimum v1, observation v1, Evidence v3/minimum v1,
  evidence-index v1, watch descriptor v1, and RWS1 v1;
- executable-memory defaults 16,384 global / 512 per process;
- Evidence verification bounds: 512 MiB file, 2 MiB line, 250,000 records;
- 50,000-record report Evidence segment rotation;
- systemd collector command with `--idle-exit-ms 1000`;
- service `NoNewPrivileges`, AF_UNIX/AF_NETLINK restriction, and `MemoryDenyWriteExecute`;
- `/run/rescue/collector.sock`, mode `0660`, rescue group, and socket cleanup behavior.

## Complete source validation observed

### GCC normal

- Fatal-warning GCC build passed.
- Both binaries reported `Rescue 0.3-beta1` through the exact-version fixtures and runtime tests.
- All 26 unit suites passed.
- Systemd migration integration passed.
- Terminal/report/archive integration passed.
- Periodic evidence rotation and chain verification passed.
- Baseline diff/review/update integration passed.
- Collector protocol v11 integration passed.
- Watch-lease idle exit and socket reactivation passed.
- Fragmented transport passed: 950,307 bytes across 20 packets.
- Doctor integration passed.
- Collector restart/session resynchronization passed.
- Persistent detach/exact-ID resume passed.
- Executable-memory live integration passed.
- Process Investigation integration passed.
- 100,005-record rotating Evidence checkpoint passed.
- Bounded unattended soak passed for 15 seconds.
- Package contract, staged installation/config preservation, and privileged-boundary audit passed.

One grouped normal invocation reached the runner ceiling after restart/resume as the memory fixture
began. Nothing after resume from that invocation was credited; the memory and Investigation gates
were cleaned up and rerun independently, and both passed.

### Clang 17 normal

- Fatal-warning Clang 17 build passed with the external runner ncurses compatibility shim only.
- All 26 unit suites passed.
- Complete runtime constituents passed independently: systemd migration, terminal/report/archive,
  evidence, baseline, collector protocol/lifecycle, fragmentation, Doctor, restart, persistent
  resume, memory, Investigation, 100,005-record Evidence, and soak.
- Fragmented transport passed: 950,571 bytes across 20 packets.

A grouped Clang invocation reached the runner ceiling after the 100,005-record gate; the unfinished
15-second soak was rerun independently and passed. The timed-out invocation was not credited as a
complete pass.

### Clang ASan / LeakSanitizer / UBSan

- All 26 unit suites passed under Clang AddressSanitizer, LeakSanitizer, and
  UndefinedBehaviorSanitizer.
- Sanitized systemd migration, terminal/report/archive, evidence, baseline, collector protocol,
  lease lifecycle/reactivation, fragmented transport, Doctor, restart, persistent resume, live
  executable-memory, Investigation, 100,005-record Evidence, and 15-second soak passed.
- Sanitized fragmented transport passed: 955,935 bytes across 20 packets.
- No ASan, LeakSanitizer, or UBSan diagnostic was observed.

## Backward field artifacts

Using the Beta1 normal binary:

### Watch 26

- Finalized archive verified: 459 contiguous observations across 3 segments, sequences 1-459,
  zero archive-write failures.
- Unsigned evidence index verified: 444 records, sequences 1-444, zero omissions, report binding
  verified.
- Strict `archive query` validated all 3 canonical segment headers and complete continuity.
- Finalized Investigation reconstructed PID 940 / start time 1244 (`systemd-resolved`) and its
  three archived DNS socket contexts.

### Watch 27

- Finalized archive verified: 36,144 contiguous observations across 8 segments, sequences
  1-36,144.
- Unsigned evidence index verified: 36,142 records, sequences 1-36,142, zero omissions, report
  binding verified.
- Strict `archive query` validated all 8 canonical segment headers and complete continuity.
- Finalized Investigation reconstructed Firefox PID 4148 / start time 3483 and its archived network
  contexts.

## Package and exact-archive validation

Observed during the deterministic freeze and exact-package gates:

- The frozen source tree contains 194 regular files and 14 source subdirectories.
- Root `SHA256SUMS` covers all 193 non-manifest regular files.
- Deterministic ZIP and tar.gz construction was repeated independently and produced byte-identical
  rebuilds within each format.
- ZIP and tar.gz contain the same 209 entries: 194 regular files plus 15 directory entries, including
  the release root. Stored names, modes, and per-file SHA-256 values match exactly.
- Both extracted formats independently verify all 193 internal manifest entries.
- Build products, the external ncurses compatibility shim, `RESTORE.md`, and private audit material
  are absent from the release packages.
- A freshly extracted packaged ZIP rebuilt under fatal-warning GCC, all 26 unit suites passed, and
  the complete normal runtime/install/security contract passed: systemd migration, terminal/report/
  archive, evidence, baseline, collector protocol/lifecycle, fragmentation, Doctor, restart,
  persistent resume, executable-memory, Investigation, 100,005-record Evidence, soak, package,
  staged-install/config-preservation, and privileged-boundary audit.
- The packaged binary also reverified Watch 26 and Watch 27 archives, evidence indexes, strict
  archive-query continuity, and Finalized Investigation identities.

One grouped exact-package invocation reached the runner ceiling during persistent resume. Nothing
after collector restart from that invocation was credited; the test-owned processes were removed and
persistent resume, executable-memory, and Investigation were rerun independently and passed.

After this record is frozen, the delivery archives are regenerated from the same source tree and the
exact delivered ZIP must repeat this complete normal gate before delivery. If it does not, these
bytes must not be delivered. No release file may change after that final gate; any later defect
requires a new immutable suffix or later beta.
