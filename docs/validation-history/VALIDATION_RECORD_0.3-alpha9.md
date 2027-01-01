# Rescue 0.3-alpha9 validation record

**Release:** Rescue 0.3-alpha9 — Integrity Hardening  
**Parent:** exact owner-approved Rescue 0.3-alpha8 source archive  
**Date:** 2026-08-08  
**Status:** fully validated immutable release candidate; owner field qualification pending

## Scope assertions

- All six owner-supplied `HARDEN.md` findings are addressed in the bounded unprivileged paths.
- Evidence schema remains v3; archive schema remains v1; collector protocol remains v11.
- Existing valid evidence/archive artifacts are backward compatible.
- No collector privilege, sensor, score, remediation, raw-memory, or signing-key change.

## Parent provenance observed before first edit

- Alpha8 tar.gz SHA-256 matched the approved package checksum
  `806ec0c2d5bcab032c330f85f7b23328bbea5f172d01e66c8b2bfdd7d52085c4`.
- All 188 parent internal manifest entries verified.
- The untouched parent rebuilt with fatal warnings using only an external ncurses compatibility
  header/runtime-library bridge because this runner lacks ncurses development headers.
- All 25 untouched-parent unit suites passed.
- The privileged-boundary audit passed.

## Focused hardening observations already completed

Observed PASS before broad release validation:

- valid signed Evidence v3 remains verifiable;
- trailing record, second checkpoint, blank line, and arbitrary non-JSON suffix are rejected by
  standalone and chain verification;
- an intermediate outer sequence changed while preserving the hash-chained observation is rejected;
- explicit evidence file-size, line-size, and record-count limits are enforced;
- FIFO/non-regular evidence input is rejected without blocking;
- evidence-index verification applies pre-allocation/pre-hash size bounds and the hardened segment
  verifier;
- suspicious-path network correlation requires exact PID plus start-time identity;
- archive query rejects malformed/missing headers and noncanonical segment names;
- failed archive query does not publish a partial output;
- existing/symlink query output is not followed or overwritten;
- mode `0600` query output is preserved even under a permissive umask; and
- the expanded terminal/archive-query integration passes.

## Complete source validation observed

### GCC normal

- Strict fatal-warning GCC build passed.
- Both binaries reported `Rescue 0.3-alpha9`.
- All 25 unit suites passed.
- Complete runtime matrix passed: systemd-upgrade migration, terminal/report/archive, evidence
  rotation, baseline review/update, collector protocol v11, watch-lease idle exit/reactivation,
  fragmented transport, Doctor, collector restart/resynchronization, persistent detach/exact-ID
  resume, live executable-memory fixtures, Investigation, 100,005-record rotating evidence, and a
  bounded 15-second soak.
- Fragmented-transport normal GCC observation: 950,595 bytes across 20 packets.
- `install-check`, configuration preservation, `package-check`, and privileged-boundary audit passed.

### Clang 17 normal

- Fatal-warning Clang 17 build passed after correcting only the external ncurses compatibility shim
  used by this runner; no Rescue warning was disabled or source file changed for that environment.
- All 25 unit suites passed.
- The same complete normal runtime constituent set passed independently under Clang.
- Fragmented-transport Clang observation: 955,131 bytes across 20 packets.
- Grouped commands that reached the runner ceiling were not credited; unfinished constituents were
  rerun independently and passed.

### Clang sanitizers

- All 25 suites passed under Clang AddressSanitizer, LeakSanitizer, and UndefinedBehaviorSanitizer.
- Sanitized systemd migration, terminal/report/archive, evidence, baseline, collector protocol,
  watch-lease lifecycle, fragmented transport, Doctor, collector restart, persistent resume, live
  executable-memory, Investigation, 100,005-record evidence, and 15-second soak all passed.
- Sanitized fragmented-transport observation: 959,091 bytes across 20 packets.
- No ASan, LeakSanitizer, or UBSan diagnostic was observed.
- One grouped sanitized runtime invocation reached the runner ceiling after restart/resume; the
  unfinished memory and Investigation gates were rerun independently and passed.

### Backward field artifacts

Using the Alpha9 binary:

- Watch 26 archive verified as 459 contiguous observations across 3 segments, sequences 1-459,
  zero archive-write failures; its unsigned evidence index verified 444 records, sequences 1-444,
  zero omissions, with report binding verified.
- Strict Alpha9 `archive query` accepted and validated all three canonical Watch 26 segment headers
  and contiguous sequence coverage.
- Finalized Investigation reconstructed exact historical identity PID 940 / start time 1244 and
  its three archived DNS socket contexts.
- Watch 27 archive verified as 36,144 contiguous observations across 8 segments, sequences 1-36,144;
  its unsigned evidence index verified 36,142 records, sequences 1-36,142, zero omissions, with
  report binding verified.
- Strict Alpha9 `archive query` validated all eight canonical Watch 27 segment headers and complete
  sequence continuity while querying the exact Firefox identity.
- Finalized Investigation reconstructed Firefox PID 4148 / start time 3483 from Watch 27.

## Packaging and exact-archive validation

Observed on the frozen release tree before delivery:

- internal `SHA256SUMS` covers 190 non-manifest regular files and verifies completely;
- source tree contains 191 regular files and 14 source subdirectories;
- two independent ZIP builds were byte-identical and two independent tar.gz builds were
  byte-identical;
- ZIP and tar.gz each contain 206 entries: 191 regular files and 15 directory entries including
  the release root;
- ZIP/tar filename sets, normalized modes, and every regular-file SHA-256 matched exactly;
- neither `RESTORE.md` nor owner-supplied `HARDEN.md` is packaged;
- both independently extracted package formats verified all 190 internal manifest entries; and
- a fresh extraction of the delivered ZIP completed a fatal-warning GCC rebuild, all 25 unit
  suites, the complete normal runtime matrix, 100,005-record evidence, soak, staged install/config
  preservation, package and privileged-boundary audits, and Watch 26/Watch 27 backward
  archive/evidence/query/finalized-investigation verification.

The final immutable package bytes are regenerated from this finalized record and must repeat the
manifest/parity and exact delivered-ZIP gate before handoff; no source or documentation change is
permitted after that final gate.
