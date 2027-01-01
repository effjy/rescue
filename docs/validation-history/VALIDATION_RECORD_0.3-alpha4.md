# Validation record — Rescue 0.3-alpha4

## Scope

Rotating Evidence Checkpoints from the exact owner-approved Alpha3a source. Existing
collector/event/archive/baseline/observation/Evidence schemas, sensors, finding policy,
scoring, correlation, investigation, persistent-watch behavior, and privilege boundary
remain unchanged. Alpha4 adds evidence-index schema v1 around unchanged Evidence v3
segments.

## Field basis

Owner Watch 22 ran 10:19:19 with 145,873 contiguous archive observations across 42
segments, no write failure, no storage limit, no collector restart/reconnect, and no real
process/network loss. Its bounded report evidence sidecar retained the final 50,000
records and explicitly omitted 95,849 earlier records while the complete archive remained
valid. This release addresses report evidence coverage only; unrelated identical-content
persistence rewrite scoring remains deferred.

## Implementation and trust boundary

- A report request is archived before `ObservationArchive::sealForCheckpoint()` closes
  the exact current gzip segment.
- The unprivileged report path replays every sealed canonical private archive segment in
  exact sequence order without loading the full session into memory.
- Evidence v3 segments rotate before exceeding 50,000 records and carry continuous record
  and checkpoint anchors.
- Evidence-index v1 binds canonical numbered membership, file hashes, per-segment ranges,
  totals, final checkpoint, report SHA-256, collector identity, and optional Ed25519
  authentication.
- Unsigned verification is explicitly only internal integrity; a public key supplied
  against unsigned evidence is rejected.
- Signed verification requires the public key and validates every segment plus the index.
- Missing, extra, reordered, duplicated, altered, non-private, symlinked, gapped,
  overlapping, report-mismatched, and cross-chain-broken bundles are rejected.
- The collector remains uninvolved and holds no evidence key.

## GCC build and unit results

- Strict fatal-warning GCC C++17 build: passed.
- All 22 unit suites under GCC: passed.
- New evidence-index tests cover unsigned/signed three-segment bundles, supplied-key
  rejection for unsigned evidence, altered/missing/extra/reordered segment rejection,
  report mismatch, evidence-only verification, exact metadata agreement, and index
  signature requirements.
- Option parsing covers signed/unsigned `verify-index`, report override, and explicit
  no-report-check mode.

The validation runner lacks ncurses development headers/linker metadata. As in prior
releases, build validation uses an external minimal compatibility declaration and the
installed versioned ncurses/tinfo runtime libraries. This material is outside the source
tree and must not be packaged.

## Long-session stress gate

A dedicated release test used one active archive:

1. append sequences 1–5, seal, write and verify a first five-record report bundle;
2. continue the same archive through sequence 100,005;
3. seal and write a second report using the production 50,000-record bound;
4. require exactly three segments sized 50,000 / 50,000 / 5;
5. require exact sequence ranges 1–50,000 / 50,001–100,000 / 100,001–100,005;
6. require total records 100,005, omitted records 0, and valid cross-segment continuity;
7. reverify the earlier five-record bundle after archive growth.

Result: passed.

## Normal integration results observed before package freeze

Passed under GCC:

- pseudo-terminal dashboard, report/archive, signed baseline, and segmented unsigned and
  signed report evidence verification;
- existing periodic Evidence v3 rotation and chain verification;
- baseline diff/review/update;
- collector protocol v10 / snapshot v8;
- fragmented ~950 KiB collector response across 20 packets;
- Doctor;
- collector restart/session resynchronization;
- persistent detach/list/exact-ID resume and detach-input boundary regression;
- live anonymous W+X, executable `memfd`, and deleted-file mapping fixture;
- live/current/exact-identity/active-watch investigation;
- 100,005-record segmented evidence stress test;
- bounded 15-second soak;
- privileged-boundary audit.

A grouped normal command reached its outer deadline during watch-resume and another did
so at soak. Neither unfinished invocation was credited. Only isolated temporary fixtures
were removed; watch-resume and soak then passed standalone.

## Independent compiler and sanitizer results

Clang 17 passed the strict fatal-warning build, all 22 unit suites, the 100,005-record
stress gate, every runtime integration listed above, package contract, staged
installation/config preservation, the privileged-boundary audit, and backward
verification of the approved Watch 22 archive and its unsigned Evidence v3 sidecar.
The runner's external ncurses compatibility declaration initially used unsigned
attribute constants inconsistent with the real integer-compatible API expression; only
that external non-packaged shim was corrected before the clean Clang build continued.

ASan, LeakSanitizer, and UBSan passed the complete build, all 22 unit suites, the
100,005-record evidence-index stress gate, and every integration constituent. The
combined sanitizer compilation reached the runner command ceiling while compiling large
translation units without a diagnostic; the same partial build was continued to
completion rather than restarted. The persistent-resume wrapper also outlived one tool
call because a test watch retained its redirected output descriptor; its isolated fixture
was cleaned and the unchanged standalone test printed a clean pass.

One sanitizer live-memory run did not observe the deleted-file mapping before report
generation and failed its expected-content assertion. That run was recorded as a failure,
not a pass. The unchanged standalone live-memory fixture was immediately rerun and passed
with anonymous W+X, executable `memfd`, and deleted-file signals all present and with no
sanitizer diagnostic.

## Backward compatibility observed before package freeze

Using unchanged Watch 22 artifact bytes copied only to private test permissions, Alpha4
verified:

- the Alpha3a archive: 42 segments, 145,873 observations, exact sequence coverage
  1–145,873, 7,759,096 compressed bytes, 89,000,158 uncompressed bytes, valid;
- the old unsigned Evidence v3 sidecar: 50,000 records, report SHA-256 binding valid,
  explicitly `UNSIGNED/INTERNALLY VALID`.

## Final pre-package results

After all source and documentation changes, a fresh fortified GCC rebuild passed all 22
unit suites and every normal integration constituent. The 100,005-record test again
produced exact 50,000 / 50,000 / 5 segmentation with no omission. Package contract,
staged installation/config preservation, privilege audit, and backward Watch 22 archive
and Evidence v3 verification passed again. A grouped command reached its outer deadline
only after memory, investigation, and the large evidence test had completed while soak
remained unfinished; that soak invocation received no credit, its isolated fixture was
removed, and the unchanged soak test passed standalone.

## Remaining mandatory post-freeze gates

- clean internal manifest;
- deterministic ZIP/tar path/hash/mode parity;
- complete exact-final-ZIP rebuild and runtime matrix.

Post-freeze package results and immutable external package checksums belong in the
separate private recovery file and delivery note because editing this in-archive record
after exact-package testing would alter the tested bytes.
