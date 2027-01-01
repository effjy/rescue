# Rescue 0.5.7 Validation Record

**Candidate:** Rescue 0.5.7 — Provenance-Bound Proof Capsules v1  
**Parent:** exact OWNER-APPROVED Rescue 0.5.6  
**Status:** focused validation and deterministic package qualification complete; candidate semantics frozen; OWNER FIELD APPROVAL PENDING

## Scope / invariant

A Proof Capsule about an exact execution principal must identify the exact observed Execution
Provenance Epoch that covers the complete claim interval, or explicitly record that epoch binding is
unavailable.

0.5.7 advances the current Proof Capsule writer from schema v2 to v3. Historical v1/v2 source replay
remains canonical. Execution Provenance Epoch remains schema v2; the new
`execution-provenance-epoch-relation-checkpoint-v1` is an additive report-time archival witness.
Collector protocol remains v12/network-event v4. No privileged collector, dependency, sensor,
authorization, enforcement, archive/Evidence schema, or claim-derivation expansion is introduced.

## Implemented semantics

- `ExecutionProvenanceEpochRecord` retains an observer-start sequence boundary for the current epoch
  version. New/rotated epochs reset it; unchanged epochs preserve it.
- Operator report/checkpoint generation archives one bounded per-principal relation checkpoint before
  the aggregate epoch checkpoint/Evidence seal.
- Every schema-v3 Proof Capsule serializes exactly one `principal-provenance-epoch` record.
- A v3 binding is exact only when a matching checkpoint at/after claim end proves the same observed
  epoch began no later than claim start and the epoch is not indeterminate.
- Missing/pre-witness historical evidence, a later epoch boundary, or indeterminate epoch yields
  explicit `binding=unavailable`; no retroactive continuity inference is performed.
- A bound record preserves epoch state/condition separately. Degraded/divergent does not become trust,
  benignity, authorization, causality, or complete-history proof.
- Historical schema-v1/v2 structural/source replay remains supported without injected v3 context.

## Credited validation

- Strict GCC C++17 compile under unchanged `-Wall -Wextra -Wpedantic -Wconversion -Wshadow -Werror`
  for changed Proof Capsule, Execution Provenance Epoch, app-scans and coverage-command objects: PASS.
- `test-proof-capsule`: PASS, including v3 bound/unavailable cases, historical v1/v2 replay, and
  structurally invalid recomputed-hash v3 rejection.
- `test-execution-provenance-epoch`: PASS, including observer-start preservation and reset on a
  defining epoch transition.
- `test-beta-stability-contract`: PASS with current Proof Capsule v3/historical v1/v2 constants and
  relation-checkpoint witness/schema contract.
- Main `rescue` binary: PASS in reviewer environment using an external validation-only ncurses header
  plus host runtime DSOs and PipeWire fallback path; no validation shim is packaged.
- `tests/integration_proof_capsule.py`: PASS. Historical/pre-witness fixture produces a valid v3
  capsule with explicit provenance-epoch binding `UNAVAILABLE`, while existing source replay remains
  valid.
- Full inherited GCC C++ unit matrix on the versioned tree: **38/38 PASS**. The completed credited
  run used only an external validation-only ncurses header plus the host's existing ncurses/tinfo
  runtime DSOs because the reviewer container lacks ncurses development files. No shim is packaged.
- `tests/integration_terminal.py`: PASS after the release-specific report heading fixture was advanced
  to0.5.7; terminal/report and signed-baseline behavior remain healthy.
- Focused ASan+UBSan with leak checking: `test-proof-capsule` PASS and
  `test-execution-provenance-epoch` PASS at O0 with strict warnings.
- `coverage-challenge-fortify-check`: PASS.
- Package contract after validation-history promotion: PASS with one current root record and **42**
  historical validation records.
- Privileged-boundary audit: PASS; source diff against exact approved0.5.6 confirms no collector,
  collector-protocol, process/network-event, or systemd-packaging source change.

## Uncredited / environment incidents so far

- An early direct test-target invocation used an unintended built-in linker rule and failed because the
  reviewer container lacks the ncurses development linker symlink. No product failure and no PASS
  credit from that invocation.
- The first main-binary build without an external validation-only ncurses header failed because the
  reviewer environment lacks `ncurses.h`. No PASS credit.
- Early iterations while completing the external ncurses model (`flushinp`, other ncurses symbols,
  explicit `libtinfo` linkage) are uncredited. Only completed later invocations may be credited.
- The first full inherited matrix reached the release stability contract but failed because that test
  still expected the literal0.5.6 release-check banner. The invocation is uncredited as38/38; the
  release-only assertion was corrected to0.5.7 and the complete matrix was rerun successfully.
- The first post-version terminal/report integration failed only because its fixture still expected the
  literal `Rescue 0.5.6` report heading. That invocation is uncredited; the fixture was corrected and
  the integration reran successfully. Other current integration fixtures with the same release-label
  expectation were updated for0.5.7 but are not claimed as separately rerun unless listed above.


## Preliminary deterministic package qualification

- Clean release tree: **287 regular files including internal `SHA256SUMS`; 286 non-manifest files; 17 directories including archive root; 304 stored entries**.
- Internal preliminary manifest SHA-256: `06dccb053f448685e3b185d1ce8e0571c46d40d92a7e4589e51e65e51c29bd3f`; fresh ZIP extraction verified **286/286** entries.
- Preliminary ZIP A/B byte-identical; SHA-256 `fb18f0518ff6ddf207548d1aefb02f8fdcb9b8c45d2fbf172e67d06d08411aac`; size1,353,840 bytes.
- Preliminary tar.gz A/B byte-identical; SHA-256 `24ac2c617d9e7d16afbf5d36b5f1bcd97b7188bf337f078c8dfaeadbf27f2781`; size1,161,161 bytes.
- ZIP/tar stored path/type/mode/regular-file-SHA parity: exact across **304** entries.
- Exact preliminary ZIP internal manifest, package-check and privileged-boundary audit: PASS.
- Extraction under the reviewer's setgid `/mnt/data` parent can inherit setgid on newly created directories; archive metadata itself is correct and direct ZIP/tar metadata parity is exact. This is an extraction-environment property, not package metadata divergence.
- Preliminary hashes are validation lineage only and are intentionally superseded after this validation-ledger/SAVEPOINT promotion. No source-semantic change is permitted after this point.

## Final freeze state

Implementation and validation semantics are frozen. This validation record and SAVEPOINT are the final
package bookkeeping state. Handoff archives must be rebuilt deterministically from this exact state,
then replayed externally before delivery. Exact final archive hashes belong in the external checksum
file and private RESTORE rather than being back-written into the package and changing its bytes.

## Pending qualification

- Owner native Ubuntu build/watch/report + schema-v3 Proof Capsule export/verification.

Interrupted/time-limited validation is never counted as PASS.

## Release rule

Exact approved0.5.6 remains canonical/immutable until explicit owner field approval of exact0.5.7.
Handed-off0.5.7 bytes freeze. Any defect requires a new explicit version/hotfix from exact approved
0.5.6 plus the reviewed0.5.7 delta; never silently patch/repack candidate bytes. `RESTORE.md` remains
private and must not enter release archives.
