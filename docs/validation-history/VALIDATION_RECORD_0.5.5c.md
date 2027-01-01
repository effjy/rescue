# Rescue 0.5.5c Validation Record

**Candidate:** Rescue 0.5.5c — Epoch Local Memory-Coverage Hotfix  
**Parent:** exact OWNER-APPROVED Rescue 0.5.5b  
**Status:** focused validation complete; deterministic package qualification complete; candidate semantics frozen; OWNER FIELD APPROVAL PENDING

## Defect reproduced from long owner watch

Approved 0.5.5b long-run field artifact `watch-0.5.5b.tar.gz` (private, never packaged) ran about
3.52 hours and preserved 59,983 contiguous observations with zero archive write failures and healthy
collector/loss/Evidence state. Final epoch accounting contained 8,638 transitions across 309 revised
principals; 8,634 were attributed to `memory-coverage`. Source review confirmed every epoch candidate
copied `ExecutableMemoryProvenanceSnapshot::memoryCoverageComplete`, a whole-inventory bit, into its
fingerprint/state. A transient unrelated unreadable `/proc/<pid>/maps` therefore rotated otherwise
unchanged exact principals and rotated them again when global inventory completeness recovered.

## Correction

- Execution Provenance Epoch schema advances from v1 to v2.
- Global memory-inventory completeness remains visible as context but is excluded from epoch
  fingerprint/rotation semantics.
- `memory_coverage_complete` now represents relation-local evaluability of an observed suspicious
  executable-memory relation.
- `memory_coverage_scope=relation_local_observed_state_not_global_absence` makes the scope explicit.
- `global_memory_inventory_complete` preserves the whole-inventory state as context only.
- When no suspicious relation is observed, no memory-absence claim is made.
- Existing exact executable-identity indeterminacy and retained-memory-provenance indeterminacy
  continue to fail closed.
- Relation-local process security-context degradation/recovery still rotates epochs and allocates
  fresh IDs; old IDs never resurrect.
- No PipeWire/Sensor-to-Principal, collector protocol, privilege, scoring, authorization,
  enforcement, archive, Evidence, or installer semantic change.

## Focused regression

`tests/test_execution_provenance_epoch.cpp` now proves:

1. coherent exact principal + complete global inventory -> bound;
2. toggling only global inventory complete -> incomplete produces zero transitions and preserves the
   exact epoch ID;
3. global inventory restoration likewise produces zero transition;
4. a retained locally coherent suspicious-memory relation remains stable while global inventory is
   incomplete;
5. relation-local context degradation still emits `became-degraded` and restoration emits
   `coverage-restored`, allocating fresh epochs;
6. positive executable-object/memory-provenance changes and indeterminate/reestablished behavior
   remain inherited in the same suite.

## Credited validation

- Strict GCC C++17 compile of changed `execution_provenance_epoch.cpp` and `app_scans.cpp`: PASS under
  unchanged `-Wall -Wextra -Wpedantic -Wconversion -Wshadow -Werror` policy.
- Focused Execution Provenance Epoch suite: PASS.
- Package contract: PASS after the expected validation-history count changed 39 -> 40 and the new
  0.5.5c design/validation files were added.
- Privileged-boundary audit: PASS; no collector shell/external-process execution introduced.
- Inherited C++ suite matrix: **38/38 PASS** under GCC on the unchanged corrected tree using the
  reviewer-only ncurses header/runtime-library workaround. The workaround is external and must not
  enter release archives.
- 0.5.5b PipeWire optional-build/system-header behavior is untouched by this hotfix; no native
  PipeWire source/Makefile semantic change is made in 0.5.5c.

## Uncredited / environment incidents

- Reviewer environment still lacks native ncurses development headers/unversioned linker symlink.
  A direct `make test` stopped at missing `ncurses.h`; no full-suite credit from that invocation.
- First reviewer-shim all-suite invocation hit the execution ceiling during compilation; no matrix
  credit.
- Initial minimal ncurses shim lacked `has_colors`/`touchwin`; that compile stopped and received no
  matrix credit. The external shim was completed; it is not packaged.
- A later suite run reached the stability-contract test and correctly failed because its release
  expectation still named 0.5.5b. The test contract was updated to 0.5.5c; only the subsequent
  complete 38/38 run is credited.
- First real memory-map integration invocation used an invalid `--rescue` CLI form; no product
  credit. Correct positional invocation then exposed stale test report text expecting 0.5.5b; that
  inherited test expectation was updated. A subsequent fixture run exceeded the tool window and
  left its child watch; only that exact interrupted fixture was cleaned up. No 0.5.5c live-integration
  PASS is claimed from these attempts.

## Qualification boundary

This is a focused correction of the newly observed long-run noise defect. The new delta is directly
covered by deterministic unit semantics and the full inherited C++ suite matrix. Positive real-Linux
principal-change epoch rotation remains inherited from approved 0.5.5b qualification; 0.5.5c does
not claim a new live-cycle qualification run in the reviewer container.

Owner field qualification should specifically verify that a longer normal watch no longer produces
hundreds of unrelated epoch rotations when global executable-memory inventory temporarily reports an
unreadable process, while real principal/context changes remain visible.

## Release rule

Exact approved Rescue0.5.5b remains canonical/immutable until explicit owner approval of exact
0.5.5c. Any defect in a handed-off 0.5.5c candidate requires a new explicit hotfix; never silently
patch/repack delivered bytes. `RESTORE.md` remains private and must not enter release archives.

## Preliminary deterministic package qualification

- Clean release tree: 283 regular files including internal `SHA256SUMS`; 282 non-manifest files;
  17 directories including archive root; no symlinks/build residue/private RESTORE.
- Internal manifest: 282/282 verified from a fresh ZIP extraction.
- Deterministic preliminary pair: ZIP A/B byte-identical; tar.gz A/B byte-identical.
- ZIP/tar stored path/type/mode/regular-file-SHA parity: exact across 300 stored entries.
- Preliminary hashes are validation lineage only and are discarded after this ledger promotion:
  ZIP `ff859d9ad5ca25f95792a6ccc309da83d1f2c5237baf119eed39761830c3f436`;
  tar.gz `36a65797b50b9f8b6240b080d2be339c82fcd0ffb3a3dc5ddedbbc71d973ffe3`.
- Final handoff archives are rebuilt deterministically after this validation-record/SAVEPOINT
  promotion. Implementation/test/config semantics remain unchanged; only release bookkeeping plus
  regenerated internal manifest differ from the preliminary pair.

## Final freeze state

Focused validation and preliminary package qualification are complete. Candidate source semantics are
frozen. Final handoff package hashes belong in the external checksum file and private RESTORE rather
than being back-written into this package ledger.
