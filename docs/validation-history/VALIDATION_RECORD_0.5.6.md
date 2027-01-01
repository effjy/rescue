# Rescue 0.5.6 Validation Record

**Candidate:** Rescue 0.5.6 — Evidence Integrity Edge-Case Hardening v1  
**Parent:** exact OWNER-APPROVED Rescue 0.5.5c  
**Status:** focused validation complete; preliminary deterministic package qualification complete; candidate semantics frozen; final handoff rebuild pending; OWNER FIELD APPROVAL PENDING

## Review basis

Owner-supplied private `REVIEW.md` (7,029 bytes; SHA-256
`967e97c9f6c7c4e9dcc351a8cfc92e02dfbc60d50a54d1528bc0e7f5372c1c09`) identified six edge
cases in exact approved0.5.5c. Independent source audit confirmed all six before modification,
including exact reproductions for zero-serial sensor relation collapse and delimiter-signature
collision. The review artifact is engineering input and is not packaged.

## Corrections

1. Native PipeWire core/registry/client/node/link listener-registration failures and client/node/link
   proxy-bind failures increment bounded coverage-failure accounting. Graph completion requires both
   synchronization round trips plus zero coverage failures.
2. Missing PipeWire object serials use registry object IDs only as snapshot-local key
   discriminators. Such relations remain indeterminate. Unexpected relation insertion collisions
   force incomplete graph coverage rather than silently losing a relation.
3. Report-capable names use collision-resistant stamps and HTML/Evidence final publication is
   exclusive; existing report/index/segment paths are not silently replaced.
4. Ed25519 generation stages and validates both files. Forced replacement preserves prior regular
   files as sibling backups through commit and restores them on runtime commit/fsync failure.
5. Direct sensor handles validate `/proc/<pid>/stat` start ticks before and after FD enumeration.
   Unstable/mismatched generations remain unresolved, use `start_time_ticks=0`, make direct coverage
   incomplete, and are not associated with a provenance epoch.
6. Unrestricted-string change/fingerprint inputs use shared length-prefixed `rescue-frame-v1`
   encoding in Executable Identity, Temporal Graph, Persistence Coherence, Executable-Memory
   Provenance, Execution Provenance Epoch, and Sensor-to-Principal backend signatures.

Sensor-to-Principal schema advances 1 -> 2. The model/invariant remains observer-only; missing
serials are not promoted to stable identity. Collector protocol remains v12 and network-event v4;
no privileged collector, authorization, enforcement, BPF/LSM, packet/media payload, or key surface
is added.

## Credited focused validation

- Strict GCC C++17 compile of all changed implementation objects under unchanged
  `-Wall -Wextra -Wpedantic -Wconversion -Wshadow -Werror`: PASS in the fallback PipeWire build.
- Focused suites after final version/bookkeeping edits: Sensor-to-Principal, Baseline, Evidence
  Index, Executable Identity, Temporal Graph, Persistence Coherence, Executable-Memory Provenance,
  Execution Provenance Epoch, and release stability contract: PASS.
- Native PipeWire enabled-branch strict compile using an **external validation-only** header model:
  PASS. The model is outside the release tree and must not be packaged.
- Native-observer validation model clean control: backend available, graph synchronized complete,
  zero coverage failures: PASS.
- Eight injected native-observer failures: core listener, registry listener, client/node/link bind,
  and client/node/link listener registration. Every failure kept backend availability observable but
  forced `initialSyncComplete=false`, nonzero bounded coverage-failure accounting, and an operation /
  object-ID reason: PASS.
- Missing-serial relation regression: multiple distinct active relations with zero stable serials
  remain separately retained using object-ID fallback keys while remaining indeterminate; no silent
  count/row collapse: PASS.
- Direct-handle generation fixture: stable inventory/before/after start ticks retain validated exact
  identity; mismatched generation retains unresolved handle evidence, marks coverage incomplete,
  withholds exact start ticks/epoch: PASS.
- Report/Evidence collision regressions: Evidence index second publication to an occupied path fails
  and preserves original index/segment bytes; two terminal sessions into the same report directory
  publish two distinct HTML reports plus two distinct Evidence indexes: PASS.
- Forced key-pair regression: public staging failure under force preserves the old private/public
  bytes; successful forced replacement yields a new matching pair that signs/verifies: PASS.
- Canonical framing regressions: legal delimiter placement cannot collide across executable identity,
  temporal seam, persistence relation, executable-memory mapping list, or epoch candidate fields:
  PASS.
- Full inherited GCC C++ suite matrix: **38/38 PASS** on the final versioned tree. Because the
  reviewer container lacks ncurses development headers, this credited run used an external
  validation-only minimal ncurses header plus the host's existing ncurses/tinfo runtime DSOs. The
  shim is outside the tree and is not packaged.
- Terminal/report + signed-baseline integration (`tests/integration_terminal.py`): PASS on Rescue
  0.5.6.
- Targeted ASan+UBSan + leak-check runs: Sensor-to-Principal, Baseline, Evidence Index, Executable
  Identity, Temporal Graph, Persistence Coherence, Executable-Memory Provenance, and Execution
  Provenance Epoch: PASS.
- `coverage-challenge-fortify-check`: PASS.
- Package contract: PASS before package freeze.
- Privileged-boundary audit: PASS; no shell or external-process execution added to collector code.

## Uncredited / environment incidents

- Direct inherited `make test` could not compile `src/app.cpp` because the reviewer environment has
  ncurses runtime libraries but no `ncurses.h`; no matrix credit from that invocation.
- First two external ncurses-model attempts were intentionally uncredited while the validation-only
  model was completed (`flushinp`, then `cbreak`/`noecho` and explicit `libtinfo` linkage). Only the
  later complete 38/38 invocation is credited.
- A combined optimized ASan+UBSan build exceeded the execution window; no sanitizer credit from that
  invocation. Sanitizer validation was rerun in smaller O0 groups and only those completed runs are
  credited.
- One combined FORTIFY + sanitizer invocation timed out after the FORTIFY compile; no credit was
  inferred from the interrupted command. FORTIFY was rerun standalone and passed.

## Preliminary deterministic package qualification

- Clean release tree: **285 regular files including internal `SHA256SUMS`; 284 non-manifest files; 17 directories including archive root; 302 stored entries**.
- Internal manifest SHA-256: `51e4bdc395b1c2856ef3fdf65c469eba4fc9d67049ac3dd8718d9cb60a13c85d`; fresh ZIP extraction verified **284/284** entries.
- Determinism: preliminary ZIP A/B byte-identical; preliminary tar.gz A/B byte-identical.
- Preliminary ZIP SHA-256: `e8f0c64eb20f58df9615c13ed41920cb6907c57fd1c2d1972cfc81aa206ead27`.
- Preliminary tar.gz SHA-256: `bbca7fb44117d47c23fc663028417e9fd476bc570571124bdc570fb63bd70f3d`.
- ZIP/tar stored path/type/mode/regular-file-SHA parity: exact across **302** entries.
- Exact preliminary ZIP package-check: PASS.
- Exact preliminary ZIP privileged-boundary audit: PASS.
- Preliminary hashes are validation lineage only. They are intentionally discarded after this ledger/SAVEPOINT promotion. Final handoff archives must be rebuilt deterministically from the bookkeeping-promoted tree; implementation/test semantics are unchanged.

## Final freeze state

Implementation and focused validation are complete. No source-semantic change is permitted after this point. Only this validation-record/SAVEPOINT promotion and regenerated internal manifest may differ from the preliminary pair. Final handoff hashes belong in the external checksum file and private RESTORE, not back-written into this package ledger.

## Qualification boundary

0.5.6 is a bounded evidence-integrity hardening release. The native PipeWire branch was compiled and
failure-injected against an external API model because native development headers are absent in the
reviewer container. The owner's Ubuntu host with `libpipewire-0.3-dev` remains the authoritative
native-header field build gate, as with the approved 0.5.5b/0.5.5c lineage.

No claim is made that application-level two-file key replacement is kernel-level crash-atomic; the
implemented contract is staged validation, runtime rollback, prior-pair recovery during commit, and
no intentional mismatched pair on handled failures.

## Release rule

Exact approved0.5.5c remains canonical/immutable until explicit owner field approval of exact0.5.6.
Handed-off0.5.6 bytes freeze. Any field defect requires a new explicit hotfix/version from exact
approved0.5.5c plus the reviewed0.5.6 delta; never silently patch/repack delivered candidate bytes.
`RESTORE.md` remains private and must not enter release archives.
