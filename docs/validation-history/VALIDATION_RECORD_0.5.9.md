# Rescue 0.5.9 Validation Record — Persistence Surface Coverage Ledger v1

Status: FROZEN CANDIDATE; reviewer qualification, preliminary deterministic package qualification, and exact candidate-source replay complete; final documentation-only handoff rebuild/integrity replay follows; OWNER FIELD APPROVAL PENDING.

Parent: exact OWNER-APPROVED Rescue 0.5.8. Parent tar SHA-256 `9616b3151a83a52882d68dea6f1e0f3f8dcf73f14aabbc54b69477cca479366e`.

Scope is intentionally narrow: typed coverage metadata for persistence surfaces RESCUE already attempts; `persistence-surface-coverage-ledger-v1` report/Evidence presentation; collector protocol v13 and snapshot v9 solely to transport collector-observed access/bounds facts; focused regressions; release bookkeeping. No new persistence mechanism, request type, package dependency, privileged read class, write/remediation/enforcement, shell/external process, fork/exec, private-key, BPF/LSM, ptrace, raw-memory, or sensor capability.

## Semantics under qualification

- Coverage states: `observed`, `supported`, `inaccessible`, `unsupported`, `bounded`, `indeterminate`.
- `observed`: configured surface existed and its supported enumeration completed within bounds.
- `supported`: exact surface is supported but configured path is absent on this host.
- `inaccessible`: permission/unreadable evidence prevents complete evaluation.
- `unsupported`: known surface explicitly outside v1 evaluation; never manufactured merely to populate a count.
- `bounded`: configured inventory/watch bound prevented complete evaluation.
- `indeterminate`: another error prevented reliable classification.
- Privileged inventory coverage and unprivileged inotify watcher coverage are separate planes.
- Concrete inotify watch-install failures become explicit path-level `event-watch-path` rows; the aggregate watcher row separately records watcher-plane completeness.
- `persistence_absence_claimed=false` always.
- `coverage_interpretation=surface_access_evidence_not_persistence_absence` always.
- `negative_claim_prerequisites_complete` is a prerequisite conjunction only, not a universal absence claim.
- Collector protocol v13 / snapshot v9 is an intentional mixed-binary fail-closed barrier. Network-event remains v4 and process-event remains v4.

## Credited validation

- Strict project-warning compile of changed collector/protocol/ledger/app/report surfaces: PASS.
- Focused `test-persistence-surface-coverage`: PASS for all six states, inventory/watcher separation, concrete watcher failures, and fail-closed completeness rollup.
- `test-collector-protocol`: PASS for snapshot-v9 typed persistence-surface coverage round-trip, malformed-state/duplicate rejection, omission counter, and unsupported protocol rejection.
- `test-persistence`: PASS; now asserts surface coverage exists and `(category,path)` identities are unique in a real persistence snapshot.
- Full C++ test matrix after final implementation fixes: **39/39 PASS**. Reviewer environment lacks ncurses development headers, so the completed matrix used an external validation-only ncurses header shim and host runtime libraries. The shim is outside the release tree/package.
- Real v13 `rescue` <-> `rescue-collector` integration: PASS.
- Fragmented collector snapshot integration: PASS; approximately 963 KiB snapshot transported across 20 bounded packets.
- Doctor integration: PASS; live compatibility reported protocol v13 / snapshot v9.
- Pseudo-terminal/signed-baseline report integration: PASS with current `Rescue 0.5.9` report and Persistence Surface Coverage Ledger presentation.
- Collector-mode report integration: PASS with protocol v13 and new coverage section.
- Targeted ASan+UBSan+leak checks: PASS for real persistence scan, collector protocol, and persistence-surface coverage ledger.
- Changed-surface FORTIFY strict compile: PASS for persistence collector, collector protocol, ledger, app scan, and HTML report source.

## Defects caught before freeze

- First v13 collector JSON patch contained malformed punctuation after the new omitted counter. Strict protocol parsing rejected it; corrected before release qualification.
- Real collector integration exposed duplicate coverage identity `/root/.ssh/authorized_keys` / `authorized-keys`: it was historically scanned once in the high-priority static list and redundantly again during root-home expansion. Strict v13 encoding correctly failed rather than emitting ambiguous records. The historical early scan is preserved; only the redundant second scan is skipped. A real-snapshot uniqueness regression was added.
- Real Doctor/protocol integration exposed a stale ping response advertising `snapshot_schema:8`; corrected to snapshot9.
- Current integration fixtures still contained `version 12` report expectations; corrected to v13. These were test-contract staleness, not runtime semantics.
- Current release-contract banner remained 0.5.8 after versioning; corrected. The pre-correction matrix is uncredited as a full-matrix pass.

## Explicitly uncredited/environment-limited attempts

- Initial normal full matrix stopped because reviewer container lacks `<ncurses.h>`; no full-matrix credit.
- First external ncurses shim attempt lacked `flushinp`; no full-matrix credit.
- Next shim attempt lacked additional terminal declarations; no full-matrix credit.
- A clean eligible 39-suite attempt after release-banner correction reached the runner ceiling during compilation; no matrix credit.
- A subsequent completed incremental invocation on the same unchanged tree produced the first 39/39 PASS. After the real v13 duplicate/ping fixes, the complete 39-suite matrix was rerun again and completed 39/39; this later run is the authoritative inherited-matrix credit.
- The first real v13 integration failed snapshot encoding because of the duplicate coverage identity described above; no protocol-integration credit until corrected.
- The first post-duplicate integration set had stale test expectations and stale ping snapshot schema; no complete protocol/Doctor credit until corrected.

## Security / compatibility boundary

Protocol v13 adds persistence coverage precision, not authority. The collector reports only metadata about persistence surfaces it already attempts. It remains root/read-only/bounded/shell-free/external-process-free/fork-exec-free/key-free. Mixed protocol-v12/v13 live binaries are unsupported and rejected; upgrade both `rescue` and `rescue-collector` together. Historical archives/Evidence/baselines retain their own schemas and remain readable.

## Package/freeze status

- Package contract PASS with one current root validation record,44 historical validation records including exact0.5.8, the new design document/test/source/header, VERSION0.5.9, and0.5.9 SAVEPOINT.
- Privileged-boundary audit PASS.
- Preliminary deterministic ZIP A/B byte-identical; preliminary tar.gz A/B byte-identical. Preliminary shape:296 regular files +17 directories =313 stored entries; internal manifest295/295.
- Fresh preliminary ZIP extraction: internal manifest PASS; package-check PASS; privileged-boundary audit PASS.
- Direct ZIP/tar archive metadata+content parity PASS across all313 entries. Python `zipfile.extractall()` does not restore stored Unix modes and `/mnt/data` is setgid, so extracted-tree mode comparison is explicitly not used as archive-parity evidence.
- Preliminary archive hashes are dead validation lineage only and must never be presented as the candidate.
- Source/test semantics are now frozen. Only this validation/SAVEPOINT promotion changes before the final rebuild. Final deterministic handoff archives must be rebuilt once from the promoted tree and replayed from the exact delivered bytes. `RESTORE.md` remains private/outside all archives.

## Exact candidate-source replay

The deterministic post-promotion ZIP/tar pair verified295/295 internal hashes in both archives; direct ZIP/tar metadata+content parity PASS across313 entries; fresh ZIP package-check/audit PASS. From that exact ZIP extraction, the full `rescue` and `rescue-collector` binaries built under the project fatal-warning policy with the external validation-only ncurses shim, the real persistence snapshot/protocol/ledger focused tests PASS, real v13 collector integration PASS, fragmented ~960KiB/20-packet snapshot PASS, and Doctor protocol-v13/snapshot-v9 PASS.

This final documentation promotion changes only SAVEPOINT/validation status wording and the internal SHA256SUMS that covers those bytes. It changes no source or test semantics. Delivered archives are rebuilt deterministically once more and receive a final integrity-only replay (manifest, archive parity, package contract, privileged audit, RESTORE exclusion). The compile/protocol semantic credit is inherited only because every source/test byte is unchanged from the exact archive above.
