# Rescue 0.5.9a Validation Record — Persistence Coverage Checkpoint Contract Hotfix

Status: FROZEN CANDIDATE; focused reviewer qualification, deterministic preliminary package qualification, and exact preliminary-package semantic replay complete; final documentation-only rebuild/integrity replay follows; OWNER FIELD APPROVAL PENDING.

Parent: exact OWNER-APPROVED Rescue 0.5.9 — Persistence Surface Coverage Ledger v1. Parent tar.gz SHA-256 `a2a6d376fd6b18515eac76b5d63eb6f417e489bf90d210721a5a2ca5fe568192`.

## Field defect that triggered this slice

Formal 0.5.9 field artifact: `watch-0.5.9.tar.gz`, 313,733 bytes, SHA-256 `aabec25423904b6b6c2b2817e3e8eb37745af789d39320af57590789bd1a1344`.

The field session is independently healthy: producer 0.5.9; finalized; 889 observations with contiguous sequence 1-889; 2 gzip segments / 1 rotation / 0 archive write failures. Evidence index verification is UNSIGNED/INTERNALLY VALID with 887 records, sequences 1-887, zero omissions, report VERIFIED, and final checkpoint `34a68f2f0501b4425631fdafe4b43a56dab4e2fdbb7afffb1085440c0662133f`.

The intended 0.5.9 semantics field-qualified: inventory coverage complete; watcher coverage incomplete; explicit inaccessible watcher rows for `/root`, `/var/lib/apt/lists/partial`, and `/var/spool/cron/crontabs`; `persistence_absence_claimed=false`; existing persistence coherence, socket ownership/object continuity, collector health, and process/network loss accounting healthy.

The aggregate checkpoint nevertheless serialized `negative_claim_complete` while the exact 0.5.9 design and validation contract names `negative_claim_prerequisites_complete`. The internal boolean was already the correct inventory-complete AND watcher-complete conjunction. This is therefore a public machine-readable attribute-name defect, not a coverage-calculation defect.

## Exact correction

- `src/app_scans.cpp`: serialize `negative_claim_prerequisites_complete` instead of `negative_claim_complete`.
- `tests/integration_terminal.py`: query the real generated `persistence-surface-coverage` archive rows; require the aggregate checkpoint, corrected key, and `persistence_absence_claimed=false`; explicitly reject the obsolete key.
- Version/release/documentation/validation bookkeeping only otherwise.

No protocol/schema/privilege/research-semantic expansion is authorized. Collector protocol remains v13; snapshot schema remains v9; network-event/process-event remain v4. The approved collector invariant remains root/read-only/bounded/shell-free/external-process-free/fork-exec-free/key-free.

## Credited reviewer qualification

- Package contract on the working tree: PASS with one current root validation record, 45 historical validation records including exact 0.5.9, the new 0.5.9a design note, and no `RESTORE.md`.
- Privileged-boundary audit: PASS; collector remains shell/external-process free.
- Python syntax check for changed integration test: PASS.
- Strict project-warning compile of changed `src/app_scans.cpp`: PASS.
- Strict full `rescue` + `rescue-collector` build using the same external validation-only ncurses compatibility header approach used during 0.5.9 reviewer qualification: PASS. The shim is outside release bytes.
- Focused `test-persistence-surface-coverage`: PASS.
- Release stability contract test with 0.5.9a version/package expectations: PASS.
- Pseudo-terminal/report/archive/signed-baseline integration: PASS. Runtime archive query proves `negative_claim_prerequisites_complete` is present and the obsolete `negative_claim_complete` key is absent in newly generated 0.5.9a coverage checkpoints.
- Full C++ matrix: **39/39 PASS** on the unchanged implementation tree after the correction.
- Real collector protocol integration: PASS; inherited v13 contract remains healthy.
- Doctor integration: PASS; inherited protocol v13 / snapshot v9 compatibility remains healthy.
- Changed-source FORTIFY strict compile: PASS for `src/app_scans.cpp`.
- Historical 0.5.9 watch replay with a 0.5.9a binary: archive verification PASS (889 contiguous observations / 2 segments), Evidence index PASS (887 records / zero omissions / report VERIFIED), and persistence-coverage archive query preserves the historical `negative_claim_complete=false` attribute while not inventing the new key. Historical evidence is readable and not rewritten.

## Deterministic preliminary package qualification

- Internal manifest: 297/297 non-manifest regular files PASS; package contains 298 regular files +17 directories =315 stored entries.
- Deterministic ZIP A/B byte-identical; preliminary ZIP SHA-256 `f7face4ea6b5d33c7b2b5919f37567c81e58e49c08c265a2015f8222c6bce8c8`.
- Deterministic tar.gz A/B byte-identical; preliminary tar.gz SHA-256 `270cf370ab9767b8925f016983ecc02e322ae2179cc4754ef0904a8bad7b956b`.
- Direct ZIP/tar path/type/mode/regular-file-SHA parity: PASS across all315 entries.
- Fresh preliminary ZIP extraction: internal manifest PASS, package-check PASS, privileged-boundary audit PASS.
- From that exact ZIP extraction: strict full app/collector build PASS, focused persistence-surface-coverage test PASS, release stability contract PASS, and terminal/report/archive regression PASS after isolated rerun.
- The exact preliminary ZIP binary also replays the owner 0.5.9 field bundle: archive/Evidence verification PASS and historical checkpoint key preserved exactly.

Preliminary archive hashes are validation lineage only; they are not the delivered candidate because this validation/SAVEPOINT promotion changes documentation and therefore the internal manifest.

## Explicitly uncredited / environment-limited attempts

- First locally reconstructed external ncurses validation shim used a `clear()` macro that collided with `std::vector::clear()` during full build. No build credit; shim corrected outside the release tree and the strict full build then completed.
- First historical Evidence-index invocation was run from outside the extracted watch bundle, so the index's relative report binding could not resolve and verification failed. No Evidence credit from that invocation; rerun from the correct bundle context passed.
- Sanitizer full-app attempts using ASan+UBSan repeatedly reached the runner ceiling during compilation and never completed the intended app+integration gate. **No sanitizer PASS is claimed for 0.5.9a.** The hotfix therefore relies on inherited approved 0.5.9 sanitizer evidence plus current strict compile/full unit/runtime regression qualification; no incomplete sanitizer run is laundered into credit.
- First combined exact-preliminary-package replay reached the runner ceiling after manifest/package/audit/build/focused tests completed but before the terminal integration completed. Only completed constituents receive credit. The terminal integration was rerun alone from the same unchanged exact extraction.
- That timed-out terminal integration left a validation watch process/runtime descriptor alive; the first isolated rerun correctly refused to start because an active watch existed. No runtime-regression credit from that attempt. The exact validation process/residue was removed, and the integration then passed cleanly.

## Compatibility / field gate

Historical 0.5.9 archives/Evidence retain their original serialized key and remain readable. New 0.5.9a checkpoints emit `negative_claim_prerequisites_complete`; no migration or retroactive evidence rewrite occurs. Upgrade `rescue` and `rescue-collector` together because the inherited v13 live protocol boundary remains unchanged.

Owner field qualification is intentionally short: verify candidate hashes, native Ubuntu `make clean && make`, install/upgrade both binaries together, run Doctor and one normal watch/report, then query `persistence-surface-coverage`. A healthy 0.5.9a checkpoint must contain `negative_claim_prerequisites_complete`, must not contain the obsolete `negative_claim_complete`, must retain `persistence_absence_claimed=false`, and must preserve ordinary 0.5.9 inventory/watcher separation and existing collector/persistence-coherence health.

Final delivered archives are rebuilt deterministically after this documentation promotion and receive integrity-only replay: internal manifest, deterministic duplicate hashes, ZIP/tar parity, package contract, privileged audit, private `RESTORE.md` exclusion, and exact implementation/test byte comparison against the semantically replayed preliminary package.
