# Rescue 0.7.3 Validation Record

Release: **0.7.3 — RIVET Stable Accounting-Scope Delta Binding v1**

## Contract

- Exact parent: owner-approved Rescue0.7.2.
- Collector protocol v13; SnapshotResponse schema v13; Resource Meter schema v4/model `rivet-stable-accounting-scope-delta-binding-v1`.
- Stable-exact binding requires the same exact `(PID,start-time-ticks,UID)` cgroup membership set at both endpoints of one comparable delta window.
- Stable binding is shared accounting-scope context only, not per-principal quantitative allocation or resource causality.
- Execution/provenance continuity remains a separate Execution Provenance Epoch witness; executable text is not used to define cgroup membership equality.
- Approved collector sandbox policy unchanged; no new privilege/read class/dependency/BPF/enforcement.

## Completed source-tree validation

- Focused Resource Meter stable-scope regression: PASS after correcting one older manual fixture that lacked the newly mandatory initial binding state/reason. Covered same exact set -> `stable-exact`; changed exact set -> `principal-set-changed`; indeterminate endpoint -> `attribution-unavailable`; both explicit empty sets -> `no-live-at-both-ends`; global PSI -> `not-applicable`.
- Collector protocol Resource Meter v4 scope-binding round-trip: PASS after updating one stale current Pong fixture from snapshot12 to snapshot13.
- Release stability contract: PASS at version0.7.3, protocol13, snapshot13, Resource Meter schema4/model; semantic non-claims locked.
- Resource/report changed translation units compile under fatal warnings: PASS.
- Ordinary C++ matrix: **40/40 PASS** on unchanged source using an external validation-only ncurses compatibility header and installed versioned ncurses/tinfo runtime libraries. Reviewer shim is outside source/package and earns no product capability claim.
- Full app + collector link: PASS; both binaries identify Rescue0.7.3.
- Operational Doctor integration: PASS at protocol13 / snapshot13.
- Real collector/report integration: PASS with `RIVET Stable Accounting-Scope Delta Binding v1` and required non-allocation/non-causality/non-BPF markers.
- Pseudo-terminal + signed-baseline integration: PASS.
- Fragmented collector transport: PASS after correcting one stale test comparison that still checked numeric schema12 while its message said schema13; final payload 982,800 bytes across20 packets.
- Persistent Watch detach/resume integration: PASS.
- Executable-memory / memory-map live integration: PASS when rerun independently after a combined batch timed out during that constituent.
- Privileged-boundary audit: PASS — no collector shell or external-process execution.
- Collector sandbox static policy + denial-classifier self-test: PASS; service policy unchanged.
- Release-readiness integration: PASS.
- Systemd upgrade integration: PASS.
- Historical exact approved0.7.2 field archive replay under0.7.3: PASS —2,418 contiguous observations /2 segments; gzip/hash/manifest/private modes valid.
- Historical exact approved0.7.2 Evidence replay: PASS —2,383 records /0 omissions / report VERIFIED / checkpoint `a70e1321ae0f26971738f58f9b01707cb13b2592ae2d43a0e8b94fd678649b35`.

## Corrected / zero-credit attempts

1. Initial focused resource-meter run rejected an older manually constructed valid fixture because it did not initialize the new binding state/reason. Fixture-only correction; production semantics unchanged. Failed attempt gets zero PASS credit.
2. First focused protocol continuation used stale object/fixture state and exposed a current hardcoded snapshot12 Pong expectation. Clean/current fixture was updated to snapshot13 and rerun PASS; failed attempt gets zero credit.
3. First full `make test` without reviewer ncurses headers stopped at missing `ncurses.h`; zero matrix credit.
4. External validation-only ncurses shim initially lacked `TRUE`, `has_colors`, ACS drawing constants and `mvaddch`/`mvhline`/`mvvline`; stopped compile gets zero matrix credit. Only the external shim changed.
5. Two subsequent `make test` continuations hit the runner ceiling before completing the test matrix; zero full-matrix credit from those invocations. Same unchanged build tree was continued until all40 suites explicitly ran and passed.
6. An operator invoked nonexistent Make target `build/rescue`; zero build credit. Actual project `make all` target then linked both binaries PASS.
7. First fragmented transport run failed because `tests/integration_fragmented_collector.py` compared `schema_version != 12` while its failure text already said v13. Current-version test assertion corrected to13; production wire code unchanged; failed run gets zero credit.
8. Combined watch-resume + memory-map batch completed Watch PASS and then hit runner timeout while memory-map integration was running. Memory-map received zero batch credit and was rerun independently to PASS.

## Intentionally unclaimed

- No RIVET Phase2-complete claim; paper Phase2 semantic BPF events and residual-to-entity explanations remain unimplemented.
- No per-principal delta allocation or quantitative CPU/I/O/memory ownership.
- No resource causality, cross-meter reconciliation, unexplained residual, Deferred-Accounting Escrow, malware classifier or accounting-trust score.
- No semantic BPF attribution, BPF/LSM collector expansion, TETHER/CausaWall authorization/lease/enforcement.
- No new live-systemd sandbox qualification because the exact service policy is unchanged from the already owner-qualified boundary.
- No full sanitizer marathon, long soak or reviewer-native ncurses/PipeWire development-header build.

## Package qualification progression

The source-tree semantic gates above are complete. Package contract/history rollover and staged install/uninstall passed before preliminary freeze. The preliminary exact-package semantic replay and final bookkeeping-promotion rule are recorded below. Interrupted package/build invocations receive no implicit PASS credit.

## Preliminary exact-package qualification

- Clean staged preliminary tree: **317 regular files +17 directories =334 archive entries**; internal manifest316/316 SHA `82b22e97faa55591786f9a2e8a4fa1cd1872fed48cbb9dd3dd52d3f31006f47f`; RESTORE occurrences0.
- Preliminary ZIP A/B byte-identical:1,476,474 bytes,SHA `dfcd5f8de2721f9fa78ab6c912032077b104aff2b07b11c8da74c3dc67c6a684`.
- Preliminary tar.gz A/B byte-identical:1,258,780 bytes,SHA `a397ac2e477d5cbeb889d00eb387af8b2b0922267ac5d4eaf655b4cade540f99`.
- Preliminary ZIP/tar path/type/mode/content parity: exact across334 entries.
- Preliminary exact ZIP fresh extraction: internal manifest316/316 PASS; package contract PASS; privileged-boundary audit PASS; sandbox static policy/classifier PASS.
- Preliminary exact ZIP strict/fatal-warning full app+collector build completed on the same unchanged extraction after runner-ceiling continuations. Earlier interrupted compile invocations receive zero complete-build credit.
- Preliminary exact ZIP ordinary C++ matrix: **40/40 PASS**.
- Preliminary exact ZIP Doctor: PASS at protocol13/snapshot13.
- Preliminary exact ZIP real collector/report integration: PASS with Stable Accounting-Scope Delta Binding contract/non-claims.
- Preliminary exact tar receives deterministic/parity/static qualification through the same frozen staged contents; no runtime claim is inferred solely from tar parity.

## Final promotion rule

The preliminary exact package above is the semantic replay anchor. Final promotion may change only this root `VALIDATION_RECORD_0.7.3.md` to record completed package evidence plus internal `SHA256SUMS` to cover that changed validation record. Every implementation, test, version, service policy, Makefile, SAVEPOINT and design-document byte must remain identical to the semantically replayed preliminary package. Final delivered A/B archives must be deterministic, retain exact ZIP/tar parity, contain no RESTORE, and pass fresh manifest/package/audit/static-sandbox verification. A third full semantic marathon is not required solely for this two-file bookkeeping promotion; byte-identity proof against the semantically replayed package is the qualification bridge.


## Final bookkeeping delivery qualification

After this validation record is frozen, the delivery stage must regenerate internal `SHA256SUMS`, produce deterministic A/B ZIP and tar.gz archives using dot-free temporary basenames, prove ZIP/tar path/type/mode/content parity, and rerun fresh manifest/package/audit/static-sandbox checks. Exact outer archive/checksum/manifest hashes are recorded externally in the release handoff and private RESTORE to avoid self-referential package metadata. No semantic-runtime credit is inferred from this bookkeeping-only step; semantic qualification is bridged by the proven two-file delta to the preliminary exact package above.
