# Rescue 0.7.2 Validation Record

Release: **0.7.2 — RIVET Principal-Set Attribution Coverage v1**

## Contract

- Exact parent: owner-approved Rescue0.7.1.
- Collector protocol v13; SnapshotResponse schema v12; Resource Meter schema v3/model `rivet-resource-meter-principal-set-attribution-v1`.
- Cgroup principal sets are exact membership-at-sampling witnesses only, not quantitative resource allocation or causality.
- `quantitative_resource_allocation=not_implemented`; `resource_causality=not_claimed`; `semantic_bpf_attribution=not_implemented`.
- Meter coverage completeness and attribution completeness are separate.
- Approved collector sandbox policy unchanged; no new privilege/read class/dependency/enforcement.

## Completed source-tree validation

- Focused Resource Meter principal-set regression: PASS after corrected fixture — exact PID/start/UID membership retained; deliberately stale PID generation becomes indeterminate and retains no stale principal.
- Collector protocol round-trip: PASS — Resource Meter v3 principal-set reference and exact identity survive bounded snapshot encode/decode.
- Release stability contract: PASS at version0.7.2, protocol13, snapshot12, meter schema3/model; principal-set bounds128/512 locked; direct-interface/no-shell/fork/exec checks PASS after semantic exec-call audit correction.
- Strict/fatal-warning fallback app + collector build: PASS with external validation-only ncurses compatibility header and direct runtime ncurses libraries. Shim is outside source/package; no reviewer-native ncurses or PipeWire build is claimed.
- Ordinary C++ suite matrix: **40/40 PASS**.
- Operational Doctor integration: PASS at protocol13 / snapshot12.
- Real collector/report integration: PASS with RIVET Principal-Set Attribution v1 and explicit non-allocation/non-causality/non-BPF markers.
- Pseudo-terminal + signed-baseline integration: PASS.

## Corrected / zero-credit attempts so far

1. Resource-meter unit-test first link attempt failed after shared exact `/proc/stat` parser reuse introduced `util.o` OpenSSL symbols; focused test Makefile link now uses existing test OpenSSL libs. Failed link gets zero PASS credit.
2. Synthetic `/proc/<pid>/stat` exact-generation fixture initially placed start time in field21 rather than Linux field22; fixture-only correction passed. Failed assertions get zero credit.
3. First release-stability run searched the substring `exec` and falsely matched the new `principal.executable` field. The contract was narrowed to actual exec-family call spellings; unchanged production code then passed. Failed overbroad contract run gets zero credit.
4. Reviewer full-build ncurses shim was initially incomplete (`flushinp`, key constants, `A_NORMAL`, line/erase declarations). Each stopped attempt gets zero full-build credit. Only the external validation shim changed; candidate source did not. Completed unchanged-tree strict build passed.
5. A command invoked nonexistent `make terminal-test`; zero integration credit. Correct project target `integration-test` was run on the unchanged tree and passed.

## Intentionally unclaimed

- No quantitative per-process resource allocation or residual-to-entity explanation.
- No semantic BPF event attribution.
- No cross-meter resource reconciliation, Deferred-Accounting Escrow, malware classifier or accounting-trust score.
- No TETHER/CausaWall lease/authorization/enforcement.
- No new live-systemd sandbox qualification; service policy is unchanged from owner-approved0.7.1 lineage.
- No full sanitizer marathon, long soak or reviewer-native PipeWire/ncurses development-header build.

## Additional completed pre-freeze qualification

- Package contract after validation-history rollover: PASS — exactly one root0.7.2 validation record,51 historical validation records including exact preserved0.7.1, required0.7.2 design note, VERSION/SAVEPOINT/privacy contract.
- Staged install/upgrade/uninstall + version coherence/config preservation: PASS at0.7.2.
- Release-readiness integration: PASS.
- Fragmented collector transport: PASS —979,984-byte snapshot across20 packets under protocol13/snapshot12.
- Executable-memory / memory-map live integration: PASS when rerun independently.
- Persistent watch detach/resume integration: PASS when rerun independently; existing inline Watch behavior remains compatible.
- Privileged-boundary audit: PASS — no collector shell/external-process execution.
- Collector systemd sandbox static policy + denial-classifier self-test: PASS; service policy unchanged.
- Historical exact approved0.7.1 long-watch archive replay under0.7.2: PASS —18,389 contiguous observations,5 segments, gzip/hash/manifest/private modes valid.
- Historical exact approved0.7.1 Evidence replay: PASS —18,384 records,0 omissions, report VERIFIED, final checkpoint `2c87a4856a57f3b8cf1c0c62ec90e73964e2e33d5fdde425f70f109be4db87ec`.

## Additional corrected / zero-credit attempts

6. First package/install/readiness batch stopped at package-check because both root `VALIDATION_RECORD_0.7.1.md` and new root0.7.2 record existed after history rollover. Exact0.7.1 validation bytes were already preserved under `docs/validation-history/`; redundant root copy was removed and the unchanged semantic tree reran package-check/install/readiness to PASS. Failed batch gets zero package/install/readiness credit.
7. Combined fragmented/memory/watch compatibility batch completed fragmented transport PASS, then hit the runner ceiling during memory-map integration. Only the explicitly completed fragmented result retains credit; memory/watch received zero batch credit and were rerun independently. The independent memory-map and watch-resume runs PASS.
8. A `make memory-map-integration-test` wrapper invocation printed the integration script's PASS but the outer make process was terminated by the runner ceiling during teardown; that wrapper gets no complete target credit. The exact Python integration was rerun directly and exited cleanly PASS.

## Preliminary exact-package qualification

- Clean staged tree contains315 regular files +17 directory entries in archives; internal manifest314/314 SHA `96ebda3b96ecf8178b685336e6aca4ca0c79c3f7c44991e83cd5e3c4fdfc9515`; RESTORE absent.
- Preliminary ZIP A/B byte-identical:1,465,189 bytes, SHA `3fab10f006ec4b020de31dc9e2ef0ea1f0c61edf7c49ed7ba721f13a2c6dc146`.
- Preliminary tar.gz A/B byte-identical:1,249,440 bytes, SHA `35f1fcdb81f9cdb3a9fbaabf45e86d123fc18bc2052eb1b42cd7d5edaec36c7e`.
- Preliminary ZIP/tar path/type/mode/content parity: exact across332 stored entries.
- Preliminary exact ZIP fresh extraction: internal manifest314/314 PASS; package contract PASS; privileged-boundary audit PASS; static sandbox policy/classifier PASS.
- Preliminary exact ZIP strict/fatal-warning app+collector build: PASS after one runner-ceiling continuation on the same unchanged extraction. The interrupted first invocation receives zero complete-build credit.
- Preliminary exact ZIP ordinary C++ suite matrix: **40/40 PASS**.
- Preliminary exact ZIP Doctor integration: PASS at protocol13/snapshot12.
- Preliminary exact ZIP real collector/report integration: PASS with principal-set attribution and non-causality markers.
- Preliminary exact tar receives independent deterministic/parity/static qualification via the same manifest/package bytes; no semantic runtime claim is inferred solely from tar parity.

## Final promotion rule

The preliminary exact package above is the semantic replay anchor. Final promotion may change only this root `VALIDATION_RECORD_0.7.2.md` to record completed package evidence and internal `SHA256SUMS` to cover that changed record. All implementation, test, version, service policy, Makefile, SAVEPOINT and design-document bytes must remain identical between preliminary and final trees. Final A/B archives must remain deterministic and ZIP/tar parity exact. Final exact ZIP will receive a fresh build/test/live-contract replay before owner handoff.

## Packaging-helper preservation incident — corrected before candidate handoff

A final A/B packaging helper used `Path.with_suffix('.zip')` on the temporary basename `rescue-0.7.2_A`. Python treated `.2_A` as the suffix and wrote the generated candidate ZIP to `/mnt/data/rescue-0.7.zip` rather than the intended A path. This packaging attempt receives **zero release credit**.

Because `/mnt/data/rescue-0.7.zip` is the historical approved0.7 artifact location, the assistant immediately stopped the freeze, recovered the original generated `rescue-0.7.zip` attachment from the conversation file store, verified its expected approved SHA-256 `8e53b3dad74456c1ed0c2c70f1a65ca13393eb73f8fdb409955427c714129e18`, and restored that exact byte stream to the historical path. The historical approved0.7 tar was independently checked and remained unchanged at SHA `c0ac574cab61fc12ed63af5d8f5bdebebf48d0af733034b18718ca741bb3e507`.

No0.7.2 source/staged-tree byte was changed by this incident. Corrected packaging uses dot-free temporary basenames and explicit string-appended extensions; final release filenames are assigned only after deterministic/hash/parity checks.

## Final exact-package semantic replay completed

- Final pre-record-finalization ZIP/tar A/B bytes were deterministic and exact path/type/mode/content parity held across332 entries; RESTORE occurrence0.
- Fresh exact ZIP extraction passed internal manifest314/314, package contract, privileged-boundary audit and static sandbox/classifier.
- Fresh exact ZIP strict/fatal-warning app+collector build completed after one runner-ceiling continuation on the same unchanged extraction. The interrupted first invocation receives zero complete-build credit.
- That exact ZIP then completed the ordinary **40/40 C++ suite matrix PASS**, Doctor protocol13/snapshot12 PASS, and real collector/report Principal-Set Attribution integration PASS.
- The final root validation record is now being finalized to record those completed facts. The delivered package may therefore differ from that semantically replayed package only in `VALIDATION_RECORD_0.7.2.md` plus internal `SHA256SUMS`; all implementation/test/version/service/Makefile/SAVEPOINT/design bytes must remain identical. The delivered bytes require deterministic A/B, parity, manifest/package/audit/static-sandbox verification after this bookkeeping-only finalization.
