# Rescue 0.7.5 Validation Record

## Scope

Rescue 0.7.5 — **Effect Obligation Ledger v1**. Derived only from exact owner-approved Rescue 0.7.4a (tar.gz SHA-256 `c9bf224cfa154a20d9b0b0d2e31312116cf63583223a9492c89526913a321c8b`). Failed Rescue 0.7.4 remains historical field-failed evidence and is not a parent.

The slice is application-side and observer-only. It adds bounded explanation obligations over already-existing process-lifecycle reconciliation, socket object/ownership, suspicious executable-memory provenance, and persistence evidence.

Release invariants:

- Effect Obligation Ledger schema1/model `effect-obligation-ledger-v1`;
- debt interpretation `unexplainedness-not-malware-probability`;
- states `reconciled`, `grace`, `unresolved-debt`, `suspended`;
- debt classes `none`, `soft`, `sticky`;
- ledger bound4096 with explicit bounded omissions; report table bound256;
- `malware_probability=not_claimed`, `entity_guilt=not_claimed`, `authorization_state=not_implemented`, `automatic_enforcement=none`;
- persistence writer attribution remains unsupported and `writer_identity_trusted=false`;
- network reconciliation is socket-object/owner identity only, not network causality or authorization;
- executable-memory reconciliation is provenance continuity only, not benignity or allocation-origin proof;
- Bounded Negative Claim evidence is context/closure guard only and never erases debt through absence by itself.

Collector protocol13, Snapshot schema13, Resource Meter schema4, BNC schema1 and persistent evidence formats are unchanged. No collector request/field/read class, capability, filesystem writer, shell/external process, key, BPF/LSM/perf, nftables, TETHER/CausaWall authority, remediation or enforcement is added.

## Reviewer qualification earned on the semantic source tree

- exact approved0.7.4a parent tar verified before implementation: 1,244,217 bytes / SHA-256 `c9bf224cfa154a20d9b0b0d2e31312116cf63583223a9492c89526913a321c8b`;
- changed production source compiles under `-Werror` / fatal warnings with reviewer-only external ncurses compatibility header and fallback PipeWire profile;
- full C++ matrix **42/42 PASS** after one runner-ceiling continuation on the unchanged tree;
- focused Effect Obligation Ledger evaluator + release-stability contract PASS;
- live Effect Obligation Ledger observer integration PASS, including fail-closed socket-object coverage behavior and exact non-claims;
- live Bounded Negative Claim prerequisite-gating regression PASS;
- pseudo-terminal/report/signed-baseline integration PASS;
- real collector protocol integration PASS;
- operational Doctor PASS: collector protocol13 / snapshot13;
- collector lifecycle/reactivation PASS;
- fragmented collector transport PASS at 982,960 bytes /20 packets;
- collector restart/session resynchronization PASS;
- persistent Watch detach/resume PASS;
- executable-memory live integration PASS after PTY harness robustness correction; all original memory/provenance/temporal-graph semantic assertions remain unchanged;
- Persistence Transition Coherence live enter/resolve PASS;
- investigation, Coverage Ledger, K/F challenge, calibration, Proof Capsule and Trust Posture integrations PASS;
- release-readiness and systemd-upgrade integrations PASS;
- staged install/upgrade/uninstall + config-preservation PASS;
- privileged-boundary audit PASS; collector sandbox static policy + runtime-classifier self-test PASS;
- collector service policy remains byte-identical SHA-256 `7f4ced1c1e2237ec6fd9a65c2aaff83be26fe2f1eae80e8e57758acbb2b9aad4`;
- historical exact approved0.7.4a field archive replay PASS: 1,670 observations contiguous /2 segments;
- historical exact approved0.7.4a Evidence replay PASS: 1,668 records /0 omissions / report VERIFIED when the relocated extracted report is supplied explicitly.

## Qualification corrections / zero-credit attempts

- an early live Effect Ledger fixture incorrectly required a reconciled socket obligation even where reviewer `sock_diag` coverage was incomplete. That attempt receives zero PASS credit. Production logic was corrected to `suspended` when exact socket-object identity is unavailable, and the regression now requires `reconciled` only when both object identity and ownership are satisfied.
- the first broad `make -j4 check` invocation incorrectly ran watch-producing integrations concurrently; deliberate single-active-watch protection caused expected collisions. Those failed targets receive zero PASS credit and were rerun serially.
- active-release integration fixtures still naming `Rescue 0.7.4a` were updated to the new 0.7.5 release identity; historical artifacts were not rewritten.
- initial executable-memory PTY runs could wedge during cleanup around a select/read/quit timing race. The harness now uses nonblocking PTY reads, repeatedly offers the unchanged `qs` quit/save action across refresh boundaries, and has bounded cleanup. No report/archive semantic assertion was weakened; the corrected live integration PASS is credited.
- the first historical Evidence-index replay used its relative report locator from the reviewer source-tree working directory and correctly failed report binding. That attempt receives zero PASS credit. The corrected replay explicitly supplied the extracted report whose SHA matches the index and PASSed 1668/0/report VERIFIED.
- an initial full source-tree build invocation hit the execution runner ceiling before completion and receives no complete-matrix credit; continuation on the exact unchanged tree completed 42/42.

- the first 0.7.5 `package-check` attempt rejected SAVEPOINT wording `must never be packaged` because the release contract requires the literal `RESTORE.md ... must not` form. That documentation-only attempt receives zero PASS credit; the standing exclusion rule was restated without product-semantic change and package-check reran PASS.
- the first exact preliminary ZIP build invocation hit the runner ceiling during compilation and receives no complete replay credit. Continuation used the exact unchanged extraction.
- the first exact-package continuation linked the external versioned `libncursesw.so.6` without its reviewer-environment `libtinfo.so.6` dependency and failed at link time. That external-validation command receives zero PASS credit; no release byte changed, and the corrected reviewer-only link invocation completed the replay.

## Reviewer environment limitations

- native ncurses development headers/linker symlink are unavailable; reviewer builds use `/mnt/data/rescue-validation-shim/ncurses.h` plus installed versioned runtime libraries. This shim is external validation-only and must never be packaged.
- native PipeWire development headers are unavailable; reviewer build uses the existing fallback profile. No reviewer-native PipeWire compile is claimed.
- systemd is not PID1 in the reviewer container. Live systemd collector sandbox enforcement probe reports SKIP and receives no PASS credit; static unit/policy/classifier checks PASS. Exact approved collector policy bytes are unchanged.
- no full sanitizer marathon or long soak is claimed for 0.7.5.

## Deterministic freeze and exact-package replay

- source-only preliminary package: **333 regular files +16 child directories =350 stored entries including root**;
- preliminary internal manifest: **332/332**, SHA-256 `8786ba01d88566964078216d4d50a8aff3ac126adcb932526e65ad023647d466`;
- preliminary deterministic ZIP A/B byte-identical: 1,489,061 bytes, SHA-256 `200022bcd3da62bda706105eeaf683e82d2ac8aac8d526f64c32d5c03c269130`;
- preliminary deterministic tar.gz A/B byte-identical: 1,261,109 bytes, SHA-256 `ffe9ce9b39300d124b1b8dacc98f476c14c33e0025e8dccce95c2b1e22a49c5e`;
- direct preliminary ZIP↔tar path/type/mode/content parity: **350/350 exact, 0 mismatches**;
- fresh preliminary ZIP and tar extractions each passed manifest332/332, package-check, privileged-boundary audit and static sandbox/unit policy qualification;
- exact preliminary ZIP extraction rebuilt under fatal warnings using only the external reviewer ncurses shim/fallback PipeWire profile; after one runner-ceiling continuation and one zero-credit reviewer linker invocation missing explicit versioned `libtinfo`, the unchanged extraction completed **42/42 C++ PASS**;
- that exact preliminary ZIP extraction then passed operational Doctor protocol13/snapshot13, real collector protocol integration, live BNC prerequisite gating and live Effect Obligation Ledger observer integration.

Promotion changes only this validation record, `SAVEPOINT.md` release-status bookkeeping, and the internal `SHA256SUMS`. No production implementation, test semantics, version, service policy, Makefile, design document, protocol/schema or privilege byte is changed after the semantically replayed preliminary package. Final deterministic archive hashes are external release identities and are recorded in the private recovery handoff/checksum file rather than self-referentially inside this archive.

## Final exact-package qualification and candidate freeze

The deterministic promoted package (containing the final SAVEPOINT status but before this final validation-ledger update) independently passed fresh ZIP/tar extraction manifest332/332, package-check, privileged-boundary audit, static sandbox/unit policy qualification, **350/350 ZIP↔tar path/type/mode/content parity**, and zero RESTORE/cache/bytecode/validation-shim leakage. Its exact ZIP extraction then rebuilt under fatal warnings; the first invocation hit the runner ceiling and receives zero complete replay credit, while continuation on the unchanged extraction completed **42/42 C++ PASS**. That same extraction then passed operational Doctor protocol13/snapshot13, real collector protocol integration, live BNC prerequisite gating, and live Effect Obligation Ledger observer integration.

Final promotion changes only this validation record and internal `SHA256SUMS`. All production implementation, tests, version identity, collector service, Makefile, SAVEPOINT and design-document bytes are byte-identical to the exact package that earned the final semantic replay above. Final delivered ZIP/tar therefore require and receive a fresh static manifest/package/audit/sandbox/parity/leakage qualification after this ledger update; no semantic recompile claim is manufactured for a validation-only byte change.

**Rescue 0.7.5 — Effect Obligation Ledger v1 is frozen as the current release candidate, OWNER FIELD APPROVAL PENDING.** Exact approved0.7.4a remains canonical/immutable and sole approved development parent until explicit owner APPROVE/DEFECT closes the gate. Exact failed0.7.4 remains historical field-failed/unapproved/never-parent evidence.
