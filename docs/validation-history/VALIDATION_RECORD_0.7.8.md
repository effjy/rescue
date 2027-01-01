# Rescue 0.7.8 Validation Record

## Release identity / lineage

Rescue 0.7.8 — **Unexpected Kernel Module Explanation Obligation v1**. Derived only from exact OWNER-APPROVED Rescue0.7.7b. Failed historical candidates, including0.7.7a, are never development parents.

Approved parent identities reverified before extraction:

- `rescue-0.7.7b.zip`: 1,518,105 bytes / SHA-256 `1707227a00758db490eb0ecbed3aa0df718af8829928e392b6a70c5da9fd37d9`
- `rescue-0.7.7b.tar.gz`: 1,281,122 bytes / SHA-256 `969e66ad9fdfff2bc5d35c5c79caddf324e670f6c12878ca3102a40574456190`
- external checksum-file SHA-256 `93316e778abba2ef381c1bdf82dbde601a746e80a272d88308cbf3537fdc4d9d`
- approved parent internal manifest verified 341/341 before source mutation.

The approved0.7.7b root validation record is preserved verbatim as `docs/validation-history/VALIDATION_RECORD_0.7.7b.md`. Its formal approval evidence is preserved separately as `docs/validation-history/FIELD_REVIEW_0.7.7b.md`.

## Scope / semantic contract

0.7.8 maps only the existing active `module:<name>` outside-baseline integrity finding into Effect Obligation Ledger v1. It adds no module detector or collector data.

The obligation contract is:

- domain `kernel-module`;
- effect class `unexpected-kernel-module-outside-baseline`;
- identity `unexpected-kernel-module|<module>`;
- principal context `kernel-control-plane;module-loader=unattributed`;
- interpretation `unexpected-kernel-state-not-maliciousness-or-authorization`;
- required `module-baseline-expectation=failed`;
- required `module-load-provenance=unsupported`.

The currently loaded outside-baseline module is already an observed completed kernel-state effect. There is therefore no artificial reconciliation grace that could pretend causal provenance will appear later. Missing causal loader provenance creates sticky **unexplainedness** debt. Later module disappearance can close the active source finding but does not explain/authorize the prior kernel-state effect; generic sticky retention preserves unresolved history with `current=false`.

Effect debt remains unexplainedness, not malware probability. Malware probability, entity guilt, loader identity, administrator/user intent, authorization, host-cleanliness, module remediation and enforcement are not claimed.

## Compatibility / privilege boundary

Collector protocol13, Snapshot13, Resource Meter4, BNC1, Effect Obligation Ledger1 and archive/Evidence/baseline/Proof/watch formats remain unchanged. No new collector request/read class, capability, write path, shell/external process, key, BPF/LSM/perf, nftables, module-control authority, remediation or enforcement is introduced.

Collector service SHA-256 is `7f4ced1c1e2237ec6fd9a65c2aaff83be26fe2f1eae80e8e57758acbb2b9aad4`, byte-identical to exact approved0.7.7b.

## Fresh approved-parent gate

A fresh exact approved0.7.7b extraction was internally verified 341/341 before any source mutation. The reviewer environment lacks native ncurses development headers, so an external validation-only compatibility header plus the installed versioned ncurses/tinfo runtime libraries was used; it remains outside source/package. PipeWire used the inherited fallback profile.

Observed unchanged-parent results:

- strict/fatal-warning application+collector build completed;
- complete **42/42 C++ unit PASS**.

## Implementation qualification before version/package promotion

The production semantic change is limited to the Effect Obligation Ledger input constructor/mapping plus report explanation text. Deterministic unit coverage verifies exact facets, immediate sticky debt and retained unresolved debt semantics. A full-application positive integration uses a temporary validation-only LD_PRELOAD interposer to redirect only `/proc/modules` reads for the Rescue process. It creates an approved signed baseline with one synthetic module, exposes a second outside-baseline synthetic module, then removes that module and verifies sticky debt remains retained/current=false. The interposer is temporary test infrastructure only and is absent from release material.

Observed current-source results after version0.7.8/history/docs promotion:

- strict/fatal-warning application+collector build completed after one reviewer execution-ceiling continuation of unchanged bytes;
- complete **42/42 C++ unit PASS**;
- package contract PASS; privileged-boundary audit PASS; collector static/runtime-classifier sandbox contract PASS; release-readiness PASS;
- operational Doctor PASS; collector protocol integration PASS;
- BNC live prerequisite-gating PASS; inherited Effect Obligation Ledger live integration PASS;
- inherited Unexpected Listener Explanation Obligation live integration PASS;
- new Unexpected Kernel Module Explanation Obligation full-app live integration PASS;
- executable-memory live integration PASS after a grouped invocation was interrupted and rerun alone unchanged;
- persistence transition coherence live PASS;
- Evidence rotation PASS; baseline review PASS; collector lifecycle PASS; fragmented transport PASS at 981,828 bytes /20 packets; collector restart/resync PASS; watch detach/resume PASS; systemd-upgrade integration PASS after runner-interrupted grouped attempt was rerun alone; 100,005-record rotating Evidence checkpoint PASS;
- focused ASan+UBSan production-object compilation PASS for `effect_obligation_ledger.cpp`, `effect_obligation_ledger_app.cpp`, and `html_report.cpp`; sanitized Effect Obligation Ledger regression PASS. The first grouped sanitizer compile reached the reviewer ceiling and received no full result credit; unchanged targets were continued individually. No full sanitizer marathon is claimed.

## Preliminary deterministic package

A clean preliminary package contained **346 regular files +16 child directories =363 stored entries including root**, with internal **345/345** non-manifest SHA-256 manifest `041cb7c6fb990e69f92b5c6440e70d2521079f92fa43ac38684d91b6288885b8`.

Preliminary deterministic A/B archives were byte-identical and ZIP/tar path/type/mode/content parity was **363/363 exact**:

- ZIP: 1,527,836 bytes / SHA-256 `9cf92bdbc48cbfebdc3fff6a6170934997462089515ff002d6c1fd1a1195809c`
- tar.gz: 1,286,104 bytes / SHA-256 `fbe2a7c078090956f5b87b7d778661bde60fd6660121dd2432fca3022f393ca2`

`RESTORE.md`, reviewer ncurses header, validation-only module interposer, binaries, build products, cache/bytecode and runtime sessions were absent.

Fresh extraction of the exact preliminary ZIP verified manifest345/345, package contract, privileged-boundary audit and collector sandbox contract. Its strict rebuild reached the reviewer execution ceiling during test compilation and received no complete-build credit; continuation of the unchanged extraction completed **42/42 C++ PASS**. Exact preliminary bytes then PASSed Doctor, BNC live gating and inherited Effect Obligation Ledger. A grouped invocation reached the ceiling while starting the inherited listener target; listener received zero credit from that batch and was rerun alone PASS. The new Unexpected Kernel Module live integration was then also rerun alone PASS.

## Packaging-validation discrepancies preserved

1. Test execution generated `__pycache__`; the first package-check correctly rejected the dirty tree. That invocation receives zero package PASS credit. Only cache/bytecode was removed and the unchanged tree then PASSed package/security/release-readiness.
2. An initial external packaging helper incorrectly used `Path.with_suffix()` on a dotted semantic-version output basename. It created newly named `/mnt/data/rescue-0.7.zip` and `/mnt/data/rescue-0.7.tar.gz` instead of the intended preliminary names. There were no pre-existing artifacts at those runtime paths in this session; the erroneous files were deleted immediately. No source/staging/release archive byte was changed and that packaging attempt receives zero freeze credit. The replacement helper accepts explicit ZIP/tar output paths and produced deterministic A/B archives above. This reaffirms the standing rule: **never infer archive suffixes from dotted semantic-version basenames**.
3. The first corrected leakage assertion matched the legitimate directory `include/rescue` as though it were a root compiled binary. It receives zero leakage PASS credit. A type/path-specific audit on the exact same archive bytes then PASSed and required root binaries/build/cache/reviewer/RESTORE absence.

## Promoted deterministic package / exact replay

Promotion from the preliminary semantic package changed exactly `SAVEPOINT.md`, `VALIDATION_RECORD_0.7.8.md`, and internal `SHA256SUMS`. Promoted A/B archives were deterministic and ZIP/tar path/type/mode/content parity remained **363/363 exact**. The promoted package used internal manifest **345/345**, SHA-256 `d4d1e3ba9613017900795c0ce1303bc87a7ceb8c121719e0403c38c0a26172d9`.

Promoted archive identities before the final validation-ledger-only update were:

- ZIP: 1,530,802 bytes / SHA-256 `b38820a6e5894888c10f29fe4ec59d24140954e1326c17acbfd5fdeb71837543`;
- tar.gz: 1,288,743 bytes / SHA-256 `85ee3d7b438921cfae81f149ad3eda64ca34c14442cd842eebe920491d1770fc`.

Fresh extraction of the exact promoted ZIP verified manifest345/345, package contract, privileged-boundary audit and collector sandbox contract. Its first strict rebuild invocation reached the reviewer execution ceiling during compilation and received no complete-build credit. Continuation of the unchanged exact extraction completed the strict build and **42/42 C++ unit PASS**. The same promoted archive bytes then PASSed operational Doctor, collector protocol integration, BNC live prerequisite gating, inherited Effect Obligation Ledger live integration, inherited Unexpected Listener Explanation Obligation live integration, and the new Unexpected Kernel Module Explanation Obligation live integration.

A defensive cleanup command immediately before the listener replay matched its own shell command line and exited by signal before the target ran. That invocation receives zero listener credit and changed no package/source byte. Exact process inspection showed no leftover Rescue process; the listener target was then run alone unchanged and PASSed, followed by the module target alone PASS.

## Final freeze status

The semantic package is reviewer-qualified. After the promoted exact-package semantic replay, the only permitted final delivery mutation is this validation ledger plus internal `SHA256SUMS`; no production, test, version, Makefile, SAVEPOINT, design, security, collector, protocol or privilege semantics may change. Final delivered archives receive deterministic A/B, manifest/package/audit/sandbox/parity/leakage checks after that validation-only mutation. No owner field approval is claimed at this stage.

**Status: FROZEN / reviewer-qualified candidate — OWNER FIELD APPROVAL PENDING.**
