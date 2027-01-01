# Rescue 0.7.7b Validation Record

## Release identity / lineage

Rescue 0.7.7b — **Observation-Degradation Semantics Hotfix**. Reconstructed only from exact OWNER-APPROVED Rescue 0.7.7. Exact0.7.7a is field-failed/unapproved/not-promotable/never-parent and is retained only as diagnostic history.

Approved parent reverified before extraction:

- `rescue-0.7.7.zip`: 1,505,662 bytes / SHA-256 `f1c961bc5ac672797bbef3c92163bea79b856d6fafe81dbe25cd3284f5785b90`
- `rescue-0.7.7.tar.gz`: 1,271,721 bytes / SHA-256 `18c96849e8b298c6e009de6114c53053fe13e7e8b14f847d0132313ee0dbd5cb`
- external checksum SHA-256 `48dcca60d0ac2e1db80b43032547c920ba15398c6ba7ab40765f0d4ff826f3b0`
- parent internal `SHA256SUMS` verified completely before modification.

## Defect authority

The failed0.7.7a qualification artifact `lwatch-0.7.7a.tar.gz` is 29,893,770 bytes / SHA-256 `5387df66fd5b8c7a731b19aaba3f341fb1828802677c085628f2df5eda3edfb0`. It ran approximately4h29m with 164,792 contiguous observations /23 archive segments/22 rotations/0 write failures and 161,360 Evidence records/4 segments/0 omissions/report verified.

It proved ring turnover no longer became loss, ring turnover no longer poisoned Effect Ledger process health, and 388/388 incomplete-memory obligations suspended with debt inactive. It also exposed the remaining defect: canonical process telemetry reported four genuine CN_PROC gaps / total loss4, while BNC reported process loss8 because the helper added `droppedEvents` plus the already-included component counters. Exact0.7.7a is therefore not promotable.

## Fresh approved-parent gate

A fresh extraction of exact approved0.7.7 was internally verified before any source change. The reviewer environment lacks native ncurses development headers, so an external validation-only compatibility header plus installed versioned ncurses/tinfo runtime libraries is used; it remains outside source/package. PipeWire uses the inherited fallback profile.

Observed parent results before modification:

- strict/fatal-warning application+collector build completed;
- complete **42/42 C++ unit PASS**.

## Hotfix implementation

`include/rescue/observation_health.hpp` centralizes the narrow semantics:

- process loss = aggregate `ProcessEventBatch::droppedEvents + client cursor loss`;
- network loss = aggregate `NetworkEventBatch::droppedEvents + client cursor loss`;
- retention `ringEvictions` is not loss by itself;
- process stream health requires available/subscribed plus zero aggregate+cursor loss;
- executable-memory assessment requires complete coverage with zero bounded omissions.

BNC uses the shared totals. Effect Ledger uses the shared process-stream health and memory-coverage assessment gate.

Deterministic regression includes the exact field shape: 141,050 process ring evictions + `kernelSequenceGaps=4` + `droppedEvents=4` + cursor loss0 => total loss exactly4, not8; cursor loss is added once. Network aggregate-overrun accounting receives the corresponding no-double-count regression.

## Compatibility / privilege boundary

Collector protocol13, Snapshot13, Resource Meter4, BNC1, Effect Obligation Ledger1, process/network event schemas and archive/Evidence/baseline/Proof/watch formats remain unchanged. No collector request/field/read class, capability, filesystem writer, shell/external process, private key, BPF/LSM/perf, nftables, TETHER/CausaWall authority, quarantine, remediation or enforcement is introduced. Collector service policy must remain byte-identical to approved0.7.7.

## Current-version source qualification before packaging

Observed on the 0.7.7b source tree:

- focused Effect Obligation Ledger / observation-health regression PASS under inherited fatal-warning policy;
- strict/fatal-warning full application+collector build completed after runner-ceiling continuation; complete **42/42 C++ unit PASS**;
- package contract PASS; privileged-boundary audit PASS; release-readiness PASS;
- operational Doctor integration PASS; collector protocol integration PASS;
- Bounded Negative Claim live prerequisite-gating PASS; inherited Effect Obligation Ledger live integration PASS; executable-memory live integration PASS; inherited Unexpected Listener Explanation Obligation live integration PASS after rerunning the runner-interrupted target alone;
- focused ASan+UBSan compile of both changed application paths plus sanitized Effect Obligation Ledger regression PASS with leak/UB halting enabled; no full sanitizer marathon is claimed;
- collector service SHA-256 `7f4ced1c1e2237ec6fd9a65c2aaff83be26fe2f1eae80e8e57758acbb2b9aad4`, byte-identical to exact approved0.7.7.

Runner discipline: the first full current-version build reached the reviewer ceiling during test-object compilation and received no complete-build credit; the unchanged tree was continued and completed 42/42. A grouped executable-memory+listener invocation completed executable-memory PASS then hit the ceiling during listener; listener received zero credit from that batch and was rerun alone PASS. A reviewer cleanup command self-matched its own `pkill` pattern and exited by signal before useful work; it receives zero credit and changed no source.

## Preliminary deterministic package and semantic replay

A clean preliminary staging tree contained **342 regular files +16 child directories =359 stored entries including root**, with internal **341/341** non-manifest SHA-256 manifest `27bbcbd4563af06ab7f60a1693eb5bfcd588ba173c5a739c86b2b4cbd5992a5d`. Deterministic A/B archives were byte-identical and direct ZIP/tar path/type/mode/content parity was **359/359 exact**. `RESTORE.md`, reviewer shim, binaries, build products, Python cache/bytecode and runtime sessions were absent. Preliminary identities:

- tar.gz: 1,280,008 bytes / SHA-256 `0e4ccb2311a2fe81288c5a68022df1fa0d8320a6a17189e0781d205a138c8a13`;
- ZIP: 1,516,976 bytes / SHA-256 `845c431d551aca4589d729dafd562d30537c3580f3efb71bf293906ca408285d`.

The preliminary ZIP was extracted fresh. Its internal manifest verified **341/341**, package contract PASSed, and a strict/fatal-warning rebuild on the exact extraction completed **42/42 C++ PASS** after one runner-ceiling continuation of the unchanged bytes. Exact preliminary package live gates then PASSed Doctor, Bounded Negative Claim prerequisite gating, inherited Effect Obligation Ledger and inherited Unexpected Listener Explanation Obligation.

Promotion from preliminary package changes only release bookkeeping (`SAVEPOINT.md`, this validation record, and internal `SHA256SUMS`). Production implementation, tests, version, service, Makefile, design and security semantics remain unchanged.

## Promoted deterministic package and exact replay

The promoted bookkeeping package retained **342 regular files +16 child directories =359 stored entries** and internal **341/341** manifest SHA-256 `13e7717387a12e3298b6f616c99c8784f245a2146ada02a0f2479eee39c0a0f5`. A/B ZIP and tar archives were byte-identical; ZIP/tar path/type/mode/content parity remained **359/359 exact**. Promoted identities:

- tar.gz: 1,280,594 bytes / SHA-256 `36511f1f13fa2093064ee014a82508a37f10008bf4af41b4f6d0754ce145cf9d`;
- ZIP: 1,517,599 bytes / SHA-256 `2f8f905df2be1d34d3fa223b0ca9f2f162aa885d0258a76395207c1eec9123a0`.

A fresh promoted ZIP extraction verified manifest341/341 and package contract. Its strict rebuild reached the reviewer ceiling during compilation and received zero complete-build credit; continuation of the unchanged extraction completed **42/42 C++ PASS**. Exact promoted bytes then PASSed Doctor, BNC live prerequisite gating, inherited Effect Obligation Ledger, and inherited Unexpected Listener Explanation Obligation.

The final delivery update changes **only this validation record and internal `SHA256SUMS`** relative to those semantically replayed promoted bytes. All production implementation, tests, version, Makefile, SAVEPOINT, service, design and security bytes are byte-identical to the promoted package. No semantic recompile PASS is attributed to the validation-only final mutation.

## Final status

**0.7.7b is a frozen/reviewer-qualified candidate reconstructed only from exact approved0.7.7. OWNER FIELD APPROVAL PENDING. Exact0.7.7a remains field-failed/unapproved/not-promotable/never-parent.** Native field qualification must verify installation/Doctor and a sufficiently long watch reaching ring turnover; genuine loss must be counted exactly once. Explicit owner APPROVE or DEFECT closes the gate.
