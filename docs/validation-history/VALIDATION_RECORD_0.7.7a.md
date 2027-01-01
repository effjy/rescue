# Rescue 0.7.7a Validation Record

## Release identity / lineage

Rescue 0.7.7a — **Observation-Degradation Semantics Hotfix**. Derived only from exact OWNER-APPROVED Rescue 0.7.7.

Exact approved parent identities reverified before extraction:

- `rescue-0.7.7.zip`: 1,505,662 bytes / SHA-256 `f1c961bc5ac672797bbef3c92163bea79b856d6fafe81dbe25cd3284f5785b90`
- `rescue-0.7.7.tar.gz`: 1,271,721 bytes / SHA-256 `18c96849e8b298c6e009de6114c53053fe13e7e8b14f847d0132313ee0dbd5cb`
- external checksum file SHA-256 `48dcca60d0ac2e1db80b43032547c920ba15398c6ba7ab40765f0d4ff826f3b0`

Historical 0.7.6/0.7.6a remain owner-reported failed/unapproved/never-parent branches and are not used.

## Defect authority

The post-approval `watch-long-watch.tar.gz` artifact is 27,470,081 bytes / SHA-256 `fb1e8a00cdc9f51b93e701969634fe25b494d69a8608166c808bd511127a1c02`. It ran approximately 10.52 hours with 136,598 contiguous archive observations, 44 segments / 43 rotations / 0 write failures and 136,588 Evidence records / 0 omissions / report VERIFIED.

True process/network loss remained zero while bounded retention turnover reached 183,639 process ring evictions and 5,593 network ring evictions. Exact 0.7.7 source incorrectly consumed those retention counters as BNC loss and Effect Ledger process-stream failure. The same long watch exposed executable-memory soft-debt transitions whose sole blocker was indeterminate memory coverage, contrary to the ledger's suspend-on-incomplete-coverage contract.

## Parent pre-change gate

A fresh extraction of exact approved 0.7.7 was built before modification. The reviewer container lacks native ncurses development headers, so the established external validation-only ncurses compatibility header and installed versioned runtime libraries were used; the shim remains outside source/package. PipeWire uses the inherited fallback profile.

Observed unchanged-parent results:

- strict/fatal-warning application+collector build and complete **42/42 C++ unit PASS**;
- privileged-boundary audit, collector sandbox static/classifier, FORTIFY challenge compile, release-readiness, terminal, Evidence rotation, baseline review, collector protocol/lifecycle/fragmented transport, Doctor, restart/resynchronization, watch detach/resume, executable-memory, persistence-coherence, investigation, Coverage/challenge/calibration, Proof, Trust, BNC, inherited Effect Ledger, unexpected-listener and 100,005-record Evidence checkpoint gates PASS when completed;
- runner-ceiling interrupted invocations receive zero complete-gate credit; interrupted targets were rerun individually;
- one leftover active-watch collision after a runner interruption received zero product PASS/FAIL credit; stale test processes were explicitly removed and the unchanged target rerun PASS.

## Hotfix implementation

A shared header-only observation-health semantic helper now defines:

- process loss = dropped + kernel-sequence-gap + socket-drop + process-overrun + cursor-loss; ring evictions excluded;
- network loss = dropped + kernel-overrun + cursor-loss; ring evictions excluded;
- process stream healthy only when available/subscribed and the true-loss total is zero;
- executable-memory observation complete only when provenance coverage is complete and bounded omissions are zero.

BNC uses the shared loss totals. Effect Ledger uses the shared process-stream health rule and gates executable-memory assessment on complete observation coverage.

Deterministic regression locks the exact long-soak shape: process ring evictions 183,639 and network ring evictions 5,593 with zero true loss remain healthy/no-loss; a real process kernel gap or network kernel overrun remains loss; incomplete memory coverage or bounded omission makes memory assessment incomplete.

## Focused pre-bookkeeping qualification

- changed BNC and Effect Ledger application sources compile under inherited fatal-warning policy;
- Effect Obligation Ledger regression PASS with the new observation-health cases;
- complete modified semantic tree **42/42 C++ PASS** before version/documentation bookkeeping.

## Compatibility / privilege boundary

Collector protocol13, Snapshot13, Resource Meter4, BNC1, Effect Obligation Ledger1, process/network event schemas and archive/Evidence/baseline/Proof/watch formats remain unchanged. No collector request/field/read class, capability, filesystem writer, shell/external process, private key, BPF/LSM/perf, nftables, TETHER/CausaWall authority, quarantine, remediation or enforcement is introduced. Collector service policy must remain byte-identical to approved 0.7.7.

## Current-version source qualification before packaging

Completed on the 0.7.7a source tree after version/documentation/history wiring:

- strict/fatal-warning fallback application + collector build PASS with external reviewer-only ncurses compatibility header and installed versioned ncurses/tinfo runtime libraries;
- complete C++ unit matrix **42/42 PASS**;
- package contract PASS; privileged-boundary audit PASS; collector sandbox static/classifier PASS; FORTIFY challenge compile PASS; systemd integrity/upgrade integration PASS; release-readiness PASS;
- terminal/signed-baseline, Evidence rotation, baseline review, collector protocol, collector lifecycle, fragmented transport, Doctor and collector restart/resynchronization PASS; fragmented snapshot **985,136 bytes across 21 packets**;
- persistent watch detach/resume, executable-memory live integration, persistence-coherence live enter/resolve, process investigation, Coverage CLI, active challenge, tmpfs calibration, Proof Capsule and Trust Posture PASS;
- BNC live prerequisite gating PASS; inherited Effect Obligation Ledger live integration PASS; inherited 0.7.7 Unexpected Listener Explanation Obligation live integration PASS;
- 100,005-record rotating Evidence checkpoint PASS; staged install/upgrade/uninstall coherence and config preservation PASS;
- focused ASan+UBSan compile of both changed application paths plus sanitized Effect Obligation Ledger regression PASS with leak/UB halting enabled; no full sanitizer marathon is claimed;
- collector service file SHA-256 `7f4ced1c1e2237ec6fd9a65c2aaff83be26fe2f1eae80e8e57758acbb2b9aad4`, byte-identical to approved 0.7.7.

Runner discipline: grouped live invocations that reached the reviewer ceiling receive credit only for components that had already printed explicit PASS. Interrupted executable-memory, investigation and unexpected-listener targets were rerun individually and PASS. No timeout is interpreted as PASS or FAIL.

## Preliminary deterministic package and semantic replay

A clean preliminary staging tree contained **340 regular files + 16 child directories = 357 stored entries including root**, with an internal **339/339** non-manifest SHA-256 manifest. Deterministic A/B archives were byte-identical and direct ZIP/tar path/type/mode/content parity was **357/357 exact**. `RESTORE.md`, reviewer shim, binaries, build products, Python cache/bytecode and runtime sessions were absent. Preliminary identities:

- tar.gz: 1,276,944 bytes / SHA-256 `b5e712d214e7769f5fa7ff7280037da3e5dd5b939537e6b71903a7490a319fa2`;
- ZIP: 1,511,800 bytes / SHA-256 `97213837b551efe320807a42d1191a5db79c582ae65a4f2355d2bc5b91c0fc10`;
- internal manifest SHA-256 `56abbeca8f6bb9eec30f232571adc8c568559472dcfab5196c874bb1bf73508b`.

The preliminary ZIP was extracted fresh. Its manifest verified **339/339**, package/audit/sandbox checks PASSed, strict fatal-warning rebuild completed **42/42 C++ PASS**, and Doctor, collector protocol, BNC live prerequisite gating, inherited Effect Obligation Ledger live regression, and inherited Unexpected Listener Explanation Obligation live regression all PASSed. The initial grouped rebuild reached the reviewer ceiling during compilation and received zero complete-build credit; the unchanged extraction was continued and completed 42/42.

Promotion from the preliminary package changed only release bookkeeping (`SAVEPOINT.md`, this validation record, and the internal `SHA256SUMS`). The promoted deterministic package contained the same **340 regular files + 16 child directories = 357 stored entries**, with internal **339/339** manifest SHA-256 `fff9b49fc7589c186f9fed7a1364cd9789a254412115ff9a21a089e1561d2489`. Promoted identities were:

- tar.gz: 1,277,463 bytes / SHA-256 `d4ed52539155ea085e197ec7f877b3c866b1e73b3427c862e634abea82c3d766`;
- ZIP: 1,512,387 bytes / SHA-256 `dbf0df862718b8a5d956a86f6738c250d1dace592f235f826c420158acf2fd16`.

Promoted A/B archives were byte-identical, ZIP/tar parity remained **357/357 exact**, leakage remained zero, and a fresh promoted ZIP extraction passed manifest339/339, package/audit/sandbox, strict fatal-warning rebuild **42/42**, Doctor, collector protocol, BNC, inherited Effect Ledger and inherited Unexpected Listener live regressions. The first promoted rebuild invocation hit the reviewer ceiling during compilation and received zero complete-build credit; continuation of the unchanged extraction completed 42/42.

The final delivery update changes only this validation record and the internal `SHA256SUMS`. All production, test, version, service, Makefile, SAVEPOINT, design and security bytes are identical to the semantically replayed promoted package. Final delivered bytes therefore receive fresh manifest/package/audit/sandbox/determinism/parity/leakage validation only; no semantic recompile PASS is attributed to the validation-only byte change.

## Status

**0.7.7a is a frozen/reviewer-qualified candidate derived only from exact approved0.7.7. OWNER FIELD APPROVAL PENDING. Exact bytes are not owner-approved until native field qualification and explicit APPROVE; a defect preserves the candidate and requires a new version from the last approved parent.**
