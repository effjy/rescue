# Rescue 0.7 Validation Record

Release: **0.7 — RIVET Resource Meter Inventory & Coverage v1**

Status while this record is being written: implementation/validation in progress. Final freeze facts are appended only after exact package verification.

## Contract

- Approved parent: exact0.6.1a tar SHA `e5dea346d5670eabc8af24b3165b3938955d4029a1a7b4f1c703d73f6859076e`.
- Collector protocol v13; SnapshotResponse schema v10; Resource Meter Inventory schema v1.
- Meter families: cgroup CPU/I/O/memory, taskstats bounded self-PID sample, rtnetlink interface stats, block stats, PSI CPU/memory/I/O.
- Explicit coverage states/limits and sample timestamp.
- 5-second collector-side meter cache; numeric sample changes alone are not coverage transitions.
- `resource_reconciliation=not_implemented`, `residual_calculation=not_implemented`, `malware_classification=not_implemented`, `accounting_trust=not_implemented`, `meter_absence_claimed=false`.
- No collector sandbox/capability expansion; no shell/external process/write/enforcement/classifier.

## Validation log

- Resource Meter Inventory unit fixture: PASS during implementation.
- Collector protocol schema-v10 / ResourceMeter serialization round-trip: PASS during implementation.
- Strict collector build: PASS during implementation.
- Strict app compile/link uses an external validation-only ncurses compatibility header because reviewer container lacks ncurses development headers; this shim is outside the release tree and must never be packaged.
- A first full app build attempt stopped on the missing reviewer ncurses headers: zero PASS credit.
- An external-shim continuation compiled the new app/report code but hit the runner ceiling in unrelated remaining objects: zero complete-build credit.
- A subsequent external-shim attempt exposed missing validation-shim declarations, then a missing explicit libtinfo link: zero complete-build credit for those attempts. The validation shim only was corrected; release source was unchanged.

## Credited validation before freeze

Completed on the unchanged0.7 source unless stated otherwise:

- Resource Meter Inventory fixture/parser/bounds/state tests: PASS.
- Collector protocol typed Resource Meter Inventory round-trip and snapshot schema-v10 contract: PASS.
- Release stability/version coherence: PASS; `VERSION`, compiled `kVersion`, display version and help producer identity are0.7.
- Strict fallback collector build: PASS.
- Strict fallback app build/link with external reviewer-only ncurses compatibility header and installed versioned ncurses/tinfo libraries: PASS. The shim is outside the release tree.
- Full ordinary C++ matrix: **40/40 PASS**.
- Collector systemd sandbox static policy + deterministic runtime classifier self-test: PASS; the0.6.1a service policy is intentionally unchanged.
- Privileged-boundary audit: PASS; no shell/external-process execution in collector code.
- Package/tree contract before freeze: PASS.
- Staged install/upgrade/uninstall coherence and config preservation: PASS.
- Release-readiness integration: PASS.
- Operational Doctor integration: PASS at collector protocol13 / snapshot10.
- Real collector/report integration: PASS; report requires the RIVET meter section plus `resource_reconciliation=not_implemented` and `malware_classification=not_implemented`.
- Fragmented collector transport: PASS with a 975,928-byte snapshot payload over20 packets.
- Executable-memory live integration: PASS after a first runner-ceiling attempt received zero credit.
- Historical exact approved0.6.1a field archive replay under0.7: PASS — Rescue source version0.6.1a,480 observations, sequence1-480 contiguous,2 segments, segment hashes/gzip/manifest/private modes valid.
- Historical exact approved0.6.1a Evidence-index replay under0.7: PASS —478 records,0 omissions, report binding VERIFIED, unsigned/internally-valid semantics preserved.
- Reviewer-side `make check-root`: tmpfiles PASS; live systemd sandbox SKIP because systemd is not PID1. No live-enforcement PASS is claimed by0.7 validation; the sandbox itself is unchanged from owner-approved0.6.1a.

## Explicitly uncredited/corrected attempts

1. First full app compile without native ncurses development headers failed at `#include <ncurses.h>`: zero build credit.
2. First external-ncurses-shim app continuation hit the runner ceiling before all objects completed: zero complete-build credit.
3. The first shim revision lacked `flushinp`, then `clearok`/`touchwin`; subsequent source-unchanged attempts exposed those validation-shim omissions: zero build credit from those attempts.
4. The first complete shim link lacked an explicit versioned `libtinfo` dependency in this reviewer environment and failed at link: zero complete-build credit. The external link command only was corrected.
5. First ordinary `make test` invocation inherited the reviewer ncurses-header limitation and stopped: zero matrix credit. A source-unchanged external-shim run later completed40/40.
6. The first external-shim `make test` link used the unversioned `-lncursesw` name unavailable in this container: zero matrix credit. The source-unchanged rerun used installed versioned ncurses/tinfo libraries and completed40/40.
7. The first real collector integration after bumping0.7 correctly exposed a stale integration expectation for report text `Rescue 0.6`. No collector-integration credit from that attempt. The test contract was updated to0.7 and additionally required the RIVET semantic-boundary strings; the unchanged product behavior then passed.
8. The combined fragmented+memory-map integration invocation hit the runner ceiling after fragmented transport passed but before memory-map completion. Fragmented PASS stands; no memory-map credit from that batch. Memory-map integration was rerun separately and PASSed.

## Reviewer environment / field qualification boundary

The reviewer container lacks native ncurses development headers and native PipeWire development headers. The exact source remains CI-configured for native PipeWire GCC/Clang profiles plus fallback; no reviewer-side native PipeWire compile is claimed for0.7. No full sanitizer marathon or long soak is claimed for this narrow Phase1 slice.

Owner field qualification should install the exact frozen0.7 candidate on the native Ubuntu host, confirm Doctor reports protocol13/snapshot10, run a normal watch/report, and inspect the new RIVET inventory. Important field questions are: whether cgroup/PSI/block/rtnetlink remain observed under the approved sandbox, whether taskstats is observed or explicitly inaccessible/unsupported, whether bounds/omissions remain honest, and whether ordinary process/network/persistence/socket/PipeWire coverage remains unchanged. A missing taskstats sample is not by itself a release defect if the coverage row truthfully records the sandbox/kernel limitation; do not expand privileges merely to make Phase1 look complete.
