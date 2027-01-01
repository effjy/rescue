# Rescue 0.7.1 Validation Record

Release: **0.7.1 — RIVET Meter Delta Windows & Watch Uptime v1**

## Contract

- Exact parent: owner-approved Rescue0.7.
- Collector protocol v13; SnapshotResponse schema v11; Resource Meter schema v2.
- RIVET deltas are consecutive/bounded accounting observations, not residual/guilt/classification claims.
- Watch uptime is derived from persisted watch-session start and shares row0 with current date/time.
- Approved0.6.1a collector sandbox policy is unchanged; no new privilege/read class/dependency/enforcement.

## Completed source-tree validation

- Exact0.7 internal manifest verification before modification: PASS.
- Strict/fatal-warning fallback app + collector build with external validation-only ncurses compatibility header: PASS. The shim is outside the package and no native ncurses reviewer build is claimed.
- Ordinary C++ suite matrix: **40/40 PASS**.
- Resource-meter deterministic regression: PASS — monotonic delta, reset-or-wrap regression, legitimate gauge decrease, freshness, and overlong-window non-comparability.
- Collector live payload regression: PASS — Resource Meter v2 delta metadata/value survives bounded snapshot encode/decode.
- Watch-session regression: PASS — zero/53m17/day-aware/unknown elapsed formatting.
- Release stability contract: PASS at version0.7.1, protocol13, snapshot11, meter schema2/model v1.
- Operational Doctor integration: PASS at protocol13 / snapshot11.
- Real collector/report integration: PASS with RIVET Meter Inventory + Delta Windows semantic-boundary markers.
- Pseudo-terminal + signed-baseline integration: PASS and live terminal stream contains inline ` | Watch ` counter marker.
- Persistent watch detach/resume integration: PASS after independently rerunning the timed-out constituent; exact descriptor producer0.7.1 required.
- Fragmented collector transport: PASS after corrected stale assertion; a 995,005-byte snapshot crossed 21 logical packets under protocol13/snapshot11.
- Executable-memory / memory-map live integration: PASS.
- Release-readiness integration: PASS.
- Staged install/upgrade/uninstall coherence and config preservation: PASS.
- Systemd upgrade integration: PASS.
- Root tmpfiles runtime semantics: PASS.
- Collector sandbox static policy + runtime-denial classifier self-test: PASS. Service policy remains byte-identical to approved0.7/0.6.1a.
- Historical exact approved0.7 archive replay: PASS — producer0.7,3377 contiguous observations,2 segments, hashes/gzip/manifest/private modes valid.
- Historical exact approved0.7 Evidence replay: PASS —3362 records,0 omissions, report VERIFIED, final checkpoint `c951a4f9f971b556ca5f2aef1d18f3ac5d4bb3818d620febe889233756004c57`.

## Corrected/zero-credit attempts

1. A synthetic delta fixture initially failed because its fixture-only `assessmentComplete` flag was false. No production semantic change was made; corrected fixture passed. The failed attempt gets zero PASS credit.
2. Initial Pong test fixture still advertised snapshot10 after the schema bump. No protocol PASS credit from that run; fixture was updated to current11 and stale-schema rejection moved to10, then passed.
3. A combined live-integration batch passed Doctor/collector/terminal but hit the runner ceiling before watch-resume completed. Watch-resume received zero credit from that batch and was rerun separately to PASS.
4. The inherited approved0.7 `integration_watch_resume.py` asserted historical producer string0.5.6. This is a stale validation-contract defect discovered post-approval; it did not alter approved0.7 bytes.0.7.1 updates the contract to its exact current producer and records the discrepancy.
5. The inherited fragmented-collector regression updated the fixture payload to snapshot11 but still compared the decoded schema against10. That run received zero PASS credit; the exact assertion was corrected to11 and the unchanged implementation then passed with995,005 bytes across21 packets.
6. An Evidence replay command was first invoked from a directory where the historical index's relative report path did not resolve. It received zero verification credit; rerun with the exact extracted report path passed3362/0 omissions/report VERIFIED.
7. A combined memory-map/release-readiness command hit the runner ceiling after memory-map PASS. Memory-map keeps its independent PASS; release-readiness received zero batch credit and was rerun alone to PASS.
8. Direct `systemd-analyze verify` against the unsubstituted service template rejected literal `@BINDIR@`, as expected. That invocation received zero credit. The project sandbox contract subsequently verified the substituted temporary unit and passed.
9. The active0.7.1 `ARCHITECTURE.md` initially retained a stale sentence saying snapshot v10. A pre-freeze contract sweep found it; documentation was corrected to v11 before package freeze. No runtime/source semantic change resulted.

## Intentionally unclaimed

- No resource reconciliation/residual accuracy claim.
- No malware-detection accuracy, false-positive, semantic-debt or accounting-trust claim.
- No Deferred-Accounting Escrow.
- No full sanitizer marathon or long soak claimed by this narrow slice.
- No reviewer-side native PipeWire build or live-systemd sandbox requalification claimed; the service policy is unchanged from owner-approved0.6.1a.
- Field qualification is still required for actual host meter delta/reset/freshness behavior and visual inline Watch uptime behavior.
## Preliminary exact-package replay

- Deterministic preliminary ZIP A/B: byte-identical.
- Deterministic preliminary tar.gz A/B: byte-identical.
- Preliminary package shape: **313 regular files +17 directories =330 entries**; internal manifest **312/312** before its self-excluded manifest file.
- Direct ZIP/tar path/type/mode/content parity: exact.
- Preliminary exact ZIP fresh extraction: internal manifest PASS; package-check PASS; privileged-boundary audit PASS; sandbox static policy/classifier PASS; RESTORE absent.
- Preliminary exact ZIP strict/fatal-warning fallback build: PASS after one runner-ceiling continuation on the same unchanged extraction. The interrupted invocation gets zero complete-build credit.
- Preliminary exact ZIP ordinary C++ suite matrix: **40/40 PASS**.
- Preliminary exact ZIP Doctor: PASS at protocol13/snapshot11.
- Preliminary exact ZIP real collector/report integration: PASS.
- Preliminary exact ZIP pseudo-terminal/signed-baseline integration: PASS, including inline same-row ` | Watch ` marker.
- Preliminary exact ZIP persistent watch detach/resume integration: PASS.
- Preliminary exact tar fresh extraction: internal manifest/package-check/audit/sandbox-static PASS; RESTORE absent.
- Final promotion is permitted to change only this validation record and the internal `SHA256SUMS`; all implementation, tests, service policy, release docs, Makefile, version and feature-design bytes must remain identical to the preliminary qualified package.

