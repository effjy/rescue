# Rescue 0.7.14 Validation Record

## Release identity and parent

Release: **0.7.14 — Documentation & Schema Consistency v1**  
Parent: exact OWNER-APPROVED/canonical/immutable Rescue 0.7.13.

Exact approved parent tar.gz: 1,330,179 bytes; SHA-256 `5fa64d7a273889506d7797e58569b93ee29f604cfa19b48d4a546afbd2f7062f`.

0.7.14 is documentation/release-gate only. Runtime implementation under `src/` is byte-identical to exact 0.7.13; `include/` differs only at `include/rescue/version.hpp` for release-version plumbing. The packaged collector service remains byte-identical SHA-256 `7f4ced1c1e2237ec6fd9a65c2aaff83be26fe2f1eae80e8e57758acbb2b9aad4`. Existing score implementation `src/types.cpp` remains byte-identical SHA-256 `111e56c572a395b64e2942ad612e6bd41ec00d5795a61e3771ef4dede9847e32`.

## Scope

The slice corrects current/normative documentation drift and adds a deterministic fail-closed consistency gate. It does not change detector semantics, finding severity/keys, correlation, Assessment Validity, baseline policy, Evidence/report/archive semantics, collector protocol or snapshot value, persistent schemas, capability/read classes, filesystem-write authority, remediation or enforcement.

Current documentation now distinguishes current/normative surfaces from historical release evidence. Historical versioned design notes and `docs/validation-history/` intentionally retain their historical version/schema statements.

`tests/check_documentation_consistency.py` parses `VERSION` and C++ constants and checks:

- release version/current document headings;
- collector protocol and snapshot schema;
- process/network event schemas;
- Resource Meter schema;
- Bounded Negative Claim schema;
- Effect Obligation Ledger schema;
- Assessment Validity schema;
- baseline schema;
- Evidence and Evidence-index schemas;
- observation archive schema;
- current CHANGELOG/docs-index markers;
- current collector-protocol schema markers.

The Makefile wires `documentation-consistency-test` into ordinary `make check`, `package-check`, and therefore `release-check`/CI paths.

## Current compatibility contract

- collector protocol: 13
- collector snapshot schema: 13
- process-event schema: 4
- network-event schema: 4
- Resource Meter schema: 4
- Bounded Negative Claim schema: 1
- Effect Obligation Ledger schema: 1
- Assessment Validity schema: 1
- baseline schema: 2
- Evidence schema: 3
- Evidence-index schema: 1
- observation archive schema: 1

No value above changes in 0.7.14.

## Documentation consistency qualification

Direct positive run: PASS.

A validation-only negative mutation changed `docs/current-contract.md` collector snapshot from 13 to 12. The checker failed nonzero with `Collector snapshot schema drift: expected 13, found 12`. The exact original document was then restored and the checker reran PASS. The negative mutation was never part of a release package.

Checker SHA-256 before package freeze: `25a8ae81def33439d44c0575184faf77ae297f7809b7b753cb8df8f4c48fc824`.

## Build and unit qualification

Validation environment lacks native ncurses development headers and native PipeWire development headers. Compilation therefore used an **external validation-only ncurses compatibility header/link shim** outside the source tree plus the installed ncurses runtime library, with `PIPEWIRE_AVAILABLE=0`. The shim is not packaged and receives no product/source status.

A first full build invocation reached the runner execution ceiling before completion and receives zero PASS credit. A continuation then exposed missing declarations in the external ncurses validation shim; that attempt also receives zero PASS credit and caused no release-source change. After correcting only the external shim, the exact unchanged candidate completed a strict fatal-warning fallback build under:

`-std=c++17 -O2 -Wall -Wextra -Wpedantic -Wconversion -Wshadow -Werror`

and both `rescue` and `rescue-collector` linked successfully.

**45/45 C++ unit suites PASS.** This is the inherited 0.7.13 runtime suite count; 0.7.14 adds a deterministic Python documentation gate rather than a runtime C++ suite.

Binary help surfaces report `Rescue 0.7.14` / `Rescue 0.7.14 privileged collector`.

## Integration and security qualification

Completed PASS results on the unchanged candidate:

- documentation consistency direct gate;
- privileged-boundary audit;
- collector systemd sandbox static policy contract and runtime-classifier self-test;
- release-readiness integration;
- systemd installation-integrity unit gate;
- pseudo-terminal + signed-baseline integration;
- periodic Evidence rotation and chain verification;
- baseline signing/verification (collector-backed diff/update SKIPPED because a verified installed root collector was unavailable in the reviewer environment; no PASS claimed for that skipped subpath);
- collector protocol integration;
- operational Doctor integration;
- fragmented collector transport: 982,316 bytes across 20 packets;
- collector watch-lease lifecycle/reactivation;
- collector restart/session resynchronization;
- persistent Watch detach/resume;
- executable-memory live integration;
- Effect Obligation Ledger live observer-only integration;
- Critical File Integrity Explanation Obligation live integration;
- quiet build progress / color-spinner / V=2 verbose / failure-diagnostic integration;
- staged install/upgrade/uninstall coherence and configuration preservation.

One grouped integration invocation hit the runner ceiling while entering Watch-resume; that invocation receives zero PASS credit. Watch-resume was rerun separately and PASS. Another grouped invocation left a reviewer test Watch alive after timeout; the next Effect-Ledger attempt correctly refused a second active Watch and receives zero PASS credit. Only the reviewer-owned residue was terminated/removed; Effect Ledger was rerun from a clean test state and PASS.

## Explicit limitations / nonclaims

- No native ncurses-header build is claimed in this reviewer environment.
- No native PipeWire development-profile build is claimed here; fallback mode was used.
- The baseline-review collector-backed diff/update subpath was skipped because the reviewer environment had no verified installed UID-0 collector; no PASS credit is assigned to that skipped subpath.
- No new sanitizer claim is made for 0.7.14 because the release adds no runtime C++ implementation path; inherited runtime source is byte-identical except version plumbing. Existing historical sanitizer evidence remains historical evidence only.
- No long owner-host soak or native Ubuntu field acceptance is claimed before owner field approval.

## Security conclusion before owner field gate

No runtime/privilege/protocol/schema semantic change is present. The new release gate makes stale current documentation a build/release failure while preserving historical documentation as historical evidence. Exact 0.7.14 remains a frozen candidate until explicit owner field approval; exact 0.7.13 remains canonical/immutable/sole approved development parent until that gate closes.
