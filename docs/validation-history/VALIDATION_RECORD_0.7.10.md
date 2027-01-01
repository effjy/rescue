# Rescue 0.7.10 Validation Record

Release: **0.7.10 — Report Priority Ordering v1**  
State at freeze: **reviewer-qualified candidate / OWNER FIELD APPROVAL PENDING**

## Scope

Presentation-only HTML report ordering. Immediately after the report hero/cards, the first full sections are now:

1. Active findings
2. Bounded incident correlation
3. Process reconciliation diagnostics
4. System and configuration summary
5. Effect Obligation Ledger v1 and the remaining inherited ledgers/details

No report data is removed, duplicated, reclassified, filtered or semantically changed.

## Parent / lineage

Derived only from exact OWNER-APPROVED Rescue0.7.9:

- ZIP SHA-256 `2fbbda0d3ffb42d03fe9ff485832d2ba6e792b5afb52f9a721abed00f08dbdb1`
- tar.gz SHA-256 `3e742c9aa32be7f2a5b58087303003b0ba62dec6385aff8a0b7eea71ce686f60`
- external checksum SHA-256 `29478f1c804c647c0a4f8f0a12919b286487f65e8c47bc4da40746412b199476`
- parent internal manifest verified 349/349 before source mutation.

The unchanged parent was rebuilt with fatal warnings and its full 42-suite C++ matrix completed PASS in the reviewer environment. The first parent build/test attempts hit the runner ceiling during compilation and receive zero complete PASS credit; unchanged continuations completed the qualification.

## Implementation delta

Production semantic delta is limited to `src/reports/html_report.cpp`: the existing Active findings, Bounded incident correlation and Process reconciliation diagnostics rendering blocks are moved ahead of the System/configuration summary and ledgers.

`tests/integration_terminal.py` adds a strict relative-order regression. Version/release/package documentation is advanced to 0.7.10. No collector implementation or wire-schema file is changed.

## Reviewer qualification earned

- strict/fatal-warning application + collector build PASS with the existing external validation-only ncurses compatibility header and installed versioned ncurses/tinfo runtime libraries;
- full C++ matrix **42/42 PASS**;
- pseudo-terminal report + signed-baseline integration PASS with explicit order assertion `Active findings < Bounded incident correlation < Process reconciliation diagnostics < System and configuration summary < Effect Obligation Ledger v1`;
- Doctor protocol13/snapshot13 PASS;
- collector protocol integration PASS;
- Bounded Negative Claim live prerequisite-gating PASS;
- Effect Obligation Ledger live integration PASS;
- inherited Critical File Integrity Explanation Obligation live lifecycle PASS;
- persistent Watch detach/resume PASS;
- package contract PASS;
- privileged-boundary audit PASS;
- collector systemd sandbox static/classifier contract PASS.

A combined adjacent-integration invocation reached the runner ceiling while the inherited critical-file integration was active. That combined invocation receives zero critical-file PASS credit. Its validation-only Watch process was terminated, and the exact unchanged target was rerun alone and PASS. No product/source/package semantic byte was changed by that cleanup.

## Security / compatibility boundary

Collector protocol13, Snapshot13, Resource Meter schema4, BNC schema1, Effect Obligation Ledger schema1, process/network event schemas and persistent archive/Evidence/baseline/Proof/watch formats are unchanged.

No new collector request/field/read class, capability, filesystem write authority, shell/external process, private key, BPF/LSM/perf, nftables, TETHER/CausaWall authority, remediation, quarantine or enforcement is added.

The collector service policy remains byte-identical to approved0.7.9.

## Reviewer environment limitation

The reviewer container lacks native ncurses development headers/unversioned linker metadata. Full application validation therefore uses the established external validation-only `/mnt/data/rescue-validation-ncurses/ncurses.h` and installed `libncursesw.so.6` + `libtinfo.so.6`. The shim is outside the release and must never be packaged. Native Ubuntu owner compilation remains field qualification.

## Next-slice boundary

The owner-requested quiet percentage/color/spinner Makefile UX is deliberately **not** included here. It is queued as the immediate next narrow slice after explicit owner approval of 0.7.10. No 0.7.11 source mutation is authorized while this gate is open.

## Exact-package replay

Preliminary deterministic package identities before final validation-ledger-only promotion:

- ZIP: `b309bad7ba07847f38c8e3a5514d317de4981561fc9a699e421dcec1de70ed5f` / 1,550,473 bytes;
- tar.gz: `5244e9f738cf9396048ca717c1e3e563793d7c43561fdb76582cebbbbf3514ac` / 1,297,988 bytes;
- ZIP A/B byte-identical; tar A/B byte-identical; ZIP↔tar path/type/mode/content parity 369/369 exact; RESTORE/private design-audit leakage zero.

A fresh exact preliminary ZIP extraction passed internal manifest 351/351, package contract, strict/fatal-warning application+collector build, full **42/42 C++**, and the pseudo-terminal/signed-baseline report integration with the explicit priority-order assertion. The build and test compilation each crossed the runner ceiling once; interrupted invocations receive zero complete PASS credit, and unchanged continuations completed successfully.

Final promotion after that semantic replay changes only this validation record and internal `SHA256SUMS`. No implementation, test, version, service, Makefile, design-note or SAVEPOINT byte changes after the exact-package semantic replay. Final delivered packages therefore receive static manifest/package/audit/parity/determinism/leakage verification; no semantic recompile is claimed for validation-ledger-only bytes.
