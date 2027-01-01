# Rescue 0.4.2 validation record

**Release:** Rescue 0.4.2 — Claim Dependency Graph + Proof Capsules  
**Validation date:** 2026-08-11  
**Canonical parent:** owner-approved Rescue 0.4.1a  
**Status represented by this record:** source/release candidate validation before immutable delivery packaging. Owner field approval is still required.

## 1. Parent provenance gate

Development began only from the exact owner-approved Rescue 0.4.1a source archive.

```text
503643c819af0ad36f160e4729b6dd2ae9da869a7cda61c0ad659e3ba8bede82  rescue-0.4.1a.tar.gz
```

The external archive SHA-256 was verified before editing and the parent's root `SHA256SUMS` verified
all 220 non-manifest regular files. Rescue 0.4.1 was not used as a development parent; it remains
immutable, unapproved, and superseded by the approved 0.4.1a replacement.

The approved 0.4.1a field watch and approved 0.4 Provable-Answer watch remain regression artifacts.

## 2. Implemented 0.4.2 feature

0.4.2 adds no privileged sensor and no persistent/protocol schema migration. It adds:

- first-class Claim Dependency nodes to `ProvableAnswer`;
- explicit dependency states `satisfied`, `blocked`, and `contradicted`;
- deterministic bounded Proof Capsule v1 JSONL export for `no-remote-network-v1`;
- capsule source commitments over finalized archive metadata, `session.json`, and canonical segment
  hashes;
- optional binding to an already validated Rescue Evidence index;
- standalone bounded capsule self-consistency verification;
- archive-backed full claim/dependency/source replay verification;
- optional Evidence-index re-verification/authentication;
- CLI surfaces to export and verify capsules;
- unit/integration/release contracts for the new feature.

The six v1 dependency nodes are:

1. `archive-coverage`;
2. `process-identity-coverage`;
3. `network-coverage`;
4. `exact-target-identity`;
5. `network-attribution-clarity`;
6. `contradicting-network-evidence`.

Negative proof remains fail-closed. `DISPROVEN` remains decisive when direct exact-identity
remote-endpoint evidence exists even if other negative-proof dependencies are blocked; blocked
states remain visible in the graph.

## 3. Proof Capsule trust boundary

Proof Capsule v1 uses a SHA-256 trailer over the exact preceding capsule payload bytes. This is
**internal self-consistency, not authentication**. A party able to replace the entire capsule can
recompute an unkeyed digest.

Verification levels are deliberately distinct:

- standalone: bounded structure/graph/reference/trailer verification; output states the capsule is
  unsigned/unauthenticated and the source archive was not replayed;
- archive replay: finalized archive is reverified, claim/dependency graph/source commitments are
  recomputed, and canonical capsule equality is required;
- Evidence replay: optional Evidence index must reverify and its SHA-256/authentication state must
  equal the bound capsule value. Signed indexes require the public key.

Evidence-index binding is corroborative in v1. It does not claim that every raw observation used by
an absence proof is authenticated by the Evidence index.

## 4. Proof Capsule safety bounds

The implementation enforces:

- capsule maximum size: 8 MiB;
- record maximum size: 2 MiB;
- record count maximum: 16,384;
- archive segment commitments: maximum 4,096;
- dependency nodes: maximum 128;
- dependency evidence references: maximum 4,096;
- challenge context records: maximum 4,096.

Capsules are created with `O_NOFOLLOW`, mode `0600`, checked write loops, `EINTR` handling, and
exclusive creation unless explicit `--force` overwrite is requested.

## 5. Privileged-boundary / compatibility result

The privileged-boundary audit passed. `rescue-collector` remains root, read-only, bounded,
shell-free, external-process-free, `fork`/`exec`/`posix_spawn`-free, and private-key-free.

No 0.4.2 change was made to collector protocol v11 (`RSCA`), snapshot v8, process event v4, network
event v3, archive v1, baseline v2, observation v1, Evidence v3, evidence-index v1, watch descriptor
v1, or RWS1 v1.

Claim dependency construction, capsule export, and capsule verification are unprivileged analysis
operations.

## 6. GCC fatal-warning validation

The release source was compiled with the project's fatal-warning policy, including:

```text
-std=c++17 -O2 -Wall -Wextra -Wpedantic -Wconversion -Wshadow -Werror
```

The validation runner lacks the ncurses development header and unversioned ncurses/tinfo linker
symlinks. Full binary validation therefore used an **external, non-packaged ncurses compatibility
header shim** plus direct paths to the installed versioned runtime libraries. The shim is not Rescue
source and must not appear in release archives.

A clean GCC compilation command hit the execution-runner ceiling near the end of source compilation;
no unit-test credit was assigned to that invocation. The remaining objects/link were completed in a
separate command and the entire unit suite was then run separately.

### GCC unit result

All **29** unit suites passed:

- parsers;
- observation;
- configuration;
- options;
- baseline;
- collector protocol;
- process events;
- process reconciliation;
- network attribution;
- persistence collector;
- persistence semantics;
- network events;
- Evidence;
- correlation;
- correlation replay;
- baseline diff;
- inotify watcher;
- package integrity;
- observation archive;
- watch session;
- executable memory;
- Investigation;
- Evidence index;
- finalized Investigation;
- systemd integrity;
- release stability contract;
- Coverage Ledger / Provable Answers;
- Active Coverage Challenge;
- Claim Dependency Graph / Proof Capsule.

The inherited `_FORTIFY_SOURCE=3` + `-Werror=unused-result` Active Coverage Challenge portability
gate also passed.

## 7. GCC runtime/release validation

Completed normal/runtime gates passed:

- privileged-boundary audit;
- systemd integrity unit + legacy-upgrade integration;
- tmpfiles/runtime DAC regression;
- Release Readiness integration;
- pseudo-terminal/report/signed-baseline integration;
- periodic Evidence rotation/chain verification;
- baseline diff/reviewed-update integration;
- collector protocol integration;
- collector watch-lease idle-exit/socket-reactivation integration;
- fragmented collector transport: 949,195 bytes across 20 packets in this validation pass;
- Doctor integration;
- collector restart/session resynchronization;
- persistent watch detach/exact-ID resume;
- executable-memory live integration;
- Process Investigation integration;
- Coverage Ledger / Provable Answer CLI integration;
- Active Coverage Challenge live integration;
- Claim Dependency Graph / Proof Capsule CLI integration;
- 100,005-record rotating Evidence checkpoint test;
- 15-second unattended soak;
- staged install/reinstall/uninstall/config-preservation integration;
- correctly rendered `systemd-analyze verify` for the service/socket pair.

One ad-hoc `systemd-analyze verify` attempt used the wrong unit-name/render context and caused the
socket to resolve the unrendered source service template. That failed attempt is not credited. The
correctly named/rendered service/socket pair was then verified successfully.

## 8. Owner field-regression replay during development

The approved Rescue 0.4 field watch was replayed through the 0.4.2 proof machinery.

Expected Provable Answers remained intact:

- Firefox PID 272299/start-time 10748159, sequences 1-248 -> `DISPROVEN`, direct evidence sequences
  13 and 16;
- Rescue PID 554390/start-time 18699428, sequences 1-248 -> `INDETERMINATE`;
- same Rescue identity, sequences 19-248 -> `PROVEN-WITHIN-COVERAGE`.

The bounded proven claim exported and source-replay-verified as a Proof Capsule. The Firefox capsule
preserved the decisive contradicting evidence while still retaining blocked early negative-proof
dependencies.

The approved 0.4 Evidence index used for binding has SHA-256:

```text
513d7ade40ede4207ef063cbc1198c596d3a161d1a5c1b94e3602e60375375fe
```

Its bound HTML report SHA-256 is:

```text
607234795fcd2dabe98ddd9d283d49af363e8eeb95b7bd4efb2e2508c38d6dfb
```

## 9. Pre-freeze correctness findings and fixes

### 9.1 Relocated Evidence-bundle report path

The first Evidence-binding replay against the approved 0.4 bundle failed because its Evidence index
stored a relative `./rescue-report-...html` path. The existing verifier resolved that path against
the caller's current working directory, not the relocated bundle directory.

0.4.2 was corrected so capsule Evidence binding derives the standard sibling HTML report path from
`*.evidence.index.json` and supplies the report explicitly to the existing Evidence verifier. The
pre-fix failure is not credited. Bound capsule export and both archive/Evidence replay verification
passed after the fix.

### 9.2 Clang signedness portability finding

Clang 17 with fatal warnings rejected the original JSON escape loop in `src/proof_capsule.cpp` for an
implicit signed-`char` to `unsigned char` conversion under `-Wsign-conversion`. GCC accepted the same
code.

The loop was corrected to iterate `char` and perform an explicit `static_cast<unsigned char>` before
byte classification. Warning flags were not weakened. GCC unit/Proof Capsule regression was rerun
after the correction, and the corrected source then passed clean Clang compilation and validation.

### 9.3 Current-version runtime fixtures

Normal runtime validation found several current-facing integration fixtures still asserting
`Rescue 0.4.1a`. They were updated to 0.4.2. Historical release records were not rewritten. All 29
units and affected integrations were rerun after the correction.

## 10. Clang 17 validation

Compiler:

```text
clang version 17.0.0
```

The first Clang clean build exposed the signedness issue described above and is not credited. The
corrected source was copied into a clean Clang tree and rebuilt.

The corrected release source passed fatal-warning Clang compilation, final linking, the inherited
FORTIFY challenge compile gate, and **all 29 unit suites**.

High-value Clang runtime results passed:

- terminal/report/signed-baseline;
- collector protocol;
- collector lifecycle;
- fragmented transport (949,251 bytes / 20 packets);
- Doctor;
- collector restart/resynchronization;
- persistent watch detach/resume;
- executable-memory live integration;
- Investigation;
- Coverage Ledger / Provable Answers;
- Active Coverage Challenge;
- Claim Dependency Graph / Proof Capsule.

A grouped Clang command hit the runner ceiling while executable-memory integration was active.
Restart/resume had completed before the ceiling; executable-memory and all unfinished downstream
constituents were rerun independently and passed.

## 11. Clang ASan/UBSan/LeakSanitizer validation

A clean copy of the corrected source was rebuilt under Clang with:

```text
-fno-omit-frame-pointer -fsanitize=address,undefined
ASAN_OPTIONS=detect_leaks=1:halt_on_error=1
UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1
```

All Rescue/collector source files and all unit-test targets compiled under the sanitizer build.

All **29** unit suites passed with sanitizer halting/leak detection enabled.

Sanitizer runtime results passed:

- terminal/report/signed-baseline;
- Evidence rotation;
- baseline review/update;
- collector protocol;
- collector lifecycle;
- fragmented transport (950,155 bytes / 20 packets);
- Doctor;
- collector restart/session resynchronization;
- persistent watch detach/resume;
- executable-memory live integration;
- Investigation;
- Coverage Ledger / Provable Answers;
- Active Coverage Challenge;
- Claim Dependency Graph / Proof Capsule;
- 100,005-record rotating Evidence checkpoint;
- 15-second unattended soak.

One grouped sanitizer restart/resume command printed explicit pass results for both constituents but
the outer runner later hit its execution ceiling during teardown. To avoid relying on a timed-out
shell, both restart and resume were rerun individually and passed; only the independent reruns are
credited here.

## 12. Package/release-contract requirements

The 0.4.2 package contract requires:

- this `VALIDATION_RECORD_0.4.2.md`;
- `docs/0.4.2-claim-dependency-proof-capsules.md`;
- `include/rescue/proof_capsule.hpp`;
- `src/proof_capsule.cpp`;
- `tests/test_proof_capsule.cpp`;
- `tests/integration_proof_capsule.py`;
- current `VERSION` = `0.4.2`;
- current `SAVEPOINT.md` release = 0.4.2;
- no packaged private `RESTORE.md`;
- no root-level generated `rescue-session-*` directory.

Historical validation records and design notes remain in the package for lineage.

## 13. Release caveats / claims not made

0.4.2 does **not** claim:

- that an unsigned capsule hash authenticates the capsule creator or source history;
- that replay against an ordinary finalized archive defeats same-user/root fabrication;
- that every raw absence-proof observation is authenticated by the optional Evidence index;
- that `PROVEN-WITHIN-COVERAGE` means the host/kernel/firmware/hardware is globally clean;
- that arbitrary same-kernel compromise is detectable from in-guest evidence alone;
- that Active Coverage Challenge success upgrades unrelated loss or retroactively proves earlier
  blind intervals.

The new feature is an auditable derivation/export layer over RESCUE's existing bounded evidence and
coverage semantics.

## 14. Freeze / delivery rule

After this record and the release/package contracts pass, the source tree is to be cleaned of build
outputs, binaries, Python caches, generated watch/session material, and private RESTORE material.
The internal root `SHA256SUMS` is then regenerated over every other regular release file before
immutable delivery packaging.

Deterministic archive construction, ZIP/tar stored-tree parity, extracted-manifest verification, and
exact final-delivery ZIP retesting are external post-freeze delivery checks. Their exact archive
hashes and exact-delivery results belong in the separate private `RESTORE.md` and external checksum
handoff, avoiding a circular archive-hash claim inside the archive being hashed.
