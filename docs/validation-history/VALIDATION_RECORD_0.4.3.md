# Rescue 0.4.3 Validation Record

**Release:** Rescue 0.4.3 — Filesystem Challenge + Robust Calibration  
**Validation date:** 2026-08-11  
**Approval state at record creation:** fully validated implementation candidate; owner field approval pending  
**Approved parent:** Rescue 0.4.2 tar.gz SHA-256 `0951ff0f845e5cf2dec6521155fc32ae9e3846718162e75e78b883e5268f532d`

## Scope

0.4.3 adds the second Active Coverage Challenge observation class, `tmpfs-file-lifecycle-v1`, an independent `filesystem-watch` Coverage Ledger domain, and robust per-template/per-observation-path latency/grace calibration. It preserves Claim Dependency Graph / Proof Capsule schema v1 and the `no-remote-network-v1` derivation. Collector protocol v11, snapshot v8, process-event v4, network-event v3, archive v1, baseline v2, observation v1, Evidence v3/index v1, watch descriptor v1, and RWS1 v1 remain unchanged.

The privileged collector receives no new action, protocol field, execution capability, writable sensor, key, shell path, `fork`, or `exec` path. Challenge generation and calibration remain unprivileged.

## Parent provenance gate

The work tree was recreated from the exact owner-approved Rescue 0.4.2 source archive. Before editing:

- external tar.gz SHA-256 matched `0951ff0f845e5cf2dec6521155fc32ae9e3846718162e75e78b883e5268f532d`;
- the approved archive's internal `SHA256SUMS` verified completely;
- 0.4.2 remained the sole canonical parent throughout development.

No development was based on an unapproved or locally patched release.

## Filesystem Active Coverage Challenge

`tmpfs-file-lifecycle-v1` is detector-owned and bounded:

- runs in unprivileged `rescue`, not `rescue-collector`;
- requires `/dev/shm` to report tmpfs and to be accessible for the challenge;
- creates a random detector-owned name with `O_WRONLY|O_CREAT|O_EXCL|O_CLOEXEC|O_NOFOLLOW`, mode `0600`;
- writes fixed bounded non-executable content;
- closes, renames, unlinks, and attempts cleanup of both possible names;
- expects the existing inotify path to observe create, close-write, moved-to, and delete events;
- tags matching observations with challenge ID/template/synthetic-telemetry metadata;
- emits `entity_suspicion=none` and remains excluded from ordinary entity-suspicion correlation.

A generated-but-missed complete lifecycle degrades only `filesystem-watch`. Generator error or operator abort does not invent a sensor failure. Successful observations never erase independently worse coverage.

Manual runtime keys are `K` for `process-loopback-udp-v1` and `F` for `tmpfs-file-lifecycle-v1`. Automatic challenges remain disabled by default and, when enabled, alternate the two templates through one bounded runner with the existing shared per-watch maximum.

## `filesystem-watch` Coverage Ledger domain

0.4.3 adds `filesystem-watch` as an independent coverage domain. A configured, non-truncated watcher tree containing `/dev/shm` is reconciled. Watcher truncation degrades the domain. Inotify queue overflow marks it lost until watcher reconstruction clears that condition. Challenge overlays are independent of other domains and use the existing worst-active-state semantics.

The new domain does **not** claim complete filesystem truth. It expresses the health of the configured inotify observation path within Rescue's documented bounds and trust ceiling.

## Robust per-template calibration

Calibration is replay-derived per challenge template and observation path.

- Only clean `success` results with clean cleanup and no reached deadline are eligible.
- A sample is accepted only when the relevant domain is `complete` or `reconciled` across the challenge interval.
- Degraded/lost/unavailable relevant coverage rejects the sample instead of widening the calibration window.
- At most 256 healthy samples per template/path are retained for the bounded replay calculation.
- Median and median absolute deviation (MAD) are available from one accepted sample.
- A suggested grace window requires at least three accepted samples.
- Current grace derivation: `median + max(250 ms, 4*MAD)`, capped at 60,000 ms.
- An observed filesystem latency of integer `0 ms` is valid when `filesystem_observed=true`; sub-millisecond observation is not discarded as missing data.

Grace is race-window context only. It is not compromise proof, malware probability, a global confidence score, or permission to erase telemetry loss.

## Proof Capsule v1 backward compatibility

Adding `filesystem-watch` initially exposed two pre-freeze compatibility issues, both corrected before release freeze:

1. The first domain filter accidentally omitted the historical archive coverage record. The `no-remote-network-v1` canonical serializer was corrected to retain exactly its historical archive/process-identity/network coverage dependencies while excluding unrelated new domains.
2. A fully rebuilt 0.4.3 verifier initially regenerated the Proof Capsule header `producer` as the current release (`0.4.3`), causing a byte mismatch against an owner-approved 0.4.2 capsule whose serializer metadata says `0.4.2`. The verifier now preserves the parsed historical producer field while still recomputing the claim, dependency graph, source commitments, result, and every other canonical record from the supplied archive. A permanent unit regression covers compatible cross-release producer replay.

The owner-approved 0.4.2 `watch4` field capsule now source-replay-verifies under a freshly linked 0.4.3 binary with its exact historical payload SHA-256 unchanged:

`02eeee921b9c7467a5c3ec6e1b53aaab66e502afdacdc7461a21816a40905819`

Capsule self-consistency remains distinct from source replay and from Evidence authentication.

## Packaging-layout change requested by owner

Starting with 0.4.3, release archives contain exactly one root `VALIDATION_RECORD_*.md`: the current release record, `VALIDATION_RECORD_0.4.3.md`. The 29 historical validation records inherited from the approved parent are preserved unchanged under `docs/validation-history/` with an explanatory README. `package-check` enforces both the single-root-record count and the historical-record count.

`RESTORE.md` remains private and is never included in a release archive.

## GCC 14.2 fatal-warning validation

A clean GCC build used C++17 with `-O2 -Wall -Wextra -Wpedantic -Wconversion -Wshadow -Werror`. Because the validation runner lacks ncurses development headers and the unversioned linker symlink, the build used the same class of **external, non-packaged** ncurses compatibility header shim plus direct installed versioned ncurses/tinfo libraries used by prior releases. The shim is not release content.

Results:

- `rescue` reports `Rescue 0.4.3 - heuristic Linux system integrity monitor`;
- `rescue-collector` reports `Rescue 0.4.3 privileged collector`;
- all 29 C++ unit suites passed;
- `_FORTIFY_SOURCE=3` + `-Werror=unused-result` challenge-runner compile regression passed;
- privileged-boundary audit passed;
- systemd upgrade integration passed;
- tmpfiles/runtime-directory DAC regression passed;
- Release Readiness passed;
- PTY/report/signed-baseline integration passed;
- Evidence rotation passed;
- baseline review/update passed;
- collector protocol passed;
- watch-lease idle/socket-reactivation lifecycle passed;
- fragmented collector passed at 953,032 bytes / 20 packets;
- Doctor passed;
- collector restart/session resynchronization passed;
- persistent detach/exact-ID resume passed;
- executable-memory live integration passed;
- Process Investigation passed;
- Coverage Ledger / Provable Answer CLI passed;
- live `process-loopback-udp-v1` challenge passed;
- live three-sample `tmpfs-file-lifecycle-v1` + robust calibration integration passed;
- Claim Dependency Graph / Proof Capsule integration passed;
- 100,005-record rotating Evidence checkpoint passed;
- 15-second bounded soak passed;
- staged install/reinstall/uninstall/config-preservation check passed;
- correctly rendered `systemd-analyze verify` passed.

Two direct validation invocations were initially malformed and received no credit: one attempted the systemd-upgrade integration before building its helper target; another attempted the large-Evidence binary before its Makefile target built it. Both were rerun through the correct project targets and passed. A first manual `systemd-analyze verify` used `/usr/local/bin` without staging the binary and was likewise uncredited; the correctly rendered/staged verification passed.

## Approved-field backward regressions under GCC

The freshly linked 0.4.3 binary preserved all three approved field families:

- approved 0.4 watch: Firefox exact identity remains `DISPROVEN` with evidence 13/16; bounded Rescue identity sequence 19-248 remains `PROVEN-WITHIN-COVERAGE`;
- approved 0.4.1a watch: Coverage Ledger replays successfully, including the historical process/network challenge and the newly derived `filesystem-watch` domain without retroactive false certainty;
- approved 0.4.2 watch: `proof.jsonl` source replay succeeds with exact historical payload SHA-256 `02eeee921b9c7467a5c3ec6e1b53aaab66e502afdacdc7461a21816a40905819`.

## Clang 17 fatal-warning validation

A clean Clang 17 build with the same fatal-warning policy passed all 29 C++ unit suites and the FORTIFY challenge portability gate.

High-value Clang runtime results:

- terminal/report passed;
- collector protocol/lifecycle passed;
- fragmented collector passed at 953,148 bytes / 20 packets;
- Doctor passed;
- collector restart/resynchronization passed;
- detach/exact-ID resume passed;
- executable-memory integration passed on independent rerun;
- Investigation passed;
- Coverage/Provable Answers passed;
- live process/network challenge passed;
- live tmpfs/filesystem three-sample calibration passed;
- Proof Capsule integration passed;
- approved 0.4.2 historical capsule source replay passed with unchanged payload hash.

A grouped Clang runtime command hit the execution-runner ceiling while executable-memory integration was still active. Restart and detach/resume had already explicitly passed; memory and all later work from that command were not credited. Stale timed-out processes were cleared by PID after inspection, and executable memory plus the remaining high-value constituents were rerun independently and passed. An initial cleanup command using `pkill` terminated its own shell and was not credited as validation.

## Clang ASan / UBSan / LeakSanitizer validation

A clean Clang sanitizer build used AddressSanitizer and UndefinedBehaviorSanitizer with frame pointers; runtime set `ASAN_OPTIONS=detect_leaks=1:halt_on_error=1` and `UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1`.

The first combined sanitizer build command hit the execution-runner ceiling during compilation and received no blanket sanitizer credit. Compilation was continued from the remaining clean object graph, after which:

- all 29 C++ unit suites passed under sanitizer instrumentation;
- terminal/report passed;
- Evidence rotation passed;
- baseline review passed;
- collector protocol/lifecycle passed;
- fragmentation passed at 953,300 bytes / 20 packets;
- Doctor passed;
- collector restart/resynchronization passed;
- detach/exact-ID resume passed;
- executable-memory integration passed on independent rerun;
- Investigation passed;
- Coverage/Provable Answers passed;
- live process/network challenge passed;
- live tmpfs/filesystem three-sample robust calibration passed;
- Proof Capsule integration passed;
- 100,005-record Evidence passed;
- 15-second soak passed.

A sanitizer batch hit the runner ceiling after detach/resume had explicitly passed while executable-memory integration was active. Memory was uncredited from that batch; the stale watch PIDs were inspected and terminated explicitly, and executable-memory was rerun independently and passed.

No ASan/UBSan/leak failure was observed in the new filesystem lifecycle generator, inotify tagging, calibration replay/statistics, `0 ms` observed-latency handling, or Proof Capsule backward-replay correction.

## Validation-environment caveat

The validation runner contains versioned `/lib/x86_64-linux-gnu/libncursesw.so.6` and `libtinfo.so.6` but lacks the ncurses development header/unversioned link target required for an ordinary build. Full binary validation therefore used an external `/tmp` compatibility header shim and direct runtime-library paths. That shim is validation infrastructure only and is excluded from source/package content. Owner field compilation remains the authoritative ordinary Ubuntu build check.

## Freeze rule

After this record passes the package/current-version contract, build outputs, generated sessions, Python caches, and other residue are removed; the internal `SHA256SUMS` is regenerated from the clean source tree; source bytes are then frozen. Deterministic package A/B builds and exact-final-archive retesting happen only after this freeze. Final archive hashes and the exact delivery-package retest are recorded in the external checksum handoff and the separate private `RESTORE.md`, rather than creating a circular in-archive claim about the archive's own final hash.
