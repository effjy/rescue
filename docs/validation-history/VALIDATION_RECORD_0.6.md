# Rescue 0.6 Validation Record — Exact Identity & Release-Contract Hardening v1

Status: FROZEN CANDIDATE; source semantics and reviewer qualification complete; deterministic final packaging and exact-delivery replay follow; OWNER FIELD APPROVAL PENDING.

Parent: exact OWNER-APPROVED Rescue 0.5.9a — Persistence Coverage Checkpoint Contract Hotfix. Parent tar.gz SHA-256 `e67ccbcd2f589a339399e60086f43e976616146aa33481088b388b5193e94e81`.

## Trigger / reviewed gaps

Post-approval read-only review of exact 0.5.9a identified six foundation gaps. 0.6 intentionally addresses only the bounded correctness/release-contract set: exact PID/start-time race closure (F-01), stale Pong snapshot-schema advertisement plus missing live Pong validation (F-03/F-06), native/fallback PipeWire CI compilation coverage (F-04), non-root `make check` reproducibility (F-05), and the already-known 0.5.9a version-coherence blemish. Runtime root-collector sandbox tightening (F-02) is deliberately deferred to a separate field-tuned slice.

The historical 0.5.9 validation record is not rewritten. It says the stale Pong `snapshot_schema:8` defect was corrected before freeze, but exact delivered 0.5.9/0.5.9a source still emitted 8 while real SnapshotResponse schema was 9. 0.6 records that validation-accounting discrepancy and closes the behavioral test hole.

## Exact implementation boundary

- Shared procfs start-time parser/reader in `util` is used by both process inventory and memory-map inventory.
- Process metadata is retained as exact identity only when nonzero start time is stable before and after metadata collection; raced data is discarded and the ProcessInfo remains identity-incomplete.
- `/proc/<pid>/maps` is accepted only when its pre/post start time equals the paired process-inventory generation. Raced/stale PID mappings are discarded atomically and counted through existing `unreadable_processes`, preserving explicit incomplete memory coverage without a wire-schema bump.
- Snapshot schema remains v9. `kCollectorSnapshotSchemaVersion` is the shared compiled constant for snapshot defaults/parsing and Pong advertisement.
- Pong is parsed as a bounded typed document; client rejects protocol/schema mismatch. Doctor cross-checks Pong schema/session/start-time against the following SnapshotResponse.
- Release version is `0.6`; compiled/display/UI and staged-installed binary version are contract-checked against package `VERSION`.
- Normal `make check` no longer unconditionally executes root-only tmpfiles ownership repair; `check-root` provides that semantic gate and direct non-root fixture execution returns an explicit SKIP.
- CI declares native PipeWire GCC+Clang profiles requiring `libpipewire-0.3-dev`/`PIPEWIRE_AVAILABLE=1` and a separate `PIPEWIRE_AVAILABLE=0` fallback profile.
- No new protocol version, snapshot schema, sensor family, runtime dependency, collector read class/privilege, write/remediation/enforcement, BPF/LSM, ptrace, raw-memory, shell/external process, fork/exec or key capability.

## Credited qualification

- Exact approved 0.5.9a parent tar hash verified before development.
- Strict fatal-warning targeted compile for changed exact-identity sources: PASS.
- Focused `test-memory-maps`: PASS, including deterministic stale-generation rejection and live process-churn identity checks.
- Focused `test-collector-protocol`: PASS, including typed Pong parsing/bounds/strict-field contract and stale-schema exposure.
- `test-executable-memory-provenance`: PASS after shared identity helper integration.
- Strict full fallback-profile `rescue` + `rescue-collector` build: PASS with project `-Wall -Wextra -Wpedantic -Wconversion -Wshadow -Werror` policy, using an external validation-only ncurses compatibility header and exact installed ncurses/tinfo libraries because this runner lacks native ncurses development metadata. The shim is outside release bytes.
- Full C++ matrix: **39/39 PASS**.
- Final post-source-edit C++ matrix rerun: **39/39 PASS** using the documented external validation-only ncurses link workaround. This rerun includes the final memory-map truncation-validator adjustment that recognizes `unreadable_processes` as an explicit incomplete/truncation reason.
- Real Doctor integration: PASS. Doctor now consumes a live Pong, validates protocol13/snapshot9, then cross-checks the subsequent SnapshotResponse identity/schema.
- Real collector protocol integration: PASS.
- Executable-memory live integration: PASS, including W+X/deleted/memfd observations plus Executable Identity, Temporal Graph, Executable-Memory Provenance and Execution Provenance Epoch assertions under the new generation guards.
- Pseudo-terminal/report/archive/signed-baseline integration: PASS.
- Python syntax check for changed/affected integration files: PASS.
- Direct non-root tmpfiles fixture execution as user `nobody`: precise `SKIP: tmpfiles root-ownership repair requires uid 0`, return code 0; no false root-semantics PASS is claimed.
- Root tmpfiles runtime regression in this reviewer container: PASS.
- PipeWire fallback contract: PASS (`PIPEWIRE_AVAILABLE=0`).
- Staged install/upgrade/uninstall coherence: PASS using the external validation-only ncurses link workaround; staged `rescue` and `rescue-collector` help banners match package version0.6 and config preservation remains valid.
- Privileged-boundary source audit: PASS; no shell/external-process execution path added to collector source.
- Changed C++ sources (`util`, process collector, memory maps, collector protocol, Doctor) strict FORTIFY_SOURCE=3 compile with unused-result errors enabled: PASS.
- Historical owner-approved `watch-0.5.9a.tar.gz` replay with the 0.6 binary: archive verification PASS (7,509 contiguous observations /4 segments); Evidence index UNSIGNED/INTERNALLY VALID, 7,507 records, zero omissions, report VERIFIED. Historical producer metadata remains exactly 0.5.9 and is not rewritten.

## Native PipeWire qualification boundary

This runner does not provide `libpipewire-0.3-dev`, so it cannot locally compile the new `PIPEWIRE_AVAILABLE=1` CI profile. The 0.6 change makes native compilation an explicit CI contract rather than silently accepting fallback-only CI; owner/native CI qualification must exercise that profile. No claim of live desktop PipeWire callback coverage is made by this slice.

## Explicitly uncredited / corrected attempts

- Initial identity-helper implementation placed shared start-time functions in `process_collector.cpp`, creating a hidden link dependency from memory-map-focused test binaries. The broad link exposed undefined references. No PASS credit is assigned to that design; helpers were moved to shared `util` and focused/full tests then passed.
- One temporary protocol compile used the wrong local parser class name (`JsonCursor` instead of the actual fixed parser type). No compile credit; corrected before focused/full qualification.
- Multiple full-build invocations reached the runner execution ceiling before linking all intended targets. No full-build PASS credit from partial output; the same unchanged object/source tree was continued until full app/collector build and all39 tests completed.
- A combined runtime batch completed Doctor and collector integration but reached the runner ceiling while the memory-map integration was still running; only the completed Doctor/collector constituents receive credit from that batch. Memory-map integration was rerun independently and passed.
- A direct foreground invocation of the memory-map integration was also terminated by the tool execution ceiling despite leaving its child processes running. No PASS credit; validation residue was removed, and an isolated unchanged invocation completed with PASS.
- The first staged `install-check` invocation attempted a normal `-lncursesw` relink after Makefile changes and failed because this reviewer container lacks the unversioned ncurses development linker interface. No install credit; rerun with the same external validation-only header/exact installed library workaround passed.
- A final direct `make test` rerun similarly attempted to relink one affected target with unavailable `-lncursesw` metadata and failed before the intended full matrix. No matrix credit from that invocation; the same final source tree was rerun with the documented external validation-only linker workaround and all39 suites passed.
- No full 0.6 sanitizer PASS is claimed unless a completed sanitizer gate is recorded later. Historical sanitizer evidence from earlier approved releases is historical only and must not be relabeled as 0.6 qualification.

## Field gate

Owner native Ubuntu qualification should verify candidate hashes, perform `make clean && make`, install/upgrade both binaries together, confirm all visible/producer version surfaces identify0.6, run Doctor and require protocol13/snapshot9, run one normal watch/report and inspect process/memory coverage for unexpected identity-race regressions, optionally exercise K/F, and explicitly APPROVE or report DEFECT.

Exact approved0.5.9a remains canonical and the sole approved development parent until explicit owner approval of the frozen0.6 bytes. F-02 Collector Runtime Sandbox work and RIVET/TETHER development must not begin from an unapproved0.6 candidate.
