# Rescue 0.7.12a Validation Record

Release: **0.7.12a — Baseline Observation-Plane Symmetry + Default Operator Workflow**  
State at freeze: **reviewer-qualified frozen candidate / OWNER FIELD APPROVAL PENDING**

## Why 0.7.12a exists

Exact Rescue 0.7.12 is a historical FIELD-FAILED, UNAPPROVED, NOT-PROMOTABLE, NEVER-PARENT candidate. The owner field watch exposed a baseline/runtime observation-plane mismatch: an ordinary-user baseline could record privileged files such as `/etc/shadow` or `/etc/sudoers` as `sha256=unreadable`, while the verified UID-0 collector later produced real hashes. Those non-comparable observations could be misreported as immediate critical-file drift. Root-only persistence paths and collector-visible mount state could likewise appear as post-baseline additions even when the host had not changed.

0.7.12a is therefore reconstructed from **exact canonical/owner-approved 0.7.11**, not from failed 0.7.12. Assessment Validity v1 is reapplied, then this narrow hotfix adds baseline observation-plane symmetry and the owner-requested default operator workflow.

## Approved parent / lineage

Derived only from exact OWNER-APPROVED Rescue 0.7.11:

- tar.gz: 1,305,008 bytes / SHA-256 `30b11dc5438943ae70279f6ce9e37f6c360743b3d97d5bed1969bff300b1980b`;
- approved parent internal manifest: 355/355 / SHA-256 `cae0a6ba62e2e7e867214f7b01b6ec776003e9f55e7f8e13582383cd79b1ed24`;
- collector systemd service SHA-256 `7f4ced1c1e2237ec6fd9a65c2aaff83be26fe2f1eae80e8e57758acbb2b9aad4`.

The exact failed 0.7.12 validation record is retained under `docs/validation-history/VALIDATION_RECORD_0.7.12.md`, and its field-failure disposition is preserved in `docs/validation-history/FIELD_REVIEW_0.7.12.md`. Failed 0.7.12 receives no parent credit.

## Scope 1 — Assessment Validity v1 reapplied

The narrow Assessment Validity v1 work from failed 0.7.12 is reapplied onto exact 0.7.11:

- top-level state independent of the numeric finding score: `VALIDATED`, `DEGRADED`, `INADMISSIBLE`;
- required v1 facets: trusted baseline, privileged observation path, event continuity, evidence/archive continuity, selected core coverage;
- visible score label is `Triage signal score` rather than `Integrity score`;
- neither a low triage score nor `VALIDATED` is a malware probability or host-cleanliness claim;
- `lowTriageScoreAdmissibleAsCleanHostEvidence` remains false.

The existing score algorithm in `src/types.cpp` is byte-identical to exact 0.7.11.

## Scope 2 — baseline observation-plane symmetry

Security-sensitive baseline policy material is no longer captured by an ordinary-user direct scan and then compared against a privileged collector view.

`baseline create`, `baseline update`, guided setup, and collector-backed current policy inventory now require a **verified UID-0 Rescue collector** and use collector snapshots for the privileged policy material. Creation/update fail closed if collector peer identity or continuity is not defensible. There is no lower-visibility fallback that can silently become an approved privileged baseline.

Calibration still accumulates the intended time-window sets, but the final privileged snapshot replaces policy-sensitive critical-file fingerprints, sysctls, persistence entries, package-policy entries, and kernel-taint state with the collector-observed values.

A deterministic baseline-capture regression requires an earlier `sha256=unreadable` placeholder for `/etc/shadow` to be replaced by the final privileged collector fingerprint rather than retained as comparable baseline state.

No new collector request class, protocol field, capability, filesystem write authority, shell path, external process, BPF/LSM/perf/nftables authority, remediation, quarantine, or enforcement is introduced.

## Scope 3 — default operator workflow

The existing explicit commands remain supported. In addition, 0.7.12a adds a deliberately small default workflow using files under the invoking user's home directory:

- `~/approved.baseline`
- `~/baseline-private.pem`
- `~/baseline-public.pem`
- `~/rescue-evidence-private.pem`
- `~/rescue-evidence-public.pem`

### One-time setup

`rescue baseline setup`

The guided setup:

1. requires the verified UID-0 collector and captures the candidate through that observation plane;
2. prints the candidate identity/provenance and bounded inventory counts;
3. requires an interactive exact `APPROVE` token before signing/installing anything;
4. generates missing complete baseline/evidence Ed25519 keypairs, but reuses valid existing complete pairs rather than overwriting them;
5. refuses half-present or unreadable keypairs and tells the operator to repair ownership/permissions rather than run the user-facing Rescue process with `sudo`;
6. signs the baseline, verifies it with the generated/reused baseline public key, then atomically installs the default `approved.baseline`;
7. cancellation leaves the existing baseline and keys unchanged.

### Routine watch

When all three runtime default inputs are present and readable and no explicit baseline/key/evidence-key overrides were supplied, bare:

`rescue`

automatically uses `~/approved.baseline`, `~/baseline-public.pem`, and `~/rescue-evidence-private.pem`.

Explicit CLI/configuration paths keep precedence, so the convenience path does not remove advanced/operator-controlled workflows.

## Scope 4 — evidence-key failure clarity

A configured evidence private key that does not exist or is unreadable now fails during option/preflight processing rather than allowing the Watch to start and surprising the operator only when a report is requested.

The HTML report no longer claims `Ed25519 signed` merely because an evidence-key pathname was configured. It distinguishes signing requested from final signature status and makes the generated Evidence index authoritative for whether signing actually succeeded.

This slice does not redesign Evidence formats or key authority.

## Byte-identity / security invariants

Exact byte-identity checks against canonical 0.7.11:

- `src/types.cpp`: `111e56c572a395b64e2942ad612e6bd41ec00d5795a61e3771ef4dede9847e32` in both parent and 0.7.12a;
- `src/collector_protocol.cpp`: `9e961a01d5542306b775e3cff1639eadeafc1b66414951b9ef6e5e21b86fbed3` in both parent and 0.7.12a;
- `packaging/systemd/rescue-collector.service`: `7f4ced1c1e2237ec6fd9a65c2aaff83be26fe2f1eae80e8e57758acbb2b9aad4` in both parent and 0.7.12a.

Collector protocol 13, snapshot schema 13, Resource Meter schema 4, BNC schema 1, Effect Obligation Ledger schema 1 and existing persistent formats remain unchanged.

## Reviewer qualification before freeze

Environment limitation: the reviewer runner has the versioned ncurses/tinfo runtime libraries but lacks the native ncurses development header. Compilation therefore uses the established **external validation-only ncurses compatibility header** and `RESCUE_HAVE_PIPEWIRE=0` fallback. The shim is outside the source tree and must not be packaged. No native-ncurses or native-PipeWire build qualification is claimed here.

Qualification on the unchanged semantic candidate tree:

- clean strict/fatal-warning app + collector build with `-Wall -Wextra -Wpedantic -Wconversion -Wshadow -Werror` completed PASS after a runner-ceiling continuation on the unchanged tree; the timed-out initial invocation receives no complete-build PASS credit;
- **44/44 C++ suites PASS**, including Assessment Validity v1 and the new baseline collector-capture regression;
- pseudo-terminal + signed-baseline integration PASS;
- baseline diff/review/update integration PASS using a verified root collector;
- collector protocol integration PASS;
- operational Doctor integration PASS;
- periodic Evidence rotation + signature-chain verification PASS;
- persistent Watch detach/resume PASS;
- executable-memory live integration PASS;
- privileged-boundary audit PASS;
- collector sandbox policy contract PASS;
- sandbox runtime-classifier self-test PASS;
- rendered systemd unit verification PASS;
- release-readiness integration PASS;
- staged install/upgrade/uninstall coherence and configuration preservation PASS.

Focused live regression as an ordinary unprivileged user with the verified UID-0 collector:

- production `baseline create` succeeds without running the user-facing Rescue process under `sudo`;
- baseline provenance is `verified-root-collector-calibration`;
- `/etc/shadow` and `/etc/sudoers` carry real collector-observed SHA-256 fingerprints rather than `sha256=unreadable` placeholders;
- `rescue baseline setup` creates a SIGNED/VALID default baseline and two keypairs with private keys mode 0600 and public keys mode 0644;
- entering anything other than exact `APPROVE` returns cancellation without changing the existing baseline or keys;
- a nonexistent configured evidence private key is rejected before monitoring begins.

No full sanitizer marathon, long soak, native ncurses/PipeWire build, native systemd-PID1 runtime sandbox requalification, or owner field Watch is claimed by this record.

## Owner field gate

**Pending.** 0.7.12a remains reviewer-qualified but unapproved until the owner explicitly says APPROVE after native Ubuntu validation.

Recommended narrow field procedure after installing the exact delivered package:

1. ensure the normal socket-activated root collector is healthy;
2. run `rescue baseline setup` as the ordinary Rescue user — **not** via `sudo` — and type `APPROVE` after reviewing the candidate summary;
3. verify the setup reports `SIGNED/VALID`;
4. start the Watch with simply `rescue`;
5. confirm no immediate bogus baseline drift appears merely because privileged files such as `/etc/shadow`, `/etc/sudoers`, root-only persistence paths, or collector-visible mount state became readable at runtime;
6. press `R` and confirm HTML + signed Evidence generation succeeds with the default evidence key;
7. verify the Evidence index with `~/rescue-evidence-public.pem`;
8. supply the Watch artifact and an explicit APPROVE or DEFECT decision.

Assessment Validity may still legitimately report `DEGRADED` when a required coverage facet is incomplete (for example persistence watcher coverage). That is separate from the failed 0.7.12 baseline-comparability defect and should be interpreted through the reported facet reasons.

## Deferred reviewer queue

No additional reviewer remediation is bundled here. If 0.7.12a passes the owner gate, the next intended narrow reviewer slice is the **descriptor-bound privileged file-fingerprinting TOCTOU correction**. Slow-client collector availability, compiler/linker hardening, documentation/schema synchronization and later refinements remain subsequent independent slices.

## Freeze / delivery rule

After this record is frozen, the only permitted release-tree mutation is regeneration of root `SHA256SUMS` to cover the final tree. Any semantic implementation/test/version/Makefile/service/design/documentation change invalidates the qualification and requires revalidation.

Final delivery archives must come from a clean source tree, exclude `RESTORE.md`, external validation shims, binaries, objects, build/cache/runtime material, verify the complete internal SHA-256 manifest, be deterministic, and have exact ZIP/tar path/type/mode/content parity. Outer archive hashes are external identities and are not self-recorded inside this file.
