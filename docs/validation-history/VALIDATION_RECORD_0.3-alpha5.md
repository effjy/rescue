# Validation record — Rescue 0.3-alpha5

## Scope

Content-Aware Persistence Classification from the exact owner-approved Alpha4 source.
Alpha5 changes only the unprivileged interpretation, finding lifecycle, dashboard, report,
and observation context for existing persistence fingerprints. No collector field,
protocol, sensor, archive/evidence format, or privileged action changes.

## Field basis

Owner Watch 22 captured normal Chrome maintenance atomically replacing
`google-chrome.sources` and `google-chrome.gpg` while SHA-256, file type, size, UID/GID,
and mode remained unchanged. Alpha4 correctly observed the persistence writes but treated
the resulting timestamp/inode churn as scored MEDIUM findings. Alpha5 addresses only
proven content-equivalent rewrites. The owner Watches 24–25 intentional `.bashrc` and
systemd-service changes remain examples of meaningful persistence changes that must stay
suspicious.

## Implementation and trust boundary

- Existing fingerprints are parsed by a strict unprivileged allowlist.
- Required mode/UID/GID/size/mtime values are range checked and the category is recognized.
- Regular files require a valid 64-hex SHA-256; symlinks require a nonempty target.
- Duplicate, unknown, malformed, unreadable, missing, and unsupported fingerprints fail
  closed to the existing suspicious path.
- Complete same-type comparisons require equal content/target, size, UID, GID, mode,
  category, setuid/setgid state, and capability.
- A complete timestamp-only difference becomes INFO `content-equivalent-rewrite`, creates
  no Finding object, and carries `score_penalty=false`.
- Writer/process identity is context only and never controls classification.
- The active equivalent-state map and report rows are bounded by existing persistence and
  report limits.
- The collector remains read-only, bounded, shell-free, external-process-free, and
  private-key-free.

## Compatibility

Unchanged:

- collector protocol v10 (`RSCA`) and snapshot schema v8;
- process-event v4 and network-event v3;
- archive v1, baseline v2, observation v1;
- Evidence segment v3 and evidence-index v1;
- watch descriptor v1 and RWS1 attachment v1.

## Regression coverage

The new persistence-semantics suite requires:

- exact equality remains unchanged;
- complete mtime-only regular-file and symlink rewrites become informational, including
  the exact Watch 22 Chrome source/keyring before-and-after fingerprints;
- the policy creates no finding or score penalty for equivalent state;
- content/target, size, UID, GID, mode, category, type, setuid, and capability changes
  remain suspicious;
- missing/unreadable hashes, malformed/out-of-range values, duplicate fields, unknown future
  fields/categories, and unsupported file types fail closed.

Existing terminal/report integration requires Alpha5 versioning, `Peq` telemetry, the
bounded equivalent-rewrite report section, and explicit no-allowlist trust wording.

## Validation runner note

The runner lacks ncurses development headers and unversioned linker metadata. As in prior
releases, validation uses an external minimal compatibility declaration and installed
versioned ncurses/tinfo runtime libraries. That material is outside the source tree and
must not be packaged or treated as a replacement for the owner's normal
`libncurses-dev` dependency.

## Validation results

Mandatory release gates are recorded here as they complete. A timeout is neither a pass
nor a failure; every unfinished constituent must be rerun independently. No compiler,
sanitizer, package, or field result may be inferred from an outer wrapper timeout.

### Preliminary implementation gates

- Strict fatal-warning GCC compilation: passed during implementation.
- All 23 unit suites: passed during implementation.
- Normal runtime integration matrix: passed before final documentation/package-contract
  freeze.

### Clean GCC release gates

A fresh fatal-warning GCC C++17 build passed for both `rescue` and the unchanged
`rescue-collector`. Both binaries reported Rescue 0.3-alpha5. All 23 unit suites passed,
including the exact Watch 22 Chrome source/keyring fingerprint regressions.

The complete normal runtime matrix passed:

- pseudo-terminal dashboard, report/archive, signed baseline, and signed/unsigned segmented
  report-evidence verification;
- existing periodic Evidence v3 rotation and chain verification;
- baseline diff/review/update;
- collector protocol v10 / snapshot v8;
- fragmented approximately 951 KiB collector response across 20 packets;
- Doctor and collector restart/session resynchronization;
- persistent detach/list/exact-ID resume and Alpha3a input-boundary regression;
- live anonymous W+X, executable `memfd`, and deleted-file mapping fixture;
- live/current/exact-identity/active-watch investigation;
- 100,005-record three-segment evidence-index stress gate;
- bounded 15-second soak;
- package contract, staged installation/config preservation, and privileged-boundary audit.

One outer normal memory-fixture invocation exceeded the tool deadline before printing a
result and received no credit. Only its isolated fixture/processes were removed; the
unchanged standalone memory integration then exited cleanly with every expected signal.

### Independent Clang 17 gates

A clean Clang 17 fatal-warning build passed for both binaries and all 23 unit suites. The
complete normal runtime matrix, the 100,005-record evidence gate, package contract, staged
installation/config preservation, and privilege audit all passed independently.

The validation runner's external ncurses compatibility declaration initially represented
attribute constants as unsigned, while the real API expression is integer-compatible.
Clang correctly rejected that validation-only mismatch. Only the external non-packaged
shim was corrected; Rescue source and package contents were unchanged before the same
clean Clang build continued to completion.

### ASan, LeakSanitizer, and UBSan gates

A fatal-warning sanitizer build completed with
`-fsanitize=address,undefined -fno-omit-frame-pointer`. All 23 unit suites and the
100,005-record evidence-index gate passed under ASan, LeakSanitizer, and UBSan.

Every runtime constituent passed under the same sanitizer binaries: terminal/report,
periodic evidence, baseline review, collector, fragmented collector, Doctor, collector
restart, persistent resume, live memory, investigation, soak, and privileged-boundary
audit. No sanitizer diagnostic was emitted.

### Backward compatibility

Using the original artifact bytes copied only to private test permissions, the normal
Alpha5 binary verified:

- Watch 22 Alpha3a archive: 42 segments, 145,873 observations, exact sequence coverage
  1–145,873, 7,759,096 compressed bytes, 89,000,158 uncompressed bytes, valid;
- Watch 22 old unsigned Evidence v3 sidecar: 50,000 records, report SHA-256 binding valid,
  explicitly `UNSIGNED/INTERNALLY VALID`;
- Watch 25 Alpha4 archive: 13 segments, 58,649 observations, exact sequence coverage
  1–58,649, 2,608,168 compressed bytes, 31,723,341 uncompressed bytes, valid;
- Watch 25 Alpha4 evidence-index v1: two segments, 58,635 records, sequences 1–58,635,
  omitted 0, final checkpoint and explicit report binding valid, explicitly unsigned and
  internally valid.

The Watch 25 verifier was supplied the extracted report path explicitly because the
historical index stores `./rescue-report-...html`, which is relative to the original
working directory rather than the verifier's current directory.

### Final pre-package results

After all implementation and regression changes, the normal GCC unit matrix passed again,
including the exact Watch 22 fingerprints, and the 100,005-record evidence gate again
produced 50,000 / 50,000 / 5 records with zero omissions. Package contract, staged
installation/config preservation, and privilege audit remained green.

### Remaining mandatory post-freeze gates

- regenerate and verify the internal source manifest;
- build ZIP and tar.gz twice independently with normalized modes/timestamps;
- require byte-deterministic archives and extracted path/hash/mode parity;
- extract the exact final ZIP fresh and repeat the complete normal release matrix,
  package/staged-install/audit checks, and historical artifact verification.

Post-freeze package results and immutable external package checksums belong in the
separate private recovery file and delivery note because editing this in-archive record
after exact-package testing would alter the tested bytes.

## Owner field gate

The delivered Alpha5 package remains a candidate until the owner proves on the real host:

- a controlled identical-content/security-metadata atomic rewrite becomes INFO with no
  finding or score penalty;
- a controlled content or security-metadata change remains suspicious;
- Doctor, investigation, detach/exact resume, reports, evidence-index verification, and
  finalized archive verification remain healthy;
- explicit owner approval is given after engineering review.

Post-freeze package checksums and final owner state belong in the separate private
`RESTORE.md`; editing this in-archive record after exact-package testing would alter the
validated bytes.
