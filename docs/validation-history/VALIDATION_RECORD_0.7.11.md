# Rescue 0.7.11 Validation Record

Release: **0.7.11 — Quiet Build Progress UX v1**  
State at freeze: **reviewer-qualified candidate / OWNER FIELD APPROVAL PENDING**

## Scope

Makefile/build presentation only. Normal interactive `make` replaces the long successful compile/link command wall with concise percentages, ANSI color, and an in-place `| / — \` spinner. `make V=2` restores GNU Make's traditional full compiler/linker command echo using the same underlying recipe command. A failed quiet-mode command prints captured diagnostics plus the exact failed command and propagates failure.

No runtime/detection/report/Evidence semantics are changed.

## Parent / lineage

Derived only from exact OWNER-APPROVED Rescue0.7.10:

- ZIP: 1,550,924 bytes / SHA-256 `838053b1609ea5c5f773a1ef39f19602c6c23ecd5a410eb3cdc6af4c56dd9fec`
- tar.gz: 1,298,420 bytes / SHA-256 `835fbc3f1661f4ce42f2c96640d649610a13be7ff493ec39493b38db7dd9b2f7`
- external checksum file SHA-256 `506c83797e570bb126034fb1689cc46461f772a7df92ed8d475f87fea1021df8`
- parent internal manifest: 351/351, SHA-256 `72784b98631f2f241732038517bf2da5ab0b0fb25e7683495ac26015657956eb`
- collector service SHA-256 `7f4ced1c1e2237ec6fd9a65c2aaff83be26fe2f1eae80e8e57758acbb2b9aad4`.

The parent archive hashes and internal manifest were verified before source mutation.

## Parent qualification accounting

The reviewer environment lacks native ncurses development headers. The first unchanged-parent native-style build stopped at missing `ncurses.h`; it receives zero build PASS credit and is an environment limitation, not a parent defect. The established external validation-only ncurses header plus installed versioned ncurses/tinfo runtime libraries were then used. An unchanged-parent aggregate build invocation subsequently hit the execution ceiling near its final objects and receives zero complete PASS credit; unchanged continuation completed the application+collector build PASS. The unchanged parent full **42/42 C++ suite** then completed PASS.

The external ncurses compatibility header remains outside the release.

## Implementation delta

Build UX changes are confined to `Makefile` plus `tests/integration_build_progress.py` and release documentation/version plumbing.

The Makefile adds:

- deterministic normal-build object percentages;
- interactive cyan progress text, yellow `| / — \` spinner, green completion, red failure;
- in-place spinner refresh only when stdout is a terminal;
- noninteractive/no-color behavior without animation escapes;
- `V=2` bypass of the quiet wrapper so the original compile/link command is echoed directly;
- failure capture that replays command output and prints the exact failed command;
- a build-progress self-test and failure self-test used only by the regression harness.

No file under `src/` changed. Under `include/`, only `include/rescue/version.hpp` changed for the required release version. The collector systemd service remains byte-identical to the parent.

A `make -n V=2` comparison for a real `src/config.cpp` object confirmed the candidate underlying compiler command is byte-for-byte identical to the approved-parent command under the same validation flags.

## Reviewer qualification earned

- candidate strict/fatal-warning application + collector build PASS using the established external validation-only ncurses header;
- candidate full C++ matrix **42/42 PASS**;
- `tests/integration_build_progress.py` PASS:
  - PTY quiet mode emits percentage and ANSI color;
  - all exact spinner frames `|`, `/`, `—`, `\` observed;
  - quiet mode does not leak the underlying command;
  - `V=2` prints the command and emits no quiet-mode progress/color;
  - synthetic quiet-mode failure returns nonzero and exposes `Command: false`;
- real-object PTY regression on `src/config.cpp` PASS: percentage/color/all spinner frames observed and no `g++` command leaked;
- same real object rebuilt with `V=2`: full `g++` command observed and no quiet progress UI;
- package contract PASS;
- privileged-boundary audit PASS;
- collector sandbox static/unit/classifier contract PASS;
- release-readiness integration PASS;
- Doctor protocol13/snapshot13 integration PASS;
- pseudo-terminal/signed-baseline report integration PASS, retaining approved0.7.10 report priority ordering;
- Bounded Negative Claim live prerequisite-gating PASS;
- Effect Obligation Ledger live integration PASS on an individual unchanged rerun;
- inherited Critical File Integrity Explanation Obligation live integration PASS;
- staged install/upgrade/uninstall coherence PASS;
- version output PASS for both `rescue` and `rescue-collector` as 0.7.11;
- collector service hash remains exact approved value `7f4ced1c1e2237ec6fd9a65c2aaff83be26fe2f1eae80e8e57758acbb2b9aad4`.

A combined adjacent-gate invocation reached the execution ceiling while Effect Obligation Ledger integration was active. That interrupted target received zero PASS credit from the combined invocation and later passed individually on unchanged bytes. A defensive `pkill -f` cleanup command matched its own command line and terminated itself; it receives no cleanup/test credit, did not mutate the source/package tree, and no matching RESCUE process remained afterward.

## Security / compatibility boundary

Collector protocol13, Snapshot13, Resource Meter4, BNC1, Effect Obligation Ledger1, process/network event schemas, persistent archive/Evidence/baseline/Proof/watch formats, collector capabilities and collector sandbox policy are unchanged.

No new collector request/read class, capability, write authority, shell/external process, private key, BPF/LSM/perf, nftables, TETHER/CausaWall authority, remediation, quarantine or enforcement is added.

Build flags remain unchanged. In particular, `-Wall -Wextra -Wpedantic -Wconversion -Wshadow -Werror` remain the normal fatal-warning policy.

## Owner field gate

Pending. Owner should compile exact delivered 0.7.11 on native Ubuntu with ordinary `make` and visually confirm concise colored percentage output plus the rolling `| / — \` spinner, then run `make V=2` (a single forced rebuild is enough) and confirm the traditional full command appears. Because this slice is build-presentation-only, no long runtime Watch is required unless the owner prefers one. Exact delivered bytes remain a candidate until explicit owner approval.

## Exact-package replay

Preliminary deterministic package before final validation-ledger-only promotion:

- ZIP: **1,560,243 bytes**, SHA-256 `59c91c8e65f0e04c035278eb90692da0ed32c4870ddd9460643b15f5d20a6431`;
- tar.gz: **1,304,544 bytes**, SHA-256 `7902fc82fdba3d2adc40b0cf5cee6574698ac645a469b6bfb5168866008f97ab`;
- internal manifest: **355/355**, SHA-256 `a90e56642882235b63e7fc216f3cf4620cd8076c7b476cc8474d86e5f9b89221`;
- package: 356 regular files + 16 child directories = **373 stored entries including root**;
- ZIP A/B byte-identical; tar A/B byte-identical; ZIP↔tar path/type/mode/content parity **373/373 exact**;
- `RESTORE.md` and private `DESIGN_AUDIT_0.7.9.md` leakage: zero.

A fresh exact preliminary ZIP extraction passed internal manifest verification, package contract, the PTY build-progress/V=2/failure regression, a clean fatal-warning application+collector rebuild, and the full **42/42 C++ suite** using the established external validation-only ncurses compatibility header.

Final promotion after that semantic replay changes only this validation record and internal `SHA256SUMS`. No Makefile, test, version, source, collector service, design-note, README, BUILDING, CHANGELOG or SAVEPOINT byte changes are permitted after the preliminary semantic replay. Final delivered packages therefore receive fresh deterministic A/B, manifest/package/audit/parity/leakage verification; no semantic recompile is claimed for the validation-ledger-only mutation.
