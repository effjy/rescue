# Rescue 0.5.5b Validation Record

**Candidate:** Rescue 0.5.5b — PipeWire system-header integration hotfix  
**Parent:** exact approved Rescue 0.5.4; inherits reviewed unapproved 0.5.5 Sensor-to-Principal delta and 0.5.5a optional-backend correction  
**Status:** focused validation complete; source tree frozen for deterministic packaging; OWNER FIELD APPROVAL PENDING

## Field defect

Owner native Ubuntu build with `libpipewire-0.3-dev` installed failed because Rescue's strict
`-Wpedantic -Wconversion -Werror` policy applied to upstream PipeWire/SPA headers. Reported failures
include GNU statement-expression diagnostics and conversion diagnostics in vendor headers.

## Correction

- PipeWire include directories come from `pkg-config --cflags-only-I` and are transformed to compiler
  system-header paths (`-isystem`).
- Non-include PipeWire cflags come from `pkg-config --cflags-only-other`; link flags remain from `--libs`.
- Rescue-owned source keeps the unchanged fatal-warning policy.
- 0.5.5a's optional/fail-closed observer-unavailable path remains unchanged when development files
  are absent.
- No feature/protocol/collector/scoring/authorization/enforcement semantic change.

## Focused validation

- Owner log diagnosis: PASS. Failures are emitted by Ubuntu PipeWire/SPA public headers under
  Rescue's project-wide `-Wpedantic -Wconversion -Werror`, including GNU statement expressions and
  upstream implementation conversions. No Sensor-to-Principal runtime invariant failure is shown by
  the supplied compile log.
- No-PipeWire-development-interface path: full Rescue/collector build PASS with
  `RESCUE_HAVE_PIPEWIRE=0` using only the reviewer ncurses environment workaround; no PipeWire shim.
- Inherited GCC C++ suite matrix on corrected tree: 38/38 PASS. The first combined build+test command
  hit the execution ceiling during later test-object compilation after the application build had
  completed; it receives no complete-matrix credit. Continuing the same unchanged tree completed
  all 38 suites explicitly PASS.
- Enabled PipeWire compile-path regression: PASS using a validation-only PipeWire API model whose
  include directory deliberately contains representative GNU statement-expression and narrowing
  conversion constructs. A fake pkg-config result supplied that directory as ordinary `-I...`;
  the corrected Makefile emitted `-isystem ...`, and `src/pipewire_sensor_observer.cpp` compiled under
  the unchanged strict C++17 warning policy.
- Warning-boundary negative control: PASS. With the same system vendor header, an intentional
  conversion warning placed in Rescue-owned translation-unit code still fails under `-Werror`.
  The correction therefore suppresses vendor-header diagnostics only; it does not weaken Rescue's
  own fatal-warning policy.
- Package contract after moving 0.5.5a into validation history and adding the 0.5.5b design note: PASS.

## Qualification boundary

The reviewer environment still does not contain Ubuntu's native `libpipewire-0.3-dev`; therefore the
owner's native Ubuntu build remains the real-header field gate. The compiler behavior responsible for
this defect is independently reproduced with representative system-header constructs, and the exact
Makefile transformation is validated. No claim is made that a live PipeWire graph was field-observed
in the reviewer container.

## Release rule

0.5.5 and 0.5.5a remain unapproved/defective and immutable historical candidates. Canonical remains
exact approved 0.5.4. Exact 0.5.5b is the only replacement candidate eligible for owner field
qualification after deterministic packaging. Any further defect produces another explicit version;
never silently patch/repack an already handed-off candidate.

## Deterministic package qualification

- Preliminary frozen-tree package pair: 281 regular files including internal manifest; 280/280
  internal hashes; 17 directories including archive root; deterministic ZIP A/B and tar.gz A/B;
  ZIP/tar path/type/mode/regular-file-SHA parity PASS; `RESTORE.md` absent.
- Fresh preliminary ZIP extraction: package-check PASS; enabled observer source compile PASS with the
  representative vendor-warning system-header model; full no-PipeWire-dev Rescue+collector build PASS.
- Local deterministic-packer command mistakes during setup produced either no archive or incorrectly
  named discarded scratch archives; none were handed off or credited and no source payload changed.
- This ledger promotion changes only release bookkeeping plus the regenerated internal manifest.
  The implementation/Makefile correction validated above is unchanged. Final handoff archives are
  rebuilt deterministically from this promoted tree and their hashes live in the external checksum
  file/private RESTORE.
