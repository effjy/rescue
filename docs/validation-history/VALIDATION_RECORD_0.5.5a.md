# Rescue 0.5.5a Validation Record

**Candidate:** Rescue 0.5.5a — Sensor-to-Principal build portability hotfix  
**Parent:** exact approved Rescue 0.5.4; inherits the reviewed unapproved 0.5.5 Sensor-to-Principal delta  
**Status:** frozen replacement candidate; OWNER FIELD APPROVAL PENDING

## Field defect reproduced

Owner 0.5.5 build failed on `#include <pipewire/pipewire.h>` because the host lacked the PipeWire
development headers. Reviewer environment independently has the same relevant PipeWire condition:
`pkg-config --exists libpipewire-0.3` fails, `/usr/include/.../pipewire/pipewire.h` is absent, while
`libpipewire-0.3.so.0` runtime is installed.

## Correction

- Makefile adds `PIPEWIRE_AVAILABLE` detection through pkg-config.
- PipeWire include/link flags are emitted only when the development interface is available.
- The unconditional `-lpipewire-0.3` fallback is removed.
- `pipewire_sensor_observer.cpp` builds the existing full implementation under
  `RESCUE_HAVE_PIPEWIRE=1`; otherwise it builds a fail-closed backend-unavailable stub.
- No collector, protocol, persistent schema, scoring, authorization, enforcement, or Sensor-to-Principal
  invariant change.

## Credited focused validation

- Native no-PipeWire-dev compilation path: PASS through the exact formerly failing source and final link.
  Reviewer-only ncurses header/runtime-link model was needed for the independent ncurses environment
  limitation; **no PipeWire header/library shim was used**.
- GCC fatal-warning inherited suite matrix: 38/38 PASS on the no-PipeWire-dev build.
- Pseudo-terminal/report integration: PASS on the no-PipeWire-dev build.
- Full observer source path compile under `RESCUE_HAVE_PIPEWIRE=1` with the existing external
  validation-only PipeWire header model: PASS.
- The first fallback implementation compile exposed a namespace-placement error; it was uncredited,
  corrected, and the full build/test gates above were rerun.

## Qualification boundary

This correction proves build portability and fail-closed observer unavailability. It does not field-qualify
a live native PipeWire graph on a host without `libpipewire-0.3-dev`. To exercise the actual 0.5.5
Sensor-to-Principal observer, install the development package and rebuild.

## Release rule

0.5.5 remains unapproved/defective and is not a development parent. Exact0.5.5a freezes at handoff.
Canonical remains exact approved0.5.4 until explicit owner approval.

## Frozen package contract

The clean source tree contains 279 regular files including internal `SHA256SUMS`, with 278
non-manifest files hashed by that manifest, and 16 directories below the archive root (17 including
the normalized root). The final handoff must pass byte-identical ZIP A/B and tar.gz A/B builds plus
ZIP/tar path/type/mode/hash parity. Exact archive hashes are external handoff facts and are recorded
in the separate checksum file/private RESTORE after deterministic packaging.
